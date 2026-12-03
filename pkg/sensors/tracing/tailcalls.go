// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"fmt"

	gt "github.com/cilium/tetragon/pkg/generictypes"
	"github.com/cilium/tetragon/pkg/logger"
)

// The generic entry programs process an event through a chain of tail calls
// (see bpf/process/generic_calls.h). The kernel allows 33 tail calls per
// program invocation. Past that, tail calls fail and the event is lost, along
// with its actions (e.g. Sigkill or Override). The code below mirrors that
// chain so that hooks which can exceed the limit are rejected at load time.
// Keep it in sync with the BPF code.
const (
	maxTailCalls = 33
	// GENERIC_PATH_CALLS in bpf/process/generic_path.h
	genericPathCalls = 8
)

// tailCallChain describes the tail call chain of the BPF objects being loaded.
type tailCallChain struct {
	// singleFilter: TAIL_CALL_FILTER runs both process filter stages of a
	// selector, so TAIL_CALL_FILTER_2 is never used. This is the case when
	// numeric iterators are available and the object reads ITER_NUM from its
	// rodata config (see dropSplitFilterProgsIf()).
	singleFilter bool
	// setup: TAIL_CALL_SETUP runs between the process filters and the
	// argument reading (all but tracepoints).
	setup bool
	// process2: arguments that are not handled by TAIL_CALL_PROCESS are
	// read by TAIL_CALL_PROCESS_2 (small kprobe, uprobe and tracepoint objects).
	process2 bool
	// args2: argument filters that are not handled by TAIL_CALL_ARGS are run
	// by TAIL_CALL_ARGS_2 (small objects).
	args2 bool
	// pathOffload: paths are resolved through TAIL_CALL_PATH (pre-6.1
	// objects, but not tracepoints).
	pathOffload bool
	// send: TAIL_CALL_SEND follows TAIL_CALL_ACTIONS (all but LSM, which
	// sends the event from a separate program).
	send bool
}

// is_read_arg_1() in bpf/process/generic_calls.h
func isReadArg1(ty int) bool {
	switch ty {
	case gt.GenericIovIter, gt.GenericFdType, gt.GenericFilenameType, gt.GenericStringType,
		gt.GenericNetDev, gt.GenericDataLoc, gt.GenericSyscall64, gt.GenericSizeType,
		gt.GenericS64Type, gt.GenericU64Type, gt.GenericIntType, gt.GenericS32Type,
		gt.GenericU32Type, gt.GenericS16Type, gt.GenericU16Type, gt.GenericS8Type,
		gt.GenericU8Type, gt.GenericSkbType, gt.GenericSockType, gt.GenericSockaddrType:
		return true
	}
	return false
}

// is_filter_arg_1() in bpf/process/types/basic.h, for small objects
func isFilterArg1(ty int) bool {
	switch ty {
	case gt.GenericCapInheritable, gt.GenericCapPermitted, gt.GenericCapEffective,
		gt.GenericKernelCap, gt.GenericSyscall64, gt.GenericS64Type, gt.GenericU64Type,
		gt.GenericSizeType, gt.GenericIntType, gt.GenericS32Type, gt.GenericU32Type,
		gt.GenericSkbType, gt.GenericSockType, gt.GenericSocketType, gt.GenericSockaddrType:
		return true
	}
	return false
}

// should_offload_path() in bpf/process/generic_path.h
func shouldOffloadPath(ty int) bool {
	switch ty {
	case gt.GenericKiocb, gt.GenericFileType, gt.GenericPathType, gt.GenericDentryType,
		gt.GenericLinuxBinprmType, gt.GenericFdType:
		return true
	}
	return false
}

// count returns the number of tail calls in the whole chain of an event, from
// the process filters to sending it, in the longest case for its selectors:
// the event passes the process filters of every selector, so the argument
// filters of all selectors are evaluated. This happens on every event of a hook
// with a return probe, and otherwise when only the last selector matches.
// argTypes are the types of the configured arguments, args2[i] tells whether
// selector i has an argument filter run by TAIL_CALL_ARGS_2 on small objects,
// and pathRounds is the number of path_work() rounds (1 to genericPathCalls)
// to resolve each path.
func (c tailCallChain) count(argTypes []int, args2 []bool, pathRounds int) int {
	nsel := len(args2)

	// TAIL_CALL_FILTER for each selector, followed by TAIL_CALL_FILTER_2 in
	// split mode, or TAIL_CALL_FILTER once if there are no selectors.
	n := max(nsel, 1)
	if !c.singleFilter {
		n += nsel
	}
	if c.setup {
		n++
	} else if len(argTypes) == 0 {
		// without TAIL_CALL_SETUP, TAIL_CALL_PROCESS runs on the first
		// (unset) argument even if there are no arguments
		argTypes = []int{gt.GenericUnsetType}
	}

	for _, ty := range argTypes {
		split := c.process2 && !isReadArg1(ty)
		n++ // TAIL_CALL_PROCESS
		if split {
			n++ // TAIL_CALL_PROCESS_2
		}
		if c.pathOffload && shouldOffloadPath(ty) {
			// TAIL_CALL_PATH for path_init() and for each path_work() round,
			// then TAIL_CALL_PROCESS (and TAIL_CALL_PROCESS_2) again to
			// store the path.
			n += 1 + pathRounds + 1
			if split {
				n++
			}
		}
	}

	// TAIL_CALL_ARGS for each selector, or once if there are none
	n += max(nsel, 1)
	if c.args2 {
		for _, a := range args2 {
			if a {
				n++ // TAIL_CALL_ARGS_2
			}
		}
	}

	if nsel > 0 {
		n++ // TAIL_CALL_ACTIONS
	}
	if c.send {
		n++ // TAIL_CALL_SEND
	}
	return n
}

// TailCallLimitError is returned for a hook whose events can need more tail
// calls than the kernel allows.
type TailCallLimitError struct {
	Hook  string
	Calls int
}

func (e *TailCallLimitError) Error() string {
	return fmt.Sprintf("hook %q can need %d BPF tail calls per event, more than the kernel limit of %d: events would be lost and their actions skipped. Reduce the number of selectors, arguments, or argument filters of the hook",
		e.Hook, e.Calls, maxTailCalls)
}

// check returns a TailCallLimitError if an event of the hook can need more tail
// calls than the kernel allows. With enforcement actions, paths are counted at
// their worst case since a deep path would otherwise skip the actions at
// runtime. Without, they are counted at their minimum and a warning is logged
// if the worst case exceeds the limit.
func (c tailCallChain) check(hook string, argTypes []int, args2 []bool, enforcement bool) error {
	minimum := c.count(argTypes, args2, 1)
	worst := c.count(argTypes, args2, genericPathCalls)

	if minimum > maxTailCalls || (enforcement && worst > maxTailCalls) {
		calls := minimum
		if enforcement {
			calls = worst
		}
		return &TailCallLimitError{Hook: hook, Calls: calls}
	}
	if worst > maxTailCalls {
		logger.GetLogger().Warn("hook can exceed the kernel BPF tail call limit for deep paths: such events will be lost",
			"hook", hook, "tailCalls", worst, "limit", maxTailCalls)
	}
	return nil
}
