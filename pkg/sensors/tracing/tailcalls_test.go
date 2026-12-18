// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/config"
	gt "github.com/cilium/tetragon/pkg/generictypes"
)

var (
	smallKprobeChain = tailCallChain{setup: true, process2: true, args2: true, pathOffload: true, send: true}
	v53KprobeChain   = tailCallChain{setup: true, pathOffload: true, send: true}
	v61KprobeChain   = tailCallChain{setup: true, send: true}
	// 6.9+ kernels with numeric iterators
	v61IterKprobeChain = tailCallChain{singleFilter: true, setup: true, send: true}
)

func TestTailCallChainCount(t *testing.T) {
	charBufs := []int{gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer}
	allArgs2 := []bool{true, true, true, true, true}

	// The sys_write example from https://github.com/cilium/tetragon/issues/6092:
	// FILTER and FILTER_2 for each selector, SETUP, PROCESS and PROCESS_2 for
	// each arg, ARGS and ARGS_2 for each selector, then ACTIONS and SEND.
	assert.Equal(t, 33, smallKprobeChain.count(charBufs, allArgs2, 1))
	assert.Equal(t, 23, v53KprobeChain.count(charBufs, allArgs2, 1))
	// a single FILTER per selector with numeric iterators
	assert.Equal(t, 18, v61IterKprobeChain.count(charBufs, allArgs2, 1))

	// No selectors and no args: FILTER, SETUP, ARGS, SEND
	assert.Equal(t, 4, smallKprobeChain.count(nil, nil, 1))
	assert.Equal(t, 4, v61IterKprobeChain.count(nil, nil, 1))

	// Tracepoints run PROCESS (and PROCESS_2 on small objects) on the first
	// argument slot even without arguments, and have no SETUP.
	tp := tailCallChain{process2: true, args2: true, send: true}
	assert.Equal(t, 5, tp.count(nil, nil, 1))

	// A path argument resolves through TAIL_CALL_PATH before 6.1: path_init,
	// 1 to 8 path_work rounds, then PROCESS again.
	file := []int{gt.GenericFileType}
	oneSel := []bool{false}
	assert.Equal(t, 7, v61KprobeChain.count(file, oneSel, 1))
	assert.Equal(t, 10, v53KprobeChain.count(file, oneSel, 1))
	assert.Equal(t, 17, v53KprobeChain.count(file, oneSel, genericPathCalls))
	// fd is read by TAIL_CALL_PROCESS on small objects, file needs PROCESS_2
	// on both passes
	assert.Equal(t, 10, smallKprobeChain.count([]int{gt.GenericFdType}, oneSel, 1))
	assert.Equal(t, 12, smallKprobeChain.count(file, oneSel, 1))

	// ARGS_2 is only used by small objects
	noArgs2 := []bool{false, false, false, false, false}
	assert.Equal(t, v53KprobeChain.count(charBufs, noArgs2, 1), v53KprobeChain.count(charBufs, allArgs2, 1))
	assert.Equal(t, smallKprobeChain.count(charBufs, noArgs2, 1)+5, smallKprobeChain.count(charBufs, allArgs2, 1))
}

func TestTailCallChainCheck(t *testing.T) {
	// 5 selectors and 2 path args on 5.3 - 6.0 objects: 26 tail calls
	// when the paths resolve in one round, 40 at worst.
	paths := []int{gt.GenericFileType, gt.GenericPathType}
	sels := []bool{false, false, false, false, false}
	require.Equal(t, 26, v53KprobeChain.count(paths, sels, 1))
	require.Equal(t, 40, v53KprobeChain.count(paths, sels, genericPathCalls))

	require.NoError(t, v53KprobeChain.check("hook", paths, sels, false))
	requireTailCallLimitError(t, v53KprobeChain.check("hook", paths, sels, true), 40)
	require.NoError(t, v61KprobeChain.check("hook", paths, sels, true))

	// 33 tail calls is within the limit.
	charBufs := []int{gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer}
	allArgs2 := []bool{true, true, true, true, true}
	require.NoError(t, smallKprobeChain.check("hook", charBufs, allArgs2, true))

	// Exceeding the limit at the minimum is rejected without enforcement too.
	fdCharBufs := []int{gt.GenericFdType, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer}
	requireTailCallLimitError(t, smallKprobeChain.check("hook", fdCharBufs, allArgs2, false), 35)
}

func requireTailCallLimitError(t *testing.T, err error, calls int) {
	t.Helper()
	var tcErr *TailCallLimitError
	require.ErrorAs(t, err, &tcErr)
	require.Equal(t, calls, tcErr.Calls)
}

// tailCallLimitPolicy returns a sys_write policy with an fd arg, 4 char_buf
// args and 5 selectors that filter on a char_buf arg. With return: true, every
// event scans all 5 selectors. On small objects, the chain takes 2 tail calls
// per selector for the process filters, SETUP, 2 per char_buf arg, 2 per
// selector for the argument filters, then ACTIONS and SEND. Resolving the fd
// path takes at least 4 tail calls, so the chain takes at least 35. The
// kprobe-tail-call-limit-small-progs policy test checks that the same policy
// with a char_buf arg in place of the fd arg, which takes 33, works.
func tailCallLimitPolicy() string {
	charBufArg := `
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2`
	selector := `
    - matchBinaries:
      - operator: In
        values:
        - "/usr/bin/true"
      matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "lseek("`

	return `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "tail-call-limit"
spec:
  kprobes:
  - call: "sys_write"
    syscall: true
    return: true
    returnArg:
      index: 0
      type: "int"
    args:
    - index: 0
      type: "fd"` + strings.Repeat(charBufArg, 4) + `
    selectors:` + strings.Repeat(selector, 5) + "\n"
}

func TestKprobeTailCallLimitSmallProgs(t *testing.T) {
	if config.EnableLargeProgs() {
		t.Skip("TAIL_CALL_PROCESS_2 and TAIL_CALL_ARGS_2 are only used by small programs")
	}
	err := checkCrd(t, tailCallLimitPolicy())
	requireTailCallLimitError(t, err, 35)
}
