// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ec "github.com/cilium/tetragon/api/v1/tetragon/codegen/eventchecker"
	"github.com/cilium/tetragon/pkg/arch"
	"github.com/cilium/tetragon/pkg/config"
	gt "github.com/cilium/tetragon/pkg/generictypes"
	"github.com/cilium/tetragon/pkg/jsonchecker"
	sm "github.com/cilium/tetragon/pkg/matchers/stringmatcher"
	"github.com/cilium/tetragon/pkg/observer/observertesthelper"
	tus "github.com/cilium/tetragon/pkg/testutils/sensors"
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
	require.ErrorContains(t, v53KprobeChain.check("hook", paths, sels, true), "can need 40 BPF tail calls")
	require.NoError(t, v61KprobeChain.check("hook", paths, sels, true))

	// 33 tail calls is within the limit.
	charBufs := []int{gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer}
	allArgs2 := []bool{true, true, true, true, true}
	require.NoError(t, smallKprobeChain.check("hook", charBufs, allArgs2, true))

	// Exceeding the limit at the minimum is rejected without enforcement too.
	fdCharBufs := []int{gt.GenericFdType, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer, gt.GenericCharBuffer}
	require.ErrorContains(t, smallKprobeChain.check("hook", fdCharBufs, allArgs2, false), "can need 35 BPF tail calls")
}

// tailCallLimitPolicy returns a sys_write policy with 5 args and 5 selectors
// that filter on a char_buf arg. With return: true, every event scans all 5
// selectors. On small objects, the chain takes 2 tail calls per selector for
// the process filters, SETUP, 2 per char_buf arg, 2 per selector for the
// argument filters, then ACTIONS and SEND. With 5 char_buf args, this is the
// example from https://github.com/cilium/tetragon/issues/6092 and takes 33
// tail calls. With an fd arg in place of the first char_buf arg, resolving
// its path takes at least 4 tail calls, so the chain takes at least 35.
func tailCallLimitPolicy(pid string, fd bool) string {
	firstArg := `
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2`
	if fd {
		firstArg = `
    - index: 0
      type: "fd"`
	}
	charBufArg := `
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2`
	selector := `
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pid + `
      matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "hello"`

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
    args:` + firstArg + strings.Repeat(charBufArg, 4) + `
    selectors:` + strings.Repeat(selector, 5) + "\n"
}

func TestKprobeTailCallLimitSmallProgs(t *testing.T) {
	if config.EnableLargeProgs() {
		t.Skip("TAIL_CALL_PROCESS_2 and TAIL_CALL_ARGS_2 are only used by small programs")
	}

	pid := strconv.Itoa(int(observertesthelper.GetMyPid()))

	err := checkCrd(t, tailCallLimitPolicy(pid, true))
	require.ErrorContains(t, err, "can need 35 BPF tail calls")

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFile(t, tailCallLimitPolicy(pid, false))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	_, err = syscall.Write(1, []byte("hello world"))
	require.NoError(t, err)

	checker := ec.NewUnorderedEventChecker(ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_write"))))
	require.NoError(t, jsonchecker.JsonTestCheck(t, checker))
}
