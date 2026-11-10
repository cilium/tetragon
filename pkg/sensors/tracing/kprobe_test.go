// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/tetragon/api/v1/tetragon"
	ec "github.com/cilium/tetragon/api/v1/tetragon/codegen/eventchecker"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/policyfilter"

	"github.com/cilium/tetragon/pkg/api/tracingapi"
	"github.com/cilium/tetragon/pkg/arch"
	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/ftrace"
	"github.com/cilium/tetragon/pkg/grpc/tracing"
	"github.com/cilium/tetragon/pkg/jsonchecker"
	"github.com/cilium/tetragon/pkg/kernels"
	"github.com/cilium/tetragon/pkg/ksyms"
	"github.com/cilium/tetragon/pkg/logger"
	bc "github.com/cilium/tetragon/pkg/matchers/bytesmatcher"
	lc "github.com/cilium/tetragon/pkg/matchers/listmatcher"
	sm "github.com/cilium/tetragon/pkg/matchers/stringmatcher"
	"github.com/cilium/tetragon/pkg/metrics/consts"
	"github.com/cilium/tetragon/pkg/metricsconfig"
	"github.com/cilium/tetragon/pkg/mountinfo"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/observer/observertesthelper"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policystats"
	"github.com/cilium/tetragon/pkg/reader/caps"
	"github.com/cilium/tetragon/pkg/reader/namespace"
	"github.com/cilium/tetragon/pkg/reader/notify"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/testutils"
	tuo "github.com/cilium/tetragon/pkg/testutils/observer"
	"github.com/cilium/tetragon/pkg/testutils/perfring"
	"github.com/cilium/tetragon/pkg/testutils/policytest"
	tus "github.com/cilium/tetragon/pkg/testutils/sensors"
	"github.com/cilium/tetragon/pkg/tracingpolicy"

	tpath "github.com/cilium/tetragon/pkg/reader/path"

	"github.com/cilium/tetragon/pkg/sensors/base"
	_ "github.com/cilium/tetragon/pkg/sensors/exec"
	testsensor "github.com/cilium/tetragon/pkg/sensors/test"
	_ "github.com/cilium/tetragon/tests/policytests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	testConfigFile = "/tmp/tetragon.gotest.yaml"
)

var (
	allFiles = [4]string{
		"/etc/passwd",
		"/etc/group",
		"/etc/hostname",
		"/etc/shadow",
	}
)

func testKprobeObjectLoad(t *testing.T, fentry bool) {
	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        values:
        - 25587
      matchArgs:
      - index: 0
        operator: Equal
        values:
        - "1"
`
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, writeReadHook, fentry)

	_, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	initialSensor := base.GetInitialSensorTest(t)
	initialSensor.Load(bpf.MapPrefixPath())
}

func TestKprobeObjectLoad(t *testing.T) {
	testKprobeObjectLoad(t, false)
}

// NB: This is similar to TestKprobeObjectWriteRead, but it's a bit easier to
// debug because we can write things on stdout which will not generate events.
func TestKprobeLseek(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-lseek", nil)
}

func TestKprobeMultiMatchBinaries(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-multi-match-binaries", nil)
}

func TestKprobeBTFTypeModuleAFAlgBind(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-btf-type-module-af-alg-bind", nil)
}

func getTestKprobeObjectWRChecker(t *testing.T) ec.MultiEventChecker {
	myNs := ec.NewNamespacesChecker().FromNamespaces(namespace.GetCurrentNamespace())
	myCaps := ec.NewCapabilitiesChecker().FromCapabilities(caps.GetCurrentCapabilities())

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_write"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(1),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(11),
			)).
		WithProcess(ec.NewProcessChecker().
			WithCap(myCaps).
			WithNs(myNs))
	return ec.NewUnorderedEventChecker(kpChecker)
}

func runKprobeObjectWriteRead(t *testing.T, writeReadHook string, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, writeReadHook, fentry)

	checker := getTestKprobeObjectWRChecker(t)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	_, err = syscall.Write(1, []byte("hello world"))
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func testKprobeObjectWriteReadHostNs(t *testing.T, fentry bool) {
	// if we run inside a container it will not match the host namespace
	nsOp := "NotIn"
	if _, err := os.Stat("/.dockerenv"); errors.Is(err, os.ErrNotExist) {
		nsOp = "In"
	}
	myPid := observertesthelper.GetMyPid()
	pidStr := strconv.Itoa(int(myPid))
	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchNamespaces:
      - namespace: Mnt
        operator: ` + nsOp + `
        values:
        - "host_ns"
      - namespace: Pid
        operator: ` + nsOp + `
        values:
        - "host_ns"
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
`
	runKprobeObjectWriteRead(t, writeReadHook, fentry)
}

func TestKprobeObjectWriteReadHostNs(t *testing.T) {
	testKprobeObjectWriteReadHostNs(t, false)
}

func testKprobeObjectWriteRead(t *testing.T, fentry bool) {
	myPid := observertesthelper.GetMyPid()
	pidStr := strconv.Itoa(int(myPid))
	mntns, err := namespace.GetPidNsInode(myPid, "mnt")
	require.NoError(t, err)
	require.NotZero(t, mntns)
	mntNsStr := strconv.FormatUint(uint64(mntns), 10)
	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchNamespaces:
      - namespace: Mnt
        operator: In
        values:
        - "` + mntNsStr + `"
      matchCapabilities:
      - type: Permitted
        operator: In
        values:
        - "CAP_SETPCAP"
        - "CAP_SYS_ADMIN"
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
`
	runKprobeObjectWriteRead(t, writeReadHook, fentry)
}

func TestKprobeObjectWriteRead(t *testing.T) {
	testKprobeObjectWriteRead(t, false)
}

func testKprobeObjectWriteCapsNotIn(t *testing.T, fentry bool) {
	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchCapabilities:
      - type: Inheritable # these are 0x00 for root
        operator: NotIn
        values:
        - "CAP_SYS_ADMIN"
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
`
	runKprobeObjectWriteRead(t, writeReadHook, fentry)
}

func TestKprobeObjectWriteCapsNotIn(t *testing.T) {
	testKprobeObjectWriteCapsNotIn(t, false)
}

func testKprobeObjectWriteReadNsOnly(t *testing.T, fentry bool) {
	myPid := observertesthelper.GetMyPid()
	mntns, err := namespace.GetPidNsInode(myPid, "mnt")
	require.NoError(t, err)
	require.NotZero(t, mntns)
	mntNsStr := strconv.FormatUint(uint64(mntns), 10)
	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchNamespaces:
      - namespace: Mnt
        operator: In
        values:
        - "` + mntNsStr + `"
      matchCapabilities:
      - type: Permitted
        operator: In
        values:
        - "CAP_SETPCAP"
        - "CAP_SYS_ADMIN"
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
`
	runKprobeObjectWriteRead(t, writeReadHook, fentry)
}

func TestKprobeObjectWriteReadNsOnly(t *testing.T) {
	testKprobeObjectWriteReadNsOnly(t, false)
}

func testKprobeObjectWriteReadPidOnly(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
`
	runKprobeObjectWriteRead(t, writeReadHook, fentry)
}

func TestKprobeObjectWriteReadPidOnly(t *testing.T) {
	testKprobeObjectWriteReadPidOnly(t, false)
}

func createTestFile(t *testing.T) (int, int, string) {
	// Create file with hello world to read
	fd, errno := syscall.Open("/tmp/testfile", syscall.O_CREAT|syscall.O_TRUNC|syscall.O_RDWR, 0x777)
	if fd < 0 {
		t.Logf("File open failed: %s\n", errno)
		t.Fatal()
	}
	t.Cleanup(func() { syscall.Close(fd) })
	t.Cleanup(func() { os.Remove("/tmp/testfile") })
	fd2, errno := syscall.Open("/tmp/testfile", syscall.O_RDWR, 0x770)
	if fd2 < 0 {
		t.Logf("File open fro read failed: %s\n", errno)
		t.Fatal()
	}
	t.Cleanup(func() { syscall.Close(fd2) })
	return fd, fd2, strconv.Itoa(fd2)
}

func runKprobeObjectRead(t *testing.T, readHook string, checker ec.MultiEventChecker, fd, fd2 int, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, readHook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	hello := []byte("hello world")
	n, errno := syscall.Write(fd, hello)
	if n < 0 {
		t.Logf("syscall.Write failed: %s\n", errno)
		t.Fatal()
	}
	syscall.Fsync(fd)
	var readBytes = make([]byte, 100)
	i, errno := syscall.Read(fd2, readBytes)
	if i < 0 {
		t.Logf("syscall.Read failed: %s\n", errno)
		t.Fatal()
	}

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func testKprobeObjectRead(t *testing.T, fentry bool) {
	fd, fd2, fdString := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      returnCopy: true
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_read"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(100),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeObjectRead(t, readHook, checker, fd, fd2, fentry)
}

func TestKprobeObjectRead(t *testing.T) {
	testKprobeObjectRead(t, false)
}

// TestKprobeObjectReadReturnCopyMaxData checks that maxData does not break
// the parsing of a returnCopy argument, which is copied on return without it.
func TestKprobeObjectReadReturnCopyMaxData(t *testing.T) {
	fd, fd2, fdString := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      returnCopy: true
      maxData: true
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_read"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(100),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeObjectRead(t, readHook, checker, fd, fd2, false)
}

func testKprobeObjectReadIdxMismatch(t *testing.T, fentry bool) {
	fd, fd2, fdString := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    args:
    - index: 1
      type: "char_buf"
      returnCopy: true
    - index: 2
      type: "size_t"
    - index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_read"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(100),
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeObjectRead(t, readHook, checker, fd, fd2, fentry)
}

func TestKprobeObjectReadIdxMismatch(t *testing.T) {
	testKprobeObjectReadIdxMismatch(t, false)
}

func testKprobeObjectReadReturn(t *testing.T, fentry bool) {
	fd, fd2, fdString := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    return: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      returnCopy: true
    - index: 2
      type: "size_t"
    returnArg:
      index: 0
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_read"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(100),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithSizeArg(11))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeObjectRead(t, readHook, checker, fd, fd2, fentry)
}

func TestKprobeObjectReadReturn(t *testing.T) {
	testKprobeObjectReadReturn(t, false)
}

// Differently from other tests using returnCopy,
// this one skips index 0 element to avoid future regressions
// like https://github.com/cilium/tetragon/issues/4488.
func testKprobeObjectReturnCopy(t *testing.T, fentry bool) {
	fd, fd2, _ := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    args:
    - index: 1
      type: "char_buf"
      returnCopy: true
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_read"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(100),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeObjectRead(t, readHook, checker, fd, fd2, fentry)
}

func TestKprobeObjectReturnCopy(t *testing.T) {
	testKprobeObjectReturnCopy(t, false)
}

// sys_openat trace
func getOpenatChecker(t *testing.T, dir string) ec.MultiEventChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(-100),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Full(filepath.Join(dir, "testfile"))),
				ec.NewKprobeArgumentChecker(),
			))

	return ec.NewUnorderedEventChecker(kpChecker)
}

// matches any kprobe event, used to test filters
func getAnyChecker() ec.MultiEventChecker {
	return ec.NewUnorderedEventChecker(ec.NewProcessKprobeChecker("anyKprobe"))
}

func testKprobeObjectFiltered(t *testing.T,
	readHook string,
	checker ec.MultiEventChecker,
	useMount bool,
	mntPath string,
	expectFailure bool,
	mode int,
	perm uint32,
	fentry bool) {
	if useMount == true {
		if err := syscall.Mount("tmpfs", mntPath, "tmpfs", 0, ""); err != nil {
			t.Logf("Mount failed: %s\n", err)
			t.Skip()
		}
		t.Cleanup(func() {
			if err := syscall.Unmount(mntPath, 0); err != nil {
				t.Logf("Unmount failed: %s\n", err)
			}
		})
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	filePath := mntPath + "/testfile"

	// Create file to open later
	fd, errno := syscall.Open(filePath, syscall.O_CREAT|syscall.O_RDWR, 0x777)
	if fd < 0 {
		t.Logf("File open failed: %s\n", errno)
		t.Fatal()
	}
	syscall.Close(fd)

	createCrdFileFlag(t, readHook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	fd2, errno := syscall.Open(filePath, mode, perm)
	if fd2 < 0 {
		t.Logf("File open from read failed: %s\n", errno)
		t.Fatal()
	}
	t.Cleanup(func() { syscall.Close(fd2) })
	data := "hello world"
	n, err := syscall.Write(fd2, []byte(data))
	assert.Equal(t, len(data), n)
	require.NoError(t, err)
	err = jsonchecker.JsonTestCheckExpect(t, checker, expectFailure)
	require.NoError(t, err)
}

// String matches should not require the '\0' null character on the end.
// Any '\0' null characters should be handled gracefully.
// Test with and without the null character.
func testKprobeObjectOpenHookFileName(withNull bool) string {
	if withNull {
		return `testfile\0`
	}
	return `testfile`
}

func testKprobeObjectOpenHook(pidStr string, path string, withNull bool) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Equal"
          values:
          - "` + path + `/` + testKprobeObjectOpenHookFileName(withNull) + `"
  `
}

func TestKprobeObjectOpen(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectOpenHook(pidStr, dir, false)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, false)
}

func TestKprobeObjectOpenWithNull(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectOpenHook(pidStr, dir, true)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, false)
}

func TestKprobeObjectOpenMount(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectOpenHook(pidStr, dir, false)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), true, dir, false, syscall.O_RDWR, 0x770, false)
}

func TestKprobeObjectOpenMountWithNull(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectOpenHook(pidStr, dir, true)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), true, dir, false, syscall.O_RDWR, 0x770, false)
}

func testKprobeStringMatch(t *testing.T,
	readHook string,
	checker ec.MultiEventChecker,
	dir string) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	filePath := dir + "/testfile"

	createCrdFile(t, readHook)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	syscall.Open(filePath, syscall.O_RDONLY, 0)
	err = jsonchecker.JsonTestCheckExpect(t, checker, false)
	require.NoError(t, err)
}

func testKprobeStringMatchHook(pidStr string, dir string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Equal"
          values:
          - "` + dir + `/testfile"
  `
}

func TestKprobeStringMatchHash0Max(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 24
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash1Min(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 25
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash1Max(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 48
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash2Min(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 49
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash2Max(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 72
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash3Min(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 73
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash3Max(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 96
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash4Min(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 97
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash4Max(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 120
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash5Min(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 121
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash5Max(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 144
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash6Min(t *testing.T) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 145
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash6Max(t *testing.T) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 256
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash7Min(t *testing.T) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 257
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash7Max(t *testing.T) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 512
	if !kernels.MinKernelVersion("5.11") {
		pathLen = 510
	}
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash8Min(t *testing.T) {
	if !kernels.MinKernelVersion("5.11") {
		t.Skip("Test requires kernel 5.11+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 513
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash8Max(t *testing.T) {
	if !kernels.MinKernelVersion("5.11") {
		t.Skip("Test requires kernel 5.11+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 1024
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash9Min(t *testing.T) {
	if !kernels.MinKernelVersion("5.11") {
		t.Skip("Test requires kernel 5.11+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 1025
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash9Max(t *testing.T) {
	if !kernels.MinKernelVersion("5.11") {
		t.Skip("Test requires kernel 5.11+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 2048
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash10Min(t *testing.T) {
	if !kernels.MinKernelVersion("5.11") {
		t.Skip("Test requires kernel 5.11+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 2049
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func TestKprobeStringMatchHash10Max(t *testing.T) {
	if !kernels.MinKernelVersion("5.11") {
		t.Skip("Test requires kernel 5.11+")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	pathLen := 4096
	fileLen := len("/testfile")
	dir := strings.Repeat("A", pathLen-fileLen)
	readHook := testKprobeStringMatchHook(pidStr, dir)
	testKprobeStringMatch(t, readHook, getOpenatChecker(t, dir), dir)
}

func testKprobeObjectMultiValueOpenHook(pidStr string, path string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Equal"
          values:
          - "` + path + `/foobar"
          - "` + path + `/testfile"
  `
}

func testKprobeObjectMultiValueOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectMultiValueOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectMultiValueOpen(t *testing.T) {
	testKprobeObjectMultiValueOpen(t, false)
}

func testKprobeObjectMultiValueOpenMount(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectMultiValueOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), true, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectMultiValueOpenMount(t *testing.T) {
	testKprobeObjectMultiValueOpenMount(t, false)
}

func testKprobeObjectFilterOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_openat"
    return: false
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + dir + `/foofile"
`
	testKprobeObjectFiltered(t, readHook, getAnyChecker(), false, dir, true, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterOpen(t *testing.T) {
	testKprobeObjectFilterOpen(t, false)
}

func testKprobeObjectMultiValueFilterOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_openat"
    return: false
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + dir + `/foo"
        - "` + dir + `/bar"
`
	testKprobeObjectFiltered(t, readHook, getAnyChecker(), false, dir, true, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectMultiValueFilterOpen(t *testing.T) {
	testKprobeObjectMultiValueFilterOpen(t, false)
}

func testKprobeObjectFilterPrefixOpenHook(pidStr string, path string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Prefix"
          values:
          - "` + path + `/testf"
  `
}

func testKprobeObjectFilterPrefixOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixOpen(t *testing.T) {
	testKprobeObjectFilterPrefixOpen(t, false)
}

func testKprobeObjectFilterPrefixOpenSuperLong(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixOpenHook(pidStr, dir)
	firstDir := dir + "/testfoo"
	longDir := firstDir + "/1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890" +
		"1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890" +
		"123456789012345678901234567890123456789012345678901234567890"
	if err := os.Mkdir(firstDir, 0755); err != nil {
		t.Logf("Mkdir %s failed: %s\n", firstDir, err)
		t.Skip()
	}
	if err := os.Mkdir(longDir, 0755); err != nil {
		t.Logf("Mkdir %s failed: %s\n", longDir, err)
		t.Skip()
	}
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, longDir), false, longDir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixOpenSuperLong(t *testing.T) {
	testKprobeObjectFilterPrefixOpenSuperLong(t, false)
}

func testKprobeObjectFilterPrefixOpenMount(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), true, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixOpenMount(t *testing.T) {
	testKprobeObjectFilterPrefixOpenMount(t, false)
}

func testKprobeObjectFilterPrefixExactOpenHook(pidStr string, path string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Prefix"
          values:
          - "` + path + `/testfile"
  `
}

func testKprobeObjectFilterPrefixExactOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixExactOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixExactOpen(t *testing.T) {
	testKprobeObjectFilterPrefixExactOpen(t, false)
}

func testKprobeObjectFilterPrefixExactOpenMount(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixExactOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), true, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixExactOpenMount(t *testing.T) {
	testKprobeObjectFilterPrefixExactOpenMount(t, false)
}

func testKprobeObjectFilterPrefixSubdirOpenHook(pidStr string, path string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Prefix"
          values:
          - "` + path + `/"
  `
}

func testKprobeObjectFilterPrefixSubdirOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixSubdirOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixSubdirOpen(t *testing.T) {
	testKprobeObjectFilterPrefixSubdirOpen(t, false)
}

func testKprobeObjectFilterPrefixSubdirOpenMount(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFilterPrefixSubdirOpenHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), true, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixSubdirOpenMount(t *testing.T) {
	testKprobeObjectFilterPrefixSubdirOpenMount(t, false)
}

func testKprobeObjectFilterPrefixMissOpen(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_openat"
    return: false
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "/foo/"
`
	testKprobeObjectFiltered(t, readHook, getAnyChecker(), false, dir, true, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterPrefixMissOpen(t *testing.T) {
	testKprobeObjectFilterPrefixMissOpen(t, false)
}

// String matches should not require the '\0' null character on the end.
// Any '\0' null characters should be handled gracefully.
// Test with and without the null character.
func testKprobeObjectPostfixOpenFileName(withNull bool) string {
	if withNull {
		return `testfile\0`
	}
	return `testfile`
}

func testKprobeObjectPostfixOpen(t *testing.T, withNull, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_openat"
    return: false
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Postfix"
        values:
        - "` + testKprobeObjectPostfixOpenFileName(withNull) + `"
`
	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, dir), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectPostfixOpen(t *testing.T) {
	testKprobeObjectPostfixOpen(t, false, false)
}

func TestKprobeObjectPostfixOpenWithNull(t *testing.T) {
	testKprobeObjectPostfixOpen(t, true, false)
}

func testKprobeObjectPostfixOpenSuperLong(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "sys_openat"
    return: false
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Postfix"
        values:
        - "` + testKprobeObjectPostfixOpenFileName(false) + `"
`

	longDir := dir + "/1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890" +
		"1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890" +
		"123456789012345678901234567890123456789012345678901234567890"
	if err := os.Mkdir(longDir, 0755); err != nil {
		t.Logf("Mkdir %s failed: %s\n", longDir, err)
		t.Skip()
	}

	testKprobeObjectFiltered(t, readHook, getOpenatChecker(t, longDir), false, longDir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectPostfixOpenSuperLong(t *testing.T) {
	testKprobeObjectPostfixOpenSuperLong(t, false)
}

func testKprobeObjectFilterModeOpenHook(pidStr string, mode int, valueFmt string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: false
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      - index: 3
        type: "int"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 2
          operator: "Mask"
          values:
          - "` + fmt.Sprintf(valueFmt, mode) + `"
  `
}

func testKprobeObjectFilterModeOpenMatch(t *testing.T, valueFmt string, modeCreate, modeCheck int, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	checker := func(dir string) *ec.UnorderedEventChecker {
		return ec.NewUnorderedEventChecker(
			ec.NewProcessKprobeChecker("").
				WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
				WithArgs(ec.NewKprobeArgumentListMatcher().
					WithOperator(lc.Ordered).
					WithValues(
						ec.NewKprobeArgumentChecker().WithIntArg(-100),
						ec.NewKprobeArgumentChecker().WithStringArg(sm.Full(filepath.Join(dir, "testfile"))),
						ec.NewKprobeArgumentChecker(),
						ec.NewKprobeArgumentChecker(),
					)))
	}

	dir := t.TempDir()
	openHook := testKprobeObjectFilterModeOpenHook(pidStr, modeCheck, valueFmt)
	testKprobeObjectFiltered(t, openHook, checker(dir), false, dir, false, modeCreate, 0x770, fentry)
}

func TestKprobeObjectFilterModeOpenMatchDec(t *testing.T) {
	testKprobeObjectFilterModeOpenMatch(t, "%d", syscall.O_RDWR|syscall.O_TRUNC|syscall.O_CLOEXEC, syscall.O_TRUNC, false)
}

func TestKprobeObjectFilterModeOpenMatchHex(t *testing.T) {
	testKprobeObjectFilterModeOpenMatch(t, "0x%x", syscall.O_RDWR|syscall.O_TRUNC|syscall.O_CLOEXEC, syscall.O_RDWR, false)
}

func TestKprobeObjectFilterModeOpenMatchOct(t *testing.T) {
	testKprobeObjectFilterModeOpenMatch(t, "0%o", syscall.O_RDWR|syscall.O_TRUNC|syscall.O_CLOEXEC, syscall.O_CLOEXEC, false)
}

func testKprobeObjectFilterModeOpenFail(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	openHook := testKprobeObjectFilterModeOpenHook(pidStr, syscall.O_TRUNC, "%d")
	testKprobeObjectFiltered(t, openHook, getAnyChecker(), false, dir, true, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFilterModeOpenFail(t *testing.T) {
	testKprobeObjectFilterModeOpenFail(t, false)
}

func testKprobeObjectFilterReturnValueGTHook(pidStr, path string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: true
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      returnArg:
        index: 0
        type: int
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Equal"
          values:
          - "` + path + `"
        matchReturnArgs:
        - index: 0
          operator: "GT"
          values:
          - "0"
  `
}

func testKprobeObjectFilterReturnValueLTHook(pidStr, path string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "sys_openat"
      return: true
      syscall: true
      args:
      - index: 0
        type: int
      - index: 1
        type: "string"
      - index: 2
        type: "int"
      returnArg:
        index: 0
        type: int
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Equal"
          values:
          - "` + path + `"
        matchReturnArgs:
        - index: 0
          operator: "LT"
          values:
          - "0"
  `
}

func testKprobeObjectFilteredReturnValue(t *testing.T,
	hook string,
	checker ec.MultiEventChecker,
	path string,
	expectFailure bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFile(t, hook)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	fd2, _ := syscall.Open(path, syscall.O_RDWR, 0x770)
	t.Cleanup(func() { syscall.Close(fd2) })
	err = jsonchecker.JsonTestCheckExpect(t, checker, expectFailure)
	require.NoError(t, err)
}

func TestKprobeObjectFilterReturnValueGTOk(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support GT/LT matching")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	path := dir + "/testfile"
	openHook := testKprobeObjectFilterReturnValueGTHook(pidStr, path)

	checker := func() *ec.UnorderedEventChecker {
		return ec.NewUnorderedEventChecker(
			ec.NewProcessKprobeChecker("").
				WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
				WithArgs(ec.NewKprobeArgumentListMatcher().
					WithOperator(lc.Ordered).
					WithValues(
						ec.NewKprobeArgumentChecker().WithIntArg(-100),
						ec.NewKprobeArgumentChecker().WithStringArg(sm.Full(path)),
						ec.NewKprobeArgumentChecker(),
					)))
	}

	// Create file to open later
	fd, errno := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR, 0x777)
	if fd < 0 {
		t.Logf("File open failed: %s\n", errno)
		t.Fatal()
	}
	syscall.Close(fd)
	defer func() { syscall.Unlink(path) }()

	// testfile exists
	// we look for sys_openat(-100, "...testfile", ..) > 0
	testKprobeObjectFilteredReturnValue(t, openHook, checker(), path, false /* OK */)
}

func TestKprobeObjectFilterReturnValueGTFail(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support GT/LT matching")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	path := dir + "/testfile"
	openHook := testKprobeObjectFilterReturnValueGTHook(pidStr, path)

	// testfile DOES NOT exist
	// we look for sys_openat(-100, "...testfile", ..) > 0
	testKprobeObjectFilteredReturnValue(t, openHook, getAnyChecker(), path, true /* FAIL */)
}

func TestKprobeObjectFilterReturnValueLTOk(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support GT/LT matching")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	path := dir + "/testfile"
	openHook := testKprobeObjectFilterReturnValueLTHook(pidStr, path)

	checker := func() *ec.UnorderedEventChecker {
		return ec.NewUnorderedEventChecker(
			ec.NewProcessKprobeChecker("").
				WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
				WithArgs(ec.NewKprobeArgumentListMatcher().
					WithOperator(lc.Ordered).
					WithValues(
						ec.NewKprobeArgumentChecker().WithIntArg(-100),
						ec.NewKprobeArgumentChecker().WithStringArg(sm.Full(path)),
						ec.NewKprobeArgumentChecker(),
					)))
	}

	// testfile DOES NOT exist
	// we look for sys_openat(-100, "...testfile", ..) < 0
	testKprobeObjectFilteredReturnValue(t, openHook, checker(), path, false /* OK */)
}

func TestKprobeObjectFilterReturnValueLTFail(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support GT/LT matching")
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	path := dir + "/testfile"
	openHook := testKprobeObjectFilterReturnValueLTHook(pidStr, path)

	// Create file to open later
	fd, errno := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR, 0x777)
	if fd < 0 {
		t.Logf("File open failed: %s\n", errno)
		t.Fatal()
	}
	syscall.Close(fd)
	defer func() { syscall.Unlink(path) }()

	// testfile exists
	// we look for sys_openat(-100, "...testfile", ..) < 0
	testKprobeObjectFilteredReturnValue(t, openHook, getAnyChecker(), path, true /* FAIL */)
}

func helloIovecWorldWritev() (err error) {
	var arrayOfBytes = make([][]byte, 3)

	h := []byte("hello")
	i := []byte(" iovec ")
	w := []byte("world")

	arrayOfBytes[0] = h
	arrayOfBytes[1] = i
	arrayOfBytes[2] = w
	_, err = unix.Writev(1, arrayOfBytes)
	return err
}

func TestKprobeObjectWriteVRead(t *testing.T) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	writeReadHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-writev"
spec:
  kprobes:
  - call: "sys_writev"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_iovec"
      sizeFromArgIndex: 2
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: Equal
        values:
        - "1"
`

	createCrdFile(t, writeReadHook)

	kpChecker := ec.NewProcessKprobeChecker("").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary))).
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_writev"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(1),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello iovec world"))),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	err = helloIovecWorldWritev()
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

// getFilpOpenFunc returns the kernel function name for file open.
// Recent kernels (6.x+) renamed do_filp_open to do_file_open.
func getFilpOpenFunc(t *testing.T) string {
	if _, err := ftrace.ReadAvailFuncs("^do_file_open$"); err == nil {
		return "do_file_open"
	}
	if _, err := ftrace.ReadAvailFuncs("^do_filp_open$"); err == nil {
		return "do_filp_open"
	}
	t.Skip("neither do_file_open nor do_filp_open found")
	return ""
}

func getFilpOpenChecker(dir string, funcName string) ec.MultiEventChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(funcName)).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(-100),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Full(filepath.Join(dir, "testfile"))),
			))

	return ec.NewUnorderedEventChecker(kpChecker)
}

func testKprobeObjectFilenameOpen(t *testing.T, fentry bool) {
	funcName := getFilpOpenFunc(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "` + funcName + `"
    return: false
    syscall: false
    args:
    - index: 0
      type: int
    - index: 1
      type: "filename"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
     `
	testKprobeObjectFiltered(t, readHook, getFilpOpenChecker(dir, funcName), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func testKprobeObjectReturnFilenameOpen(t *testing.T, fentry bool) {
	funcName := getFilpOpenFunc(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-read"
spec:
  kprobes:
  - call: "` + funcName + `"
    return: true
    syscall: false
    args:
    - index: 0
      type: int
    - index: 1
      type: "filename"
    returnArg:
      index: 0
      type: file
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
     `
	testKprobeObjectFiltered(t, readHook, getFilpOpenChecker(dir, funcName), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectReturnFilenameOpen(t *testing.T) {
	testKprobeObjectReturnFilenameOpen(t, false)
}

func testKprobeObjectFileWriteHook(pidStr string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "fd_install"
      return: false
      syscall: false
      args:
      - index: 0
        type: int
      - index: 1
        type: "file"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Postfix"
          values:
          - "testfile"
    - call: "sys_write"
      syscall: true
      args:
      - index: 0
        type: "fd"
      - index: 1
        type: "char_buf"
        sizeFromArgIndex: 2
      - index: 2
        type: "size_t"
      selectors:
      - matchPIDs:
        - operator: In
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 0
          operator: "Postfix"
          values:
          - "testfile"
  `
}

func testKprobeObjectFileWriteFilteredHook(pidStr string, dir string) string {
	return `
  apiVersion: cilium.io/v1alpha1
  kind: TracingPolicy
  metadata:
    name: "sys-read"
  spec:
    kprobes:
    - call: "fd_install"
      return: false
      syscall: false
      args:
      - index: 0
        type: int
      - index: 1
        type: "file"
      selectors:
      - matchPIDs:
        - operator: In
          followForks: true
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 1
          operator: "Postfix"
          values:
          - "` + dir + `/testfile"
    - call: "sys_write"
      syscall: true
      args:
      - index: 0
        type: "fd"
      - index: 1
        type: "char_buf"
        sizeFromArgIndex: 2
      - index: 2
        type: "size_t"
      selectors:
      - matchPIDs:
        - operator: In
          values:
          - ` + pidStr + `
        matchArgs:
        - index: 0
          operator: "Postfix"
          values:
          - "` + dir + `/testfile"
  `
}

func getWriteChecker(t *testing.T, path, flags string) ec.MultiEventChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_write"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().
					WithPath(sm.Full(path)).
					WithFlags(sm.Full(flags)),
				),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello world"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(11),
			)).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

	return ec.NewUnorderedEventChecker(kpChecker)
}

func testKprobeObjectFileWrite(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFileWriteHook(pidStr)
	testKprobeObjectFiltered(t, readHook, getWriteChecker(t, filepath.Join(dir, "testfile"), ""), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFileWrite(t *testing.T) {
	testKprobeObjectFileWrite(t, false)
}

func testKprobeObjectFileWriteFiltered(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFileWriteFilteredHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getWriteChecker(t, filepath.Join(dir, "testfile"), ""), false, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFileWriteFiltered(t *testing.T) {
	testKprobeObjectFileWriteFiltered(t, false)
}

func testKprobeObjectFileWriteMount(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFileWriteHook(pidStr)
	testKprobeObjectFiltered(t, readHook, getWriteChecker(t, filepath.Join(dir, "testfile"), ""), true, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFileWriteMount(t *testing.T) {
	testKprobeObjectFileWriteMount(t, false)
}

func testKprobeObjectFileWriteMountFiltered(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	dir := t.TempDir()
	readHook := testKprobeObjectFileWriteFilteredHook(pidStr, dir)
	testKprobeObjectFiltered(t, readHook, getWriteChecker(t, filepath.Join(dir, "testfile"), ""), true, dir, false, syscall.O_RDWR, 0x770, fentry)
}

func TestKprobeObjectFileWriteMountFiltered(t *testing.T) {
	testKprobeObjectFileWriteMountFiltered(t, false)
}

func corePathTest(t *testing.T, filePath string, readHook string, writeChecker ec.MultiEventChecker, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	// Create file to open later
	fd, errno := syscall.Open(filePath, syscall.O_CREAT|syscall.O_RDWR, 0x777)
	if fd < 0 {
		t.Logf("File open failed: %s\n", errno)
		t.Fatal()
	}
	syscall.Close(fd)

	createCrdFileFlag(t, readHook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fd2, errno := syscall.Open(filePath, syscall.O_RDWR, 0x770)
	if fd2 < 0 {
		t.Logf("File open from read failed: %s\n", errno)
		t.Fatal()
	}
	t.Cleanup(func() { syscall.Close(fd2) })
	data := "hello world"
	n, err := syscall.Write(fd2, []byte(data))
	assert.Equal(t, len(data), n)
	require.NoError(t, err)
	err = jsonchecker.JsonTestCheck(t, writeChecker)
	require.NoError(t, err)
}

func testMultipleMountsFilteredRun(t *testing.T, readHook string, fentry bool) {
	var pathStack []string

	// let's create /tmp2/tmp3/tmp4/tmp5 where each dir is a mount point
	path := "/"
	for i := 2; i < 6; i++ {
		path = filepath.Join(path, fmt.Sprintf("tmp%d", i))
		pathStack = append(pathStack, path)
		if err := os.Mkdir(path, 0755); err != nil {
			t.Logf("Mkdir failed: %s\n", err)
			t.Skip()
		}
		if err := syscall.Mount("tmpfs", path, "tmpfs", 0, ""); err != nil {
			t.Logf("Mount failed: %s\n", err)
			t.Skip()
		}
	}
	t.Cleanup(func() {
		// let's clear all
		for len(pathStack) > 0 {
			n := len(pathStack) - 1
			path := pathStack[n]
			if err := syscall.Unmount(path, 0); err != nil {
				t.Logf("Unmount failed: %s\n", err)
			}
			if err := os.Remove(path); err != nil {
				t.Logf("Remove failed: %s\n", err)
			}
			pathStack = pathStack[:n]
		}
	})

	filePath := path + "/testfile"

	writeChecker := getWriteChecker(t, "/tmp2/tmp3/tmp4/tmp5/testfile", "")

	corePathTest(t, filePath, readHook, writeChecker, fentry)
}

func testMultiplePathComponentsFiltered(t *testing.T, readHook string, fentry bool) {
	path := "/tmp"

	// let's create /tmp/0/.. 32*8 where each dir is a directory
	for i := range 32 * 8 {
		path = filepath.Join(path, strconv.Itoa(i))
	}
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatalf("Mkdir failed: %s\n", err)
	}

	t.Cleanup(func() {
		os.RemoveAll("/tmp/0")
	})

	filePath := path + "/testfile"

	// skip '/tmp/0' for v4.19, '/1/.../testfile' has 32*8 path components
	writeChecker := getWriteChecker(t, filePath[6:], "")

	// full path for large programs
	if config.EnableLargeProgs() {
		writeChecker = getWriteChecker(t, filePath, "")
	}
	corePathTest(t, filePath, readHook, writeChecker, fentry)
}

func testMultipleMountPathFilteredRun(t *testing.T, readHook string, fentry bool) {
	var pathStack []string
	var dirStack []string
	path := "/"

	// let's create /tmp2/tmp3/tmp4/tmp5/0/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16
	// tmp* are mount points
	// the rest are directories
	for i := 2; i < 6; i++ {
		path = filepath.Join(path, fmt.Sprintf("tmp%d", i))
		pathStack = append(pathStack, path)
		if err := os.Mkdir(path, 0755); err != nil {
			t.Logf("Mkdir failed: %s\n", err)
			t.Skip()
		}
		if err := syscall.Mount("tmpfs", path, "tmpfs", 0, ""); err != nil {
			t.Logf("Mount failed: %s\n", err)
			t.Skip()
		}
	}
	for i := range 17 {
		path = filepath.Join(path, strconv.Itoa(i))
		dirStack = append(dirStack, path)
		if err := os.Mkdir(path, 0755); err != nil {
			t.Logf("Mkdir failed: %s\n", err)
			t.Skip()
		}
	}
	t.Cleanup(func() {
		if err := os.Remove(path + "/testfile"); err != nil {
			t.Logf("Remove testfile failed: %s\n", err)
		}

		// let's clear all
		for len(dirStack) > 0 {
			n := len(dirStack) - 1
			path := dirStack[n]
			if err := os.Remove(path); err != nil {
				t.Logf("Remove failed: %s\n", err)
			}
			dirStack = dirStack[:n]
		}
		for len(pathStack) > 0 {
			n := len(pathStack) - 1
			path := pathStack[n]
			if err := syscall.Unmount(path, 0); err != nil {
				t.Logf("Unmount failed: %s\n", err)
			}
			if err := os.Remove(path); err != nil {
				t.Logf("Remove failed: %s\n", err)
			}
			pathStack = pathStack[:n]
		}
	})

	filePath := path + "/testfile"
	writeChecker := getWriteChecker(t, "/tmp2/tmp3/tmp4/tmp5/0/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/testfile", "")
	corePathTest(t, filePath, readHook, writeChecker, fentry)
}

func testMultipleMountsFiltered(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := testKprobeObjectFileWriteFilteredHook(pidStr, "/tmp2/tmp3/tmp4/tmp5")
	testMultipleMountsFilteredRun(t, readHook, fentry)
}

func TestKprobeMultipleMountsFiltered(t *testing.T) {
	testMultipleMountsFiltered(t, false)
}

func testMultiplePathComponents(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := testKprobeObjectFileWriteHook(pidStr)
	testMultiplePathComponentsFiltered(t, readHook, fentry)
}

func TestKprobeMultiplePathComponents(t *testing.T) {
	testMultiplePathComponents(t, false)
}

func testMultipleMountPath(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := testKprobeObjectFileWriteHook(pidStr)
	testMultipleMountPathFilteredRun(t, readHook, fentry)
}

func TestKprobeMultipleMountPath(t *testing.T) {
	testMultipleMountPath(t, false)
}

func testMultipleMountPathFiltered(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := testKprobeObjectFileWriteFilteredHook(pidStr, "/7/8/9/10/11/12/13/14/15/16")
	if config.EnableLargeProgs() {
		readHook = testKprobeObjectFileWriteFilteredHook(pidStr, "/tmp2/tmp3/tmp4/tmp5/0/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16")
	}
	testMultipleMountPathFilteredRun(t, readHook, fentry)
}

func TestKprobeMultipleMountPathFiltered(t *testing.T) {
	testMultipleMountPathFiltered(t, false)
}

func testKprobeArgValues(t *testing.T, fentry bool) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	readHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-linkat-args"
spec:
  kprobes:
  - call: "sys_linkat"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    - index: 3
      type: "string"
    - index: 4
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
     `

	oldFile := "file-old"
	newFile := "file-new"
	var oldFd int32 = -123
	var newFd int32 = -321
	var flags int32 = 12345

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_linkat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(oldFd),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(oldFile)),
				ec.NewKprobeArgumentChecker().WithIntArg(newFd),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(newFile)),
				ec.NewKprobeArgumentChecker().WithIntArg(flags),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, readHook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	// linkat syscall is not exported for some reason
	// so calling linkat via Syscall6 interface

	oldBytes, err := syscall.BytePtrFromString(oldFile)
	if err != nil {
		t.Fatalf("BytePtrFromString error: %s", err)
	}

	newBytes, err := syscall.BytePtrFromString(newFile)
	if err != nil {
		t.Fatalf("BytePtrFromString error: %s", err)
	}

	// we don't need to check for error, it will fail, so there's
	// no need to cleanup.. we care only about kprobe catching
	// and storing arguments

	syscall.Syscall6(syscall.SYS_LINKAT,
		uintptr(oldFd), uintptr(unsafe.Pointer(oldBytes)),
		uintptr(newFd), uintptr(unsafe.Pointer(newBytes)),
		uintptr(flags), 0)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeArgValues(t *testing.T) {
	testKprobeArgValues(t, false)
}

// override

func runKprobeOverride(t *testing.T, hook string, checker ec.MultiEventChecker,
	testFile string, testErr error, nopost bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	if !bpf.HasOverrideHelper() {
		t.Skip("skipping override test, bpf_override_return helper not available")
	}

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFile(t, hook)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fd, err := syscall.Open(testFile, syscall.O_RDWR, 0x777)
	if fd >= 0 {
		t.Logf("syscall.Open succeeded\n")
		syscall.Close(fd)
		t.Fatal()
	}

	if !errors.Is(err, testErr) {
		t.Logf("syscall.Open succeeded\n")
		syscall.Close(fd)
		t.Fatal()
	}

	err = jsonchecker.JsonTestCheckExpect(t, checker, nopost)

	require.NoError(t, err)
}

func TestKprobeOverride(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file.Close())

	openAtHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-override"
spec:
  kprobes:
  - call: "sys_openat"
    return: true
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -2
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeOverride(t, openAtHook, checker, file.Name(), syscall.ENOENT, false)
}

func TestKprobeOverrideSecurity(t *testing.T) {
	if !bpf.HasModifyReturn() {
		t.Skip("skipping fmod_ret support is not available")
	}

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file.Close())

	openAtHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-override"
spec:
  options:
    - name: "disable-kprobe-multi"
      value: "1"
  kprobes:
  - call: "security_file_open"
    syscall: false
    return: true
    args:
    - index: 0
      type: "file"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -2
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_file_open")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(file.Name()))),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeOverride(t, openAtHook, checker, file.Name(), syscall.ENOENT, false)
}

func TestKprobeOverrideNopostAction(t *testing.T) {
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file.Close())

	openAtHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-override"
spec:
  kprobes:
  - call: "sys_openat"
    return: true
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -2
      - action: NoPost
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeOverride(t, openAtHook, checker, file.Name(), syscall.ENOENT, true)
}

func runKprobeOverrideSignal(t *testing.T, hook string, checker ec.MultiEventChecker,
	testFile string, testErr error, nopost bool, expectedSig syscall.Signal) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	if !bpf.HasOverrideHelper() {
		t.Skip("skipping override test, bpf_override_return helper not available")
	}

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFile(t, hook)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, expectedSig)

	fd, err := syscall.Open(testFile, syscall.O_RDWR, 0x777)
	if fd >= 0 {
		t.Logf("syscall.Open succeeded\n")
		syscall.Close(fd)
		t.Fatal()
	}

	if !errors.Is(err, testErr) {
		t.Logf("syscall.Open succeeded\n")
		syscall.Close(fd)
		t.Fatal()
	}

	sig := <-sigs

	if sig != expectedSig {
		t.Fatalf("got wrong signal number %d, expocted %d", sig, expectedSig)
	}

	err = jsonchecker.JsonTestCheckExpect(t, checker, nopost)

	require.NoError(t, err)
}

func TestKprobeOverrideSignal(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip()
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file.Close())

	openAtHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-override-signal"
spec:
  kprobes:
  - call: "sys_openat"
    return: true
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -2
      - action: Signal
        argSig: 10
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_SIGNAL)
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeOverrideSignal(t, openAtHook, checker, file.Name(), syscall.ENOENT, false, syscall.SIGUSR1)
}

func TestKprobeSignalOverride(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip()
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file.Close())

	openAtHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-signal-override"
spec:
  kprobes:
  - call: "sys_openat"
    return: true
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Signal
        argSig: 12
      - action: Override
        argError: -2
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeOverrideSignal(t, openAtHook, checker, file.Name(), syscall.ENOENT, false, syscall.SIGUSR2)
}

func TestKprobeSignalOverrideNopost(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip()
	}
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file.Close())

	openAtHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-signal-override"
spec:
  kprobes:
  - call: "sys_openat"
    return: true
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Signal
        argSig: 10
      - action: Override
        argError: -2
      - action: NoPost
`

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeOverrideSignal(t, openAtHook, checker, file.Name(), syscall.ENOENT, true, syscall.SIGUSR1)
}

func runKprobeOverrideMulti(t *testing.T, hook string, checker ec.MultiEventChecker,
	testFile, testLink string, errOpen, errHardlink, errSymlink error) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFile(t, hook)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fd, err := syscall.Open(testFile, syscall.O_RDWR, 0x777)
	if fd >= 0 {
		t.Logf("syscall.Open succeeded\n")
		syscall.Close(fd)
		t.Fatal()
	}

	if !errors.Is(err, errOpen) {
		t.Fatalf("syscall.Open wrong error %v\n", err)
	}

	err = syscall.Link(testFile, testLink)
	if err == nil {
		t.Fatalf("syscall.Link succeeded\n")
	}

	if !errors.Is(err, errHardlink) {
		t.Fatalf("syscall.Link wrong error %v\n", err)
	}

	err = syscall.Symlink(testFile, testLink)
	if err == nil {
		t.Fatalf("syscall.Symlink succeeded\n")
	}

	if !errors.Is(err, errSymlink) {
		t.Fatalf("syscall.Symlink wrong error %v\n", err)
	}

	err = syscall.Rename(testFile, testLink)
	if err != nil {
		t.Fatalf("syscall.Rename failed\n")
	}

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeOverrideMulti(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip()
	}

	if !bpf.HasOverrideHelper() {
		t.Skip("skipping override test, bpf_override_return helper not available")
	}

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	file, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("CreateTemp failed: %s", err)
	}
	defer require.NoError(t, file.Close())

	link, err := os.CreateTemp(t.TempDir(), "kprobe-override-")
	if err != nil {
		t.Fatalf("CreateTemp failed: %s", err)
	}
	defer require.NoError(t, link.Close())

	// The test hooks on 4 syscalls and override 3 of them.
	//
	//   sys_openat        override with -1
	//   sys_linkat        override with -2
	//   sys_symlinkat     override with -3
	//   sys_renameat      no override

	multiHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-openat-signal-override"
spec:
  kprobes:
  - call: "sys_openat"
    return: true
    syscall: true
    args:
    - index: 0
      type: int
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -1
  - call: "sys_linkat"
    return: true
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    - index: 3
      type: "string"
    - index: 4
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -2
  - call: "sys_symlinkat"
    syscall: true
    args:
    - index: 0
      type: "string"
    - index: 1
      type: "int"
    - index: 2
      type: "string"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + file.Name() + `"
      matchActions:
      - action: Override
        argError: -3
  - call: "sys_renameat"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    - index: 3
      type: "string"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "` + file.Name() + `"
`

	openChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_openat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-1)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)

	symlinkChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_linkat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(link.Name())),
				ec.NewKprobeArgumentChecker(),
			)).
		WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(-2)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)

	hardlinkChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_symlinkat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(link.Name())),
			)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)

	renameChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_renameat"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(file.Name())),
				ec.NewKprobeArgumentChecker(),
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Contains(link.Name())),
			)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_POST)

	checker := ec.NewUnorderedEventChecker(openChecker, symlinkChecker, hardlinkChecker, renameChecker)

	runKprobeOverrideMulti(t, multiHook, checker, file.Name(), link.Name(), syscall.EPERM, syscall.ENOENT, syscall.ESRCH)
}

func runKprobeCharIovec(t *testing.T, configHook string,
	checker *ec.UnorderedEventChecker, fdw, fdr int, buffer []byte, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, configHook, fentry)

	b := base.GetInitialSensorTest(t)
	obs, err := observertesthelper.GetDefaultObserverWithWatchers(t, ctx, b, observertesthelper.WithConfig(testConfigFile), observertesthelper.WithLib(tus.Conf().TetragonLib), observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithWatchers error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	// use writev file with single buffer
	// and readv the same file with 8 separate buffers

	var iovw = make([][]byte, 1)
	var iovr = make([][]byte, 8)

	iovw[0] = buffer
	_, err = unix.Writev(fdw, iovw)
	require.NoError(t, err)

	syscall.Fsync(fdw)

	iovr[0] = make([]byte, 1000)
	iovr[1] = make([]byte, 1100)
	iovr[2] = make([]byte, 1200)
	iovr[3] = make([]byte, 1300)
	iovr[4] = make([]byte, 1400)
	iovr[5] = make([]byte, 1500)
	iovr[6] = make([]byte, 1600)
	iovr[7] = make([]byte, 1700)

	_, err = unix.Readv(fdr, iovr)
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func testKprobe_char_iovec(t *testing.T, fentry bool) {
	fdw, fdr, _ := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	configHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write-writev"
spec:
  kprobes:
  - call: "sys_writev"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_iovec"
      sizeFromArgIndex: 2
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + strconv.Itoa(fdw) + `"`

	size := 4094
	buffer := make([]byte, size)

	for i := range size {
		buffer[i] = 'A' + byte(i%26)
	}

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_writev"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fdw)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full(buffer)),
				ec.NewKprobeArgumentChecker().WithIntArg(1),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeCharIovec(t, configHook, checker, fdw, fdr, buffer, fentry)
}

func TestKprobe_char_iovec(t *testing.T) {
	testKprobe_char_iovec(t, false)
}

func testKprobe_char_iovec_overflow(t *testing.T, fentry bool) {
	fdw, fdr, _ := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	configHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write-writev"
spec:
  kprobes:
  - call: "sys_writev"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_iovec"
      sizeFromArgIndex: 2
    - index: 2
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + strconv.Itoa(fdw) + `"`

	size := 5000
	buffer := make([]byte, size)

	for i := range size {
		buffer[i] = 'A' + byte(i%26)
	}

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_writev"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fdw)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("CharBufErrorBufTooLarge"))),
				ec.NewKprobeArgumentChecker().WithIntArg(1),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeCharIovec(t, configHook, checker, fdw, fdr, buffer, fentry)
}

func TestKprobe_char_iovec_overflow(t *testing.T) {
	testKprobe_char_iovec_overflow(t, false)
}

func testKprobe_char_iovec_returnCopy(t *testing.T, fentry bool) {
	fdw, fdr, _ := createTestFile(t)
	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	configHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write-read"
spec:
  kprobes:
  - call: "sys_readv"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_iovec"
      returnCopy: true
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + strconv.Itoa(fdr) + `"`

	size := 4000
	buffer := make([]byte, size)

	for i := range size {
		buffer[i] = 'A' + byte(i%26)
	}

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_readv"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fdr)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full(buffer)),
				ec.NewKprobeArgumentChecker().WithSizeArg(8),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	runKprobeCharIovec(t, configHook, checker, fdw, fdr, buffer, fentry)
}

func TestKprobe_char_iovec_returnCopy(t *testing.T) {
	testKprobe_char_iovec_returnCopy(t, false)
}

func getMatchArgsFileCrd(opStr string, vals []string) string {
	var configHook strings.Builder
	configHook.WriteString(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "testing-file-match-args"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    return: false
    args:
    - index: 0
      type: int
    - index: 1
      type: "file"
    selectors:
    - matchArgs:
      - index: 1
        operator: "` + opStr + `"
        values: `)
	for i := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", vals[i])
	}
	return configHook.String()
}

func getMatchArgsFdCrd(opStr string, vals []string) string {
	var configHook strings.Builder
	configHook.WriteString(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "testing-file-match-args"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    return: false
    args:
    - index: 0
      type: int
    - index: 1
      type: "file"
    selectors:
    - matchArgs:
      - index: 1
        operator: "` + opStr + `"
        values: `)
	for i := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", vals[i])
	}
	configHook.WriteString("\n")
	configHook.WriteString(`
  - call: "sys_close"
    syscall: true
    args:
    - index: 0
      type: "fd"
    selectors:
    - matchArgs:
      - index: 0
        operator: "` + opStr + `"
        values: `)
	for i := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", vals[i])
	}
	configHook.WriteString("\n")
	configHook.WriteString(`
  - call: "sys_read"
    syscall: true
    args:
    - index: 0
      type: "fd"
    - index: 1
      type: "char_buf"
      returnCopy: false
    - index: 2
      type: "size_t"
    selectors:
    - matchArgs:
      - index: 0
        operator: "` + opStr + `"
        values: `)
	for i := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", vals[i])
	}
	return configHook.String()
}

// this will trigger an fd_install event
func openFile(t *testing.T, file string) int {
	fd, errno := syscall.Open(file, syscall.O_RDONLY, 0)
	if fd < 0 {
		t.Logf("File open failed: %s\n", errno)
		t.Fatal()
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

// reads 32 bytes from a file, this will trigger a sys_read.
func readFile(t *testing.T, file string) {
	fd := openFile(t, file)
	var readBytes = make([]byte, 32)
	i, errno := syscall.Read(fd, readBytes)
	if i < 0 {
		t.Logf("syscall.Read failed: %s\n", errno)
		t.Fatal()
	}
}

func readMmapFile(t *testing.T, file string) {
	fd := openFile(t, file)
	data, errno := syscall.Mmap(fd, 0, 32, syscall.PROT_READ, syscall.MAP_FILE|syscall.MAP_SHARED)
	if errno != nil {
		t.Logf("syscall.Mmap failed: %s\n", errno)
		t.Fatal()
	}
	defer syscall.Munmap(data)
	// no need to copy data as we capture mmap call
}

func createFdInstallChecker(fd int, filename string) *ec.ProcessKprobeChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("fd_install")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd)),
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(filename))),
			))
	return kpChecker
}

func createReadChecker(t *testing.T, filename string) *ec.ProcessKprobeChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_read"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(filename))),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte(""))), // returnCopy: false
				ec.NewKprobeArgumentChecker().WithSizeArg(32),
			))
	return kpChecker
}

func createCrdFileFlag(t *testing.T, readHook string, fentry bool) {
	if fentry {
		readHook = strings.ReplaceAll(readHook, "kprobes:", "fentries:")
	}
	readConfigHook := []byte(readHook)
	err := os.WriteFile(testConfigFile, readConfigHook, 0644)
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
}

func createCrdFile(t *testing.T, readHook string) {
	createCrdFileFlag(t, readHook, false)
}

func getNumValues() int {
	if config.EnableLargeProgs() {
		return 4
	}
	return 2
}

func testKprobeMatchArgsFileEqual(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	numValues := getNumValues()
	argVals := make([]string, numValues)
	argVals[0] = "/etc/passwd"
	argVals[1] = "/etc/group"
	if config.EnableLargeProgs() {
		argVals[2] = "/etc/hostname"
		argVals[3] = "/etc/shadow"
	}

	createCrdFileFlag(t, getMatchArgsFileCrd("Equal", argVals[:]), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fds := make([]int, numValues)
	for i := range numValues {
		fds[i] = openFile(t, allFiles[i])
	}

	kpCheckers := make([]ec.EventChecker, numValues)
	for i, fd := range fds {
		kpCheckers[i] = createFdInstallChecker(fd, allFiles[i])
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMatchArgsFileEqual(t *testing.T) {
	testKprobeMatchArgsFileEqual(t, false)
}

func testKprobeMatchArgsFilePostfix(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	numValues := getNumValues()
	argVals := make([]string, numValues)
	argVals[0] = "passwd"
	argVals[1] = "group"
	if config.EnableLargeProgs() {
		argVals[2] = "hostname"
		argVals[3] = "shadow"
	}

	createCrdFileFlag(t, getMatchArgsFileCrd("Postfix", argVals[:]), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fds := make([]int, numValues)
	for i := range numValues {
		fds[i] = openFile(t, allFiles[i])
	}

	kpCheckers := make([]ec.EventChecker, numValues)
	for i, fd := range fds {
		kpCheckers[i] = createFdInstallChecker(fd, allFiles[i])
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMatchArgsFilePostfix(t *testing.T) {
	testKprobeMatchArgsFilePostfix(t, false)
}

func testKprobeMatchArgsFilePrefix(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	numValues := getNumValues()
	argVals := make([]string, numValues)
	argVals[0] = "/etc/p"
	argVals[1] = "/etc/g"
	if config.EnableLargeProgs() {
		argVals[2] = "/etc/h"
		argVals[3] = "/etc/s"
	}

	createCrdFileFlag(t, getMatchArgsFileCrd("Prefix", argVals[:]), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fds := make([]int, numValues)
	for i := range numValues {
		fds[i] = openFile(t, allFiles[i])
	}

	kpCheckers := make([]ec.EventChecker, numValues)
	for i, fd := range fds {
		kpCheckers[i] = createFdInstallChecker(fd, allFiles[i])
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMatchArgsFilePrefix(t *testing.T) {
	testKprobeMatchArgsFilePrefix(t, false)
}

func testKprobeMatchArgsFdEqual(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	numValues := getNumValues()
	argVals := make([]string, numValues)
	argVals[0] = "/etc/passwd"
	argVals[1] = "/etc/group"
	if config.EnableLargeProgs() {
		argVals[2] = "/etc/hostname"
		argVals[3] = "/etc/shadow"
	}

	createCrdFileFlag(t, getMatchArgsFdCrd("Equal", argVals[:]), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	kpCheckers := make([]ec.EventChecker, numValues)
	for i := range numValues {
		readFile(t, allFiles[i])
		kpCheckers[i] = createReadChecker(t, allFiles[i])
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMatchArgsFdEqual(t *testing.T) {
	testKprobeMatchArgsFdEqual(t, false)
}

func testKprobeMatchArgsFdPostfix(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	numValues := getNumValues()
	argVals := make([]string, numValues)
	argVals[0] = "passwd"
	argVals[1] = "group"
	if config.EnableLargeProgs() {
		argVals[2] = "hostname"
		argVals[3] = "shadow"
	}

	createCrdFileFlag(t, getMatchArgsFdCrd("Postfix", argVals[:]), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	kpCheckers := make([]ec.EventChecker, numValues)
	for i := range numValues {
		readFile(t, allFiles[i])
		kpCheckers[i] = createReadChecker(t, allFiles[i])
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMatchArgsFdPostfix(t *testing.T) {
	testKprobeMatchArgsFdPostfix(t, false)
}

func testKprobeMatchArgsFdPrefix(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	numValues := getNumValues()
	argVals := make([]string, numValues)
	argVals[0] = "/etc/p"
	argVals[1] = "/etc/g"
	if config.EnableLargeProgs() {
		argVals[2] = "/etc/h"
		argVals[3] = "/etc/s"
	}

	createCrdFileFlag(t, getMatchArgsFdCrd("Prefix", argVals[:]), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	kpCheckers := make([]ec.EventChecker, numValues)
	for i := range numValues {
		readFile(t, allFiles[i])
		kpCheckers[i] = createReadChecker(t, allFiles[i])
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	// This check is failing in CI on bpf-next but working locally. This will give it a few
	// more chances for the events to show up.
	for range 3 {
		err = jsonchecker.JsonTestCheck(t, checker)
		if err == nil {
			break
		}
	}
	require.NoError(t, err)
}

func TestKprobeMatchArgsFdPrefix(t *testing.T) {
	testKprobeMatchArgsFdPrefix(t, false)
}

func getMatchArgsFileFIMCrd(vals []string) string {
	var configHook strings.Builder
	configHook.WriteString(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-monitoring"
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    return: false
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values: `)
	for _, f := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", f)
	}
	return configHook.String()
}

func testKprobeMatchArgsFileMonitoringPrefix(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, getMatchArgsFileFIMCrd([]string{"/etc/"}), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	kpCheckers := make([]ec.EventChecker, len(allFiles))
	for i, f := range allFiles {
		readFile(t, f)
		kpCheckers[i] = ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full("security_file_permission")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(f))),
					ec.NewKprobeArgumentChecker().WithIntArg(4), // MAY_READ
				))
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMatchArgsFileMonitoringPrefix(t *testing.T) {
	testKprobeMatchArgsFileMonitoringPrefix(t, false)
}

func testKprobeMatchArgsNonPrefix(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip()
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	configHook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-monitoring"
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    return: false
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values: 
        - "/etc/"
      - index: 0
        operator: "NotPrefix"
        values: 
        - "/etc/passwd"
        - "/etc/group"`

	createCrdFileFlag(t, configHook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	// read 4 files
	testFiles := [4]string{"/etc/passwd", "/etc/group", "/etc/hostname", "/etc/shadow"}
	for _, f := range testFiles {
		readFile(t, f)
	}

	// check that we get a read for  "/etc/hostname", and "/etc/shadow"
	kpCheckers := make([]ec.EventChecker, 2)
	for i := 2; i < len(testFiles); i++ {
		kpCheckers[i-2] = ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full("security_file_permission")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(testFiles[i]))),
					ec.NewKprobeArgumentChecker().WithIntArg(4), // MAY_READ
				))
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers...)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)

	// now check that there is no read event for "/etc/passwd" and "/etc/group"
	kpErrCheckers := make([]ec.EventChecker, 2)
	for i := range len(testFiles) - 2 {
		kpErrCheckers[i] = ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full("security_file_permission")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(testFiles[0]))),
					ec.NewKprobeArgumentChecker().WithIntArg(4), // MAY_READ
				))
	}

	errChecker := ec.NewUnorderedEventChecker(kpErrCheckers...)
	err = jsonchecker.JsonTestCheckExpect(t, errChecker, true)
	require.NoError(t, err)
}

func TestKprobeMatchArgsNonPrefix(t *testing.T) {
	testKprobeMatchArgsNonPrefix(t, false)
}

func getMatchParentBinariesCrd(opStr string, vals []string) string {
	var configHook strings.Builder
	configHook.WriteString(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "testing-file-match-binaries"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    return: false
    args:
    - index: 0
      type: int
    - index: 1
      type: "file"
    selectors:
    - matchParentBinaries:
      - operator: "` + opStr + `"
        values: `)
	for i := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", vals[i])
	}
	return configHook.String()
}

func createParentsChecker(parent, binary string) *ec.ProcessKprobeChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithParent(ec.NewProcessChecker().WithBinary(sm.Full(parent))).
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(binary))).
		WithFunctionName(sm.Full("fd_install"))
	return kpChecker
}

func matchParentBinariesTest(t *testing.T, operator string, values []string, kpChecker *ec.ProcessKprobeChecker, newProcess, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, getMatchParentBinariesCrd(operator, values), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	bashArgs := []string{"-c"}
	if newProcess {
		// running bash with piped stdin forces bash to fork process and call execve('/usr/bin/tail')
		// in separate process, so parent and child process pids will be different
		bashArgs = append(bashArgs, "echo '/usr/bin/tail /etc/passwd' | /usr/bin/bash")
	} else {
		// when bash just runs binary with '-c' option, it calls execve syscall in the same process
		// without fork, so pid of parent process and current process will be same
		bashArgs = append(bashArgs, "/usr/bin/tail /etc/passwd")
	}
	if err := exec.Command("/usr/bin/bash", bashArgs...).Run(); err != nil {
		t.Fatalf("failed to run tail /etc/passwd with /bin/bash: %s", err)
	}

	if err := exec.Command("/usr/bin/sh", "-c", "/usr/bin/tail /etc/passwd").Run(); err != nil {
		t.Fatalf("failed to run tail /etc/passwd with /bin/sh: %s", err)
	}

	checker := ec.NewUnorderedEventChecker(kpChecker)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

const skipMatchParentBinaries = "kernels without large progs do not support matchParentBinaries selector"

func testKprobeMatchParentBinaries(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip(skipMatchParentBinaries)
	}

	tests := map[string]struct {
		operator                string
		values                  []string
		expectedParent          string
		binary                  string
		parentCreatesNewProcess bool
	}{
		"In, different processes": {
			operator:                "In",
			values:                  []string{"/usr/bin/bash"},
			expectedParent:          "/usr/bin/bash",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: true,
		},
		"In, same processes": {
			operator:                "In",
			values:                  []string{"/usr/bin/bash"},
			expectedParent:          "/usr/bin/bash",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: false,
		},
		"NotIn, different processes": {
			operator:                "NotIn",
			values:                  []string{"/usr/bin/bash"},
			expectedParent:          "/usr/bin/sh",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: true,
		},
		"NotIn, same processes": {
			operator:                "NotIn",
			values:                  []string{"/usr/bin/bash"},
			expectedParent:          "/usr/bin/sh",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: false,
		},
		"Prefix, different processes": {
			operator:                "Prefix",
			values:                  []string{"/usr/bin/ba"},
			expectedParent:          "/usr/bin/bash",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: true,
		},
		"Prefix, same processes": {
			operator:                "Prefix",
			values:                  []string{"/usr/bin/ba"},
			expectedParent:          "/usr/bin/bash",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: false,
		},
		"NotPrefix, different processes": {
			operator:                "NotPrefix",
			values:                  []string{"/usr/bin/ba"},
			expectedParent:          "/usr/bin/sh",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: true,
		},
		"NotPrefix, same processes": {
			operator:                "NotPrefix",
			values:                  []string{"/usr/bin/ba"},
			expectedParent:          "/usr/bin/sh",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: false,
		},
		"Postfix, different processes": {
			operator:                "Postfix",
			values:                  []string{"in/bash"},
			expectedParent:          "/usr/bin/bash",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: true,
		},
		"Postfix, same processes": {
			operator:                "Postfix",
			values:                  []string{"in/bash"},
			expectedParent:          "/usr/bin/bash",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: false,
		},
		"NotPostfix, different processes": {
			operator:                "NotPostfix",
			values:                  []string{"in/bash"},
			expectedParent:          "/usr/bin/sh",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: true,
		},
		"NotPostfix, same processes": {
			operator:                "NotPostfix",
			values:                  []string{"in/bash"},
			expectedParent:          "/usr/bin/sh",
			binary:                  "/usr/bin/tail",
			parentCreatesNewProcess: false,
		},
	}

	option.Config.ParentsMapEnabled = true
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			matchParentBinariesTest(t, test.operator, test.values, createParentsChecker(test.expectedParent, test.binary), test.parentCreatesNewProcess, fentry)
		})
	}
}

func TestKprobeMatchParentBinaries(t *testing.T) {
	testKprobeMatchParentBinaries(t, false)
}

func getMatchBinariesCrd(opStr string, vals []string) string {
	var configHook strings.Builder
	configHook.WriteString(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "testing-file-match-binaries"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    return: false
    args:
    - index: 0
      type: int
    - index: 1
      type: "file"
    selectors:
    - matchBinaries:
      - operator: "` + opStr + `"
        values: `)
	for i := range vals {
		fmt.Fprintf(&configHook, "\n        - \"%s\"", vals[i])
	}
	return configHook.String()
}

func createBinariesChecker(binary, filename string) *ec.ProcessKprobeChecker {
	kpChecker := ec.NewProcessKprobeChecker("").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(binary))).
		WithFunctionName(sm.Full("fd_install")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Subset).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(filename))),
			))
	return kpChecker
}

func matchBinariesTest(t *testing.T, operator string, values []string, kpChecker *ec.ProcessKprobeChecker, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, getMatchBinariesCrd(operator, values), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	if err := exec.Command("/usr/bin/tail", "/etc/passwd").Run(); err != nil {
		t.Fatalf("failed to run tail /etc/passwd: %s", err)
	}

	if err := exec.Command("/usr/bin/head", "/etc/passwd").Run(); err != nil {
		t.Fatalf("failed to run head /etc/passwd: %s", err)
	}

	checker := ec.NewUnorderedEventChecker(kpChecker)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

const skipMatchBinaries = "kernels without large progs do not support matchBinaries Prefix/NotPrefix/Postfix/NotPostfix"

func testKprobeMatchBinaries(t *testing.T, fentry bool) {
	t.Run("In", func(t *testing.T) {
		matchBinariesTest(t, "In", []string{"/usr/bin/tail"}, createBinariesChecker("/usr/bin/tail", "/etc/passwd"), fentry)
	})
	t.Run("NotIn", func(t *testing.T) {
		matchBinariesTest(t, "NotIn", []string{"/usr/bin/tail"}, createBinariesChecker("/usr/bin/head", "/etc/passwd"), fentry)
	})
	t.Run("Prefix", func(t *testing.T) {
		if !config.EnableLargeProgs() {
			t.Skip(skipMatchBinaries)
		}
		matchBinariesTest(t, "Prefix", []string{"/usr/bin/t"}, createBinariesChecker("/usr/bin/tail", "/etc/passwd"), fentry)
	})
	t.Run("NotPrefix", func(t *testing.T) {
		if !config.EnableLargeProgs() {
			t.Skip(skipMatchBinaries)
		}
		matchBinariesTest(t, "NotPrefix", []string{"/usr/bin/t"}, createBinariesChecker("/usr/bin/head", "/etc/passwd"), fentry)
	})
	t.Run("Postfix", func(t *testing.T) {
		if !config.EnableLargeProgs() {
			t.Skip(skipMatchBinaries)
		}
		matchBinariesTest(t, "Postfix", []string{"bin/tail"}, createBinariesChecker("/usr/bin/tail", "/etc/passwd"), fentry)
	})
	t.Run("NotPostfix", func(t *testing.T) {
		if !config.EnableLargeProgs() {
			t.Skip(skipMatchBinaries)
		}
		matchBinariesTest(t, "NotPostfix", []string{"bin/tail"}, createBinariesChecker("/usr/bin/head", "/etc/passwd"), fentry)
	})
}

func TestKprobeMatchBinaries(t *testing.T) {
	testKprobeMatchBinaries(t, false)
}

func matchBinariesLargePathTest(t *testing.T, operator string, values []string, binary string, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, getMatchBinariesCrd(operator, values), fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	if err := exec.Command(binary).Run(); err != nil {
		t.Fatalf("failed to run true: %s", err)
	}

	checker := ec.NewUnorderedEventChecker(ec.NewProcessKprobeChecker("").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(binary))).
		WithFunctionName(sm.Full("fd_install")))
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)

}
func testKprobeMatchBinariesLargePath(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip()
	}

	// create a large temporary directory path
	tmpDir := t.TempDir()
	targetBinLargePath := tmpDir
	// add (255 + 1) * 15 = 3840 chars to the path
	// max is 4096 and we want to leave some space for the tmpdir + others
	for range 15 {
		targetBinLargePath += "/" + strings.Repeat("a", unix.NAME_MAX)
	}
	err := os.MkdirAll(targetBinLargePath, 0755)
	require.NoError(t, err)

	// copy the binary into it
	targetBinLargePath += "/true"
	fileExec, err := exec.LookPath("true")
	require.NoError(t, err)
	err = exec.Command("cp", fileExec, targetBinLargePath).Run()
	require.NoError(t, err)

	t.Run("Prefix", func(t *testing.T) {
		matchBinariesLargePathTest(t, "Prefix", []string{tmpDir}, targetBinLargePath, fentry)
	})
	t.Run("Postfix", func(t *testing.T) {
		matchBinariesLargePathTest(t, "Postfix", []string{"/true"}, targetBinLargePath, fentry)
	})
}

func TestKprobeMatchBinariesLargePath(t *testing.T) {
	testKprobeMatchBinariesLargePath(t, false)
}

// matchBinariesPerfringTest checks that the matchBinaries do correctly
// filter the events i.e. it checks that no other events appear.
func matchBinariesPerfringTest(t *testing.T, operator string, values []string, fentry bool) {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	matchBinariesTracingPolicy := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "match-binaries",
		},
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{
				{
					Call: "fd_install",
					Selectors: []v1alpha1.KProbeSelector{
						{
							MatchBinaries: []v1alpha1.BinarySelector{
								{
									Operator: operator,
									Values:   values,
								},
							},
						},
					},
				},
			},
		},
	}

	if fentry {
		matchBinariesTracingPolicy.Spec.Fentries = matchBinariesTracingPolicy.Spec.KProbes
		matchBinariesTracingPolicy.Spec.KProbes = []v1alpha1.KProbeSpec{}
	}

	err := sm.Manager.AddTracingPolicy(ctx, &matchBinariesTracingPolicy)
	if assert.NoError(t, err) {
		t.Cleanup(func() {
			sm.Manager.DeleteTracingPolicy(ctx, "match-binaries", "", matchBinariesTracingPolicy.TpDomain())
		})
	}

	var tailPID, headPID int
	ops := func() {
		tailCmd := exec.Command("/usr/bin/tail", "/etc/passwd")
		headCmd := exec.Command("/usr/bin/head", "/etc/passwd")

		err := tailCmd.Start()
		require.NoError(t, err)
		tailPID = tailCmd.Process.Pid
		err = headCmd.Start()
		require.NoError(t, err)
		headPID = headCmd.Process.Pid

		err = tailCmd.Wait()
		require.NoError(t, err)
		err = headCmd.Wait()
		require.NoError(t, err)
	}
	events := perfring.RunTestEvents(t, ctx, ops)

	tailEventExist := false
	for _, ev := range events {
		if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if int(kprobe.Msg.ProcessKey.Pid) == tailPID {
				tailEventExist = true
				continue
			}
			if int(kprobe.Msg.ProcessKey.Pid) == headPID {
				t.Error("kprobe event triggered by /usr/bin/head should be filtered by the matchBinaries selector")
				break
			}
		}
	}
	if !tailEventExist {
		t.Error("kprobe event triggered by /usr/bin/tail should be present, unfiltered by the matchBinaries selector")
	}
}

func testKprobeMatchBinariesPerfring(t *testing.T, fentry bool) {
	t.Run("In", func(t *testing.T) {
		matchBinariesPerfringTest(t, "In", []string{"/usr/bin/tail"}, fentry)
	})
	t.Run("NotIn", func(t *testing.T) {
		matchBinariesNotInPerfringTest(t, []string{"/usr/bin/tail"})
	})
	t.Run("Prefix", func(t *testing.T) {
		if !config.EnableLargeProgs() {
			t.Skip(skipMatchBinaries)
		}
		matchBinariesPerfringTest(t, "Prefix", []string{"/usr/bin/t"}, fentry)
	})
	t.Run("Postfix", func(t *testing.T) {
		if !config.EnableLargeProgs() {
			t.Skip(skipMatchBinaries)
		}
		matchBinariesPerfringTest(t, "Postfix", []string{"tail"}, fentry)
	})
}

func TestKprobeMatchBinariesPerfring(t *testing.T) {
	testKprobeMatchBinariesPerfring(t, false)
}

// TestKprobeMatchBinariesEarlyExec checks that the matchBinaries can filter
// events triggered by process started before Tetragon.
func testKprobeMatchBinariesEarlyExec(t *testing.T, fentry bool) {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	// create a temporary file
	file, err := os.CreateTemp("/tmp", fmt.Sprintf("tetragon.%s.", t.Name()))
	require.NoError(t, err)
	t.Cleanup(func() {
		file.Close()
		os.Remove(file.Name())
	})
	// execute commands before Tetragon starts
	tailCommand := exec.Command("/usr/bin/tail", "-f", file.Name())
	err = tailCommand.Start()
	require.NoError(t, err)
	defer tailCommand.Process.Kill()

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	matchBinariesTracingPolicy := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "match-binaries",
		},
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{
				{
					Call:    "sys_read",
					Syscall: true,
					Selectors: []v1alpha1.KProbeSelector{
						{
							MatchBinaries: []v1alpha1.BinarySelector{
								{
									Operator: "In",
									Values:   []string{"/usr/bin/tail"},
								},
							},
						},
					},
				},
			},
		},
	}

	if fentry {
		matchBinariesTracingPolicy.Spec.Fentries = matchBinariesTracingPolicy.Spec.KProbes
		matchBinariesTracingPolicy.Spec.KProbes = []v1alpha1.KProbeSpec{}
	}

	err = sm.Manager.AddTracingPolicy(ctx, &matchBinariesTracingPolicy)
	if assert.NoError(t, err) {
		t.Cleanup(func() {
			sm.Manager.DeleteTracingPolicy(ctx, "match-binaries", "", matchBinariesTracingPolicy.TpDomain())
		})
	}

	ops := func() {
		file.WriteString("trigger!")
	}
	events := perfring.RunTestEvents(t, ctx, ops)

	for _, ev := range events {
		if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if int(kprobe.Msg.ProcessKey.Pid) == tailCommand.Process.Pid && kprobe.FuncName == arch.AddSyscallPrefixTestHelper(t, "sys_read") {
				return
			}
		}
	}
	t.Error("events triggered by process executed before Tetragon should not be ignored because of matchBinaries")
}

// matchBinariesNotInPerfringTest checks that the matchBinaries NotIn operator
// correctly filters events. For NotIn, events from binaries in the values list
// should be filtered out, while events from other binaries should be allowed.
func matchBinariesNotInPerfringTest(t *testing.T, values []string) {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	matchBinariesTracingPolicy := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "match-binaries-notin",
		},
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{
				{
					Call: "fd_install",
					Selectors: []v1alpha1.KProbeSelector{
						{
							MatchBinaries: []v1alpha1.BinarySelector{
								{
									Operator: "NotIn",
									Values:   values,
								},
							},
						},
					},
				},
			},
		},
	}

	err := sm.Manager.AddTracingPolicy(ctx, &matchBinariesTracingPolicy)
	if assert.NoError(t, err) {
		t.Cleanup(func() {
			sm.Manager.DeleteTracingPolicy(ctx, "match-binaries-notin", "", matchBinariesTracingPolicy.TpDomain())
		})
	}

	// Use tail -f so the process stays alive through event validation
	// and its PID can't be recycled by an unrelated process (which could
	// produce a spurious fd_install event attributed to tailPID).
	var tailCmd *exec.Cmd
	var tailPID, headPID int
	t.Cleanup(func() {
		if tailCmd != nil && tailCmd.Process != nil {
			tailCmd.Process.Kill()
			tailCmd.Wait()
		}
	})

	ops := func() {
		tailCmd = exec.Command("/usr/bin/tail", "-f", "/dev/null")
		err := tailCmd.Start()
		require.NoError(t, err)
		tailPID = tailCmd.Process.Pid

		headCmd := exec.Command("/usr/bin/head", "/etc/passwd")
		err = headCmd.Start()
		require.NoError(t, err)
		headPID = headCmd.Process.Pid
		err = headCmd.Wait()
		require.NoError(t, err)
	}
	events := perfring.RunTestEvents(t, ctx, ops)

	// For NotIn with values=["/usr/bin/tail"]:
	// - Events from /usr/bin/tail should be FILTERED OUT (not present)
	// - Events from /usr/bin/head should be ALLOWED (present)
	headEventExist := false
	for _, ev := range events {
		if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if int(kprobe.Msg.ProcessKey.Pid) == headPID {
				headEventExist = true
				continue
			}
			if int(kprobe.Msg.ProcessKey.Pid) == tailPID {
				t.Error("kprobe event triggered by /usr/bin/tail should be filtered by the matchBinaries NotIn selector")
				break
			}
		}
	}
	if !headEventExist {
		t.Error("kprobe event triggered by /usr/bin/head should be present, unfiltered by the matchBinaries NotIn selector")
	}
}

// TestKprobeMatchBinariesEarlyExecNotIn checks that the matchBinaries NotIn
// operator filters events triggered by processes started before Tetragon.
func TestKprobeMatchBinariesEarlyExecNotIn(t *testing.T) {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	t.Cleanup(cancel)

	// create temporary files for tail and cat commands
	tailFile, err := os.CreateTemp("/tmp", fmt.Sprintf("tetragon.%s.tail.", t.Name()))
	require.NoError(t, err)
	t.Cleanup(func() {
		tailFile.Close()
		os.Remove(tailFile.Name())
	})

	catRead, catWrite, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		catRead.Close()
		catWrite.Close()
	})

	// execute commands before Tetragon starts
	// tail is in the NotIn list, so its events should be filtered out
	tailCommand := exec.CommandContext(ctx, "/usr/bin/tail", "-f", tailFile.Name())
	tailPipes, err := testutils.NewCmdBufferedPipes(tailCommand)
	require.NoError(t, err)
	t.Cleanup(tailPipes.Close)
	err = tailCommand.Start()
	require.NoError(t, err)
	t.Cleanup(func() {
		tailCommand.Process.Kill()
		tailCommand.Wait()
	})

	// cat is NOT in the NotIn list, so its events should be allowed
	catCommand := exec.Command("/usr/bin/cat")
	catCommand.Stdin = catRead
	err = catCommand.Start()
	require.NoError(t, err)
	t.Cleanup(func() {
		catCommand.Process.Kill()
	})
	catRead.Close()

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	// NotIn with ["/usr/bin/tail"] means:
	// - Events from /usr/bin/tail should be FILTERED OUT
	// - Events from /usr/bin/cat should be ALLOWED
	matchBinariesTracingPolicy := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "match-binaries-notin-early",
		},
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{
				{
					Call:    "sys_read",
					Syscall: true,
					Selectors: []v1alpha1.KProbeSelector{
						{
							MatchBinaries: []v1alpha1.BinarySelector{
								{
									Operator: "NotIn",
									Values:   []string{"/usr/bin/tail"},
								},
							},
						},
					},
				},
			},
		},
	}

	err = sm.Manager.AddTracingPolicy(ctx, &matchBinariesTracingPolicy)
	if assert.NoError(t, err) {
		t.Cleanup(func() {
			sm.Manager.DeleteTracingPolicy(ctx, "match-binaries-notin-early", "", matchBinariesTracingPolicy.TpDomain())
		})
	}

	ops := func() error {
		// Trigger read events for both processes and wait until they are
		// calling sys_read again.
		_, err := tailFile.WriteString("trigger tail!\n")
		if err != nil {
			return fmt.Errorf("writing tail input: %w", err)
		}
		tailOutput, err := tailPipes.StdoutRd.ReadString('\n')
		if err != nil {
			return fmt.Errorf("reading tail output: %w", err)
		}
		if tailOutput != "trigger tail!\n" {
			return fmt.Errorf("unexpected tail output: got %q, want %q", tailOutput, "trigger tail!\n")
		}

		_, err = catWrite.WriteString("trigger cat!\n")
		if err != nil {
			return fmt.Errorf("writing cat input: %w", err)
		}
		if err := catWrite.Close(); err != nil {
			return fmt.Errorf("closing cat input: %w", err)
		}
		if err := catCommand.Wait(); err != nil {
			return fmt.Errorf("waiting for cat: %w", err)
		}
		return nil
	}
	opsErr := make(chan error, 1)
	events := perfring.RunTestEvents(t, ctx, func() {
		opsErr <- ops()
	})
	require.NoError(t, <-opsErr)

	catEventExist := false
	syscallName := arch.AddSyscallPrefixTestHelper(t, "sys_read")
	for _, ev := range events {
		if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if kprobe.FuncName != syscallName {
				continue
			}
			if int(kprobe.Msg.ProcessKey.Pid) == catCommand.Process.Pid {
				catEventExist = true
				continue
			}
			if int(kprobe.Msg.ProcessKey.Pid) == tailCommand.Process.Pid {
				t.Error("kprobe event triggered by /usr/bin/tail (started before Tetragon) should be filtered by the matchBinaries NotIn selector")
				break
			}
		}
	}
	if !catEventExist {
		t.Error("kprobe event triggered by /usr/bin/cat (started before Tetragon) should be present, unfiltered by the matchBinaries NotIn selector")
	}
}

func TestKprobeMatchBinariesEarlyExec(t *testing.T) {
	testKprobeMatchBinariesEarlyExec(t, false)
}

// testKprobeMatchBinariesPrefixMatchArgs makes sure that the prefix of
// matchBinaries works well with the prefix of matchArgs since its reusing some
// of its machinery.
func testKprobeMatchBinariesPrefixMatchArgs(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip(skipMatchBinaries)
	}

	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	matchBinariesTracingPolicy := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "match-binaries",
		},
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{
				{
					Call:    "sys_openat",
					Syscall: true,
					Args: []v1alpha1.KProbeArg{
						{
							Index: 1,
							Type:  "string",
						},
					},
					Selectors: []v1alpha1.KProbeSelector{
						{
							MatchBinaries: []v1alpha1.BinarySelector{
								{
									Operator: "Prefix",
									Values:   []string{"/usr/bin/ta"},
								},
							},
							MatchArgs: []v1alpha1.ArgSelector{
								{
									Index:    1,
									Operator: "Prefix",
									Values:   []string{"/etc/pass"}, // not just /etc because of /etc/ld.so.cache
								},
							},
						},
					},
				},
			},
		},
	}

	if fentry {
		matchBinariesTracingPolicy.Spec.Fentries = matchBinariesTracingPolicy.Spec.KProbes
		matchBinariesTracingPolicy.Spec.KProbes = []v1alpha1.KProbeSpec{}
	}

	err := sm.Manager.AddTracingPolicy(ctx, &matchBinariesTracingPolicy)
	if assert.NoError(t, err) {
		t.Cleanup(func() {
			sm.Manager.DeleteTracingPolicy(ctx, "match-binaries", "", matchBinariesTracingPolicy.TpDomain())
		})
	}

	var tailEtcPID, tailProcPID, headPID int
	ops := func() {
		tailEtcCmd := exec.Command("/usr/bin/tail", "/etc/passwd")
		tailProcCmd := exec.Command("/usr/bin/tail", "/proc/uptime")
		headCmd := exec.Command("/usr/bin/head", "/etc/passwd")

		err := tailEtcCmd.Start()
		require.NoError(t, err)
		tailEtcPID = tailEtcCmd.Process.Pid
		err = tailProcCmd.Start()
		require.NoError(t, err)
		tailProcPID = tailProcCmd.Process.Pid
		err = headCmd.Start()
		require.NoError(t, err)
		headPID = headCmd.Process.Pid

		err = tailEtcCmd.Wait()
		require.NoError(t, err)
		err = tailProcCmd.Wait()
		require.NoError(t, err)
		err = headCmd.Wait()
		require.NoError(t, err)
	}
	events := perfring.RunTestEvents(t, ctx, ops)

	tailEventExist := false
	for _, ev := range events {
		if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if int(kprobe.Msg.ProcessKey.Pid) == tailEtcPID {
				tailEventExist = true
				continue
			}
			if int(kprobe.Msg.ProcessKey.Pid) == tailProcPID {
				t.Error("kprobe event triggered by \"/usr/bin/tail /proc/uptime\" should be filtered by the matchArgs selector")
				break
			}
			if int(kprobe.Msg.ProcessKey.Pid) == headPID {
				t.Error("kprobe event triggered by /usr/bin/head should be filtered by the matchBinaries selector")
				break
			}
		}
	}
	if !tailEventExist {
		t.Error("kprobe event triggered by /usr/bin/tail should be present, unfiltered by the matchBinaries selector")
	}
}

func TestKprobeMatchBinariesPrefixMatchArgs(t *testing.T) {
	testKprobeMatchBinariesPrefixMatchArgs(t, false)
}

func loadTestCrd() error {
	// The BPF attribute and command tests need an actual program load.
	testHook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
 name: "sys-write"
spec:
 options:
 - name: "disable-kprobe-multi"
   value: "1"
 kprobes:
 - call: "sys_write"
   syscall: true
`

	tp, _ := tracingpolicy.FromYAML(testHook)
	if tp == nil {
		return nil
	}

	sens, err := sensors.SensorsFromPolicy(tp, policyfilter.NoFilterID)
	if err != nil {
		return err
	}

	// There's only single sensor expected from the crd above.
	if len(sens) != 1 {
		return errors.New("expoected just single sensor")
	}
	s := sens[0]

	err = s.Load(option.Config.BpfDir)
	if err != nil {
		return err
	}
	return s.Destroy(true)
}

func testKprobeBpfAttr(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
 name: "bpf-check"
spec:
 kprobes:
 - call: "bpf_check"
   syscall: false
   args:
   - index: 1
     type: "bpf_attr"
`
	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	err = loadTestCrd()
	if err != nil {
		t.Fatalf("Loading test CRD failed: %s", err)
	}

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("bpf_check")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithBpfAttrArg(ec.NewKprobeBpfAttrChecker().
					WithProgName(sm.Full("generic_kprobe_")).
					WithProgType(sm.Full("BPF_PROG_TYPE_KPROBE")),
				),
			))

	checker := ec.NewUnorderedEventChecker(kpChecker)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeBpfAttr(t *testing.T) {
	testKprobeBpfAttr(t, false)
}

func TestFakeSyscallError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	testHook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
 name: "sys-fake"
spec:
 kprobes:
 - call: "sys_fake"
   syscall: true
`

	_, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, "", tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	tp, err := tracingpolicy.FromYAML(testHook)
	require.NoError(t, err)
	require.NotNil(t, tp)

	sens, err := sensors.SensorsFromPolicy(tp, policyfilter.NoFilterID)
	require.Error(t, err)
	require.Nil(t, sens)

	t.Logf("got error (as expected): %s", err)
}

func testMaxData(t *testing.T, data []byte, checker *ec.UnorderedEventChecker, configHook string, fd int, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, configHook, fentry)

	option.Config.RBSize = 1024 * 1024

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	_, err = syscall.Write(fd, data)
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func testKprobeWriteMaxDataTrunc(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.3.0") {
		t.Skip("TestCopyFd requires at least 5.3.0 version")
	}
	_, fd2, fdString := createTestFile(t)
	myPid := observertesthelper.GetMyPid()
	pidStr := strconv.Itoa(int(myPid))
	writeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"
`

	data := make([]byte, 6000)

	for i := range data {
		data[i] = 'a'
	}

	match := data[:4095]

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_write"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
				ec.NewKprobeArgumentChecker().WithTruncatedBytesArg(
					ec.NewKprobeTruncatedBytesChecker().
						WithBytesArg(bc.Full(match)).
						WithOrigSize(uint64(len(data)))),
				ec.NewKprobeArgumentChecker().WithSizeArg(uint64(len(data))),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)
	testMaxData(t, data, checker, writeHook, fd2, fentry)
}

func TestKprobeWriteMaxDataTrunc(t *testing.T) {
	testKprobeWriteMaxDataTrunc(t, false)
}

func testKprobeWriteMaxData(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.3.0") {
		t.Skip("TestCopyFd requires at least 5.3.0 version")
	}
	_, fd2, fdString := createTestFile(t)
	myPid := observertesthelper.GetMyPid()
	pidStr := strconv.Itoa(int(myPid))
	writeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
      maxData: true
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"
`

	data := make([]byte, 6000)

	for i := range data {
		data[i] = 'a' + byte(i%26)
	}

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_write"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full(data)),
				ec.NewKprobeArgumentChecker().WithSizeArg(uint64(len(data))),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)
	testMaxData(t, data, checker, writeHook, fd2, fentry)
}

func TestKprobeWriteMaxData(t *testing.T) {
	testKprobeWriteMaxData(t, false)
}

func testKprobeWriteMaxDataFull(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.3.0") {
		t.Skip("TestCopyFd requires at least 5.3.0 version")
	}
	_, fd2, fdString := createTestFile(t)
	myPid := observertesthelper.GetMyPid()
	pidStr := strconv.Itoa(int(myPid))
	writeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_write"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
      maxData: true
    - index: 2
      type: "size_t"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + fdString + `"
`

	// 10 times 32736 buffer is the max now
	data := make([]byte, 327360)

	for i := range data {
		data[i] = 'a' + byte(i%26)
	}

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_write"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(fd2)),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full(data)),
				ec.NewKprobeArgumentChecker().WithSizeArg(uint64(len(data))),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)
	testMaxData(t, data, checker, writeHook, fd2, fentry)
}

func TestKprobeWriteMaxDataFull(t *testing.T) {
	testKprobeWriteMaxDataFull(t, false)
}

// testKprobeRateLimit sends 5 datagrams through ip_send_skb. An empty
// rateLimit posts all 5. Any other value must post exactly 1.
func testKprobeRateLimit(t *testing.T, rateLimit string, fentry bool) {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "datagram"
spec:
  kprobes:
  - call: "ip_send_skb"
    syscall: false
    args:
    - index: 1
      type: "skb"
      label: "datagram"
    selectors:
    - matchArgs:
      - index: 1
        operator: "DAddr"
        values:
        - "127.0.0.1"
      - index: 1
        operator: "DPort"
        values:
        - "9468"
      - index: 1
        operator: "Protocol"
        values:
        - "IPPROTO_UDP"
`

	if rateLimit != "" {
		hook += `
      matchActions:
      - action: Post
        rateLimit: "` + rateLimit + `"
        rateLimitScope: "global"
`
	}

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	tp, err := tracingpolicy.FromYAML(hook)
	if err != nil {
		t.Fatalf("failed to decode yaml: %s", err)
	}

	if fentry {
		tp.TpSpec().Fentries = tp.TpSpec().KProbes
		tp.TpSpec().KProbes = []v1alpha1.KProbeSpec{}
	}

	err = sm.Manager.AddTracingPolicy(ctx, tp)
	require.NoError(t, err)
	t.Cleanup(func() {
		sm.Manager.DeleteTracingPolicy(ctx, "datagram", "", tp.TpDomain())
	})

	ops := func() {
		server := "nc.openbsd"
		cmdServer := exec.Command(server, "-unvlp", "9468", "-s", "127.0.0.1")
		require.NoError(t, cmdServer.Start())
		time.Sleep(1 * time.Second)

		// Generate 5 datagrams
		socket, err := net.Dial("udp", "127.0.0.1:9468")
		if err != nil {
			t.Fatalf("failed dialing socket: %s", err)
		}

		for range 5 {
			_, err := socket.Write([]byte("data"))
			if err != nil {
				t.Fatalf("failed writing to socket: %s", err)
			}
		}

		cmdServer.Process.Kill()
	}

	eventCounts := perfring.RunTestEventReduceCount(t, ctx, ops, perfring.FilterTestMessages,
		func(ev notify.Message) string {
			if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
				if strings.HasSuffix(kprobe.FuncName, "ip_send_skb") {
					for _, arg := range kprobe.Args {
						if skbArg, ok := arg.(tracingapi.MsgGenericKprobeArgSkb); ok {
							if skbArg.Daddr == "127.0.0.1" &&
								skbArg.Dport == 9468 &&
								skbArg.Proto == 17 { // IPPROTO_UDP = 17
								return "ip_send_skb_event"
							}
						}
					}
				}
			}
			return ""
		})

	actualCount := eventCounts["ip_send_skb_event"]

	if rateLimit != "" {
		// With a rate limit, we should have exactly 1 event (first one passes, rest are rate limited)
		require.Equal(t, 1, actualCount, "With rate limit enabled, expected exactly 1 event, got %d", actualCount)
	} else {
		// Without rate limit, we should have exactly 5 events (one for each UDP packet)
		require.Equal(t, 5, actualCount, "Without rate limit, expected exactly 5 events, got %d", actualCount)
	}
}

func TestKprobeNoRateLimit(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Test requires kernel 5.4")
	}

	testKprobeRateLimit(t, "", false)
}

func TestKprobeRateLimit(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Test requires kernel 5.4")
	}

	testKprobeRateLimit(t, "5", false)
}

// The rate-limit clock counts from boot. An interval longer than the uptime
// used to wrap the comparison and post every event. About 49 days is the
// largest interval, so this covers any test VM booted since then.
func TestKprobeRateLimitLongerThanUptime(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("Test requires kernel 5.4")
	}

	testKprobeRateLimit(t, "1193h", false)
}

func testKprobeListSyscallDupsRange(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.3.0") {
		t.Skip("TestCopyFd requires at least 5.3.0 version")
	}
	myPid := observertesthelper.GetMyPid()
	pidStr := strconv.Itoa(int(myPid))
	configHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_dup"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "InMap"
        values:
        - 9910:9920
`

	// The test hooks sys_dup syscall and filters for fd
	// in range 9910 to 9920.

	checker := ec.NewUnorderedEventChecker()

	for i := 9910; i < 9920; i++ {
		kpCheckerDup := ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_dup"))).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().WithIntArg(int32(i)),
				))

		checker.AddChecks(kpCheckerDup)
	}

	testListSyscallsDupsRange(t, checker, configHook, fentry)
}

func TestKprobeListSyscallDupsRange(t *testing.T) {
	testKprobeListSyscallDupsRange(t, false)
}

// This just tests if the hooks that we are using in our
// trace kernel module examples are stable enough
func testTraceKernelModuleCallsStability(t *testing.T, fentry bool) {
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hookFull := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "monitor-kernel-modules"
spec:
  kprobes:
  - call: "do_init_module"
    syscall: false
    args:
    - index: 0
      type: "module"
  - call: "free_module"
    syscall: false
    args:
    - index: 0
      type: "module"
`
	createCrdFileFlag(t, hookFull, fentry)

	_, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
}

func TestTraceKernelModuleCallsStability(t *testing.T) {
	testTraceKernelModuleCallsStability(t, false)
}

func testLinuxBinprmExtractPath(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support matchArgs with linux_binprm")
	}
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	if err := observer.InitDataCache(1024); err != nil {
		t.Fatalf("observertesthelper.InitDataCache: %s", err)
	}

	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)
	bprmTracingPolicy := tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{
			Name: "bprm-extract-path",
		},
		Spec: v1alpha1.TracingPolicySpec{
			Options: []v1alpha1.OptionSpec{
				{
					Name:  "disable-kprobe-multi",
					Value: "1",
				},
			},
			KProbes: []v1alpha1.KProbeSpec{
				{
					Call:    "security_bprm_check",
					Syscall: false,
					Return:  false,
					Args: []v1alpha1.KProbeArg{
						{
							Index: 0,
							Type:  "linux_binprm",
						},
					},
					Selectors: []v1alpha1.KProbeSelector{
						{
							MatchArgs: []v1alpha1.ArgSelector{
								{
									Operator: "Equal",
									Index:    0,
									Values:   []string{"/usr/bin/id"},
								},
							},
						},
					},
				},
			},
		},
	}

	if fentry {
		bprmTracingPolicy.TpSpec().Fentries = bprmTracingPolicy.TpSpec().KProbes
		bprmTracingPolicy.TpSpec().KProbes = []v1alpha1.KProbeSpec{}
	}

	err := sm.Manager.AddTracingPolicy(ctx, &bprmTracingPolicy)
	if assert.NoError(t, err) {
		t.Cleanup(func() {
			sm.Manager.DeleteTracingPolicy(ctx, "bprm-extract-path", "", bprmTracingPolicy.TpDomain())
		})
	}

	targetCommand := exec.Command("/usr/bin/id")
	filteredCommand := exec.Command("/usr/bin/uname")

	ops := func() {
		err = targetCommand.Start()
		require.NoError(t, err)
		err = filteredCommand.Start()
		require.NoError(t, err)
		defer targetCommand.Process.Kill()
		defer filteredCommand.Process.Kill()
	}

	events := perfring.RunTestEvents(t, ctx, ops)

	wantedEventExist := false
	for _, ev := range events {
		if kprobe, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if int(kprobe.Msg.ProcessKey.Pid) == targetCommand.Process.Pid {
				wantedEventExist = true
				continue
			}
			if int(kprobe.Msg.ProcessKey.Pid) == filteredCommand.Process.Pid {
				t.Error("kprobe event triggered by /usr/bin/uname should be filtered by the matchArgs selector")
				break
			}
		}
	}
	if !wantedEventExist {
		t.Error("kprobe event triggered by /usr/bin/id should be present, unfiltered by the matchArgs selector")
	}
}

func TestLinuxBinprmExtractPath(t *testing.T) {
	testLinuxBinprmExtractPath(t, false)
}

func TestSubStringLinuxBinprm(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-linux-binprm", map[string]any{
		"Hook": "kprobes",
	})
}

func TestSubStringFile(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-file", map[string]any{
		"Hook": "kprobes",
	})
}

func TestSubStringFileTwoFiltersMulti(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-file-two-filters", map[string]any{
		"AttachMode": "multi",
	})
}

func TestSubStringFileTwoFiltersSingle(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-file-two-filters", map[string]any{
		"AttachMode": "single",
	})
}

func TestSubStringPath(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-path", map[string]any{
		"Hook": "kprobes",
	})
}

func TestSubStringSharedMapMulti(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-shared-map", map[string]any{
		"AttachMode": "multi",
	})
}

func TestSubStringSharedMapSingle(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-substring-shared-map", map[string]any{
		"AttachMode": "single",
	})
}

func TestFdRetrival(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-fd-arg", map[string]any{
		"Hook": "kprobes",
	})
}

// Test module loading/unloading on Ubuntu
func testTraceKernelModule(t *testing.T, fentry bool) {
	_, err := ftrace.ReadAvailFuncs("^find_module_sections$")
	if err != nil {
		t.Skip("Skipping test: could not find find_module_sections")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hookFull := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "monitor-kernel-modules"
spec:
  kprobes:
  - call: "security_kernel_read_file"
    # Explicit module loading using file descriptor finit_module() to print module full path
    syscall: false
    return: true
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Equal"
        values:
        - "2"  # READING_MODULE
        - "7"  # READING_MODULE_COMPRESSED, kernel 6.19+ with MODULE_INIT_COMPRESSED_FILE
  - call: "find_module_sections"
    # On some kernels find_module_sections is inlined, if so this kprobe will fail.
    syscall: false
    args:
    - index: 0
      type: "nop"
    - index: 1
      type: "load_info"
  - call: "do_init_module"
    syscall: false
    args:
    - index: 0
      type: "module"
  - call: "free_module"
    syscall: false
    args:
    - index: 0
      type: "module"
`

	// This test works only on Ubuntu
	f, err := os.Open("/etc/os-release")
	if err != nil {
		t.Skip("Skipping test: could not parse /etc/os-release file")
	}
	defer f.Close()

	ubuntu := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "Ubuntu") {
			ubuntu = true
			break
		}
	}

	if ubuntu == false {
		t.Skip("Skipping test: could not determin if this is an Ubuntu machine")
	}

	createCrdFileFlag(t, hookFull, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	module := "nfsv4"
	var stdout, stderr bytes.Buffer
	testCmd := exec.CommandContext(ctx, "/usr/sbin/modprobe", module)
	testCmd.Stdout = &stdout
	testCmd.Stderr = &stderr
	if err := testCmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := testCmd.Wait(); err != nil {
		stderr := stderr.String()
		t.Fatalf("Load '%s' module failed with %s. Context error: %v, error output: %v", module, err, ctx.Err(), stderr)
	}
	if len(stdout.String()) > 0 {
		t.Logf("Load '%s' module  stdout:\n%v\n", module, stdout.String())
	}

	testCmd = exec.CommandContext(ctx, "/usr/sbin/modprobe", "-r", module)
	testCmd.Stdout = &stdout
	testCmd.Stderr = &stderr
	if err := testCmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := testCmd.Wait(); err != nil {
		stderr := stderr.String()
		t.Fatalf("Unload '%s' module failed with %s. Context error: %v, error output: %v", module, err, ctx.Err(), stderr)
	}
	if len(stdout.String()) > 0 {
		t.Logf("Unload '%s' module stdout:\n%v\n", module, stdout.String())
	}

	process := ec.NewProcessChecker().
		WithBinary(sm.Suffix("modprobe"))

	// Kernels 6.19+ pass READING_MODULE_COMPRESSED (7) instead of
	// READING_MODULE (2) when modprobe loads a compressed module.
	readFileChecker := func(id int32) ec.EventChecker {
		return ec.NewProcessKprobeChecker("").WithProcess(process).
			WithFunctionName(sm.Full("security_kernel_read_file")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithValues(
					ec.NewKprobeArgumentChecker().WithFileArg(
						ec.NewKprobeFileChecker().
							WithPath(sm.Contains(module+".ko"))),
					ec.NewKprobeArgumentChecker().WithIntArg(id),
				),
			)
	}
	kpChecker1 := ec.NewAnyEventChecker(readFileChecker(2), readFileChecker(7))

	kpChecker2 := ec.NewProcessKprobeChecker("").WithProcess(process).
		WithFunctionName(sm.Full("find_module_sections")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithModuleArg(
					ec.NewKernelModuleChecker().WithName(sm.Contains(module)).
						WithSignatureOk(true)),
			),
		)

	kpChecker3 := ec.NewProcessKprobeChecker("").WithProcess(process).
		WithFunctionName(sm.Full("do_init_module")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithModuleArg(
					ec.NewKernelModuleChecker().WithName(sm.Contains(module)),
				),
			))

	kpChecker4 := ec.NewProcessKprobeChecker("").WithProcess(process).
		WithFunctionName(sm.Full("free_module")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithModuleArg(
					ec.NewKernelModuleChecker().WithName(sm.Contains(module)),
				),
			))

	checker := ec.NewUnorderedEventChecker(kpChecker1, kpChecker2, kpChecker3, kpChecker4)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestTraceKernelModule(t *testing.T) {
	testTraceKernelModule(t, false)
}

func testKprobeKernelStackTrace(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	disableKprobeMulti := ""

	if isArm() {
		disableKprobeMulti = `
  options:
    - name: "disable-kprobe-multi"
      value: "1"`
	}

	tracingPolicy := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: uname
spec: ` + disableKprobeMulti + `
  kprobes:
    - call: sys_newuname
      selectors:
      - matchActions:
        - action: Post
          kernelStackTrace: true`

	createCrdFileFlag(t, tracingPolicy, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	unameBin := "/usr/bin/uname"

	if err := exec.Command(unameBin).Run(); err != nil {
		t.Fatalf("failed to run %s: %s", unameBin, err)
	}

	// We check that the stack trace is enabled, works and exports something coherent.
	// Stack traces look different on different archs and kernel versions.
	//
	// On kernel 6.18+, the probed function (sys_newuname)  may not appear
	// in the stack trace. Instead, the stack trace starts from the syscall
	// entry point. This could be a regression due to the below commit.
	// 6d08340d1e35 Revert "perf/x86: Always store regs->ip in perf_callchain_kernel()"
	//
	// syscall  /usr/bin/uname __x64_sys_newuname (pre-6.18)
	//   0x0: __x64_sys_newuname+0x5
	//   0x0: entry_SYSCALL_64_after_hwframe+0x72
	//
	// syscall  /usr/bin/uname __x64_sys_newuname (6.18+)
	//   0x0: entry_SYSCALL_64_after_hwframe+0x72
	//
	// syscall  /usr/bin/uname __arm64_sys_newuname
	//   0x0: __do_sys_newuname+0x2f0
	//   0x0: el0_svc_common.constprop.0+0x180
	//   0x0: do_el0_svc+0x30
	//   0x0: el0_svc+0x48
	//   0x0: el0t_64_sync_handler+0xa4
	//   0x0: el0t_64_sync+0x1a4
	var symbolMatcher *sm.StringMatcher
	if kernels.MinKernelVersion("6.18") {
		// On 6.18+ x86, the probed function may not appear due to perf_callchain_kernel() changes
		// Check for syscall entry points instead
		if isArm() {
			symbolMatcher = sm.Prefix("el0_svc")
		} else {
			symbolMatcher = sm.Prefix("entry_SYSCALL_64")
		}
	} else {
		symbolMatcher = sm.Suffix("sys_newuname")
	}

	stackTraceChecker := ec.NewProcessKprobeChecker("kernel-stack-trace").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(unameBin))).
		WithKernelStackTrace(ec.NewStackTraceEntryListMatcher().WithValues(
			ec.NewStackTraceEntryChecker().WithSymbol(symbolMatcher),
		))
	checker := ec.NewUnorderedEventChecker(stackTraceChecker)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeKernelStackTrace(t *testing.T) {
	testKprobeKernelStackTrace(t, false)
}

func testKprobeUserStackTrace(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	disableKprobeMulti := ""
	if isArm() {
		disableKprobeMulti = `
  options:
    - name: "disable-kprobe-multi"
      value: "1"`
	}

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()
	testUserStacktrace := testutils.RepoRootPath("contrib/tester-progs/user-stacktrace")
	tracingPolicy := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "test-user-stacktrace"
spec: ` + disableKprobeMulti + `
  kprobes:
  - call: "sys_getcpu"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "` + testUserStacktrace + `"
      matchActions:
      - action: Post
        userStackTrace: true`

	createCrdFileFlag(t, tracingPolicy, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	testCmd := exec.Command(testUserStacktrace)

	if err := testCmd.Start(); err != nil {
		t.Fatalf("failed to run %s: %s", testUserStacktrace, err)
	}

	stackTraceChecker := ec.NewProcessKprobeChecker("user-stack-trace").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(testUserStacktrace)))
	if kernels.MinKernelVersion("5.15.0") {
		stackTraceChecker = stackTraceChecker.WithUserStackTrace(ec.NewStackTraceEntryListMatcher().WithValues(
			ec.NewStackTraceEntryChecker().WithModule(sm.Suffix(("contrib/tester-progs/user-stacktrace"))),
			ec.NewStackTraceEntryChecker().WithSymbol(sm.Suffix(("main.main"))),
			// syscall user-nix /home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace __x64_sys_getcpu
			// User:
			//   0x0: runtime/internal/syscall.Syscall6 (/home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace+0x2aee)
			//   0x0: syscall.Syscall (/home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace+0x63346)
			//   0x0: syscall.Syscall.abi0 (/home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace+0x634ae)
			//   0x0: main.main (/home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace+0x6503e)
			//   0x0: runtime.main (/home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace+0x3313d)
			//   0x0: runtime.goexit.abi0 (/home/user/go/src/github.com/cilium/tetragon/contrib/tester-progs/user-stacktrace+0x5e661)
		))
	} else {
		// For kernels below 5.15 user stack trace information gathered from bpf might be not full
		stackTraceChecker = stackTraceChecker.WithUserStackTrace(ec.NewStackTraceEntryListMatcher().WithValues(
			ec.NewStackTraceEntryChecker().WithModule(sm.Suffix(("contrib/tester-progs/user-stacktrace"))),
		))
	}

	checker := ec.NewUnorderedEventChecker(stackTraceChecker)
	err = jsonchecker.JsonTestCheck(t, checker)

	// Kill test because of endless loop in the test for stable stack trace extraction
	testCmd.Process.Kill()

	require.NoError(t, err)
}

func TestKprobeUserStackTrace(t *testing.T) {
	testKprobeUserStackTrace(t, false)
}

func testKprobeMultiMatcArgs(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support matchArgs for more than one arguments")
	}

	tracingPolicy := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-monitoring-filtered"
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    return: true
    message: "Access sensitive files /etc/passwd"
    tags: [ "observability.filesystem" ]
    args:
    - index: 0
      type: "file" # (struct file *) used for getting the path
    - index: 1
      type: "int" # 0x04 is MAY_READ, 0x02 is MAY_WRITE
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/etc/passwd"
      - index: 1
        operator: "Equal"
        values:
        - "4" # MAY_READ
  - call: "security_mmap_file"
    syscall: false
    return: true
    message: "Access sensitive files /etc/shadow"
    tags: [ "observability.filesystem" ]
    args:
    - index: 0
      type: "file" # (struct file *) used for getting the path
    - index: 1
      type: "uint32" # the prot flags PROT_READ(0x01), PROT_WRITE(0x02), PROT_EXEC(0x04)
    - index: 2
      type: "nop" # the mmap flags (i.e. MAP_SHARED, ...)
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchArgs:      
      - index: 0
        operator: "Equal"
        values:
        - "/etc/shadow"
      - index: 1
        operator: "Equal"
        values:
        - "1" # MAY_READ
`

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	createCrdFileFlag(t, tracingPolicy, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	// read with system call /etc/passwd
	readFile(t, "/etc/passwd")

	// read with mmap /etc/shadow
	readMmapFile(t, "/etc/shadow")

	kpCheckersRead := ec.NewProcessKprobeChecker("").
		WithMessage(sm.Full("Access sensitive files /etc/passwd")).
		WithTags(ec.NewStringListMatcher().WithValues(sm.Full("observability.filesystem"))).
		WithFunctionName(sm.Full("security_file_permission")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full("/etc/passwd"))),
				ec.NewKprobeArgumentChecker().WithIntArg(4),
			))

	kpCheckersMmap := ec.NewProcessKprobeChecker("").
		WithMessage(sm.Full("Access sensitive files /etc/shadow")).
		WithTags(ec.NewStringListMatcher().WithValues(sm.Full("observability.filesystem"))).
		WithFunctionName(sm.Full("security_mmap_file")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full("/etc/shadow"))),
				ec.NewKprobeArgumentChecker().WithUintArg(1),
			))

	checker := ec.NewUnorderedEventChecker(kpCheckersRead, kpCheckersMmap)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMultiMatcArgs(t *testing.T) {
	testKprobeMultiMatcArgs(t, false)
}

func trigger(t *testing.T) {
	ins := asm.Instructions{
		// Return SK_DROP
		asm.LoadImm(asm.R0, 0, asm.DWord),
		asm.Return(),
	}

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:         "test",
		Type:         ebpf.Tracing,
		AttachType:   ebpf.AttachTraceFEntry,
		Instructions: ins,
		License:      "MIT",
		AttachTo:     "bpf_modify_return_test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()

	opts := ebpf.RunOptions{}
	ret, err := prog.Run(&opts)
	if err != nil {
		t.Fatal(err)
	}

	if ret != 0 {
		t.Fatalf("Expected return value to be 0, got %d", ret)
	}
}

func testKprobeArgs(t *testing.T, fentry bool) {
	_, err := ftrace.ReadAvailFuncs("^bpf_fentry_test1$")
	if err != nil {
		t.Skip("Skipping test: could not find bpf_fentry_test1")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	t.Logf("tester pid=%s\n", pidStr)

	hook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "bpf_fentry_test1"
    syscall: false
    args:
    - index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
  - call: "bpf_fentry_test2"
    syscall: false
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "uint64"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
  - call: "bpf_fentry_test3"
    syscall: false
    args:
    - index: 0
      type: "int8"
    - index: 1
      type: "int"
    - index: 2
      type: "uint64"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
  - call: "bpf_fentry_test4"
    syscall: false
    args:
    - index: 0
      type: "uint64"
    - index: 1
      type: "int8"
    - index: 2
      type: "int"
    - index: 3
      type: "uint64"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
  - call: "bpf_fentry_test5"
    syscall: false
    args:
    - index: 0
      type: "uint64"
    - index: 1
      type: "uint64"
    - index: 2
      type: "int16"
    - index: 3
      type: "int"
    - index: 4
      type: "uint64"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	trigger(t)

	check1 := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("bpf_fentry_test1")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(1),
			))

	check2 := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("bpf_fentry_test2")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(2),
				ec.NewKprobeArgumentChecker().WithSizeArg(3),
			))

	check3 := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("bpf_fentry_test3")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(4),
				ec.NewKprobeArgumentChecker().WithIntArg(5),
				ec.NewKprobeArgumentChecker().WithSizeArg(6),
			))

	check4 := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("bpf_fentry_test4")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithSizeArg(7),
				ec.NewKprobeArgumentChecker().WithIntArg(8),
				ec.NewKprobeArgumentChecker().WithIntArg(9),
				ec.NewKprobeArgumentChecker().WithSizeArg(10),
			))

	check5 := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("bpf_fentry_test5")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithSizeArg(11),
				ec.NewKprobeArgumentChecker().WithSizeArg(12),
				ec.NewKprobeArgumentChecker().WithIntArg(13),
				ec.NewKprobeArgumentChecker().WithIntArg(14),
				ec.NewKprobeArgumentChecker().WithSizeArg(15),
			))

	checker := ec.NewUnorderedEventChecker(check1, check2, check3, check4, check5)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeArgs(t *testing.T) {
	testKprobeArgs(t, false)
}

// Detect changing capabilities
func testProcessSetCap(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	tracingPolicy := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "privileges-raise"
  annotations:
    description: "Detects privileges change operations"
spec:
  kprobes:
  - call: "security_capset"
    syscall: false
    message: "Process changed its capabilities with capset system call"
    args:
    - index: 0
      type: "nop"
    - index: 1
      type: "cred"
    - index: 2
      type: "cap_effective"
    - index: 3
      type: "cap_inheritable"
    - index: 4
      type: "cap_permitted"
    selectors:
    - matchArgs:
      - index: 2
        operator: "NotEqual"
        values:
        - "0"
    - matchArgs:
      - index: 4
        operator: "NotEqual"
        values:
        - "0"
`

	createCrdFileFlag(t, tracingPolicy, fentry)

	fullSet := caps.GetCapsFullSet()
	firstChange := fullSet&0xffffffff00000000 | uint64(0xffdfffff)  // Removes CAP_SYS_ADMIN
	secondChange := fullSet&0xffffffff00000000 | uint64(0xffdffffe) // removes CAP_SYS_ADMIN and CAP_CHOWN

	_, currentPermitted, currentEffective, _ := caps.GetPIDCaps(filepath.Join(option.Config.ProcFS, strconv.Itoa(os.Getpid()), "status"))

	if currentPermitted == 0 || currentPermitted != currentEffective {
		t.Skip("Skipping test since current Permitted or Effective capabilities are zero or do not match")
	}

	// Now we ensure at least that we have the full capabilities set active
	if caps.AreSubset(fullSet, currentPermitted) == false ||
		caps.AreSubset(fullSet, currentEffective) == false {
		// full capabilities set is not set in current permitted
		t.Skipf("Skipping test since current Permitted or Effective capabilities are not a full capabilities set %s - %s",
			caps.GetCapabilitiesHex(currentPermitted), caps.GetCapabilitiesHex(currentEffective))
	}

	lastCap, _ := caps.GetCapability(caps.GetLastCap())
	t.Logf("Test %s running with last capability:%d  %s", t.Name(), caps.GetLastCap(), lastCap)
	t.Logf("Test %s running with cap_permitted:%s  -  cap_effective:%s",
		t.Name(), caps.GetCapabilitiesHex(currentPermitted), caps.GetCapabilitiesHex(currentEffective))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	testSetCaps := testutils.RepoRootPath("contrib/tester-progs/change-capabilities")

	t.Logf("Test %s Matching cap_permitted:%s - cap_inheritable:%s - cap_effective:%s",
		t.Name(), caps.GetCapabilitiesHex(fullSet), fmt.Sprintf("%016x", 0), caps.GetCapabilitiesHex(firstChange))
	kpCheckers1 := ec.NewProcessKprobeChecker("").
		WithMessage(sm.Full("Process changed its capabilities with capset system call")).
		WithFunctionName(sm.Full("security_capset")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				// effective caps
				ec.NewKprobeArgumentChecker().WithCapEffectiveArg(sm.Full(caps.GetCapabilitiesHex(firstChange))),
				// inheritable
				ec.NewKprobeArgumentChecker().WithCapInheritableArg(sm.Full(fmt.Sprintf("%016x", 0))),
				// permitted
				ec.NewKprobeArgumentChecker().WithCapPermittedArg(sm.Full(caps.GetCapabilitiesHex(fullSet))),
			))

	t.Logf("Test %s Matching cap_permitted:%s - cap_inheritable:%s - cap_effective:%s",
		t.Name(), caps.GetCapabilitiesHex(fullSet), fmt.Sprintf("%016x", 0), caps.GetCapabilitiesHex(secondChange))
	kpCheckers2 := ec.NewProcessKprobeChecker("").
		WithMessage(sm.Full("Process changed its capabilities with capset system call")).
		WithFunctionName(sm.Full("security_capset")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				// effective caps
				ec.NewKprobeArgumentChecker().WithCapEffectiveArg(sm.Full(caps.GetCapabilitiesHex(secondChange))),
				// inheritable
				ec.NewKprobeArgumentChecker().WithCapInheritableArg(sm.Full(fmt.Sprintf("%016x", 0))),
				// permitted
				ec.NewKprobeArgumentChecker().WithCapPermittedArg(sm.Full(caps.GetCapabilitiesHex(fullSet))),
			))

	testCmd := exec.CommandContext(ctx, testSetCaps)
	var output, errput bytes.Buffer
	testCmd.Stdout = &output
	testCmd.Stderr = &errput
	if err := testCmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := testCmd.Wait(); err != nil {
		stderr := errput.String()
		t.Fatalf("command failed with %s. Context error: %v, error output: %v", err, ctx.Err(), stderr)
	}
	if len(output.String()) > 0 {
		t.Logf("Test %s command '%s' stdout:\n%v\n", t.Name(), testSetCaps, output.String())
	}

	checker := ec.NewUnorderedEventChecker(kpCheckers1, kpCheckers2)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestProcessSetCap(t *testing.T) {
	testProcessSetCap(t, false)
}

func TestMissedProgStatsKprobeMulti(t *testing.T) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	// we need kernel support to count the prog's missed count added in:
	// f915fcb38553 ("bpf: Count stats for kprobe_multi programs")
	// which was added in v6.7, adding also the kprobe-multi check
	// just to be sure we have that
	if !kernels.MinKernelVersion("6.7") || !bpf.HasKprobeMulti() {
		t.Skip("Test requires kprobe multi and kernel version 6.7")
	}

	testNop := testutils.RepoRootPath("contrib/tester-progs/nop")

	tracingPolicy := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "syswritepsswd"
spec:
  kprobes:
  - call: "sys_read"
    syscall: true
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "` + testNop + `"
      matchActions:
      - action: Signal
        argSig: 10
  - call: "group_send_sig_info"
    syscall: false
`

	createCrdFile(t, tracingPolicy)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	if err := exec.Command(testNop).Run(); err != nil {
		fmt.Printf("Failed to execute test binary: %s\n", err)
	}

	expected := strings.NewReader(` # HELP tetragon_missed_prog_probes_total The total number of Tetragon probe missed by program.
# TYPE tetragon_missed_prog_probes_total counter
tetragon_missed_prog_probes_total{attach="acct_process",policy="__base__"} 0
tetragon_missed_prog_probes_total{attach="shared multi kprobes",policy="__base__"} 1
tetragon_missed_prog_probes_total{attach="sched/sched_process_exec",policy="__base__"} 0
tetragon_missed_prog_probes_total{attach="socket",policy="__base__"} 0
tetragon_missed_prog_probes_total{attach="security_bprm_committing_creds",policy="__base__"} 0
tetragon_missed_prog_probes_total{attach="wake_up_new_task",policy="__base__"} 0
`)

	require.NoError(t, testutil.GatherAndCompare(metricsconfig.GetRegistry(), expected,
		prometheus.BuildFQName(consts.MetricsNamespace, "", "missed_prog_probes_total")))

}

func testKprobeBpfCmd(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
 name: "bpf-cmd"
spec:
 kprobes:
 - call: "security_bpf"
   syscall: false
   args:
   - index: 0
     type: "bpf_cmd"
`
	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	time.Sleep(1 * time.Second)
	err = loadTestCrd()
	if err != nil {
		t.Fatalf("Loading test CRD failed: %s", err)
	}

	mapCreate := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_bpf")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithBpfCmdArg(tetragon.BpfCmd_BPF_MAP_CREATE),
			),
		)

	progLoad := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_bpf")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithBpfCmdArg(tetragon.BpfCmd_BPF_PROG_LOAD),
			),
		)

	btfLoad := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_bpf")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithBpfCmdArg(tetragon.BpfCmd_BPF_BTF_LOAD),
			),
		)

	checker := ec.NewUnorderedEventChecker(mapCreate, progLoad, btfLoad)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeBpfCmd(t *testing.T) {
	testKprobeBpfCmd(t, false)
}

func testKprobeMultiSymbolInstancesOk(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "multiple-symbols"
spec:
  options:
    - name: "disable-kprobe-multi"
      value: "1"
  kprobes:
  - call: sys_prctl
    args:
    - index: 0
      type: int64
    selectors:
    - matchArgs:
      - index: 0
        operator: Equal
        values:
        - "9999"
    syscall: true
    tags: [ "prctl_9999" ]
  - call: sys_prctl
    args:
    - index: 0
      type: int64
    selectors:
    - matchArgs:
      - index: 0
        operator: Equal
        values:
        - "8888"
    syscall: true
    tags: [ "prctl_8888" ]
`
	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	syscall.Syscall(syscall.SYS_PRCTL, 8888, 0, 0)
	syscall.Syscall(syscall.SYS_PRCTL, 9999, 0, 0)

	kp8888 := ec.NewProcessKprobeChecker("").
		WithTags(ec.NewStringListMatcher().WithValues(sm.Full("prctl_8888")))
	kp9999 := ec.NewProcessKprobeChecker("").
		WithTags(ec.NewStringListMatcher().WithValues(sm.Full("prctl_9999")))

	checker := ec.NewUnorderedEventChecker(kp8888, kp9999)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeMultiSymbolInstancesOk(t *testing.T) {
	testKprobeMultiSymbolInstancesOk(t, false)
}

// TestLongPath could be split into a test checking for long args from kprobe
// events and a test checking for long cwd
func testLongPath(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	// depending on temp dir, this should generate a path of ~1500 chars
	// we can increase this to reach ~4000 for kernel supporting more than 11 dentry walk
	longDirectory := strings.Repeat("a", 255)
	longPathSlices := slices.Repeat([]string{longDirectory}, 6)
	longPath := path.Join(t.TempDir(), path.Join(longPathSlices...))

	// create a long temporary directory structure
	err := os.MkdirAll(longPath, 0644)
	require.NoError(t, err)
	longPathWithFile := path.Join(longPath, "file")
	file, err := os.Create(longPathWithFile)
	require.NoError(t, err)
	file.Close()

	fdinstallHook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fdinstall"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    args:
    - index: 1
      type: "file"`

	createCrdFileFlag(t, fdinstallHook, fentry)

	kprobeLongFileArgChecker := ec.NewProcessKprobeChecker("longFile").
		WithFunctionName(sm.Full("fd_install")).
		WithArgs(ec.NewKprobeArgumentListMatcher().WithValues(
			ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Full(longPathWithFile))),
		))

	processLongCWDChecker := ec.NewProcessExecChecker("longCWD").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Suffix("ls")).WithCwd(sm.Full(longPath)))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	// generate an event by opening the file
	file, err = os.Open(longPathWithFile)
	require.NoError(t, err)
	file.Close()

	// generate an event by exec with cwd
	cwd, err := os.Getwd()
	require.NoError(t, err)

	err = os.Chdir(longPath)
	require.NoError(t, err)

	cmd := exec.Command("ls")
	err = cmd.Run()
	require.NoError(t, err)

	err = os.Chdir(cwd)
	require.NoError(t, err)

	checker := ec.NewUnorderedEventChecker(kprobeLongFileArgChecker, processLongCWDChecker)
	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestLongPath(t *testing.T) {
	testLongPath(t, false)
}

func testMaxPath(t *testing.T, fentry bool) {
	// depending on temp dir, this should generate a path of ~1500 chars
	// we can increase this to reach ~4000 for kernel supporting more than 11 dentry walk
	tmp := t.TempDir()
	cnt := (4096 - /* "/a" */ 2 - 1 - len(tmp)) / 2
	longPathSlices := slices.Repeat([]string{"a"}, cnt)
	longPath := path.Join(tmp, path.Join(longPathSlices...))

	// create a long temporary directory structure
	err := os.MkdirAll(longPath, 0644)
	require.NoError(t, err)
	t.Cleanup(func() {
		os.RemoveAll(tmp)
	})
	pathFull := path.Join(longPath, "f")
	file, err := os.Create(pathFull)
	require.NoError(t, err)
	file.Close()

	defer func() { syscall.Unlink(pathFull) }()

	pathCheck := pathFull
	if !config.EnableLargeProgs() {
		// 4.19 is limited in path processing, we can get 32 iterations
		// together with 8 tail calls gives 32 * 8 = 256 path components
		slices := slices.Repeat([]string{"a"}, 255)
		pathCheck = path.Join("/", path.Join(slices...), "f")
	}

	st, err := os.Stat(pathFull)
	require.NoError(t, err)
	pathPerm := tpath.FilePathModeToStr(uint16(st.Mode() | syscall.S_IFREG))

	t.Logf("path full:  %s\n", pathFull)
	t.Logf("path check: %s\n", pathCheck)
	t.Logf("path perm:  %s\n", pathPerm)

	t.Run("file", func(t *testing.T) {
		var doneWG, readyWG sync.WaitGroup
		defer doneWG.Wait()

		ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
		defer cancel()

		spec := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fdinstall"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    args:
    - index: 1
      type: "file"`

		createCrdFileFlag(t, spec, fentry)

		kprobeCheck := ec.NewProcessKprobeChecker("file").
			WithFunctionName(sm.Full("fd_install")).
			WithArgs(ec.NewKprobeArgumentListMatcher().WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().
						WithPath(sm.Full(pathCheck)).
						WithPermission(sm.Full(pathPerm)),
				),
			))

		obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
		if err != nil {
			t.Fatalf("GetDefaultObserverWithFile error: %s", err)
		}
		observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
		readyWG.Wait()

		// generate an event by opening the file
		file, err = os.Open(pathFull)
		require.NoError(t, err)
		file.Close()

		checker := ec.NewUnorderedEventChecker(kprobeCheck)
		err = jsonchecker.JsonTestCheck(t, checker)
		require.NoError(t, err)
	})

	t.Run("path", func(t *testing.T) {
		var doneWG, readyWG sync.WaitGroup
		defer doneWG.Wait()

		ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
		defer cancel()

		// security_path_truncate was refactored in Linux 6.2 and
		// security_file_truncate was introduced. On some kernels/configs
		// with >= 6.2, security_path_truncate may be inlined and
		// unavailable for kprobes. On kernels < 6.2,
		// security_path_truncate is always available.
		//
		// unix.Truncate (path-based) triggers security_path_truncate,
		// while os.File.Truncate (fd-based) triggers security_file_truncate.
		useFileTruncate := false
		if kernels.MinKernelVersion("6.2") {
			ks, err := ksyms.KernelSymbols()
			require.NoError(t, err)
			useFileTruncate = !ks.IsAvailable("security_path_truncate")
		}

		var spec string
		var kprobeChecker *ec.ProcessKprobeChecker
		if useFileTruncate {
			spec = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fdinstall"
spec:
  kprobes:
  - call: "security_file_truncate"
    syscall: false
    args:
    - index: 0
      type: "file"`

			kprobeChecker = ec.NewProcessKprobeChecker("path").
				WithFunctionName(sm.Full("security_file_truncate")).
				WithArgs(ec.NewKprobeArgumentListMatcher().WithValues(
					ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().
						WithPath(sm.Full(pathCheck)).
						WithPermission(sm.Full(pathPerm)),
					),
				))
		} else {
			spec = `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "fdinstall"
spec:
  kprobes:
  - call: "security_path_truncate"
    syscall: false
    args:
    - index: 0
      type: "path"`

			kprobeChecker = ec.NewProcessKprobeChecker("path").
				WithFunctionName(sm.Full("security_path_truncate")).
				WithArgs(ec.NewKprobeArgumentListMatcher().WithValues(
					ec.NewKprobeArgumentChecker().WithPathArg(ec.NewKprobePathChecker().
						WithPath(sm.Full(pathCheck)).
						WithPermission(sm.Full(pathPerm)),
					),
				))
		}

		createCrdFileFlag(t, spec, fentry)

		obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
		if err != nil {
			t.Fatalf("GetDefaultObserverWithFile error: %s", err)
		}
		observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
		readyWG.Wait()

		// generate an event by truncating the file
		if useFileTruncate {
			// security_file_truncate is triggered by fd-based truncation
			f, err := os.OpenFile(pathFull, os.O_WRONLY, 0)
			require.NoError(t, err)
			require.NoError(t, f.Truncate(0))
			require.NoError(t, f.Close())
		} else {
			// security_path_truncate is triggered by path-based truncation
			unix.Truncate(pathFull, 0)
		}

		checker := ec.NewUnorderedEventChecker(kprobeChecker)
		err = jsonchecker.JsonTestCheck(t, checker)
		require.NoError(t, err)
	})

	t.Run("dentry", func(t *testing.T) {
		var doneWG, readyWG sync.WaitGroup
		defer doneWG.Wait()

		ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
		defer cancel()

		pathRemoved := pathFull[:len(pathFull)-1] + "b"

		if err := testutils.CopyFile(pathRemoved, pathFull, 0755|fs.ModeSetuid|fs.ModeSetgid); err != nil {
			t.Fatalf("testutils.CopyFileerror: %s", err)
		}

		infos, err := mountinfo.GetMountInfo()
		if err != nil {
			t.Fatalf("mountinfo.GetMountInfo() err %s", err)
		}

		pathRemovedCheck := pathRemoved

		if config.EnableLargeProgs() {
			// We can extract dentry type until first mount point,
			// so let's detect that and find final path portion for
			// checking.
			for _, info := range infos {
				if len(info.MountPoint) > 1 && strings.HasPrefix(pathRemovedCheck, info.MountPoint) {
					pathRemovedCheck = pathRemovedCheck[len(info.MountPoint):]
					break
				}
			}
		} else {
			pathRemovedCheck = pathCheck[:len(pathCheck)-1] + "b"
		}

		st, err := os.Stat(pathRemoved)
		require.NoError(t, err)
		pathPerm := tpath.FilePathModeToStr(uint16(st.Mode() | syscall.S_IFREG | syscall.S_ISUID | syscall.S_ISGID))

		t.Logf("path full:     %s\n", pathFull)
		t.Logf("path removed:  %s\n", pathRemoved)
		t.Logf("path check:    %s\n", pathRemovedCheck)
		t.Logf("path perm:     %s\n", pathPerm)

		hook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "multiple-symbols"
spec:
  kprobes:
  - call: "security_path_unlink"
    syscall: false
    args:
    - index: 1
      type: "dentry"`

		createCrdFileFlag(t, hook, fentry)

		t.Logf("Removing file %s, check %s\n", pathRemoved, pathRemovedCheck)

		obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
		if err != nil {
			t.Fatalf("GetDefaultObserverWithFile error: %s", err)
		}
		observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
		readyWG.Wait()

		syscall.Unlink(pathRemoved)

		kpChecker := ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full("security_path_unlink")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().WithPathArg(ec.NewKprobePathChecker().
						WithPath(sm.Full(pathRemovedCheck)).
						WithPermission(sm.Full(pathPerm)),
					),
				)).
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

		checker := ec.NewUnorderedEventChecker(kpChecker)

		err = jsonchecker.JsonTestCheck(t, checker)
		require.NoError(t, err)
	})
}

func TestMaxPath(t *testing.T) {
	testMaxPath(t, false)
}

func testKprobeDentryPath(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	// In this test we create 2 files dentry-unlink-[12] and load config
	// spec to watch unlink of one of them dentry-unlink-1.
	// The we make sure we get proper expected path value in the event
	// and that there's no event for dentry-unlink-2 file removal.

	file1, err := os.CreateTemp(t.TempDir(), "dentry-unlink-1")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file1.Close())

	file2, err := os.CreateTemp(t.TempDir(), "dentry-unlink-2")
	if err != nil {
		t.Fatalf("writeFile(%s): err %s", testConfigFile, err)
	}
	defer require.NoError(t, file2.Close())

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	infos, err := mountinfo.GetMountInfo()
	if err != nil {
		t.Fatalf("mountinfo.GetMountInfo() err %s", err)
	}

	// We can extract dentry type until first mount point,
	// so let's detect that and find final path portion for
	// checking.
	check1 := file1.Name()
	check2 := file2.Name()
	for _, info := range infos {
		if len(info.MountPoint) > 1 && strings.HasPrefix(file1.Name(), info.MountPoint) {
			check1 = check1[len(info.MountPoint):]
			check2 = check2[len(info.MountPoint):]
			break
		}
	}

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "multiple-symbols"
spec:
  kprobes:
  - call: "security_path_unlink"
    syscall: false
    args:
    - index: 1
      type: "dentry"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Postfix"
        values:
        - "` + check1 + `"
`
	createCrdFileFlag(t, hook, fentry)

	t.Logf("Removing file 1 %s, check %s\n", file1.Name(), check1)
	t.Logf("Removing file 2 %s, check %s\n", file2.Name(), check2)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	syscall.Unlink(file1.Name())
	syscall.Unlink(file2.Name())

	getChecker := func(check string) *ec.UnorderedEventChecker {
		kpChecker := ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full("security_path_unlink")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().WithPathArg(ec.NewKprobePathChecker().
						WithPath(sm.Full(check)),
					),
				)).
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

		return ec.NewUnorderedEventChecker(kpChecker)
	}

	// We filter for file_1 (check_1) so we should get event for that
	err = jsonchecker.JsonTestCheck(t, getChecker(check1))
	require.NoError(t, err)

	// ... but not for file_2 (check_2).
	err = jsonchecker.JsonTestCheckExpect(t, getChecker(check2), true)
	require.NoError(t, err)
}

func TestKprobeDentryPath(t *testing.T) {
	testKprobeDentryPath(t, false)
}

func testKprobeResolvePid(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "resolve-parent-comm"
spec:
  kprobes:
  - call: "security_task_getscheduler"
    syscall: false
    args:
    - index: 0
      type: "int"
      resolve: "mm.owner.pid"
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	_ = unix.SchedGetaffinity(0, nil)

	pid := os.Getpid()

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_task_getscheduler")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(pid)),
			)).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

	checker := ec.NewUnorderedEventChecker(kpChecker)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeResolvePid(t *testing.T) {
	testKprobeResolvePid(t, false)
}

func testKprobeArgsReverse(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	t.Logf("tester pid=%s\n", pidStr)

	lseekConfigHook_ := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_lseek"
    return: false
    syscall: true
    args:
    - index: 2
      type: "int"
      label: "index 2"
    - index: 1
      type: "int"
      label: "index 1"
    - index: 0
      type: "int"
      label: "index 0"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr

	createCrdFileFlag(t, lseekConfigHook_, fentry)

	kpChecker := ec.NewProcessKprobeChecker("lseek-checker").
		WithFunctionName(sm.Suffix("sys_lseek")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(2).WithLabel(sm.Full("index 2")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("index 1")),
				ec.NewKprobeArgumentChecker().WithIntArg(0).WithLabel(sm.Full("index 0")),
			))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	fmt.Printf("Calling lseek...\n")
	unix.Seek(0, 1, 2)

	err = jsonchecker.JsonTestCheck(t, ec.NewUnorderedEventChecker(kpChecker))
	require.NoError(t, err)
}

func TestKprobeArgsReverse(t *testing.T) {
	testKprobeArgsReverse(t, false)
}

func testKprobeResolveSecondArg(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "resolve-sockaddr"
spec:
  kprobes:
  - call: "security_socket_connect"
    syscall: false
    args:
    - index: 1
      type: "uint16"
      resolve: "sa_family"
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	// NB: it does not matter if this connect succeeds
	net.Dial("tcp", "127.0.0.1:1234")

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_socket_connect")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithUintArg(unix.AF_INET),
			)).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

	checker := ec.NewUnorderedEventChecker(kpChecker)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeResolveSecondArg(t *testing.T) {
	testKprobeResolveSecondArg(t, false)
}

func testKprobeIgnore(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	t.Logf("tester pid=%s\n", pidStr)

	lseekConfigHook_ := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "pizza-and-lseek"
spec:
  kprobes:
  - call: "pizza_is_the_best"
    syscall: false
    ignore:
      callNotFound: true
  - call: "sys_lseek"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr

	createCrdFileFlag(t, lseekConfigHook_, fentry)

	kpChecker := ec.NewProcessKprobeChecker("lseek-checker").
		WithFunctionName(sm.Suffix("sys_lseek"))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	fmt.Printf("Calling lseek...\n")
	unix.Seek(-1, 0, 4444)

	err = jsonchecker.JsonTestCheck(t, ec.NewUnorderedEventChecker(kpChecker))
	require.NoError(t, err)
}

func TestKprobeIgnore(t *testing.T) {
	testKprobeIgnore(t, false)
}

func testKprobeArgsMulti(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	t.Logf("tester pid=%s\n", pidStr)

	lseekConfigHook_ := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_lseek"
    return: false
    syscall: true
    args:
    - index: 2
      type: "int"
      label: "arg0-index2"
    - index: 1
      type: "int"
      label: "arg1-index1"
    - index: 0
      type: "int"
      label: "arg2-index0"
    - index: 1
      type: "int"
      label: "arg3-index1"
    - index: 1
      type: "int"
      label: "arg4-index1"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr

	createCrdFileFlag(t, lseekConfigHook_, fentry)

	kpChecker := ec.NewProcessKprobeChecker("lseek-checker").
		WithFunctionName(sm.Suffix("sys_lseek")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(2).WithLabel(sm.Full("arg0-index2")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("arg1-index1")),
				ec.NewKprobeArgumentChecker().WithIntArg(0).WithLabel(sm.Full("arg2-index0")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("arg3-index1")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("arg4-index1")),
			))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	fmt.Printf("Calling lseek...\n")
	unix.Seek(0, 1, 2)

	err = jsonchecker.JsonTestCheck(t, ec.NewUnorderedEventChecker(kpChecker))
	require.NoError(t, err)
}

func TestKprobeArgsMulti(t *testing.T) {
	testKprobeArgsMulti(t, false)
}

func testKprobeArgsMultiResolve(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "resolve-parent-comm"
spec:
  kprobes:
  - call: "security_task_getscheduler"
    syscall: false
    args:
    - index: 0
      type: "int"
      resolve: "mm.owner.pid"
    - index: 0
      type: "int"
      resolve: "mm.owner.mm.owner.pid"
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	_ = unix.SchedGetaffinity(0, nil)

	pid := os.Getpid()

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_task_getscheduler")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(pid)),
				ec.NewKprobeArgumentChecker().WithIntArg(int32(pid)),
			)).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

	checker := ec.NewUnorderedEventChecker(kpChecker)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeArgsMultiResolve(t *testing.T) {
	testKprobeArgsMultiResolve(t, false)
}

func testKprobeArgsFilter(t *testing.T, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skip("Older kernels do not support more than 1 selector argument")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))
	t.Logf("tester pid=%s\n", pidStr)

	lseekConfigHook_ := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "sys-write"
spec:
  kprobes:
  - call: "sys_lseek"
    return: false
    syscall: true
    args:
    - index: 2
      type: "int"
      label: "arg0-index2"
    - index: 1
      type: "int"
      label: "arg1-index1"
    - index: 0
      type: "int"
      label: "arg2-index0"
    - index: 1
      type: "int"
      label: "arg3-index1"
    - index: 1
      type: "int"
      label: "arg4-index1"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: false
        values:
        - ` + pidStr + `
      matchArgs:
      - args:
        - 4
        operator: Equal
        values:
        - "1"
      - args:
        - 0
        operator: Equal
        values:
        - "2"
      - args:
        - 2
        operator: Equal
        values:
        - "0"
      - index: 0
        operator: Equal
        values:
        - "0"
`

	createCrdFileFlag(t, lseekConfigHook_, fentry)

	kpChecker := ec.NewProcessKprobeChecker("lseek-checker").
		WithFunctionName(sm.Suffix("sys_lseek")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(2).WithLabel(sm.Full("arg0-index2")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("arg1-index1")),
				ec.NewKprobeArgumentChecker().WithIntArg(0).WithLabel(sm.Full("arg2-index0")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("arg3-index1")),
				ec.NewKprobeArgumentChecker().WithIntArg(1).WithLabel(sm.Full("arg4-index1")),
			))

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()
	fmt.Printf("Calling lseek...\n")
	unix.Seek(0, 1, 2)

	err = jsonchecker.JsonTestCheck(t, ec.NewUnorderedEventChecker(kpChecker))
	require.NoError(t, err)
}

func TestKprobeArgsFilter(t *testing.T) {
	testKprobeArgsFilter(t, false)
}

func testCapabilitiesGained(t *testing.T, fentry bool) {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	testCapabilitiesGained := testutils.RepoRootPath("contrib/tester-progs/capabilities-gained")

	if !config.EnableLargeProgs() {
		t.Skip("CapabilitiesGained is not supported in kernels without large program support")
	}

	spec := &v1alpha1.TracingPolicySpec{
		KProbes: []v1alpha1.KProbeSpec{{
			// int security_capset(struct cred *new, const struct cred *old,
			//  const kernel_cap_t *effective,
			//  const kernel_cap_t *inheritable,
			//  const kernel_cap_t *permitted)
			Call:    "security_capset",
			Syscall: false,
			Args: []v1alpha1.KProbeArg{{
				Index:   1,
				Type:    "cap_effective",
				Resolve: "cap_effective",
			}, {
				Index: 2,
				Type:  "cap_effective",
			}},
			Selectors: []v1alpha1.KProbeSelector{{
				MatchBinaries: []v1alpha1.BinarySelector{{
					Operator: "In",
					Values:   []string{testCapabilitiesGained},
				}},
				MatchArgs: []v1alpha1.ArgSelector{{
					Args:     []uint32{0, 1},
					Operator: "CapabilitiesGained",
				}},
			}},
		}},
	}

	if fentry {
		spec.Fentries = spec.KProbes
		spec.KProbes = []v1alpha1.KProbeSpec{}
	}

	loadGenericSensorTest(t, spec)
	t0 := time.Now()
	loadElapsed := time.Since(t0)
	t.Logf("loading sensors took: %s\n", loadElapsed)

	countEvents := 0
	eventFn := func(ev notify.Message) error {
		if kpEvent, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			if kpEvent.FuncName != "security_capset" {
				return fmt.Errorf("unexpected kprobe event, func:%s", kpEvent.FuncName)
			}
			countEvents++
		}
		return nil
	}

	ops := func() {
		cmd := exec.Command(testCapabilitiesGained)
		var output, errput bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &errput
		if err := cmd.Start(); err != nil {
			t.Fatalf("failed to run %s: %s", testCapabilitiesGained, err)
		}
		if err := cmd.Wait(); err != nil {
			t.Logf("%s failed: %s", testCapabilitiesGained, err)
			t.Logf("stdout:")
			t.Logf("%s", output.String())
			t.Logf("stderr:")
			t.Logf("%s", errput.String())
			t.Logf("Failing test")
			t.FailNow()
		}
	}

	perfring.RunTest(t, ctx, ops, eventFn)
	require.Equal(t, 1, countEvents, "expected single event")
}

func TestCapabilitiesGained(t *testing.T) {
	testCapabilitiesGained(t, false)
}

func testKprobeResolveCurrent(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.4") {
		t.Skip("Test requires kernel 5.4+")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pid := os.Getpid()

	// different golang versions pass different command lines
	comm_1 := "tracing.test"
	comm_2 := "pkg.sensors.tra"

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "resolve-parent-comm"
spec:
  kprobes:
  - call: "security_task_getscheduler"
    syscall: false
    args:
    - index: 0
      type: "int"
      resolve: "mm.owner.pid"
    data:
    - type: "string"
      index: 0
      source: "current_task"
      resolve: "comm"
    - type: "int"
      index: 1
      source: "current_task"
      resolve: "mm.owner.pid"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "` + strconv.Itoa(pid) + `"
    - matchData:
      - index: 0
        operator: "Equal"
        values:
        - "` + comm_1 + `"
        - "` + comm_2 + `"
      - args:
        - 1
        operator: "Equal"
        values:
        - "` + strconv.Itoa(pid) + `"
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	_ = unix.SchedGetaffinity(0, nil)

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_task_getscheduler")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithIntArg(int32(pid)),
			)).
		WithData(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Regex(comm_1+"|"+comm_2)),
				ec.NewKprobeArgumentChecker().WithIntArg(int32(pid)),
			)).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

	checker := ec.NewUnorderedEventChecker(kpChecker)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeResolveCurrent(t *testing.T) {
	testKprobeResolveCurrent(t, false)
}

func testKprobeRangeOp(t *testing.T, in, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skipf("Skipping test since it needs kernel >= 5.3")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	op := "InRange"
	if !in {
		op = "NotInRange"
	}

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "resolve-parent-comm"
spec:
  kprobes:
  - call: "sys_prctl"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "` + op + `"
        values:
        - 0xffff0:0xffff1
        - 0xffff5:0xffff6
        - 0xffff8:0xffff9
        - 0xffffe:0xfffff
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	for i := range 0x10 {
		unix.Prctl(0xffff0+i, 0, 0, 0, 0)
	}

	getChecker := func(list []int) *ec.UnorderedEventChecker {
		checkers := []ec.EventChecker{}

		for _, v := range list {
			kpChecker := ec.NewProcessKprobeChecker("").
				WithFunctionName(sm.Suffix("sys_prctl")).
				WithArgs(ec.NewKprobeArgumentListMatcher().
					WithOperator(lc.Ordered).
					WithValues(
						ec.NewKprobeArgumentChecker().WithIntArg(int32(0xffff0 + v)),
					))
			checkers = append(checkers, kpChecker)
		}
		return ec.NewUnorderedEventChecker(checkers...)
	}

	// for InRange (in == true):
	// matched_1 is matched , expectCheckerFailure == false
	// matched_2 is NOT matched , expectCheckerFailure == true

	// for NotInRange (in == false):
	// matched_1 is NOT matched , expectCheckerFailure == true
	// matched_2 is matched , expectCheckerFailure == false

	matched_1 := []int{0, 1, 5, 6, 8, 9, 0xe, 0xf}
	err = jsonchecker.JsonTestCheckExpect(t, getChecker(matched_1), !in)
	require.NoError(t, err)

	matched_2 := []int{2, 3, 4, 7, 0xa, 0xb, 0xc, 0xd}
	err = jsonchecker.JsonTestCheckExpect(t, getChecker(matched_2), in)
	require.NoError(t, err)
}

func TestKprobeRangeIn(t *testing.T) {
	testKprobeRangeOp(t, true, false)
}

func TestKprobeRangeNotIn(t *testing.T) {
	testKprobeRangeOp(t, false, false)
}

func testKprobeGT(t *testing.T, value uint64, fail, fentry bool) {
	if !config.EnableLargeProgs() {
		t.Skipf("Skipping test since it needs kernel >= 5.3")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "gt"
spec:
  kprobes:
  - call: "sys_prctl"
    syscall: true
    args:
    - index: 1
      type: "uint64"
    selectors:
    - matchArgs:
      - args:
        - 0
        operator: "GT"
        values:
        - "0xffff0"
`

	createCrdFileFlag(t, hook, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	unix.Prctl(0xffff0, uintptr(value), 0, 0, 0)

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full(arch.AddSyscallPrefixTestHelper(t, "sys_prctl"))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithSizeArg(value),
			)).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Suffix(tus.Conf().SelfBinary)))

	checker := ec.NewUnorderedEventChecker(kpChecker)

	err = jsonchecker.JsonTestCheckExpect(t, checker, fail)
	require.NoError(t, err)
}

func TestKprobeGTOk(t *testing.T) {
	testKprobeGT(t, 0xffff1, false, false)
}

func TestKprobeGTFail(t *testing.T) {
	testKprobeGT(t, 0xfffef, true, false)
}

func testKprobeFileTypeFilterRegular(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	tmpFile := filepath.Join(t.TempDir(), "tetragon-filetype-test")
	f, err := os.Create(tmpFile)
	require.NoError(t, err)
	t.Cleanup(func() {
		f.Close()
	})

	fileTypeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "filetype-regular-test"
spec:
  kprobes:
  - call: "vfs_write"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "FileType"
        values:
        - "reg"
`

	createCrdFileFlag(t, fileTypeHook, fentry)

	kpChecker := ec.NewProcessKprobeChecker("filetype-regular-checker").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPath(sm.Suffix("tetragon-filetype-test")),
				),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fd := int(f.Fd())
	_, err = unix.Write(fd, []byte("test data for regular file"))
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeFileTypeFilterRegular(t *testing.T) {
	testKprobeFileTypeFilterRegular(t, false)
}

func testKprobeFileTypeFilterPipe(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	fileTypeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "filetype-pipe-test"
spec:
  kprobes:
  - call: "vfs_write"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "FileType"
        values:
        - "pipe"
`

	createCrdFileFlag(t, fileTypeHook, fentry)

	kpChecker := ec.NewProcessKprobeChecker("filetype-pipe-checker").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPermission(sm.Prefix("p")),
				),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)
	defer pipeR.Close()
	defer pipeW.Close()

	pipeFd := int(pipeW.Fd())
	_, err = unix.Write(pipeFd, []byte("test data for pipe"))
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeFileTypeFilterPipe(t *testing.T) {
	testKprobeFileTypeFilterPipe(t, false)
}

func testKprobeFileTypeFilterNotRegular(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	tmpFile := filepath.Join(t.TempDir(), "tetragon-filetype-notreg")
	f, err := os.Create(tmpFile)
	require.NoError(t, err)
	t.Cleanup(func() {
		f.Close()
	})

	fileTypeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "filetype-notreg-test"
spec:
  kprobes:
  - call: "vfs_write"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "NotFileType"
        values:
        - "reg"
`

	createCrdFileFlag(t, fileTypeHook, fentry)

	kpChecker := ec.NewProcessKprobeChecker("filetype-notreg-checker").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPermission(sm.Prefix("p")),
				),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fd := int(f.Fd())
	_, err = unix.Write(fd, []byte("test data for regular file"))
	require.NoError(t, err)

	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)
	defer pipeR.Close()
	defer pipeW.Close()

	pipeFd := int(pipeW.Fd())
	_, err = unix.Write(pipeFd, []byte("test data for pipe"))
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeFileTypeFilterNotRegular(t *testing.T) {
	testKprobeFileTypeFilterNotRegular(t, false)
}

func testKprobeFileTypeFilterSocket(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	fileTypeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "filetype-socket-test"
spec:
  kprobes:
  - call: "vfs_write"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "FileType"
        values:
        - "socket"
`

	createCrdFileFlag(t, fileTypeHook, fentry)

	kpChecker := ec.NewProcessKprobeChecker("filetype-socket-checker").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPermission(sm.Prefix("s")),
				),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	socketPath := filepath.Join(t.TempDir(), "tetragon-socket-test")

	server, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	defer server.Close()
	defer os.Remove(socketPath)

	go func() {
		conn, err := server.Accept()
		if err == nil {
			buf := make([]byte, 1024)
			conn.Read(buf)
			conn.Close()
		}
	}()

	conn, err := net.Dial("unix", socketPath)
	require.NoError(t, err)
	defer conn.Close()

	unixConn, ok := conn.(*net.UnixConn)
	require.True(t, ok)
	rawConn, err := unixConn.SyscallConn()
	require.NoError(t, err)

	err = rawConn.Control(func(fd uintptr) {
		_, err = unix.Write(int(fd), []byte("test data for socket"))
		require.NoError(t, err)
	})
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeFileTypeFilterSocket(t *testing.T) {
	testKprobeFileTypeFilterSocket(t, false)
}

func testKprobeFileTypeFilterNotPipe(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	tmpFile := filepath.Join(t.TempDir(), "tetragon-filetype-notpipe")
	f, err := os.Create(tmpFile)
	require.NoError(t, err)
	t.Cleanup(func() {
		f.Close()
	})

	fileTypeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "filetype-notpipe-test"
spec:
  kprobes:
  - call: "vfs_write"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "NotFileType"
        values:
        - "pipe"
`

	createCrdFileFlag(t, fileTypeHook, fentry)

	kpChecker := ec.NewProcessKprobeChecker("filetype-notpipe-checker").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPath(sm.Suffix("tetragon-filetype-notpipe")),
				),
			))
	checker := ec.NewUnorderedEventChecker(kpChecker)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)
	defer pipeR.Close()
	defer pipeW.Close()

	pipeFd := int(pipeW.Fd())
	_, err = unix.Write(pipeFd, []byte("test data for pipe"))
	require.NoError(t, err)

	fd := int(f.Fd())
	_, err = unix.Write(fd, []byte("test data for regular file"))
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeFileTypeFilterNotPipe(t *testing.T) {
	testKprobeFileTypeFilterNotPipe(t, false)
}

func testKprobeFileTypeFilterMultiple(t *testing.T, fentry bool) {
	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	pidStr := strconv.Itoa(int(observertesthelper.GetMyPid()))

	tmpFile := filepath.Join(t.TempDir(), "tetragon-filetype-multireg")
	f, err := os.Create(tmpFile)
	require.NoError(t, err)
	t.Cleanup(func() {
		f.Close()
	})

	fileTypeHook := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "filetype-multi-test"
spec:
  kprobes:
  - call: "vfs_write"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        values:
        - ` + pidStr + `
      matchArgs:
      - index: 0
        operator: "FileType"
        values:
        - "reg"
        - "pipe"
`

	createCrdFileFlag(t, fileTypeHook, fentry)

	kpCheckerReg := ec.NewProcessKprobeChecker("filetype-multi-checker-reg").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPath(sm.Suffix("tetragon-filetype-multireg")),
				),
			))
	kpCheckerPipe := ec.NewProcessKprobeChecker("filetype-multi-checker-pipe").
		WithFunctionName(sm.Full("vfs_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(
					ec.NewKprobeFileChecker().WithPermission(sm.Prefix("p")),
				),
			))
	checker := ec.NewUnorderedEventChecker(kpCheckerReg, kpCheckerPipe)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	require.NoError(t, err)

	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	fd := int(f.Fd())
	_, err = unix.Write(fd, []byte("test data for regular file"))
	require.NoError(t, err)

	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)
	defer pipeR.Close()
	defer pipeW.Close()
	pipeFd := int(pipeW.Fd())
	_, err = unix.Write(pipeFd, []byte("test data for pipe"))
	require.NoError(t, err)

	err = jsonchecker.JsonTestCheck(t, checker)
	require.NoError(t, err)
}

func TestKprobeFileTypeFilterMultiple(t *testing.T) {
	testKprobeFileTypeFilterMultiple(t, false)
}

func testKprobeNotEqualMultipleValues(t *testing.T, fentry bool) {
	if !kernels.MinKernelVersion("5.0") {
		t.Skip("Test fails on older kernels (like 4.19) due to missing BTF resolution for f_inode.i_sb.s_magic")
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	tracingPolicy := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "test-notequal-multiple"
spec:
  kprobes:
  - call: security_file_permission
    syscall: false
    args:
    - index: 1
      type: int
    selectors:
    - matchActions:
      - action: Post
      matchArgs:
      - index: 1
        operator: NotEqual
        # curl naturally triggers security_file_permission with MAY_READ (4).
        # We filter out MAY_WRITE (2) and MAY_READ|MAY_WRITE (6) to verify NotEqual allows 4.
        values:
        - "2"
        - "6"
      matchBinaries:
      - operator: Postfix
        values:
        - curl
`
	createCrdFileFlag(t, tracingPolicy, fentry)

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, testConfigFile, tus.Conf().TetragonLib)
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	cmd := exec.CommandContext(ctx, "curl", "-s", "127.0.0.1")
	cmd.Run()

	kpChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_file_permission"))

	err = jsonchecker.JsonTestCheck(t, ec.NewUnorderedEventChecker(kpChecker))
	require.NoError(t, err)
}

func TestKprobeNotEqualMultipleValues(t *testing.T) {
	testKprobeNotEqualMultipleValues(t, false)
}

func TestKprobeNULLStringAndReturnArg(t *testing.T) {
	policytest.AllPolicyTests.DoObserverTest(t, "kprobe-null-string", nil)
}

func TestKprobeAllSelectorsNoRewriteConstants(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("selector constants require large BPF programs")
	}

	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	require.NoError(t, observer.InitDataCache(1024))
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())

	filePath := filepath.Join(t.TempDir(), "test-file")
	require.NoError(t, os.WriteFile(filePath, nil, 0600))

	tp := &tracingpolicy.GenericTracingPolicy{
		Metadata: v1.ObjectMeta{Name: "kprobe-all-selectors"},
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{{
				Call: "security_file_open",
				Args: []v1alpha1.KProbeArg{{Index: 0, Type: "file"}},
				Selectors: []v1alpha1.KProbeSelector{{
					MatchPIDs: []v1alpha1.PIDSelector{{
						Operator: "In",
						Values:   []uint32{observertesthelper.GetMyPid()},
					}},
					MatchArgs: []v1alpha1.ArgSelector{{
						Index:    0,
						Operator: "Equal",
						Values:   []string{filePath},
					}},
				}},
			}},
		},
	}
	sens, err := sensors.SensorsFromPolicy(tp, policyfilter.NoFilterID)
	require.NoError(t, err)
	require.Len(t, sens, 1)
	sensor := sens[0].(*sensors.Sensor)
	require.Len(t, sensor.Progs, 1)
	load := sensor.Progs[0]
	require.Equal(t, "generic_kprobe", load.Type)
	load.RewriteConstants = nil // Do not override selector constants.
	tus.LoadSensor(t, sensor)
	require.Nil(t, load.RewriteConstants)

	var events int
	ops := func() {
		f, err := os.Open(filePath)
		if assert.NoError(t, err) {
			assert.NoError(t, f.Close())
		}
	}
	handler := func(ev notify.Message) error {
		if kp, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
			require.Equal(t, "security_file_open", kp.FuncName)
			require.Len(t, kp.Args, 1)
			require.Equal(t, filePath, kp.Args[0].(tracingapi.MsgGenericKprobeArgFile).Value)
			events++
		}
		return nil
	}
	perfring.RunTest(t, ctx, ops, handler)
	require.Equal(t, 1, events)
}

func TestSharedMultiKprobePolicies(t *testing.T) {
	if !bpf.HasKprobeMulti() || option.Config.DisableKprobeMulti {
		t.Skip("requires kprobe.multi")
	}

	pid := os.Getpid()
	call := arch.AddSyscallPrefixTestHelper(t, "sys_getpgid")
	loadPolicy := func(name string, pid int) (*sensors.Sensor, *policyInfo) {
		spec := &v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{{
				Call:    call,
				Syscall: true,
				Return:  true,
				ReturnArg: &v1alpha1.KProbeArg{
					Index: 0,
					Type:  "int",
				},
				Args: []v1alpha1.KProbeArg{
					{
						Index: 0,
						Type:  "int",
					},
				},
				Selectors: []v1alpha1.KProbeSelector{
					{
						MatchArgs: []v1alpha1.ArgSelector{
							{
								Index:    0,
								Operator: "Equal",
								Values:   []string{strconv.Itoa(pid)},
							},
						},
					},
				},
			}},
		}
		return loadSharedKprobePolicy(t, name, spec)
	}
	// PID 0 and our PID both refer to this process, but match different filters.
	first, firstInfo := loadPolicy("shared-first", 0)
	second, secondInfo := loadPolicy("shared-second", pid)
	for i := range 2 {
		firstProg, err := first.Progs[i].Prog.Info()
		require.NoError(t, err)

		firstID, ok := firstProg.ID()
		require.True(t, ok)

		secondProg, err := second.Progs[i].Prog.Info()
		require.NoError(t, err)

		secondID, ok := secondProg.ID()
		require.True(t, ok)

		require.Equal(t, firstID, secondID)
	}

	posts := func(pi *policyInfo) uint64 {
		t.Helper()
		var stats policystats.PolicyStats
		require.NoError(t, pi.selectorStats.MapHandle.Lookup(uint32(0), &stats))
		return stats.ActionsCount[policystats.PolicyPost]
	}

	_, err := unix.Getpgid(0)
	require.NoError(t, err)
	require.Equal(t, uint64(1), posts(firstInfo))
	require.Zero(t, posts(secondInfo))
	_, err = unix.Getpgid(pid)
	require.NoError(t, err)
	require.Equal(t, uint64(1), posts(secondInfo))

	removedCookie := first.Progs[0].AttachData.(*program.MultiKprobeAttachData).Cookies[0]
	hook, err := genericKprobeTableGet(first.Progs[0].LoaderData.(*multiKprobeLoadData).entryIDs[0])
	require.NoError(t, err)

	hookDir := filepath.Join(bpf.MapPrefixPath(), filepath.Dir(hook.multiMaps[0]["argfilter_maps"].PinPath))
	require.Equal(t, multiKprobePinName("hook", call, uint64(hook.tableId.ID)), filepath.Base(hookDir))
	require.NoError(t, first.Unload(true))

	_, err = os.Stat(hookDir)
	require.ErrorIs(t, err, os.ErrNotExist)

	var removedMap *ebpf.Map
	require.ErrorIs(t, sharedMultiKprobes.loaded.probes[0].maps["config_map"].MapHandle.Lookup(uint32(removedCookie>>32), &removedMap), ebpf.ErrKeyNotExist)
	_, err = unix.Getpgid(pid)
	require.NoError(t, err)
	require.Equal(t, uint64(2), posts(secondInfo))
	require.NoError(t, first.Load(bpf.MapPrefixPath()))
	_, err = unix.Getpgid(0)
	require.NoError(t, err)
	require.Equal(t, uint64(1), posts(firstInfo))

	// Failure after publication must leave no scope behind and must not affect
	// existing links. Change the symbol after validation to force attach failure.
	require.NoError(t, first.Unload(true))

	originalName := hook.funcName
	hook.funcName = "__tetragon_nonexistent_multi_kprobe_symbol"
	require.Error(t, first.Load(bpf.MapPrefixPath()))

	hook.funcName = originalName
	require.NoError(t, first.Load(bpf.MapPrefixPath()))
	_, err = unix.Getpgid(pid)
	require.NoError(t, err)
	require.Equal(t, uint64(3), posts(secondInfo))
}

func sharedFmodretSpec(file string, errno unix.Errno) *v1alpha1.TracingPolicySpec {
	return &v1alpha1.TracingPolicySpec{
		KProbes: []v1alpha1.KProbeSpec{{
			Call: "security_file_open",
			Args: []v1alpha1.KProbeArg{{Index: 0, Type: "file"}},
			Selectors: []v1alpha1.KProbeSelector{{
				MatchArgs: []v1alpha1.ArgSelector{{
					Index:    0,
					Operator: "Equal",
					Values:   []string{file},
				}},
				MatchActions: []v1alpha1.ActionSelector{{
					Action:   "Override",
					ArgError: -int32(errno),
				}},
			}},
		}},
	}
}

func requireOpenError(t *testing.T, file string, want error) {
	t.Helper()

	fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if fd >= 0 {
		require.NoError(t, unix.Close(fd))
	}
	require.ErrorIs(t, err, want, "opening %s", file)
}

func TestSharedFmodretPolicies(t *testing.T) {
	if !bpf.HasModifyReturn() || !kprobeMultiEnabled(false) {
		t.Skip("requires fmod_ret and kprobe.multi")
	}

	dir := t.TempDir()
	firstFile := filepath.Join(dir, "first")
	secondFile := filepath.Join(dir, "second")
	for _, file := range []string{firstFile, secondFile} {
		require.NoError(t, os.WriteFile(file, nil, 0600))
	}

	first, _ := loadSharedKprobePolicy(t, "shared-fmodret-first", sharedFmodretSpec(firstFile, unix.ENOENT))
	second, _ := loadSharedKprobePolicy(t, "shared-fmodret-second", sharedFmodretSpec(secondFile, unix.EACCES))

	require.NotNil(t, sharedMultiKprobes.loaded)
	shared := sharedMultiKprobes.loaded.probes[0]
	target := shared.fmodret.byFunction["security_file_open"]
	require.NotNil(t, target)
	require.Equal(t, 2, target.refs)
	requireOpenError(t, firstFile, unix.ENOENT)
	requireOpenError(t, secondFile, unix.EACCES)

	require.NoError(t, first.Unload(true))
	require.Equal(t, 1, target.refs)
	requireOpenError(t, firstFile, nil)
	requireOpenError(t, secondFile, unix.EACCES)

	require.NoError(t, second.Unload(true))
	require.NotContains(t, shared.fmodret.byFunction, "security_file_open")
	requireOpenError(t, secondFile, nil)
}

func loadSharedKprobePolicy(t *testing.T, name string, spec *v1alpha1.TracingPolicySpec) (*sensors.Sensor, *policyInfo) {
	t.Helper()

	if !bpf.HasKprobeMulti() || option.Config.DisableKprobeMulti {
		t.Skip("requires kprobe.multi")
	}

	if !base.GetInitialSensorTest(t).IsLoaded() {
		tus.LoadInitialSensor(t)
	}

	pi, err := newPolicyInfoFromSpec("", "", name, policyfilter.NoFilterID, spec, nil)
	require.NoError(t, err)

	sensor, err := createGenericKprobeSensor(spec, "generic_kprobe", pi, simpleValidateInfo(spec.KProbes), kprobe)
	require.NoError(t, err)

	tus.LoadSensor(t, sensor)

	return sensor, pi
}

func sharedSelectorStats(t *testing.T, pi *policyInfo, index uint32) policystats.PolicyStats {
	t.Helper()

	var stats policystats.PolicyStats
	require.NoError(t, pi.selectorStats.MapHandle.Lookup(index, &stats))

	return stats
}

func TestSharedMultiKprobeHookMaps(t *testing.T) {
	pid := os.Getpid()
	spec := &v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{
		{
			Call:    arch.AddSyscallPrefixTestHelper(t, "sys_getpgid"),
			Syscall: true,
			Args: []v1alpha1.KProbeArg{
				{
					Index: 0,
					Type:  "int",
				},
			},
			Selectors: []v1alpha1.KProbeSelector{
				{
					MatchArgs: []v1alpha1.ArgSelector{
						{
							Index:    0,
							Operator: "InMap",
							Values:   []string{"0"},
						},
					},
				},
			},
		},
		{
			Call:    arch.AddSyscallPrefixTestHelper(t, "sys_getsid"),
			Syscall: true,
			Args: []v1alpha1.KProbeArg{
				{
					Index: 0,
					Type:  "int",
				},
			},
			Selectors: []v1alpha1.KProbeSelector{
				{
					MatchArgs: []v1alpha1.ArgSelector{
						{
							Index:    0,
							Operator: "InMap",
							Values:   []string{strconv.Itoa(pid)},
						},
					},
				},
			},
		},
	}}

	sensor, pi := loadSharedKprobePolicy(t, "shared-hook-maps", spec)
	cookies := sensor.Progs[0].AttachData.(*program.MultiKprobeAttachData).Cookies
	require.Len(t, cookies, 2)
	require.NotEqual(t, uint32(cookies[0]>>32), uint32(cookies[1]>>32))

	// Both hooks use map ID zero. Their shared outer entries must be distinct.
	var maps [2]*ebpf.Map
	var ids [2]ebpf.MapID
	for i, cookie := range cookies {
		require.NoError(t, sharedMultiKprobes.loaded.probes[0].maps["argfilter_maps"].MapHandle.Lookup(multiKprobeCookie(uint32(cookie>>32), 0), &maps[i]))
		t.Cleanup(func() { maps[i].Close() })
		info, err := maps[i].Info()
		require.NoError(t, err)
		var ok bool
		ids[i], ok = info.ID()
		require.True(t, ok)
	}
	require.NotEqual(t, ids[0], ids[1])
	_, err := unix.Getpgid(0)
	require.NoError(t, err)
	_, err = unix.Getsid(pid)
	require.NoError(t, err)
	require.Equal(t, uint64(1), sharedSelectorStats(t, pi, 0).ActionsCount[policystats.PolicyPost])
	require.Equal(t, uint64(1), sharedSelectorStats(t, pi, 1).ActionsCount[policystats.PolicyPost])
	_, err = unix.Getpgid(pid)
	require.NoError(t, err)
	require.Equal(t, uint64(1), sharedSelectorStats(t, pi, 0).ActionsCount[policystats.PolicyPost])
	require.Equal(t, uint64(1), sharedSelectorStats(t, pi, 1).ActionsCount[policystats.PolicyPost])
}

func TestSharedMultiKprobeReturnSelectors(t *testing.T) {
	pgid, err := unix.Getpgid(0)
	require.NoError(t, err)
	for _, tc := range []struct {
		name        string
		returnValue int
		noPost      bool
		suppressed  uint64
	}{
		{"match", pgid, false, 0},
		{"reject", pgid + 1, true, 0},
		{"return-action", pgid, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selector := v1alpha1.KProbeSelector{
				MatchArgs: []v1alpha1.ArgSelector{
					{
						Index:    0,
						Operator: "Equal",
						Values:   []string{"0"},
					},
				},
				MatchReturnArgs: []v1alpha1.ArgSelector{
					{
						Index:    0,
						Operator: "Equal",
						Values:   []string{strconv.Itoa(tc.returnValue)},
					},
				},
			}
			if tc.noPost {
				selector.MatchReturnActions = []v1alpha1.ActionSelector{
					{
						Action: "NoPost",
					},
				}
			}
			spec := &v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{{
				Call:    arch.AddSyscallPrefixTestHelper(t, "sys_getpgid"),
				Syscall: true,
				Return:  true,
				Args: []v1alpha1.KProbeArg{
					{
						Index: 0,
						Type:  "int",
					},
				},
				ReturnArg: &v1alpha1.KProbeArg{
					Index: 0,
					Type:  "int",
				},
				Selectors: []v1alpha1.KProbeSelector{
					{
						MatchArgs: []v1alpha1.ArgSelector{
							{
								Index:    0,
								Operator: "Equal",
								Values:   []string{"-1"},
							},
						},
					},
					selector,
				},
			}}}

			_, pi := loadSharedKprobePolicy(t, "shared-return-"+tc.name, spec)
			_, err := unix.Getpgid(0)
			require.NoError(t, err)
			firstStats := sharedSelectorStats(t, pi, 0)
			require.True(t, firstStats.Empty())
			stats := sharedSelectorStats(t, pi, 1)
			// Only the entry probe counts the post.
			require.Equal(t, uint64(1), stats.ActionsCount[policystats.PolicyPost])
			require.Equal(t, tc.suppressed, stats.ActionsCount[policystats.PolicyNoPost])
		})
	}
}
