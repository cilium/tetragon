// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tests

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/cilium/tetragon/api/v1/tetragon"
	ec "github.com/cilium/tetragon/api/v1/tetragon/codegen/eventchecker"
	"github.com/cilium/tetragon/pkg/bpf"
	telf "github.com/cilium/tetragon/pkg/elf"
	"github.com/cilium/tetragon/pkg/elf/ldso"
	lc "github.com/cilium/tetragon/pkg/matchers/listmatcher"
	sm "github.com/cilium/tetragon/pkg/matchers/stringmatcher"
	"github.com/cilium/tetragon/pkg/testutils/policytest"
)

func returnValueReg() string {
	if runtime.GOARCH == "arm64" {
		return "x0"
	}
	return "rax"
}

func uprobeSetArgIndex() int {
	if runtime.GOARCH == "arm64" {
		return 7
	}
	return 5
}

// uprobe-pclntab: attach to stripped Go binary via pclntab symbol resolution
var _ = policytest.NewBuilder("uprobe-pclntab").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-pclntab"
spec:
  uprobes:
  - path: {{ testBinary "pclntab-stripped" }}
    symbols:
    - "main.main"
    selectors:
    - matchActions:
      - action: Post
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("pclntab-stripped")
	upChecker := ec.NewProcessUprobeChecker("UPROBE_PCLNTAB").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("main.main"))
	return &policytest.Scenario{
		Name:         "execute stripped Go binary, verify uprobe via pclntab",
		Trigger:      policytest.NewCmdTrigger(bin),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-generic").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-generic"
spec:
  uprobes:
  - path: {{ testBinary "nop" }}
    symbols:
    - "main"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	nop := c.TestBinary("nop")
	upChecker := ec.NewProcessUprobeChecker("UPROBE_GENERIC").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(nop))).
		WithSymbol(sm.Full("main"))
	return &policytest.Scenario{
		Name:         "execute nop and check events",
		Trigger:      policytest.NewCmdTrigger(nop),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uretprobe-generic").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uretprobe-generic"
spec:
  uprobes:
  - path: {{ testBinary "uretprobe" }}
    symbols:
    - "return_string"
    return: true
    returnArg:
      index: 0
      type: "string"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uretprobe")
	upChecker := ec.NewProcessUprobeChecker("URETPROBE_GENERIC").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("return_string")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Full("ret input")),
			))
	return &policytest.Scenario{
		Name:         "execute uretprobe and check return value",
		Trigger:      policytest.NewCmdTrigger(bin),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

// A return Override must replace the result for both multi and single uprobe
// attachment. Only the matching middle selector may act: the selectors before
// and after it don't match and would kill the process if their actions ran.
var _ = policytest.NewBuilder("uretprobe-override").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
			return "uprobes cannot change registers"
		}
		if si.ParamValues["DisableUprobeMulti"] != true && !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
			return "need uprobe multi support"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "DisableUprobeMulti",
	Default: false,
	Values:  []any{false, true},
	Help:    "value of the disable-uprobe-multi policy option",
}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uretprobe-override"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "{{ .DisableUprobeMulti }}"
  uprobes:
  - path: {{ testBinary "uretprobe" }}
    symbols:
    - return_string
    return: true
    returnArg:
      index: 0
      type: "string"
    selectors:
      - matchReturnArgs:
          - index: 0
            operator: "Equal"
            values:
              - "no match before"
        matchReturnActions:
        - action: Sigkill
      - matchBinaries:
        - operator: "Postfix"
          values:
            - "uretprobe"
        matchReturnArgs:
          - index: 0
            operator: "Equal"
            values:
              - "ret input"
        matchReturnActions:
        - action: Override
          argError: 0
      - matchReturnArgs:
          - index: 0
            operator: "Equal"
            values:
              - "no match after"
        matchReturnActions:
        - action: Sigkill
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uretprobe")
	upChecker := ec.NewProcessUprobeChecker("URETPROBE_OVERRIDE").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("return_string")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithStringArg(sm.Full("ret input")),
			)).
		WithAction(tetragon.KprobeAction_KPROBE_ACTION_POST).
		WithReturnAction(tetragon.KprobeAction_KPROBE_ACTION_OVERRIDE)

	// uretprobe exits with 1 when return_string's result is replaced with NULL,
	// and is killed if a non-matching selector's Sigkill runs.
	exitCode := 1
	if c.TestConf != nil && c.TestConf.MonitorMode {
		exitCode = 0
	}
	postCnt := uint64(1)
	overrideCnt := uint64(1)
	signalCnt := uint64(0)
	return &policytest.Scenario{
		Name:         "execute uretprobe, check only the matching selector overrides the return value",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(exitCode),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post:     &postCnt,
			Signal:   &signalCnt,
			Override: &overrideCnt,
		},
	}
}).RegisterAtInit()

// A return Override with argRegs must set the full 64 bits of the return value
// register. test_2 returns 0xdeadbeefdeadbeef, and regs-override exits with 0
// only if it returns the value given on the command line.
var _ = policytest.NewBuilder("uretprobe-override-regs").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
			return "uprobes cannot change registers"
		}
		if si.ParamValues["DisableUprobeMulti"] != true && !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
			return "need uprobe multi support"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "DisableUprobeMulti",
	Default: false,
	Values:  []any{false, true},
	Help:    "value of the disable-uprobe-multi policy option",
}).WithPolicyTemplate(strings.ReplaceAll(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uretprobe-override-regs"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "{{ .DisableUprobeMulti }}"
  uprobes:
  - path: {{ testBinary "regs-override" }}
    symbols:
    - test_2
    return: true
    returnArg:
      index: 0
      type: "uint64"
    selectors:
      - matchReturnArgs:
          - index: 0
            operator: "Equal"
            values:
              - "0xdeadbeefdeadbeef"
        matchReturnActions:
        - action: Override
          argRegs:
          - "RET=0x1122334455667788"
`, "RET", returnValueReg())).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("regs-override")
	upChecker := ec.NewProcessUprobeChecker("URETPROBE_OVERRIDE_REGS").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("test_2"))

	want := "0x1122334455667788"
	if c.TestConf != nil && c.TestConf.MonitorMode {
		want = "0xdeadbeefdeadbeef"
	}
	postCnt := uint64(1)
	overrideCnt := uint64(1)
	return &policytest.Scenario{
		Name:         "execute regs-override, check the return value is replaced with argRegs",
		Trigger:      policytest.NewCmdTrigger(bin, "2", want).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post:     &postCnt,
			Override: &overrideCnt,
		},
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-override").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "pizza"
    selectors:
    - matchActions:
      - action: Override
        argError: 42
`).WithSkip(func(si *policytest.SkipInfo) string {
	// skip if uprobe_regs_change is not supported
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("uprobe-simple")
	upChecker := ec.NewProcessUprobeChecker("uprobe-override").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).
		WithSymbol(sm.Full("pizza"))

	exitCode := 42
	if c.TestConf != nil && c.TestConf.MonitorMode {
		exitCode = 0
	}
	postCnt := uint64(1)
	overrideCount := uint64(1)
	return &policytest.Scenario{
		Name:         "execute uprobe-simple, check enforcement and events",
		Trigger:      policytest.NewCmdTrigger(myBin).ExpectExitCode(exitCode),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post:     &postCnt,
			Override: &overrideCount,
		},
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("cel-multi-uprobe-one-match").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "cel-multi-uprobe"
spec:
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_arg1"
    selectors:
    - matchArgs:
      - operator: CelExpr
        values:
        - "false"
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_arg2"
    selectors:
    - matchArgs:
      - operator: CelExpr
        values:
        - "true"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
		return "need 5.3 or newer kernel"
	}

	if !si.AgentInfo.Probes[bpf.UprobeRefCtrOffsetProbe] {
		return "need uprobe ref_ctr_off support"
	}

	if !si.AgentInfo.Probes[bpf.MixBPFAndTailCallsProbe] {
		return "need kernel where we can mix bpf and tail calls"
	}

	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("uprobe-test-1")
	upChecker := ec.NewProcessUprobeChecker("cel-multi-uprobe").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).WithSymbol(sm.Full("uprobe_test_lib_arg2"))

	return &policytest.Scenario{
		Name:         "check uprobe_test_lib_arg2 event",
		Trigger:      policytest.NewCmdTrigger(myBin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("uprobe-test-1")
	upChecker := ec.NewProcessUprobeChecker("cel-multi-uprobe").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).WithSymbol(sm.Full("uprobe_test_lib_arg1"))

	return &policytest.Scenario{
		Name:                 "check uprobe_test_lib_arg1 event does not occur",
		Trigger:              policytest.NewCmdTrigger(myBin).ExpectExitCode(0),
		EventChecker:         ec.NewUnorderedEventChecker(upChecker),
		ExpectCheckerFailure: true,
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("cel-multi-uprobe-both-match").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "cel-multi-uprobe"
spec:
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_arg1"
    selectors:
    - matchArgs:
      - operator: CelExpr
        values:
        - "true"
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_arg2"
    selectors:
    - matchArgs:
      - operator: CelExpr
        values:
        - "true"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
		return "need 5.3 or newer kernel"
	}

	if !si.AgentInfo.Probes[bpf.UprobeRefCtrOffsetProbe] {
		return "need uprobe ref_ctr_off support"
	}

	if !si.AgentInfo.Probes[bpf.MixBPFAndTailCallsProbe] {
		return "need kernel where we can mix bpf and tail calls"
	}

	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("uprobe-test-1")
	upArg2Checker := ec.NewProcessUprobeChecker("cel-multi-uprobe").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).WithSymbol(sm.Full("uprobe_test_lib_arg2"))

	upArg1Checker := ec.NewProcessUprobeChecker("cel-multi-uprobe").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).WithSymbol(sm.Full("uprobe_test_lib_arg1"))

	return &policytest.Scenario{
		Name:         "check both events occur",
		Trigger:      policytest.NewCmdTrigger(myBin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(upArg2Checker, upArg1Checker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-postfix-shared-map").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-postfix-shared-map"
spec:
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_string_arg0"
    args:
    - index: 0
      type: "string"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Postfix"
        values:
        - "one"
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_string_arg1"
    args:
    - index: 1
      type: "string"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Postfix"
        values:
        - "two"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
		return "need uprobe multi support"
	}
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
		return "need 5.3 or newer kernel"
	}
	if !si.AgentInfo.Probes[bpf.UprobeRefCtrOffsetProbe] {
		return "need uprobe ref_ctr_off support"
	}
	if !si.AgentInfo.Probes[bpf.MixBPFAndTailCallsProbe] {
		return "need kernel where we can mix bpf and tail calls"
	}
	if !si.AgentInfo.Probes[bpf.CopyFromUserStr] {
		return "Postfix operator requires bpf_copy_from_user_str kfunc"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-test-1")
	arg0Checker := ec.NewProcessUprobeChecker("uprobe-postfix-shared-map").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("uprobe_test_lib_string_arg0"))
	arg1Checker := ec.NewProcessUprobeChecker("uprobe-postfix-shared-map").
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("uprobe_test_lib_string_arg1"))

	return &policytest.Scenario{
		Name:         "check postfix maps remain distinct across attach points",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(arg0Checker, arg1Checker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("resolve-nested-anon-struct").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe"
spec:
  uprobes:
  - path: {{ testBinary "resolve-nested-anon-struct" }}
    btfPath: {{ testBinary "resolve-nested-anon-struct.btf" }}
    symbols:
    - "passit"
    args:
    - index: 0
      type: "int"
      resolve: "nested.ans.second"
      btfType: "mystruct"
    - index: 0
      type: "int"
      resolve: "pnested.pans.second"
      btfType: "mystruct"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
		return "need 5.3 or newer kernel"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("resolve-nested-anon-struct")
	checker := ec.NewProcessUprobeChecker("test-nested-anon-structs").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).WithSymbol(sm.Full("passit")).WithArgs(ec.NewKprobeArgumentListMatcher().WithOperator(lc.Ordered).
		WithValues(
			ec.NewKprobeArgumentChecker().WithIntArg(7),
			ec.NewKprobeArgumentChecker().WithIntArg(77),
		))

	return &policytest.Scenario{
		Name:         "check both both args resolved correctly from nested anonymous structs",
		Trigger:      policytest.NewCmdTrigger(myBin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(checker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-multiple-targets").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-multiple-targets"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-resolve" }}
    symbols:
    - "func"
  - path: {{ testBinary "nop" }}
    symbols:
    - "main"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	binOne := c.TestBinary("uprobe-resolve")
	binTwo := c.TestBinary("nop")
	up1Checker := ec.NewProcessUprobeChecker(binOne).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(binOne))).WithSymbol(sm.Full("func"))

	up2Checker := ec.NewProcessUprobeChecker(binTwo).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(binTwo))).WithSymbol(sm.Full("main"))

	return &policytest.Scenario{
		Name: "check both events occur",
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			{
				Bin:  binOne,
				Args: []string{"v8", "7"},
			}, {
				Bin: binTwo,
			},
		}),
		EventChecker: ec.NewUnorderedEventChecker(up1Checker, up2Checker),
	}
}).RegisterAtInit()

// One uprobes entry with multiple symbols: each event must report the symbol
// that was hit, both when symbols share a multi uprobe program and when each
// symbol has its own program.
var _ = policytest.NewBuilder("uprobe-multiple-symbols").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if si.ParamValues["DisableUprobeMulti"] != true && !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
			return "need uprobe multi support"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "DisableUprobeMulti",
	Default: false,
	Values:  []any{false, true},
	Help:    "value of the disable-uprobe-multi policy option",
}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-multiple-symbols"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "{{ .DisableUprobeMulti }}"
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "pizza"
    - "lasagna"
    - "maccheroni"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-simple")
	var checkers []ec.EventChecker
	for _, sym := range []string{"pizza", "lasagna", "maccheroni"} {
		checkers = append(checkers, ec.NewProcessUprobeChecker(sym).
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Full(bin))).
			WithSymbol(sm.Full(sym)))
	}

	return &policytest.Scenario{
		Name:         "check each event reports its own symbol",
		Trigger:      policytest.NewCmdTrigger(bin),
		EventChecker: ec.NewUnorderedEventChecker(checkers...),
	}
}).RegisterAtInit()

// One uprobes entry with multiple symbols and a matchBinaries selector. When the
// symbols share a multi uprobe program, they also share a single selector state,
// but bpf used each symbol's own func_id to build the match binaries maps key.
// Only the first symbol then found the matchBinaries filter, while the others
// saw no filter at all and matched every binary.
//
// uprobe-test-2 is a copy of uprobe-test-1 that is not in matchBinaries, so it
// must not generate any event; uprobe-test-1 must generate one event per symbol.
var _ = policytest.NewBuilder("uprobe-multiple-symbols-match-binaries").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if si.ParamValues["DisableUprobeMulti"] != true && !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
			return "need uprobe multi support"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "DisableUprobeMulti",
	Default: false,
	Values:  []any{false, true},
	Help:    "value of the disable-uprobe-multi policy option",
}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-multiple-symbols-match-binaries"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "{{ .DisableUprobeMulti }}"
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib"
    - "uprobe_test_lib_arg1"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "uprobe-test-1" }}
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	matchBin := c.TestBinary("uprobe-test-1")
	otherBin := c.TestBinary("uprobe-test-2")
	var checkers []ec.EventChecker
	for _, sym := range []string{"uprobe_test_lib", "uprobe_test_lib_arg1"} {
		checkers = append(checkers, ec.NewProcessUprobeChecker(sym).
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Full(matchBin))).
			WithSymbol(sm.Full(sym)))
	}

	// one event per symbol, from uprobe-test-1 only
	postCnt := uint64(2)
	return &policytest.Scenario{
		Name: "check matchBinaries applies to all symbols",
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			// not in matchBinaries: must not generate events
			*policytest.NewCmdTrigger(otherBin),
			// in matchBinaries: must generate one event per symbol
			*policytest.NewCmdTrigger(matchBin),
		}).ExpectExitCodes([]int{0, 0}),
		EventChecker: ec.NewUnorderedEventChecker(checkers...),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
		},
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-override-new-symbol").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-selector"
spec:
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_string_arg_empty"
    args:
    - index: 0
      type: "int"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - {{ testBinary "uprobe-test-1" }}
      matchActions:
      - action: Override
        argNewSymbol: "uprobe_test_lib_string_arg__"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "need writing to regs kernel support (6.18+)"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-test-1")
	upChecker := ec.NewProcessUprobeChecker("UPROBE_SELECTOR_MATCH").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("uprobe_test_lib_string_arg_empty"))

	return &policytest.Scenario{
		Name: "check call was overridden",
		// See uprobe-lib.c/uprobe-test.c return code for uprobe_test_lib_string_arg__().
		// It will return 100 when the symbol is overridden.
		// It will be considered an error by `cmd.Run()`.
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(100),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-override-multiple-selectors").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-multiple-selectors"
spec:
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_string_arg_empty"
    args:
    - index: 0
      type: "string"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
          - ""
      matchActions:
      - action: Override
        argNewSymbol: "uprobe_test_lib_string_arg__"
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_string_arg1"
    args:
    - index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
          - "22"
      matchActions:
      - action: Override
        argError: 22
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
          - "33"
      matchActions:
      - action: Override
        argError: 33
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "need writing to regs kernel support (6.18+)"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-test-1")
	upChecker := ec.NewProcessUprobeChecker("UPROBE_SELECTOR_MATCH").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("uprobe_test_lib_string_arg_empty"))
	upChecker1 := ec.NewProcessUprobeChecker("UPROBE_SELECTOR_MATCH").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("uprobe_test_lib_string_arg1")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(ec.NewKprobeArgumentChecker().WithIntArg(22)))
	upChecker2 := ec.NewProcessUprobeChecker("UPROBE_SELECTOR_MATCH").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("uprobe_test_lib_string_arg1")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(ec.NewKprobeArgumentChecker().WithIntArg(33)))

	return &policytest.Scenario{
		Name: "check all selectors work fine",
		// See uprobe-lib.c/uprobe-test.c return code for uprobe_test_lib_string_arg__().
		// It will return 100 when the symbol is overridden.
		// It will be considered an error by `cmd.Run()`.
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			{
				Bin: bin,
			}, {
				Bin:  bin,
				Args: []string{"22"},
			}, {
				Bin:  bin,
				Args: []string{"33"},
			},
		}).ExpectExitCodes([]int{100, 22, 33}),
		EventChecker: ec.NewUnorderedEventChecker(upChecker, upChecker1, upChecker2),
	}
}).RegisterAtInit()

// One uprobes entry with two selectors, each redirecting the same symbol to a
// different replacement depending on the calling binary.
// See uprobe-selector-targets.c for the exit code.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-selector-targets").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-selector-targets"
spec:
  uprobes:
  - path: {{ testBinary "libuprobe.so" }}
    symbols:
    - "uprobe_test_lib_selector_target"
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - {{ testBinary "uprobe-selector-targets-1" }}
      matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_first_target
    - matchBinaries:
      - operator: "In"
        values:
        - {{ testBinary "uprobe-selector-targets-2" }}
      matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_second_target
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin1 := c.TestBinary("uprobe-selector-targets-1")
	bin2 := c.TestBinary("uprobe-selector-targets-2")
	binChecker := func(bin string) *ec.ProcessUprobeChecker {
		return ec.NewProcessUprobeChecker("uprobe-selector-targets").
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Full(bin))).
			WithSymbol(sm.Full("uprobe_test_lib_selector_target"))
	}

	return &policytest.Scenario{
		Name: "check each selector redirects to its own replacement",
		// The exit code is the value returned by the replacement.
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			{Bin: bin1},
			{Bin: bin2},
		}).ExpectExitCodes([]int{1, 2}),
		EventChecker: ec.NewUnorderedEventChecker(binChecker(bin1), binChecker(bin2)),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-multiple-string-preload").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-resolve" }}
    btfPath: {{ testBinary "uprobe-resolve.btf" }}
    symbols:
    - "func"
    args:
    - index: 1
      type: "string"
      btfType: "mystruct"
      resolve: "subp.buff"
    - index: 2
      type: "string"
      btfType: "mystruct"
      resolve: "subp.buff"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
		return "need 5.3 or newer kernel"
	}

	if !si.AgentInfo.Probes[bpf.UprobeRefCtrOffsetProbe] {
		return "need uprobe ref_ctr_off support"
	}

	if !si.AgentInfo.Probes[bpf.CopyFromUserStr] {
		return "SubString operator requires bpf_copy_from_user_str kfunc"
	}

	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-resolve")
	upChecker := ec.NewProcessUprobeChecker("uprobe-resolve").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin)).
			WithArguments(
				sm.Full("subp.buff hello world!"),
			),
		).WithArgs(ec.NewKprobeArgumentListMatcher().
		WithOperator(lc.Ordered).
		WithValues(ec.NewKprobeArgumentChecker().WithStringArg(sm.Full("hello")),
			ec.NewKprobeArgumentChecker().WithStringArg(sm.Full("world!")),
		))

	return &policytest.Scenario{
		Name:         "check we can preload multiple strings",
		Trigger:      policytest.NewCmdTrigger(bin, "subp.buff", "hello", "world!"),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-set").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-set"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "manyargs"
    selectors:
    - matchActions:
      - action: Set
        argIndex: ` + strconv.Itoa(uprobeSetArgIndex()) + `
        argValue: ` + strconv.FormatUint(math.MaxUint32+1, 10) + `
`).WithSkip(func(si *policytest.SkipInfo) string {
	// skip if uprobe_regs_change is not supported
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("uprobe-simple")
	upChecker := ec.NewProcessUprobeChecker("uprobe-set").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).
		WithSymbol(sm.Full("manyargs"))

	argIndex := uprobeSetArgIndex()
	argVal := math.MaxUint32 + 1
	exitCode := 0 // math.MaxUint32+1 wraps to 0 since main() returns int
	if c.TestConf != nil && c.TestConf.MonitorMode {
		exitCode = argIndex
	}
	postCnt := uint64(1)
	setCnt := uint64(1)

	trigger := policytest.NewCmdTrigger(myBin, strconv.Itoa(argIndex)).ExpectExitCode(exitCode)
	if uprobeSetArgIndex() == 5 {
		trigger.ExpectedStdout = []string{fmt.Sprintf("manyargs was passed: %d,%d,%d,%d,%d,%d,%d,%d and retargidx: %d", 0, 1, 2, 3, 4, argVal, 6, 7, uprobeSetArgIndex())}
	} else {
		trigger.ExpectedStdout = []string{fmt.Sprintf("manyargs was passed: %d,%d,%d,%d,%d,%d,%d,%d and retargidx: %d", 0, 1, 2, 3, 4, 5, 6, argVal, uprobeSetArgIndex())}
	}
	return &policytest.Scenario{
		Name:         "execute uprobe-simple, check set action and events",
		Trigger:      trigger,
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
			Set:  &setCnt,
		},
	}
}).RegisterAtInit()

// A Set action of a uprobe with a return probe needs a regs_map entry in the
// entry program, and with multi uprobes, all the uprobes share that map.
// uprobe-simple exits with the sum of the results of pizza(0), lasagna(10) and
// maccheroni(20), which is 0 unless Set changes the arguments.
var _ = policytest.NewBuilder("uprobe-set-return").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
			return "uprobes cannot change registers"
		}
		if si.ParamValues["DisableUprobeMulti"] != true && !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
			return "need uprobe multi support"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "DisableUprobeMulti",
	Default: false,
	Values:  []any{false, true},
	Help:    "value of the disable-uprobe-multi policy option",
}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-set-return"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "{{ .DisableUprobeMulti }}"
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "pizza"
    return: true
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchActions:
      - action: Set
        argIndex: 0
        argValue: 3
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "lasagna"
    return: true
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchActions:
      - action: Set
        argIndex: 0
        argValue: 15
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-simple")
	checker := func(symbol string) *ec.ProcessUprobeChecker {
		return ec.NewProcessUprobeChecker(symbol).
			WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(bin))).
			WithSymbol(sm.Full(symbol))
	}

	// pizza(3) returns 3 and lasagna(15) returns 5.
	exitCode := 8
	if c.TestConf != nil && c.TestConf.MonitorMode {
		exitCode = 0
	}
	postCnt := uint64(2)
	setCnt := uint64(2)
	return &policytest.Scenario{
		Name:         "execute uprobe-simple, check both set actions",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(exitCode),
		EventChecker: ec.NewUnorderedEventChecker(checker("pizza"), checker("lasagna")),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
			Set:  &setCnt,
		},
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-override-set").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-set"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "pizza"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: "lasagna"
      - action: Set
        argIndex: 0
        argValue: 42
`).WithSkip(func(si *policytest.SkipInfo) string {
	// skip if uprobe_regs_change is not supported
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("uprobe-simple")
	upChecker := ec.NewProcessUprobeChecker("uprobe-override-set").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).
		WithSymbol(sm.Full("pizza"))

	// see uprobe-simple.c: lasagna() returns (param - 10)
	exitCode := 32
	if c.TestConf != nil && c.TestConf.MonitorMode {
		exitCode = 0
	}
	postCnt := uint64(1)
	setCnt := uint64(1)
	overrideCnt := uint64(1)
	return &policytest.Scenario{
		Name:         "execute uprobe-simple, check set action and events",
		Trigger:      policytest.NewCmdTrigger(myBin).ExpectExitCode(exitCode),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post:     &postCnt,
			Set:      &setCnt,
			Override: &overrideCnt,
		},
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-caller").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-caller"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-caller" }}
    symbols:
    - "func2"
    selectors:
    - matchUserCallers:
      - depth: "2"
        symbol: "main"
    - matchActions:
      - action: NoPost
    message: "shouldTrigger"
  - path: {{ testBinary "uprobe-caller" }}
    symbols:
    - "func2"
    selectors:
    - matchUserCallers:
      - depth: "2"
        symbol: "func1"
    - matchActions:
      - action: NoPost
    message: "shouldNotTrigger"
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] || !si.AgentInfo.Probes[bpf.SignalHelperProbe] {
		return "need 5.3 or newer kernel"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	uprobeCaller := c.TestBinary("uprobe-caller")
	upChecker := ec.NewProcessUprobeChecker("uprobe-caller").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(uprobeCaller))).
		WithSymbol(sm.Full("func2"))

	postCnt := uint64(1)
	return &policytest.Scenario{
		Name:         "execute uprobe-caller, check matchUserCallers",
		Trigger:      policytest.NewCmdTrigger(uprobeCaller).ExpectExitCode(3),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
		},
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("uprobe-caller-mixed").WithLabels("uprobes").
	WithTemplateFunc("resolveFuncStart", resolveFuncStart).
	WithTemplateFunc("resolveFuncEnd", resolveFuncEnd).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-caller-mixed"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-caller" }}
    symbols:
    - "func2"
    selectors:
    - matchUserCallers:
      - depth: "any"
        symbol: "func3" # is not a caller of func2
      matchActions:
      - action: Override
        argError: 123
    - matchActions:
      - action: NoPost
    message: "shouldNotTrigger1"
  - path: {{ testBinary "uprobe-caller" }}
    symbols:
    - "func3"
    selectors:
    - matchUserCallers:
      - depth: "5" # wrong depth
        symbol: "func2"
      - depth: "any"
        symbol: "main"
      matchActions:
      - action: Override
        argError: 123
    - matchActions:
      - action: NoPost
    message: "shouldNotTrigger2"
  - path: {{ testBinary "uprobe-caller" }}
    symbols:
    - "func3"
    args:
    - index: 0
      type: "int"
    selectors:
    - matchUserCallers:
      - depth: "1"
        symbol: "func2"
      - depth: "2"
        symbol: "func1"
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "-1" # wrong arg value
    message: "shouldNotTrigger3"
  - path: {{ testBinary "uprobe-caller" }}
    symbols:
    - "func3"
    args:
    - index: 0
      type: "int"
    selectors:
    - matchUserCallers:
      - depth: "1"
        symbol: "func2"
      - depth: "2"
        startRange: {{ (resolveFuncStart (testBinary "uprobe-caller") "func1") }}
        endRange: {{ (resolveFuncEnd (testBinary "uprobe-caller") "func1") }}
      matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
      matchActions:
      - action: Override
        argError: 42
    - matchActions:
      - action: NoPost
    message: "shouldTrigger"
`).WithSkip(func(si *policytest.SkipInfo) string {
	// skip if uprobe_regs_change is not supported
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	if runtime.GOARCH == "arm64" {
		return "immediate caller not available on arm64"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	uprobeCaller := c.TestBinary("uprobe-caller")
	upChecker := ec.NewProcessUprobeChecker("uprobe-caller").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(uprobeCaller))).
		WithSymbol(sm.Full("func3")).
		WithMessage(sm.Contains("shouldTrigger"))

	exitCode := 44
	if c.TestConf != nil && c.TestConf.MonitorMode {
		exitCode = 3
	}
	postCnt := uint64(1)
	overrideCount := uint64(1)
	return &policytest.Scenario{
		Name:         "execute uprobe-caller, check matchCallers",
		Trigger:      policytest.NewCmdTrigger(uprobeCaller).ExpectExitCode(exitCode),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Post:     &postCnt,
			Override: &overrideCount,
		},
	}
}).RegisterAtInit()

// Multi uprobe; symbols share the attached program.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so-multi").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so-multi"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "pizza"
    - "lasagna"
    - "maccheroni"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_pizza
        sopath: {{ testBinary "libuprobe.so" }}
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
		return "need uprobe multi support"
	}

	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}

	if !si.AgentInfo.Probes[bpf.CopyFromUserStr] {
		return "SubString operator requires bpf_copy_from_user_str kfunc"
	}

	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-simple")
	upChecker := ec.NewProcessUprobeChecker("uprobe-simple").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin)))

	overrideCount := uint64(3)
	return &policytest.Scenario{
		Name:         "check calls were overridden with symbol loaded by SO",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(33), // 1 + 11 + 21
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Override: &overrideCount,
		},
	}
}).RegisterAtInit()

// Single uprobe; each symbol has its own attached program.
// NOTE: lasagna() call is non-cached in non-multi-uprobe mode
// because tg_dyn_sm is program specific, and each symbol has its own program.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "1"
  uprobes:
  - path: {{ testBinary "uprobe-simple" }}
    symbols:
    - "pizza"
    - "lasagna"
    - "maccheroni"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_pizza
        sopath: {{ testBinary "libuprobe.so" }}
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}

	if !si.AgentInfo.Probes[bpf.CopyFromUserStr] {
		return "SubString operator requires bpf_copy_from_user_str kfunc"
	}

	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-simple")
	upChecker := ec.NewProcessUprobeChecker("uprobe-simple").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin)))

	overrideCount := uint64(3)
	return &policytest.Scenario{
		Name:         "check calls were overridden with symbol loaded by SO",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(33), // 1 + 11 + 21
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Override: &overrideCount,
		},
	}
}).RegisterAtInit()

// Same as uprobe-override-new-symbol-so, for a musl binary: libc is the
// program interpreter (e.g. /lib/ld-musl-x86_64.so.1), and the replacement
// library is loaded with musl's dlopen(). The library is built with musl too,
// as a glibc one would depend on libc.so.6.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so-musl").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so-musl"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-simple-musl" }}
    symbols:
    - "pizza"
    - "lasagna"
    - "maccheroni"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_pizza
        sopath: {{ testBinary "libuprobe-musl.so" }}
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}

	if !si.AgentInfo.Probes[bpf.CopyFromUserStr] {
		return "SubString operator requires bpf_copy_from_user_str kfunc"
	}

	// tester-progs are built without musl binaries if no musl toolchain
	// is available, and they need the musl dynamic loader to run.
	if _, err := os.Stat(si.TestBinary("libuprobe-musl.so")); err != nil {
		return fmt.Sprintf("musl test library not available: %v", err)
	}
	_, f, err := ldso.ResolveInterpreter(ldso.HostRoot(), si.TestBinary("uprobe-simple-musl"))
	if err != nil {
		return fmt.Sprintf("musl test binary cannot run: %v", err)
	}
	f.Close()
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-simple-musl")
	upChecker := ec.NewProcessUprobeChecker("uprobe-simple-musl").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin)))

	overrideCount := uint64(3)
	return &policytest.Scenario{
		Name:         "check calls of a musl binary were overridden with symbol loaded by SO",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(33), // 1 + 11 + 21
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Override: &overrideCount,
		},
	}
}).RegisterAtInit()

// GCC nested functions receive a pointer to the enclosing function's frame in
// the static chain register (r10 on x86_64, x18 on arm64), a hidden argument
// that must be preserved across the mmap()/dlopen() detour done while
// resolving the symbol from sopath. See uprobe-static-chain.c for the exit
// code and how the replacement library is built.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so-static-chain").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so-static-chain"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-static-chain" }}
    symbols:
    - "static_chain_target.0"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: "static_chain_target.0"
        sopath: {{ testBinary "libuprobe-static-chain.so" }}
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-static-chain")
	upChecker := ec.NewProcessUprobeChecker("uprobe-static-chain").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("static_chain_target.0"))

	return &policytest.Scenario{
		Name:         "check static chain register is preserved while resolving symbol from SO",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

// Structs larger than 16 bytes are returned through memory: the caller passes
// the result address in x8 on arm64 (in rdi on x86_64), which must be
// preserved across the mmap()/dlopen() detour done while resolving the symbol
// from sopath. See uprobe-big-struct.c for the exit code.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so-big-struct").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so-big-struct"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-big-struct" }}
    symbols:
    - "big_struct_ret"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_big_struct
        sopath: {{ testBinary "libuprobe.so" }}
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-big-struct")
	upChecker := ec.NewProcessUprobeChecker("uprobe-big-struct").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("big_struct_ret"))

	return &policytest.Scenario{
		Name:         "check struct return address is preserved while resolving symbol from SO",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
	}
}).RegisterAtInit()

// The symbol resolution state is kept per thread, and a thread survives
// execve(), while the new image has a new address space. uprobe-execve calls
// the traced symbol, then re-executes itself on the same thread and calls it
// again: the call in the new image must not use the address resolved in the
// previous image. See uprobe-execve.c for the exit code.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so-execve").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so-execve"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-execve" }}
    symbols:
    - "exec_target"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_pizza
        sopath: {{ testBinary "libuprobe.so" }}
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-execve")
	upChecker := ec.NewProcessUprobeChecker("uprobe-execve").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("exec_target"))

	// One override in each image.
	overrideCount := uint64(2)
	return &policytest.Scenario{
		Name:         "check call is overridden with symbol loaded by SO after execve",
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(upChecker),
		ActCountChecker: policytest.ActionCounts{
			Override: &overrideCount,
		},
	}
}).RegisterAtInit()

// One uprobes entry with three matchArgs selectors, 2 of them redirecting the call to
// a replacement loaded from a different sopath depending on the argument value,
// while the last one redirects the call to a replacement from within the same binary.
// The first scenario does each call in a separate process, the second one does
// both calls on the same thread: the second call must not reuse the symbol
// resolved for the first one. See uprobe-arg-targets.c for the exit codes.
var _ = policytest.NewBuilder("uprobe-override-new-symbol-so-arg-targets").WithLabels("uprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-override-new-symbol-so-arg-targets"
spec:
  uprobes:
  - path: {{ testBinary "uprobe-arg-targets" }}
    symbols:
    - "arg_target"
    args:
    - index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "1"
      matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_arg_target
        sopath: {{ testBinary "libuprobe-arg-target-1.so" }}
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "2"
      matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_arg_target
        sopath: {{ testBinary "libuprobe-arg-target-2.so" }}
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "3"
      matchActions:
      - action: Override
        argNewSymbol: arg_target_3
`).WithSkip(func(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
		return "uprobes cannot change registers"
	}
	return ""
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-arg-targets")

	return &policytest.Scenario{
		Name: "check each selector redirects to its own symbol loaded by SO",
		// The exit code is the value returned by the replacement.
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			{Bin: bin, Args: []string{"1"}},
			{Bin: bin, Args: []string{"2"}},
		}).ExpectExitCodes([]int{1, 2}),
		EventChecker: ec.NewUnorderedEventChecker(argTargetChecker(bin, 1), argTargetChecker(bin, 2)),
	}
}).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("uprobe-arg-targets")

	return &policytest.Scenario{
		Name: "check each selector redirects to its own symbol loaded by SO on the same thread",
		// The exit code is 10 * (first + first_2) + second + second_2 + third -> 10 * 2 + 4 + 3
		Trigger:      policytest.NewCmdTrigger(bin).ExpectExitCode(27),
		EventChecker: ec.NewUnorderedEventChecker(argTargetChecker(bin, 1), argTargetChecker(bin, 2), argTargetChecker(bin, 3)),
	}
}).RegisterAtInit()

func argTargetChecker(bin string, arg int32) *ec.ProcessUprobeChecker {
	return ec.NewProcessUprobeChecker("uprobe-arg-targets").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(bin))).
		WithSymbol(sm.Full("arg_target")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(ec.NewKprobeArgumentChecker().WithIntArg(arg)))
}

// resolveFuncStart is a helper function to be used in the yaml.
func resolveFuncStart(bin, funcName string) (uint64, error) {
	se, err := telf.OpenSafeELFFile(bin)
	if err != nil {
		return 0, fmt.Errorf("failed to open '%s': %w", bin, err)
	}
	defer se.Close()

	addr, err := se.Offset(funcName)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve '%s' in '%s': %w", funcName, bin, err)
	}

	return addr, nil
}

// resolveFuncEnd is a helper function to be used in the yaml.
func resolveFuncEnd(bin, funcName string) (uint64, error) {
	se, err := telf.OpenSafeELFFile(bin)
	if err != nil {
		return 0, fmt.Errorf("failed to open '%s': %w", bin, err)
	}
	defer se.Close()

	addr, err := se.Offset(funcName)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve '%s' in '%s': %w", funcName, bin, err)
	}

	size, err := se.SymbolSize(funcName)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve size of '%s' in '%s': %w", funcName, bin, err)
	}

	return addr + size - 1, nil
}

func celRegsExpand() *strings.Replacer {
	if runtime.GOARCH == "arm64" {
		return strings.NewReplacer("R0", "x0", "R1", "x1", "R2", "x2")
	}
	return strings.NewReplacer("R0", "rdi", "R1", "rsi", "R2", "rdx")
}

func celRegsChecker(bin, symbol string) *ec.UnorderedEventChecker {
	return ec.NewUnorderedEventChecker(
		ec.NewProcessUprobeChecker("cel-regs-override").
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Full(bin))).
			WithSymbol(sm.Full(symbol)))
}

var _ = policytest.NewBuilder("cel-regs-override").
	WithLabels("uprobes", "cel").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.UprobeRegsChangeProbe] {
			return "need writing to regs kernel support (6.18+)"
		}
		if !si.AgentInfo.Probes[bpf.MixBPFAndTailCallsProbe] {
			return "need kernel where we can mix bpf and tail calls"
		}
		return ""
	}).
	WithPolicyTemplate(celRegsExpand().Replace(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "cel-regs-override"
spec:
  uprobes:
  - path: {{ testBinary "cel-regs-override" }}
    symbols:
    - "cel_multi_reg"
    data:
    - index: 0
      type: "int64"
      source: "pt_regs"
      resolve: "R0"
    - index: 1
      type: "int64"
      source: "pt_regs"
      resolve: "R1"
    selectors:
    - matchActions:
      - action: Override
        argRegs:
        - "R0=cel(data0 - data1)"
        - "R1=cel(data1 + 2)"
  - path: {{ testBinary "cel-regs-override" }}
    symbols:
    - "cel_override_set"
    data:
    - index: 0
      type: "int64"
      source: "pt_regs"
      resolve: "R0"
    selectors:
    - matchActions:
      - action: Override
        argRegs:
        - "R0=cel(data0 + 1)"
      - action: Set
        argIndex: 1
        argValue: 99
`)).
	AddScenario(func(c *policytest.Conf) *policytest.Scenario {
		bin := c.TestBinary("cel-regs-override")
		exitCode := 75
		if c.TestConf != nil && c.TestConf.MonitorMode {
			exitCode = 103
		}
		return &policytest.Scenario{
			Name:         "two pt_regs data items in two cel slots",
			Trigger:      policytest.NewCmdTrigger(bin, "multi_reg", "10", "3").ExpectExitCode(exitCode),
			EventChecker: celRegsChecker(bin, "cel_multi_reg"),
		}
	}).
	AddScenario(func(c *policytest.Conf) *policytest.Scenario {
		bin := c.TestBinary("cel-regs-override")
		exitCode := 110
		if c.TestConf != nil && c.TestConf.MonitorMode {
			exitCode = 10
		}
		one := uint64(1)
		return &policytest.Scenario{
			Name:         "cel override followed by a Set action",
			Trigger:      policytest.NewCmdTrigger(bin, "override_set", "10", "0").ExpectExitCode(exitCode),
			EventChecker: celRegsChecker(bin, "cel_override_set"),
			ActCountChecker: policytest.ActionCounts{
				Override: &one,
				Set:      &one,
			},
		}
	}).
	RegisterAtInit()

// A rateLimit key holds the first 40 bytes of each argument's data, so calls
// that differ in the 40th byte are not rate limited as repeats.
var _ = policytest.NewBuilder("uprobe-rate-limit-key-bytes").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
			return "rateLimit requires large programs"
		}
		if !si.AgentInfo.Probes[bpf.CopyFromUserStr] {
			return "need bpf_copy_from_user_str kfunc support"
		}
		return ""
	}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-rate-limit-key-bytes"
spec:
  uprobes:
  - path: {{ testBinary "regs-override" }}
    symbols:
    - test_return_string
    args:
    - index: 0
      type: "string"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values: ["rate-limit-long-xxxxxxxxxxxxxxxxxxx1", "rate-limit-long-xxxxxxxxxxxxxxxxxxx2"]
      matchActions:
      - action: Post
        rateLimit: "1m"
        rateLimitScope: "global"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("regs-override")
	// A string's data is its 4-byte length followed by its characters, so
	// with 36 characters, the last one, which differs, is the 40th byte of
	// data.
	long := "rate-limit-long-xxxxxxxxxxxxxxxxxxx"
	values := []string{long + "1", long + "1", long + "2"}
	var triggers []policytest.CmdTrigger
	for _, value := range values {
		triggers = append(triggers, *policytest.NewCmdTrigger(bin, "4", value, value))
	}
	checker := func(name, value string) *ec.ProcessUprobeChecker {
		return ec.NewProcessUprobeChecker(name).
			WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(bin))).
			WithSymbol(sm.Full("test_return_string")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(ec.NewKprobeArgumentChecker().WithStringArg(sm.Full(value))))
	}
	posts := uint64(2)
	return &policytest.Scenario{
		Name:    "repeat a long call, then change its last character",
		Trigger: policytest.NewMultiCmdTrigger(triggers).ExpectExitCodes([]int{0, 0, 0}),
		EventChecker: ec.NewUnorderedEventChecker(
			checker("repeated", long+"1"),
			checker("last character changed", long+"2"),
		),
		ActCountChecker: policytest.ActionCounts{Post: &posts},
	}
}).RegisterAtInit()

// Nested calls of a function on the same thread, such as recursive calls, each
// get their own event, with the arguments and return value of that call.
var _ = policytest.NewBuilder("uretprobe-recursion").WithLabels("uprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if si.ParamValues["DisableUprobeMulti"] != true && !si.AgentInfo.Probes[bpf.UprobeMultiProbe] {
			return "need uprobe multi support"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "DisableUprobeMulti",
	Default: false,
	Values:  []any{false, true},
	Help:    "value of the disable-uprobe-multi policy option",
}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uretprobe-recursion"
spec:
  options:
  - name: "disable-uprobe-multi"
    value: "{{ .DisableUprobeMulti }}"
  uprobes:
  - path: {{ testBinary "regs-override" }}
    symbols:
    - test_recurse
    args:
    - index: 0
      type: "int"
    return: true
    returnArg:
      index: 0
      type: "int"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("regs-override")
	const depth = 3
	var checkers []ec.EventChecker
	// test_recurse(d) returns d, for d from depth down to 0.
	for d := depth; d >= 0; d-- {
		arg := ec.NewKprobeArgumentChecker().WithIntArg(int32(d))
		checkers = append(checkers, ec.NewProcessUprobeChecker(fmt.Sprintf("depth %d", d)).
			WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(bin))).
			WithSymbol(sm.Full("test_recurse")).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(arg, arg)))
	}
	return &policytest.Scenario{
		Name:         "call a function recursively",
		Trigger:      policytest.NewCmdTrigger(bin, "5", strconv.Itoa(depth)).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(checkers...),
	}
}).RegisterAtInit()
