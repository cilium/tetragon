// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/selectors"
)

func TestUprobeEventConfigCarriesPolicyID(t *testing.T) {
	var state uprobeConfigState
	err := initUprobeArgs(&v1alpha1.UProbeSpec{}, &uprobeHas{}, &addUprobeIn{policyID: 7}, &state)
	require.NoError(t, err)
	require.Equal(t, uint32(7), state.eventConfig.PolicyID)
}

// The enforcer actions are only implemented for kprobes and tracepoints, so
// they have to be rejected here rather than silently do nothing.
func TestUprobeValidationEnforcerAction(t *testing.T) {
	err := checkCrd(t, `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-notify-enforcer"
spec:
  uprobes:
  - path: "/proc/self/exe"
    symbols: ["main"]
    selectors:
    - matchActions:
      - action: NotifyEnforcer
`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "enforcer actions are not supported")
}

func TestUprobeValidationReturnArgsWithActions(t *testing.T) {
	err := checkCrd(t, `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-return-args-actions"
spec:
  uprobes:
  - path: "/proc/self/exe"
    symbols: ["main"]
    return: true
    returnArg:
      index: 0
      type: int
    selectors:
    - matchReturnArgs:
      - index: 0
        operator: Equal
        values: ["0"]
      matchActions:
      - action: Post
`)
	require.ErrorContains(t, err, "selectors[0]: matchActions can't be combined with matchReturnArgs")
}

func TestUprobeValidationReturnSelectorsWithoutReturn(t *testing.T) {
	err := checkCrd(t, `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-return-selectors-without-return"
spec:
  uprobes:
  - path: "/proc/self/exe"
    symbols: ["main"]
    selectors:
    - matchReturnActions:
      - action: Post
`)
	require.ErrorContains(t, err, "selectors[0]: matchReturnActions requires return: true")
}

func TestUprobeValidationStackTraceRequiresPost(t *testing.T) {
	tests := []struct {
		name       string
		action     v1alpha1.ActionSelector
		wantErrMsg string
	}{
		{
			name: "kernel stack with Post action",
			action: v1alpha1.ActionSelector{
				Action:           "Post",
				KernelStackTrace: true,
			},
			wantErrMsg: "kernelStackTrace is not supported for uprobes",
		},
		{
			name: "user stack with non-Post action",
			action: v1alpha1.ActionSelector{
				Action:         "NoPost",
				UserStackTrace: true,
			},
			wantErrMsg: "userStackTrace can only be used along Post action",
		},
		{
			name: "user stack with Post action",
			action: v1alpha1.ActionSelector{
				Action:         "Post",
				UserStackTrace: true,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec := &v1alpha1.UProbeSpec{
				Symbols: []string{"main"},
				Selectors: []v1alpha1.KProbeSelector{{
					MatchActions: []v1alpha1.ActionSelector{test.action},
				}},
			}

			err := validateUprobeSpec(spec, &uprobeConfigState{})
			if test.wantErrMsg != "" {
				require.ErrorContains(t, err, test.wantErrMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestUprobeValidationOverrideMultipleSymbols(t *testing.T) {
	err := checkCrd(t, `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "uprobe-multi-override-new-symbol-so-two-targets"
spec:
  uprobes:
  - path: "/proc/self/exe"
    symbols:
    - "first_target"
    - "second_target"
    selectors:
    - matchActions:
      - action: Override
        argNewSymbol: uprobe_test_lib_first_target
`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "only a single uprobe symbol can be redirected")
}

func TestUprobeReturnOverrideValidation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		action    v1alpha1.ActionSelector
		wantError bool
	}{
		{"value", v1alpha1.ActionSelector{Action: "Override", ArgError: -1}, false},
		{"registers", v1alpha1.ActionSelector{Action: "Override", ArgRegs: []string{"rax=0"}}, false},
		{"symbol", v1alpha1.ActionSelector{Action: "Override", ArgNewSymbol: "other"}, true},
		{"address", v1alpha1.ActionSelector{Action: "Override", ArgNewAddr: 123}, true},
		{"offset", v1alpha1.ActionSelector{Action: "Override", ArgNewOffset: 123}, true},
		{"sopath", v1alpha1.ActionSelector{Action: "Override", SoPath: "/lib/other.so"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &v1alpha1.UProbeSpec{Symbols: []string{"crypt"}, Return: true,
				Selectors: []v1alpha1.KProbeSelector{{MatchReturnActions: []v1alpha1.ActionSelector{tc.action}}}}
			err := validateUprobeSpec(spec, &uprobeConfigState{})
			if tc.wantError {
				require.ErrorContains(t, err, "return Override only supports argError and argRegs")
			} else {
				require.NoError(t, err)
				spec.Return = false
				require.ErrorContains(t, validateUprobeSpec(spec, &uprobeConfigState{}), "requires return=true")
			}
		})
	}
}

func TestUprobeValidationRegisterOverlap(t *testing.T) {
	reg0 := selectors.ArgIndexRegister(0)

	// catch an error that only hits for arm64
	defaultOverlapErr := ""
	if runtime.GOARCH == "arm64" {
		defaultOverlapErr = fmt.Sprintf("register %q", reg0)
	}

	tests := []struct {
		name       string
		actions    []v1alpha1.ActionSelector
		wantErrMsg string
	}{
		{
			name: "Override argRegs and Set target the same register",
			actions: []v1alpha1.ActionSelector{
				{Action: "Override", ArgRegs: []string{reg0 + "=1"}},
				{Action: "Set", ArgIndex: 0, ArgValue: 42},
			},
			wantErrMsg: fmt.Sprintf("register %q", reg0),
		},
		{
			name: "Override argRegs and Set target different registers",
			actions: []v1alpha1.ActionSelector{
				{Action: "Override", ArgRegs: []string{reg0 + "=1"}},
				{Action: "Set", ArgIndex: 1, ArgValue: 42},
			},
		},
		{
			name: "two Set actions target the same argIndex",
			actions: []v1alpha1.ActionSelector{
				{Action: "Set", ArgIndex: 0, ArgValue: 1},
				{Action: "Set", ArgIndex: 0, ArgValue: 2},
			},
			wantErrMsg: fmt.Sprintf("register %q", reg0),
		},
		{
			name: "Override multiple register writes",
			actions: []v1alpha1.ActionSelector{
				{Action: "Override", ArgRegs: []string{reg0 + "=4", reg0 + "=cel(4+3)"}},
			},
		},
		{
			name: "default Override and Set on argument 0",
			actions: []v1alpha1.ActionSelector{
				{Action: "Override", ArgError: -1},
				{Action: "Set", ArgIndex: 0, ArgValue: 42},
			},
			wantErrMsg: defaultOverlapErr,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec := &v1alpha1.UProbeSpec{
				Symbols:   []string{"main"},
				Selectors: []v1alpha1.KProbeSelector{{MatchActions: test.actions}},
			}
			err := validateUprobeSpec(spec, &uprobeConfigState{})
			if test.wantErrMsg != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), test.wantErrMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestUprobeEntryOverrideWithReturnValidation(t *testing.T) {
	override := []v1alpha1.ActionSelector{{Action: "Override", ArgError: -1}}
	for _, tc := range []struct {
		name      string
		hasReturn bool
		wantErr   string
	}{
		{"with return", true, "selectors[1]: uprobe Override in matchActions can't be used with return=true"},
		{"without return", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &v1alpha1.UProbeSpec{Symbols: []string{"crypt"}, Return: tc.hasReturn,
				Selectors: []v1alpha1.KProbeSelector{{}, {MatchActions: override}}}
			err := validateUprobeSpec(spec, &uprobeConfigState{})
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
		})
	}
}

func TestUprobeReturnOverridePolicyMode(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want policyconf.Mode
	}{
		{"", policyconf.EnforceMode},
		{"enforce", policyconf.EnforceMode},
		{"monitor", policyconf.MonitorMode},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			spec := &v1alpha1.TracingPolicySpec{UProbes: []v1alpha1.UProbeSpec{{
				Selectors: []v1alpha1.KProbeSelector{{MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Override"}}}},
			}}}
			if tc.mode != "" {
				spec.Options = []v1alpha1.OptionSpec{{Name: "policy-mode", Value: tc.mode}}
			}
			pi, err := newPolicyInfoFromSpec("", "", "return-override", policyfilter.NoFilterID, spec, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, pi.specOpts.policyMode)
		})
	}
}

func TestUprobeReturnSensorMaps(t *testing.T) {
	spec := &v1alpha1.UProbeSpec{
		Symbols: []string{"crypt"}, Return: true,
		ReturnArg: &v1alpha1.KProbeArg{Index: 0, Type: "string"},
		Selectors: []v1alpha1.KProbeSelector{{
			MatchReturnArgs:    []v1alpha1.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{"*"}}},
			MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Override", ArgError: 0}},
		}},
	}
	var state uprobeConfigState
	require.NoError(t, initUprobeSelectors(spec, &addUprobeIn{selMaps: &selectors.KernelSelectorMaps{}}, &state, nil, 0, &uprobeHas{}))
	defer selectors.CleanupKernelSelectorState(state.selectors.entry)
	defer selectors.CleanupKernelSelectorState(state.selectors.retrn)
	for _, enabled := range []bool{false, true} {
		pi := &policyInfo{name: "return-override"}
		entry := &genericUprobe{symbol: "crypt", loadArgs: uprobeLoadArgs{selectors: state.selectors, retprobe: true}}
		progs, maps := createUprobeSensorFromEntry(pi, entry, nil, nil, uprobeHas{returnOverride: enabled, sleepableOffloadSize: 17})
		// progs[0] is the entry uprobe program, progs[1] its return (uretprobe) program.
		require.Len(t, progs, 2)
		require.False(t, progs[0].SleepableOffload)
		require.Equal(t, enabled, progs[1].SleepableOffload)
		require.Contains(t, progs[1].PinMap, "string_maps_0")
		// The first program to request a policy map owns it. The entry program
		// must own policy_conf: the owner writes the policy mode while it loads,
		// and the entry program is attached before the return program loads.
		// selector_stats is created the same way, so check its owner too.
		require.Same(t, progs[0], pi.policyConf.Prog)
		require.Same(t, progs[0], pi.selectorStats.Prog)
		if enabled {
			// The return program has its own regs_map and sleepable_offload,
			// separate from the entry program's.
			require.Equal(t, uint32(1), progs[1].PinMap["regs_map"].Entries.Val)
			require.Equal(t, uint32(17), progs[1].PinMap["sleepable_offload"].Entries.Val)
			require.NotSame(t, progs[0].PinMap["regs_map"], progs[1].PinMap["regs_map"])
		} else {
			require.NotContains(t, progs[1].PinMap, "regs_map")
			require.NotContains(t, progs[1].PinMap, "sleepable_offload")
		}
		for _, name := range []string{"policy_conf", "selector_stats"} {
			var users int
			for _, m := range maps {
				if m.Name == name && !m.Owner {
					users++
				}
			}
			require.Equal(t, 1, users, name)
		}
	}
}
