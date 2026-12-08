// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/build"
	"github.com/cilium/tetragon/pkg/celbpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/policyfilter"
	"github.com/cilium/tetragon/pkg/selectors"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func checkCrd(t *testing.T, crd string) error {
	tp, err := tracingpolicy.FromYAML(crd)
	if err != nil {
		t.Fatalf("failed to parse tracingpolicy: %s", err)
	}

	_, err = sensors.SensorsFromPolicy(tp, policyfilter.NoFilterID)
	return err
}

func TestValidateSubStringSelectorFeatures(t *testing.T) {
	tests := []struct {
		name          string
		operator      string
		kfunc         string
		selectorSpecs []v1alpha1.KProbeSelector
		macros        map[string]v1alpha1.KProbeSelector
	}{
		{
			name:     "direct SubString selector",
			operator: "SubString",
			kfunc:    "bpf_strnstr",
			selectorSpecs: []v1alpha1.KProbeSelector{{
				MatchArgs: []v1alpha1.ArgSelector{{Operator: "SubString"}},
			}},
		},
		{
			name:     "direct SubStringIgnCase selector",
			operator: "SubStringIgnCase",
			kfunc:    "bpf_strncasestr",
			selectorSpecs: []v1alpha1.KProbeSelector{{
				MatchArgs: []v1alpha1.ArgSelector{{Operator: "SubStringIgnCase"}},
			}},
		},
		{
			name:          "macro SubString selector",
			operator:      "SubString",
			kfunc:         "bpf_strnstr",
			selectorSpecs: []v1alpha1.KProbeSelector{{Macros: []string{"substring"}}},
			macros: map[string]v1alpha1.KProbeSelector{
				"substring": {
					MatchArgs: []v1alpha1.ArgSelector{{Operator: "SubString"}},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, appendMacrosSelectors(test.selectorSpecs, test.macros))
			err := validateSubStringSelectorFeatures(test.selectorSpecs)
			if bpf.HasKfunc(test.kfunc) {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, "can't use "+test.operator+" operator, no kernel support")
			}
			require.Equal(t, test.operator, test.selectorSpecs[0].MatchArgs[0].Operator)
		})
	}
}

// Without large programs (old kernels or --force-small-progs), the BPF objects
// can't send signals, so Sigkill and Signal actions must be rejected instead of
// silently ignored.
func TestValidateSignalActionsSmallProgs(t *testing.T) {
	forceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceSmallProgs = true
	t.Cleanup(func() { option.Config.ForceSmallProgs = forceSmallProgs })

	tests := []struct {
		name    string
		spec    string
		wantErr bool
	}{
		{"kprobe Sigkill", `
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchActions:
      - action: Sigkill`, true},
		{"kprobe Signal", `
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchActions:
      - action: Signal
        argSig: 9`, true},
		{"kprobe return Sigkill", `
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    return: true
    returnArg:
      index: 0
      type: int
    selectors:
    - matchReturnActions:
      - action: Sigkill`, true},
		{"kprobe Sigkill from macro", `
  selectorsMacros:
    kill:
      matchActions:
      - action: Sigkill
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - macros: ["kill"]`, true},
		{"uprobe Sigkill", `
  uprobes:
  - path: "/proc/self/exe"
    symbols: ["main"]
    selectors:
    - matchActions:
      - action: Sigkill`, true},
		{"tracepoint Sigkill", `
  tracepoints:
  - subsystem: "raw_syscalls"
    event: "sys_enter"
    selectors:
    - matchActions:
      - action: Sigkill`, true},
		{"kprobe Post", `
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchActions:
      - action: Post`, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := checkCrd(t, "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: signal-actions\nspec:"+test.spec+"\n")
			if test.wantErr {
				require.ErrorContains(t, err, "sigkill and signal actions require large progs support")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// The BPF code that evaluates CEL filters is only in the large programs, so
// CEL filters must be rejected with small programs instead of never matching.
func TestCelSmallProgs(t *testing.T) {
	if !celbpf.Supported() {
		t.Skip("celbpf not supported in this kernel")
	}
	forceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceSmallProgs = true
	t.Cleanup(func() { option.Config.ForceSmallProgs = forceSmallProgs })

	for _, test := range []struct {
		name     string
		selector string
	}{
		{"matchCEL", `
      matchCEL:
        expr: "arg0 == int32(0)"`},
		{"CelExpr operator", `
      matchArgs:
      - operator: CelExpr
        values: ["arg0 == int32(0)"]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkCrd(t, `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: cel-small-progs
spec:
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    args:
    - index: 0
      type: int
    selectors:
    -`+test.selector+"\n")
			require.ErrorIs(t, err, selectors.ErrCelLargeProgs)
		})
	}
}

func TestValidateReturnArgsActions(t *testing.T) {
	returnArgs := []v1alpha1.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{"0"}}}
	actions := []v1alpha1.ActionSelector{{Action: "Sigkill"}}
	tests := []struct {
		name          string
		selectorSpecs []v1alpha1.KProbeSelector
		macros        map[string]v1alpha1.KProbeSelector
		wantErr       string
	}{
		{
			name:          "matchReturnArgs with matchActions",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchReturnArgs: returnArgs, MatchActions: actions}},
			wantErr:       "selectors[0]: matchActions can't be combined with matchReturnArgs",
		},
		{
			name:          "matchActions added by macro",
			selectorSpecs: []v1alpha1.KProbeSelector{{}, {MatchReturnArgs: returnArgs, Macros: []string{"kill"}}},
			macros:        map[string]v1alpha1.KProbeSelector{"kill": {MatchActions: actions}},
			wantErr:       "selectors[1]: matchActions can't be combined with matchReturnArgs",
		},
		{
			name:          "matchActions before matchReturnArgs",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchActions: actions}, {MatchReturnArgs: returnArgs}},
			wantErr:       "selectors[0]: matchActions can't be combined with matchReturnArgs in the same hook (selectors[1] has matchReturnArgs)",
		},
		{
			name:          "matchActions after matchReturnArgs",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchReturnArgs: returnArgs}, {}, {MatchActions: actions}},
			wantErr:       "selectors[2]: matchActions can't be combined with matchReturnArgs in the same hook (selectors[0] has matchReturnArgs)",
		},
		{
			name:          "matchReturnArgs with matchReturnActions",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchReturnArgs: returnArgs, MatchReturnActions: actions}},
		},
		{
			name:          "matchActions and matchReturnActions in different selectors",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchActions: actions}, {MatchReturnActions: actions}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, appendMacrosSelectors(test.selectorSpecs, test.macros))
			err := validateReturnArgsActions(test.selectorSpecs)
			if test.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.wantErr)
			}
		})
	}
}

func TestKprobeValidationReturnArgsWithActions(t *testing.T) {
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "return-args-actions"
spec:
  kprobes:
  - call: "sys_getcpu"
    syscall: true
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
`

	err := checkCrd(t, crd)
	require.ErrorContains(t, err, "selectors[0]: matchActions can't be combined with matchReturnArgs")
}

func TestValidateReturnSelectors(t *testing.T) {
	returnArgs := []v1alpha1.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{"0"}}}
	actions := []v1alpha1.ActionSelector{{Action: "Post"}}
	tests := []struct {
		name          string
		selectorSpecs []v1alpha1.KProbeSelector
		macros        map[string]v1alpha1.KProbeSelector
		hasReturn     bool
		wantErr       string
	}{
		{
			name:          "matchReturnArgs without return",
			selectorSpecs: []v1alpha1.KProbeSelector{{}, {MatchReturnArgs: returnArgs}},
			wantErr:       "selectors[1]: matchReturnArgs requires return: true",
		},
		{
			name:          "matchReturnActions without return",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchReturnActions: actions}},
			wantErr:       "selectors[0]: matchReturnActions requires return: true",
		},
		{
			name:          "matchReturnArgs added by macro without return",
			selectorSpecs: []v1alpha1.KProbeSelector{{Macros: []string{"ret"}}},
			macros:        map[string]v1alpha1.KProbeSelector{"ret": {MatchReturnArgs: returnArgs}},
			wantErr:       "selectors[0]: matchReturnArgs requires return: true",
		},
		{
			name:          "return selectors with return",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchReturnArgs: returnArgs, MatchReturnActions: actions}},
			hasReturn:     true,
		},
		{
			name:          "entry selectors without return",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchActions: actions}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, appendMacrosSelectors(test.selectorSpecs, test.macros))
			err := validateReturnSelectors(test.selectorSpecs, test.hasReturn)
			if test.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.wantErr)
			}
		})
	}
}

func TestKprobeValidationReturnSelectorsWithoutReturn(t *testing.T) {
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "return-selectors-without-return"
spec:
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchReturnArgs:
      - index: 0
        operator: Equal
        values: ["0"]
`

	err := checkCrd(t, crd)
	require.ErrorContains(t, err, "selectors[0]: matchReturnArgs requires return: true")
}

func TestValidateKprobeReturnOverride(t *testing.T) {
	override := []v1alpha1.ActionSelector{{Action: "Post"}, {Action: "Override", ArgError: -1}}
	tests := []struct {
		name          string
		selectorSpecs []v1alpha1.KProbeSelector
		macros        map[string]v1alpha1.KProbeSelector
		wantErr       error
		wantIndex     string
	}{
		{
			name:          "Override in matchReturnActions",
			selectorSpecs: []v1alpha1.KProbeSelector{{}, {MatchReturnActions: override}},
			wantErr:       ErrReturnOverride,
			wantIndex:     "selectors[1].matchReturnActions[1]",
		},
		{
			name:          "Override in matchReturnActions added by macro",
			selectorSpecs: []v1alpha1.KProbeSelector{{Macros: []string{"override"}}},
			macros:        map[string]v1alpha1.KProbeSelector{"override": {MatchReturnActions: override}},
			wantErr:       ErrReturnOverride,
		},
		{
			name:          "Override in matchActions",
			selectorSpecs: []v1alpha1.KProbeSelector{{MatchActions: override, MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Post"}}}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.NoError(t, appendMacrosSelectors(test.selectorSpecs, test.macros))
			err := validateKprobeReturnOverride(test.selectorSpecs)
			require.ErrorIs(t, err, test.wantErr)
			if test.wantIndex != "" {
				require.ErrorContains(t, err, test.wantIndex)
			}
		})
	}
}

func TestKprobeValidationReturnOverride(t *testing.T) {
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "return-override"
spec:
  kprobes:
  - call: "sys_getcpu"
    syscall: true
    return: true
    returnArg:
      index: 0
      type: int
    selectors:
    - matchReturnActions:
      - action: Override
        argError: -1
`

	err := checkCrd(t, crd)
	require.ErrorIs(t, err, ErrReturnOverride)
}

func TestValidateOverrideSecurityZeroArgError(t *testing.T) {
	override := func(argError int32) []v1alpha1.ActionSelector {
		return []v1alpha1.ActionSelector{{Action: "Post"}, {Action: "Override", ArgError: argError}}
	}
	tests := []struct {
		name      string
		funcName  string
		syscall   bool
		sels      []v1alpha1.KProbeSelector
		wantErr   error
		wantIndex string
	}{
		{
			name:      "security_ hook with argError 0",
			funcName:  "security_file_open",
			sels:      []v1alpha1.KProbeSelector{{}, {MatchActions: override(0)}},
			wantErr:   ErrOverrideZeroArgError,
			wantIndex: "selectors[1].matchActions[1]",
		},
		{
			name:     "security_ hook with argError unset",
			funcName: "security_file_open",
			sels:     []v1alpha1.KProbeSelector{{MatchActions: []v1alpha1.ActionSelector{{Action: "Override"}}}},
			wantErr:  ErrOverrideZeroArgError,
		},
		{
			name:     "security_ hook with non-zero argError",
			funcName: "security_file_open",
			sels:     []v1alpha1.KProbeSelector{{MatchActions: override(-1)}},
		},
		{
			name:     "syscall with argError 0",
			funcName: "sys_getcpu",
			syscall:  true,
			sels:     []v1alpha1.KProbeSelector{{MatchActions: override(0)}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.wantErr == nil && (!bpf.HasModifyReturn() || !bpf.HasOverrideHelper()) {
				t.Skip("fmod_ret or bpf_override_return not available")
			}
			spec := &v1alpha1.KProbeSpec{Call: test.funcName, Syscall: test.syscall, Selectors: test.sels}
			err := validateOverride(spec, test.funcName)
			require.ErrorIs(t, err, test.wantErr)
			if test.wantIndex != "" {
				require.ErrorContains(t, err, test.wantIndex)
			}
		})
	}
}

func TestKprobeValidationListWrongSyscallName(t *testing.T) {
	// messed up syscall name in the list
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  lists:
  - name: "syscalls"
    type: "syscalls"
    values:
    - "sys_dupXXX"
  kprobes:
  - call: "list:syscalls"
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationListWrongOverride(t *testing.T) {
	// override on non override-able functions in list
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  lists:
  - name: "syscalls"
    type: "syscalls"
    values:
    - "ksys_read"
    - "ksys_write"
  kprobes:
  - call: "list:syscalls"
    selectors:
    - matchActions:
      - action: Override
        argError: -1
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationListWrongName(t *testing.T) {
	// wrong list name reference in kprobe's call
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  lists:
  - name: "syscalls"
    type: "syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
  kprobes:
  - call: "list:wrongname"
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationListGeneratedSyscallsNotEmpty(t *testing.T) {
	// not empty values for generated syscalls list
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  lists:
  - name: "syscalls"
    type: "generated_syscalls"
    values:
    - "sys_dup"
    - "sys_dup2"
  kprobes:
  - call: "list:syscalls"
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationListGeneratedFtraceNotEmpty(t *testing.T) {
	// not empty values for generated ftrace list
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  lists:
  - name: "ftrace"
    type: "generated_ftrace"
    values:
    - "ksys_read"
    - "ksys_write"
  kprobes:
  - call: "list:ftrace"
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationListGeneratedFtraceNoPattern(t *testing.T) {
	// no pattern specified for generated ftrace list
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  lists:
  - name: "ftrace"
    type: "generated_ftrace"
  kprobes:
  - call: "list:ftrace"
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}
func TestKprobeValidationWrongSyscallName(t *testing.T) {
	// messed up syscall name in kprobe's call
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  kprobes:
  - call: "sys_dupXXX"
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationWrongOverride(t *testing.T) {
	// override on non override-able functions in list
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "list-syscalls"
spec:
  kprobes:
  - call: "ksys_read"
    selectors:
    - matchActions:
      - action: Override
        argError: -1
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeValidationNonSyscallOverride(t *testing.T) {
	// override on non syscall (non override-able) function
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "override-non-syscall"
spec:
  kprobes:
  - call: "close_fd"
    syscall: false
    args:
    - index: 0
      type: "int"
    selectors:
    - matchActions:
      - action: Override
        argError: -2
`

	err := checkCrd(t, crd)
	require.Error(t, err)

}

func forceLargeProgs(t *testing.T) {
	t.Helper()

	origForceLargeProgs := option.Config.ForceLargeProgs
	origForceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceLargeProgs = true
	option.Config.ForceSmallProgs = false
	t.Cleanup(func() {
		option.Config.ForceLargeProgs = origForceLargeProgs
		option.Config.ForceSmallProgs = origForceSmallProgs
	})
}

func TestKprobeValidationReturnArgActionSocketTracking(t *testing.T) {
	forceLargeProgs(t)

	tests := []struct {
		name   string
		action string
	}{
		{name: "tracksock", action: "TrackSock"},
		{name: "untracksock", action: "UntrackSock"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kp := &v1alpha1.KProbeSpec{
				Call:            "sys_dup",
				Syscall:         true,
				Return:          true,
				ReturnArg:       &v1alpha1.KProbeArg{Index: 0, Type: "int"},
				ReturnArgAction: tt.action,
			}
			in := &addKprobeIn{policyName: "return-arg-action-" + tt.name}

			id, err := addKprobe("sys_dup", 0, kp, in, hasMaps{})
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := genericKprobeTable.RemoveEntry(id)
				require.NoError(t, err)
			})
		})
	}
}

func TestKprobeValidationReturnArgActionPost(t *testing.T) {
	forceLargeProgs(t)

	kp := &v1alpha1.KProbeSpec{
		Call:            "sys_dup",
		Syscall:         true,
		Return:          true,
		ReturnArg:       &v1alpha1.KProbeArg{Index: 0, Type: "int"},
		ReturnArgAction: "Post",
	}
	in := &addKprobeIn{policyName: "return-arg-action-post"}

	_, err := addKprobe("sys_dup", 0, kp, in, hasMaps{})
	require.ErrorContains(t, err, "omit returnArgAction or use 'TrackSock'/'UntrackSock'")
}

func TestKprobeValidationReturnArgActionInvalid(t *testing.T) {
	forceLargeProgs(t)

	kp := &v1alpha1.KProbeSpec{
		Call:            "sys_dup",
		Syscall:         true,
		Return:          true,
		ReturnArg:       &v1alpha1.KProbeArg{Index: 0, Type: "int"},
		ReturnArgAction: "Bogus",
	}
	in := &addKprobeIn{policyName: "return-arg-action-invalid"}

	_, err := addKprobe("sys_dup", 0, kp, in, hasMaps{})
	require.ErrorContains(t, err, "ReturnArgAction type 'Bogus' unsupported")
}

func TestKprobeLTOp(t *testing.T) {
	// missing returnArg while having return: true
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "missing-returnarg"
spec:
  kprobes:
  - call: "sys_openat"
    args:
    - index: 0
      type: int
    selectors:
    - matchArgs:
      - index: 0
        operator: "LT"
        values:
        - "0"
`

	err := checkCrd(t, crd)
	if config.EnableLargeProgs() {
		require.NoError(t, err)
	} else {
		require.Error(t, err)
	}
}

func TestKprobeGTOp(t *testing.T) {
	// missing returnArg while having return: true
	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "missing-returnarg"
spec:
  kprobes:
  - call: "sys_openat"
    args:
    - index: 0
      type: int
    selectors:
    - matchArgs:
      - index: 0
        operator: "GT"
        values:
        - "0"
`

	err := checkCrd(t, crd)
	if config.EnableLargeProgs() {
		require.NoError(t, err)
	} else {
		require.Error(t, err)
	}
}

// Test that tracing policy max tags
func TestTracingPolicyTagsMax(t *testing.T) {
	// NB: validation tests require k8s
	build.SkipIfK8sDisabled(t)
	// Ensure that CRD fail if tags > 16
	crd1 := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-install"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    tags: [ "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16", "17" ]
 `

	crd2 := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-install"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
    tags: [ "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16" ]
 `

	crd3 := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "file-install"
spec:
  kprobes:
  - call: "fd_install"
    syscall: false
 `

	_, err := tracingpolicy.FromYAML(crd1)
	require.Error(t, err)

	_, err = tracingpolicy.FromYAML(crd2)
	require.NoError(t, err)

	_, err = tracingpolicy.FromYAML(crd3)
	require.NoError(t, err)
}

func TestKprobeMultiSymbolInstancesFail(t *testing.T) {
	if !kprobeMultiEnabled(false) {
		t.Skip("Test requires kprobe multi")
	}

	crd := `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "multiple-symbols"
spec:
  kprobes:
  - call: sys_prctl
    syscall: true
  - call: sys_prctl
    syscall: true
`

	err := checkCrd(t, crd)
	require.Error(t, err)
}

func TestKprobeMacroOverridePolicyMode(t *testing.T) {
	for _, tc := range []struct {
		name      string
		usesMacro bool
		explicit  string
		want      policyconf.Mode
	}{
		{name: "referenced override", usesMacro: true, want: policyconf.EnforceMode},
		{name: "explicit monitor", usesMacro: true, explicit: "monitor", want: policyconf.MonitorMode},
		{name: "unused override", want: policyconf.MonitorOnlyMode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selector := v1alpha1.KProbeSelector{}
			if tc.usesMacro {
				selector.Macros = []string{"deny"}
			}
			spec := &v1alpha1.TracingPolicySpec{
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "security_file_open",
					Selectors: []v1alpha1.KProbeSelector{selector},
				}},
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{
					"deny": {MatchActions: []v1alpha1.ActionSelector{{Action: "Override", ArgError: -1}}},
				},
			}
			if tc.explicit != "" {
				spec.Options = []v1alpha1.OptionSpec{{Name: "policy-mode", Value: tc.explicit}}
			}
			require.NoError(t, expandMacros(spec))
			info, err := newPolicyInfoFromSpec("", "", "fmodret-macro", policyfilter.NoFilterID, spec, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, info.specOpts.policyMode)
		})
	}
}
