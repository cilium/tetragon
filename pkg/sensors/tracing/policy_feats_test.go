// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/tracingpolicy"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/tracingpolicy/feats"
)

// policyWithHook returns a policy spec with a single hook in section, a copy
// of spec, with sels as selectors.
func policyWithHook(t *testing.T, section string, spec any, sels ...v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec {
	switch section {
	case sectionKprobes, sectionFentries:
		kp := *spec.(*v1alpha1.KProbeSpec)
		kp.Selectors = sels
		if section == sectionFentries {
			return &v1alpha1.TracingPolicySpec{Fentries: []v1alpha1.KProbeSpec{kp}}
		}
		return &v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{kp}}
	case sectionTracepoints:
		tp := *spec.(*v1alpha1.TracepointSpec)
		tp.Selectors = sels
		return &v1alpha1.TracingPolicySpec{Tracepoints: []v1alpha1.TracepointSpec{tp}}
	case sectionLsmHooks:
		lsm := *spec.(*v1alpha1.LsmHookSpec)
		lsm.Selectors = sels
		return &v1alpha1.TracingPolicySpec{LsmHooks: []v1alpha1.LsmHookSpec{lsm}}
	case sectionUprobes:
		up := *spec.(*v1alpha1.UProbeSpec)
		up.Selectors = sels
		return &v1alpha1.TracingPolicySpec{UProbes: []v1alpha1.UProbeSpec{up}}
	case sectionUsdts:
		us := *spec.(*v1alpha1.UsdtSpec)
		us.Selectors = sels
		return &v1alpha1.TracingPolicySpec{Usdts: []v1alpha1.UsdtSpec{us}}
	}
	t.Fatalf("unknown section %q", section)
	return nil
}

// This is not in the feats package because it needs to rely on each sensor
// init() function to call feats.RegisterPolicyHooks and feats.RegisterFeatureRule.
func TestSelectorFeatures(t *testing.T) {
	override := v1alpha1.KProbeSelector{
		MatchActions: []v1alpha1.ActionSelector{{Action: "Override", ArgError: -1}},
	}
	soDynamicOverride := v1alpha1.KProbeSelector{
		MatchActions: []v1alpha1.ActionSelector{{Action: "Override", SoPath: "/lib/libfoo.so", ArgNewSymbol: "foo"}},
	}
	returnOverride := v1alpha1.KProbeSelector{
		MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Override"}},
	}
	set := v1alpha1.KProbeSelector{
		MatchActions: []v1alpha1.ActionSelector{{Action: "Set", ArgIndex: 0, ArgValue: 1}},
	}
	sigkill := v1alpha1.KProbeSelector{
		MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}},
	}
	returnSignal := v1alpha1.KProbeSelector{
		MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Signal", ArgSig: 9}},
	}
	substring := v1alpha1.KProbeSelector{
		MatchArgs:       []v1alpha1.ArgSelector{{Operator: "SubString"}},
		MatchReturnArgs: []v1alpha1.ArgSelector{{Operator: "SubStringIgnCase"}},
	}
	post := v1alpha1.KProbeSelector{
		MatchActions: []v1alpha1.ActionSelector{{Action: "Post"}},
	}
	matchCEL := v1alpha1.KProbeSelector{
		MatchCEL: &v1alpha1.CELExprSelector{Expr: "arg0 == int32(0)"},
	}
	celExpr := v1alpha1.KProbeSelector{
		MatchArgs: []v1alpha1.ArgSelector{{Operator: "CelExpr", Values: []string{"arg0 == int32(0)"}}},
	}

	kprobe := &v1alpha1.KProbeSpec{Call: "dentry_open"}
	syscall := &v1alpha1.KProbeSpec{Call: "sys_execve", Syscall: true}
	security := &v1alpha1.KProbeSpec{Call: "security_bprm_check"}
	// security_ takes precedence, like in validateOverride
	securitySyscall := &v1alpha1.KProbeSpec{Call: "security_bprm_check", Syscall: true}
	tracepoint := &v1alpha1.TracepointSpec{Subsystem: "raw_syscalls", Event: "sys_enter"}
	uprobe := &v1alpha1.UProbeSpec{Path: "/bin/true"}
	usdt := &v1alpha1.UsdtSpec{Path: "/bin/true"}
	lsm := &v1alpha1.LsmHookSpec{Hook: "file_open"}

	tests := []struct {
		name    string
		section string
		spec    any
		sel     v1alpha1.KProbeSelector
		want    []string
	}{
		{"no requirements", sectionKprobes, kprobe, post, nil},
		{"substring", sectionTracepoints, tracepoint, substring, []string{bpf.SubStringKfuncProbe, bpf.SubStringCaseKfuncProbe}},
		{"sigkill", sectionLsmHooks, lsm, sigkill, []string{feats.LargeProgsEnabledFeature.Name, bpf.SignalHelperProbe}},
		{"matchCEL", sectionKprobes, kprobe, matchCEL, []string{feats.LargeProgsEnabledFeature.Name, bpf.MixBPFAndTailCallsProbe}},
		{"CelExpr operator", sectionUprobes, uprobe, celExpr, []string{feats.LargeProgsEnabledFeature.Name, bpf.MixBPFAndTailCallsProbe}},
		{"return signal", sectionUsdts, usdt, returnSignal, []string{feats.LargeProgsEnabledFeature.Name, bpf.SignalHelperProbe}},
		{"override on syscall kprobe", sectionKprobes, syscall, override, []string{bpf.OverrideReturnProbe}},
		{"override on security kprobe", sectionKprobes, security, override, []string{bpf.FmodRetProbe}},
		{"override on security syscall kprobe", sectionKprobes, securitySyscall, override, []string{bpf.FmodRetProbe}},
		{"override on plain kprobe", sectionKprobes, kprobe, override, nil},
		// the kprobe rules don't apply to fentries
		{"override on security fentry", sectionFentries, security, override, nil},
		{"override on uprobe", sectionUprobes, uprobe, override, []string{bpf.UprobeRegsChangeProbe}},
		{"return override on uprobe", sectionUprobes, uprobe, returnOverride, []string{bpf.UprobeRegsChangeProbe}},
		{"set on uprobe", sectionUprobes, uprobe, set, []string{bpf.UprobeRegsChangeProbe}},
		{"set on usdt", sectionUsdts, usdt, set, nil},
		{"sopath override on uprobe", sectionUprobes, uprobe, soDynamicOverride,
			[]string{bpf.UprobeRegsChangeProbe, bpf.ProbeWriteUserProbe, bpf.IterTaskVMANew}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// put a selector without requirements first to check indexing
			hooks, err := feats.ParsePolicyFeatures(policyWithHook(t, test.section, test.spec, post, test.sel))
			require.NoError(t, err)
			require.Len(t, hooks, 1)
			require.Len(t, hooks[0].Selectors, 2)
			require.Empty(t, hooks[0].Selectors[0])

			var got []string
			for _, feat := range hooks[0].Selectors[1] {
				got = append(got, feat.Name)
			}
			require.Equal(t, test.want, got)
		})
	}
}

// Same comment as TestSelectorFeatures applies
func TestParsePolicyFeatures(t *testing.T) {
	tp, err := tracingpolicy.FromYAML(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: features
spec:
  selectorsMacros:
    etc:
      matchArgs:
      - index: 0
        operator: SubString
        values: ["/etc"]
  kprobes:
  - call: "security_file_open"
    syscall: false
    args:
    - index: 0
      type: file
    selectors:
    - matchActions:
      - action: Post
    - macros: ["etc"]
      matchActions:
      - action: Sigkill
      - action: Override
        argError: -1
  tracepoints:
  - subsystem: "raw_syscalls"
    event: "sys_enter"
`)
	require.NoError(t, err)

	spec := tp.TpSpec()
	hooks, err := feats.ParsePolicyFeatures(spec)
	require.NoError(t, err)
	require.Len(t, hooks, 2)
	// the macros are expanded in place, and consumed
	require.Len(t, spec.KProbes[0].Selectors[1].MatchArgs, 1)
	require.Empty(t, spec.KProbes[0].Selectors[1].Macros)

	names := func(feats []feats.Feature) []string {
		var ret []string
		for _, f := range feats {
			ret = append(ret, f.Name)
		}
		return ret
	}

	kp := hooks[0]
	require.Equal(t, sectionKprobes, kp.Section)
	require.Equal(t, 0, kp.Index)
	require.Equal(t, "security_file_open", kp.Name)
	require.Len(t, kp.Selectors, 2)
	require.Empty(t, kp.Selectors[0])
	require.Equal(t, []string{bpf.SubStringKfuncProbe, feats.LargeProgsEnabledFeature.Name, bpf.SignalHelperProbe, bpf.FmodRetProbe},
		names(kp.Selectors[1]))
	require.Equal(t, []string{"SubString operator"}, kp.Selectors[1][0].Reasons)
	require.Equal(t, []string{"Override action on a security_ hook"}, kp.Selectors[1][3].Reasons)

	tracepoint := hooks[1]
	require.Equal(t, sectionTracepoints, tracepoint.Section)
	require.Equal(t, "raw_syscalls/sys_enter", tracepoint.Name)
	require.Empty(t, tracepoint.Selectors)

	// parsing the spec again gives the same features
	again, err := feats.ParsePolicyFeatures(spec)
	require.NoError(t, err)
	require.Len(t, again, 2)
	require.Equal(t, names(kp.Selectors[1]), names(again[0].Selectors[1]))
}

// Same comment as TestSelectorFeatures applies
func TestParsePolicyHookFeatures(t *testing.T) {
	resolveArg := v1alpha1.KProbeArg{Index: 0, Type: "int", Resolve: "f_inode.i_ino"}
	ptRegsData := v1alpha1.KProbeArg{Type: "string", Source: "pt_regs", Resolve: "rdi"}
	currentTaskData := v1alpha1.KProbeArg{Type: "int", Source: "current_task", Resolve: "pid"}
	stringArg := v1alpha1.KProbeArg{Index: 0, Type: "string"}
	resolvedStringArg := v1alpha1.KProbeArg{Index: 0, Type: "string", Resolve: "name"}
	syscalls := []v1alpha1.ListSpec{{Name: "syscalls", Type: "syscalls", Values: []string{"sys_dup"}}}
	fmodRet := []v1alpha1.OptionSpec{{Name: "override-method", Value: "fmod-ret"}}
	overrideReturn := []v1alpha1.OptionSpec{{Name: "override-method", Value: "override-return"}}
	anyOverride := feats.AnyFeature(bpf.OverrideReturnFeature, bpf.FmodRetSyscallFeature).Name

	tests := []struct {
		name string
		spec v1alpha1.TracingPolicySpec
		want []string
	}{
		{"kprobe", v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{{Call: "fd_install"}}}, nil},
		{"kprobe returnArgAction", v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{
			{Call: "fd_install", ReturnArgAction: "TrackSock"},
		}}, []string{feats.LargeProgsEnabledFeature.Name}},
		{"kprobe resolve", v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{
			{Call: "fd_install", Args: []v1alpha1.KProbeArg{resolveArg}},
		}}, []string{bpf.LargeProgsProbe}},
		{"kprobe current_task data", v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{
			{Call: "fd_install", Data: []v1alpha1.KProbeArg{currentTaskData}},
		}}, []string{bpf.LargeProgsProbe}},
		{"kprobe pt_regs data", v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{
			{Call: "fd_install", Data: []v1alpha1.KProbeArg{ptRegsData}},
		}}, nil},
		{"fentry", v1alpha1.TracingPolicySpec{Fentries: []v1alpha1.KProbeSpec{{Call: "fd_install"}}},
			[]string{bpf.Fentry}},
		{"fentry return", v1alpha1.TracingPolicySpec{Fentries: []v1alpha1.KProbeSpec{
			{Call: "fd_install", Return: true, Args: []v1alpha1.KProbeArg{resolveArg}},
		}}, []string{bpf.LargeProgsProbe, bpf.Fentry, bpf.GetFuncRet}},
		{"fentry returnCopy", v1alpha1.TracingPolicySpec{Fentries: []v1alpha1.KProbeSpec{
			{Call: "fd_install", Args: []v1alpha1.KProbeArg{{Index: 1, Type: "char_buf", ReturnCopy: true}}},
		}}, []string{bpf.Fentry, bpf.GetFuncRet}},
		{"lsm", v1alpha1.TracingPolicySpec{LsmHooks: []v1alpha1.LsmHookSpec{{Hook: "file_open"}}},
			[]string{bpf.LsmProbe, feats.LargeProgsEnabledFeature.Name}},
		{"lsm resolve", v1alpha1.TracingPolicySpec{LsmHooks: []v1alpha1.LsmHookSpec{
			{Hook: "file_open", Args: []v1alpha1.KProbeArg{resolveArg}},
		}}, []string{bpf.LsmProbe, feats.LargeProgsEnabledFeature.Name, bpf.LargeProgsProbe}},
		{"tracepoint resolve", v1alpha1.TracingPolicySpec{Tracepoints: []v1alpha1.TracepointSpec{
			{Subsystem: "syscalls", Event: "sys_enter_openat", Args: []v1alpha1.KProbeArg{resolveArg}},
		}}, []string{bpf.LargeProgsProbe}},
		{"uprobe string arg", v1alpha1.TracingPolicySpec{UProbes: []v1alpha1.UProbeSpec{
			{Path: "/bin/true", Args: []v1alpha1.KProbeArg{stringArg}},
		}}, []string{bpf.CopyFromUserStr}},
		// the type of resolved arguments comes from BTF
		{"uprobe resolved string arg", v1alpha1.TracingPolicySpec{UProbes: []v1alpha1.UProbeSpec{
			{Path: "/bin/true", Args: []v1alpha1.KProbeArg{resolvedStringArg}},
		}}, nil},
		{"uprobe data", v1alpha1.TracingPolicySpec{UProbes: []v1alpha1.UProbeSpec{
			{Path: "/bin/true", Data: []v1alpha1.KProbeArg{ptRegsData, currentTaskData}},
		}}, []string{bpf.CopyFromUserStr, bpf.LargeProgsProbe}},
		{"usdt string arg", v1alpha1.TracingPolicySpec{Usdts: []v1alpha1.UsdtSpec{
			{Path: "/bin/true", Args: []v1alpha1.KProbeArg{stringArg}},
		}}, []string{bpf.CopyFromUserStr}},
		{"enforcer", v1alpha1.TracingPolicySpec{Enforcers: []v1alpha1.EnforcerSpec{{Calls: []string{"sys_dup"}}}},
			[]string{bpf.SignalHelperProbe, anyOverride}},
		{"enforcer override-return", v1alpha1.TracingPolicySpec{
			Options:   overrideReturn,
			Enforcers: []v1alpha1.EnforcerSpec{{Calls: []string{"list:syscalls"}}},
			Lists:     syscalls,
		}, []string{bpf.SignalHelperProbe, bpf.OverrideReturnProbe}},
		{"enforcer fmod-ret", v1alpha1.TracingPolicySpec{
			Options:   fmodRet,
			Enforcers: []v1alpha1.EnforcerSpec{{Calls: []string{"list:syscalls"}}},
			Lists:     syscalls,
		}, []string{bpf.SignalHelperProbe, bpf.FmodRetProbe, bpf.FmodRetSyscallProbe}},
		{"enforcer security", v1alpha1.TracingPolicySpec{Enforcers: []v1alpha1.EnforcerSpec{
			{Calls: []string{"security_bprm_check"}},
		}}, []string{bpf.SignalHelperProbe, bpf.FmodRetProbe}},
		{"enforcer security and syscall", v1alpha1.TracingPolicySpec{Enforcers: []v1alpha1.EnforcerSpec{
			{Calls: []string{"security_bprm_check", "sys_dup"}},
		}}, []string{bpf.SignalHelperProbe, bpf.FmodRetProbe, bpf.FmodRetSyscallProbe}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hooks, err := feats.ParsePolicyFeatures(&test.spec)
			require.NoError(t, err)
			require.Len(t, hooks, 1)
			var got []string
			for _, feat := range hooks[0].Features {
				got = append(got, feat.Name)
			}
			require.Equal(t, test.want, got)
		})
	}
}
