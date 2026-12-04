// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

func TestParseSelectorsObjFeatures(t *testing.T) {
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
		{"substring", sectionTracepoints, tracepoint, substring, []string{"bpf_strnstr", "bpf_strncasestr"}},
		{"sigkill", sectionLsmHooks, lsm, sigkill, []string{largeProgsEnabledProbe, bpf.SignalHelperProbe}},
		{"return signal", sectionUsdts, usdt, returnSignal, []string{largeProgsEnabledProbe, bpf.SignalHelperProbe}},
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
			[]string{bpf.UprobeRegsChangeProbe, bpf.ProbeWriteUserProbe, "bpf_iter_task_vma_new"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// put a selector without requirements first to check indexing
			obj := ParseSelectorsObj(test.section, test.spec, []v1alpha1.KProbeSelector{post, test.sel})
			require.Empty(t, obj.Features(0))

			var got []string
			for _, feat := range obj.Features(1) {
				got = append(got, feat.Name)
			}
			require.Equal(t, test.want, got)
		})
	}
}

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
	hooks, err := ParsePolicyFeatures(spec)
	require.NoError(t, err)
	require.Len(t, hooks, 2)

	names := func(feats []SelectorFeature) []string {
		var ret []string
		for _, f := range feats {
			ret = append(ret, f.Name)
		}
		return ret
	}

	kp := hooks[0]
	require.Equal(t, "kprobes", kp.Section)
	require.Equal(t, 0, kp.Index)
	require.Equal(t, "security_file_open", kp.Name)
	require.Len(t, kp.Selectors, 2)
	require.Empty(t, kp.Selectors[0])
	require.Equal(t, []string{"bpf_strnstr", largeProgsEnabledProbe, bpf.SignalHelperProbe, bpf.FmodRetProbe},
		names(kp.Selectors[1]))
	require.Equal(t, []string{"SubString operator"}, kp.Selectors[1][0].Reasons)
	require.Equal(t, []string{"Override action on a security_ hook"}, kp.Selectors[1][3].Reasons)

	tracepoint := hooks[1]
	require.Equal(t, "tracepoints", tracepoint.Section)
	require.Equal(t, "raw_syscalls/sys_enter", tracepoint.Name)
	require.Empty(t, tracepoint.Selectors)

	// macros are expanded on a copy
	require.Empty(t, spec.KProbes[0].Selectors[1].MatchArgs)
}

func TestSelectorsObjValidate(t *testing.T) {
	obj := &SelectorsObj{
		spec: make([]v1alpha1.KProbeSelector, 2),
		features: map[int][]SelectorFeature{
			1: {
				{
					Name: "available", Fn: func() bool { return true },
					Reasons: []string{"rule A"},
				},
				{
					Name: "missing", Fn: func() bool { return false },
					Reasons: []string{"rule A", "rule B"},
				},
			},
		},
	}
	require.EqualError(t, obj.Validate(),
		"selectors[1]: missing kernel support for required bpf features: missing (rule A; rule B)")

	obj.features[1] = obj.features[1][:1]
	require.NoError(t, obj.Validate())
}

func TestHooksOf(t *testing.T) {
	kprobes := []v1alpha1.KProbeSpec{
		{Call: "sys_a", Selectors: []v1alpha1.KProbeSelector{{}}},
		{Call: "sys_b"},
	}
	hooks := HooksOf(kprobes, func(kp *v1alpha1.KProbeSpec) (string, []v1alpha1.KProbeSelector) {
		return kp.Call, kp.Selectors
	})
	require.Len(t, hooks, 2)
	for i, hook := range hooks {
		require.Equal(t, i, hook.Index)
		require.Equal(t, kprobes[i].Call, hook.Name)
		require.Equal(t, kprobes[i].Selectors, hook.Selectors)
		// Spec points to the item, for the FeatureRule.Hook filters
		require.Same(t, &kprobes[i], hook.Spec)
	}

	require.Empty(t, HooksOf([]v1alpha1.KProbeSpec(nil), func(*v1alpha1.KProbeSpec) (string, []v1alpha1.KProbeSelector) {
		return "", nil
	}))
}
