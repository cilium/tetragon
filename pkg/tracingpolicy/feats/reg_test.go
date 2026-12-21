// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

// noPolicyHooks is a PolicyHooksFunc listing no hooks, to register sections
// in tests.
func noPolicyHooks(*v1alpha1.TracingPolicySpec) []PolicyHook { return nil }

// withTestRegistry replaces the registry for the duration of the test with
// a copy of the OSS one if oss is true, or with an empty one.
func withTestRegistry(t *testing.T, oss bool) {
	savedReg := registry
	t.Cleanup(func() { registry = savedReg })
	registry = newFeatureRegistry()
	if oss {
		registry.policyHooks = slices.Clone(savedReg.policyHooks)
		registry.globalRules = slices.Clone(savedReg.globalRules)
		for section, rules := range savedReg.sectionRules {
			registry.sectionRules[section] = slices.Clone(rules)
		}
		for section, rules := range savedReg.hookRules {
			registry.hookRules[section] = slices.Clone(rules)
		}
	}
}

func TestSelectorFeaturesReasons(t *testing.T) {
	sel := v1alpha1.KProbeSelector{
		MatchArgs: []v1alpha1.ArgSelector{{Operator: "SubString"}},
		MatchActions: []v1alpha1.ActionSelector{
			{Action: "Override", SoPath: "/lib/libfoo.so", ArgNewSymbol: "foo"},
		},
	}
	uprobe := &v1alpha1.UProbeSpec{Path: "/bin/true"}
	var got []string
	for _, f := range selectorFeatures("uprobes", uprobe, &sel) {
		got = append(got, f.String())
	}
	require.Equal(t, []string{
		// Only global features are available in this package since others
		// are registered by each sensor init() function in the pkg/sensors/tracing package
		bpf.SubStringKfuncProbe + " (SubString operator)",
	}, got)

	// The same feature required by two rules is listed once, with both
	// reasons, the global rules first.
	withTestRegistry(t, false)
	RegisterPolicyHooks("uprobes", noPolicyHooks)
	RegisterFeatureRule("uprobes", FeatureRule{
		Desc: "rule B", Match: selectors.HasSODynamic, Feats: []bpf.FeatureProbe{bpf.UprobeRegsChangeFeature},
	})
	RegisterGlobalFeatureRule(FeatureRule{
		Desc: "rule A", Match: selectors.HasOverride, Feats: []bpf.FeatureProbe{bpf.UprobeRegsChangeFeature},
	})
	feats := selectorFeatures("uprobes", uprobe, &sel)
	require.Len(t, feats, 1)
	require.Equal(t, []string{"rule A", "rule B"}, feats[0].Reasons)
	// the rules of a section don't apply to the others
	feats = selectorFeatures("kprobes", &v1alpha1.KProbeSpec{}, &sel)
	require.Len(t, feats, 1)
	require.Equal(t, []string{"rule A"}, feats[0].Reasons)
}

func TestFeatureRuleHook(t *testing.T) {
	withTestRegistry(t, false)
	RegisterPolicyHooks("uprobes", noPolicyHooks)
	RegisterFeatureRule("uprobes", FeatureRule{
		Desc:  "Set action on a /bin/foo uprobe",
		Hook:  func(spec any) bool { return spec.(*v1alpha1.UProbeSpec).Path == "/bin/foo" },
		Match: selectors.HasSet,
		Feats: []bpf.FeatureProbe{bpf.UprobeRegsChangeFeature},
	})
	sel := v1alpha1.KProbeSelector{MatchActions: []v1alpha1.ActionSelector{{Action: "Set"}}}
	require.Len(t, selectorFeatures("uprobes", &v1alpha1.UProbeSpec{Path: "/bin/foo"}, &sel), 1)
	require.Empty(t, selectorFeatures("uprobes", &v1alpha1.UProbeSpec{Path: "/bin/bar"}, &sel))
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

func TestHookFeatureRule(t *testing.T) {
	withTestRegistry(t, false)
	RegisterPolicyHooks("kprobes", noPolicyHooks)
	RegisterHookFeatureRule("kprobes", HookFeatureRule{
		Desc:  "kprobe",
		Feats: []bpf.FeatureProbe{bpf.KprobeMultiFeature},
	})
	RegisterHookFeatureRule("kprobes", HookFeatureRule{
		Desc:  "return probe",
		Match: func(spec any) bool { return spec.(*v1alpha1.KProbeSpec).Return },
		Feats: []bpf.FeatureProbe{bpf.KprobeMultiFeature, bpf.LargeProgsFeature},
	})

	names := func(feats []Feature) []string {
		var ret []string
		for _, f := range feats {
			ret = append(ret, f.String())
		}
		return ret
	}
	require.Equal(t, []string{bpf.KprobeMultiProbe + " (kprobe)"},
		names(hookFeatures("kprobes", &v1alpha1.KProbeSpec{})))
	require.Equal(t, []string{bpf.KprobeMultiProbe + " (kprobe; return probe)", bpf.LargeProgsProbe + " (return probe)"},
		names(hookFeatures("kprobes", &v1alpha1.KProbeSpec{Return: true})))
	// the rules of a section don't apply to the others
	require.Empty(t, hookFeatures("uprobes", &v1alpha1.UProbeSpec{}))
}

func TestAnyFeature(t *testing.T) {
	yes := bpf.FeatureProbe{Name: "yes", Fn: func() bool { return true }}
	no := bpf.FeatureProbe{Name: "no", Fn: func() bool { return false }}

	require.Equal(t, "no", AnyFeature(no).Name)

	f := Feature{FeatureProbe: AnyFeature(no, yes)}
	require.Equal(t, "no|yes", f.Name)
	require.True(t, f.Fn())
	require.Equal(t, []string{"no", "yes"}, f.Alternatives())
	require.False(t, AnyFeature(no, no).Fn())

	require.Equal(t, []string{"yes"}, (&Feature{FeatureProbe: yes}).Alternatives())
}

func TestLargeProgsGlobalFeatureRules(t *testing.T) {
	arg := v1alpha1.ArgSelector{Index: 0, Operator: "Equal", Values: []string{"1"}}
	for _, test := range []struct {
		desc string
		sel  v1alpha1.KProbeSelector
	}{
		{"matchCmdArgs selector", v1alpha1.KProbeSelector{MatchCmdArgs: []v1alpha1.CmdArgSelector{{Operator: "Equal"}}}},
		{"matchStates selector", v1alpha1.KProbeSelector{MatchStates: []v1alpha1.StateSelector{{Name: "s"}}}},
		{"matchNamespaceChanges selector", v1alpha1.KProbeSelector{
			MatchNamespaceChanges: []v1alpha1.NamespaceChangesSelector{{Operator: "In"}},
		}},
		{"matchUserCallers selector", v1alpha1.KProbeSelector{MatchUserCallers: []v1alpha1.UserCallerSelector{{Symbol: "main"}}}},
		{"more than one argument filter", v1alpha1.KProbeSelector{MatchArgs: []v1alpha1.ArgSelector{arg, arg}}},
		{"more than 4 matchNamespaces", v1alpha1.KProbeSelector{MatchNamespaces: make([]v1alpha1.NamespaceSelector, 5)}},
		{"GT, LT or CapabilitiesGained operator", v1alpha1.KProbeSelector{MatchArgs: []v1alpha1.ArgSelector{{Operator: "GT"}}}},
		{"Prefix, NotPrefix, Postfix or NotPostfix matchBinaries operator", v1alpha1.KProbeSelector{
			MatchBinaries: []v1alpha1.BinarySelector{{Operator: "NotPostfix"}},
		}},
	} {
		t.Run(test.desc, func(t *testing.T) {
			got := selectorFeatures("kprobes", &v1alpha1.KProbeSpec{}, &test.sel)
			require.Len(t, got, 1)
			require.Equal(t, LargeProgsEnabledFeature.Name, got[0].Name)
			require.Equal(t, []string{test.desc}, got[0].Reasons)
		})
	}
}
