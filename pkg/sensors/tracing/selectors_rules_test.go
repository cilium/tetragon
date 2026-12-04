// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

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
// a copy of the OSS one if oss is true, or with an empty one, and allows
// registering to it.
func withTestRegistry(t *testing.T, oss bool) {
	savedReg, savedUsed := registry, registryUsed.Load()
	t.Cleanup(func() {
		registry = savedReg
		registryUsed.Store(savedUsed)
	})
	registry = featureRegistry{sectionRules: map[string][]FeatureRule{}}
	if oss {
		registry.policyHooks = slices.Clone(savedReg.policyHooks)
		registry.defaultRules = slices.Clone(savedReg.defaultRules)
		for section, rules := range savedReg.sectionRules {
			registry.sectionRules[section] = slices.Clone(rules)
		}
	}
	registryUsed.Store(false)
}

// sections returns the registered sections of the policy spec, in
// registration order, and marks the registry used.
func sections() []string {
	reg := useRegistry()
	ret := make([]string, 0, len(reg.policyHooks))
	for _, ph := range reg.policyHooks {
		ret = append(ret, ph.section)
	}
	return ret
}

// The sensors register their sections from their init(), which run in file
// name order.
func TestOSSSections(t *testing.T) {
	require.Equal(t, []string{
		"fentries", "kprobes", "lsmhooks", "tracepoints", "uprobes", "usdts",
	}, sections())
}

func TestRegisterPanics(t *testing.T) {
	feats := []bpf.FeatureProbe{bpf.SignalHelperFeature}
	rule := func(desc string) FeatureRule {
		return FeatureRule{Desc: desc, Match: selectors.HasSignalAction, Feats: feats}
	}

	withTestRegistry(t, false)
	RegisterPolicyHooks("foo", noPolicyHooks)
	RegisterDefaultFeatureRule(rule("rule A"))
	RegisterFeatureRule("foo", rule("rule B"))

	for name, register := range map[string]func(){
		"empty section":     func() { RegisterPolicyHooks("", noPolicyHooks) },
		"nil policy hooks":  func() { RegisterPolicyHooks("bar", nil) },
		"duplicate section": func() { RegisterPolicyHooks("foo", noPolicyHooks) },
		"unknown section":   func() { RegisterFeatureRule("bar", rule("rule C")) },
		"no desc":           func() { RegisterDefaultFeatureRule(rule("")) },
		"no match":          func() { RegisterDefaultFeatureRule(FeatureRule{Desc: "rule C", Feats: feats}) },
		"no feats":          func() { RegisterDefaultFeatureRule(FeatureRule{Desc: "rule C", Match: selectors.HasSet}) },
		"feature without Fn": func() {
			RegisterDefaultFeatureRule(FeatureRule{
				Desc: "rule C", Match: selectors.HasSet, Feats: []bpf.FeatureProbe{{Name: "foo"}},
			})
		},
		"duplicate default rule":        func() { RegisterDefaultFeatureRule(rule("rule A")) },
		"duplicate rule across section": func() { RegisterDefaultFeatureRule(rule("rule B")) },
		"duplicate section rule":        func() { RegisterFeatureRule("foo", rule("rule A")) },
	} {
		require.Panics(t, register, name)
	}

	// once used, the registry can't be registered to anymore
	require.Equal(t, []string{"foo"}, sections())
	require.Panics(t, func() { RegisterPolicyHooks("bar", noPolicyHooks) })
	require.Panics(t, func() { RegisterDefaultFeatureRule(rule("rule C")) })
	require.Panics(t, func() { RegisterFeatureRule("foo", rule("rule C")) })

	// invalid arguments are reported first
	require.PanicsWithValue(t, "tracing: empty policy section", func() { RegisterPolicyHooks("", noPolicyHooks) })
	require.PanicsWithValue(t, `tracing: nil policy hooks function for section "bar"`, func() { RegisterPolicyHooks("bar", nil) })
	require.PanicsWithValue(t, "tracing: feature rule without Desc", func() { RegisterDefaultFeatureRule(rule("")) })
	require.PanicsWithValue(t, "tracing: feature rule without Desc", func() { RegisterFeatureRule("foo", rule("")) })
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
	for _, f := range selectorFeatures(sectionUprobes, uprobe, &sel) {
		got = append(got, f.String())
	}
	require.Equal(t, []string{
		"bpf_strnstr (SubString operator)",
		"uprobe_regs_change (Override, return Override or Set action on a uprobe)",
		"probe_write_user (Override action with sopath on a uprobe)",
		"bpf_iter_task_vma_new (Override action with sopath on a uprobe)",
	}, got)

	// The same feature required by two rules is listed once, with both
	// reasons, the default rules first.
	withTestRegistry(t, false)
	RegisterPolicyHooks(sectionUprobes, noPolicyHooks)
	RegisterFeatureRule(sectionUprobes, FeatureRule{
		Desc: "rule B", Match: IsSODynamic, Feats: []bpf.FeatureProbe{bpf.UprobeRegsChangeFeature},
	})
	RegisterDefaultFeatureRule(FeatureRule{
		Desc: "rule A", Match: selectors.HasOverride, Feats: []bpf.FeatureProbe{bpf.UprobeRegsChangeFeature},
	})
	feats := selectorFeatures(sectionUprobes, uprobe, &sel)
	require.Len(t, feats, 1)
	require.Equal(t, []string{"rule A", "rule B"}, feats[0].Reasons)
	// the rules of a section don't apply to the others
	feats = selectorFeatures(sectionKprobes, &v1alpha1.KProbeSpec{}, &sel)
	require.Len(t, feats, 1)
	require.Equal(t, []string{"rule A"}, feats[0].Reasons)
}

func TestFeatureRuleHook(t *testing.T) {
	withTestRegistry(t, false)
	RegisterPolicyHooks(sectionUprobes, noPolicyHooks)
	RegisterFeatureRule(sectionUprobes, FeatureRule{
		Desc:  "Set action on a /bin/foo uprobe",
		Hook:  func(spec any) bool { return spec.(*v1alpha1.UProbeSpec).Path == "/bin/foo" },
		Match: selectors.HasSet,
		Feats: []bpf.FeatureProbe{bpf.UprobeRegsChangeFeature},
	})
	sel := v1alpha1.KProbeSelector{MatchActions: []v1alpha1.ActionSelector{{Action: "Set"}}}
	require.Len(t, selectorFeatures(sectionUprobes, &v1alpha1.UProbeSpec{Path: "/bin/foo"}, &sel), 1)
	require.Empty(t, selectorFeatures(sectionUprobes, &v1alpha1.UProbeSpec{Path: "/bin/bar"}, &sel))
}

// Another module can register its own sections, with their policy hooks and
// rules, next to the OSS ones.
func TestRegisterOtherModule(t *testing.T) {
	withTestRegistry(t, true)
	// e.g. a section of the policy spec of the other module
	RegisterPolicyHooks("foos", func(spec *v1alpha1.TracingPolicySpec) []PolicyHook {
		return HooksOf(spec.KProbes, func(kp *v1alpha1.KProbeSpec) (string, []v1alpha1.KProbeSelector) {
			return "foo", kp.Selectors
		})
	})
	RegisterFeatureRule("foos", FeatureRule{
		Desc:  "Set action on a foo",
		Match: selectors.HasSet,
		Feats: Kfuncs("bpf_foo"),
	})

	spec := &v1alpha1.TracingPolicySpec{KProbes: []v1alpha1.KProbeSpec{{
		Call: "sys_foo", Syscall: true,
		Selectors: []v1alpha1.KProbeSelector{{
			MatchActions: []v1alpha1.ActionSelector{{Action: "Set"}, {Action: "Sigkill"}},
		}},
	}}}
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
	// the OSS kprobe, the Set rule is not for kprobes
	require.Equal(t, "kprobes", hooks[0].Section)
	require.Equal(t, []string{largeProgsEnabledProbe, bpf.SignalHelperProbe}, names(hooks[0].Selectors[0]))
	// the other module hook, with the default and its own rules
	require.Equal(t, "foos", hooks[1].Section)
	require.Equal(t, []string{largeProgsEnabledProbe, bpf.SignalHelperProbe, "bpf_foo"}, names(hooks[1].Selectors[0]))
}
