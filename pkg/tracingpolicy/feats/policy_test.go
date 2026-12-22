// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

func TestPolicyFeaturesValidate(t *testing.T) {
	withTestRegistry(t, false)
	RegisterPolicyHooks("kprobes", func(spec *v1alpha1.TracingPolicySpec) []PolicyHook {
		return HooksOf(spec.KProbes, func(kp *v1alpha1.KProbeSpec) (string, []v1alpha1.KProbeSelector) {
			return kp.Call, kp.Selectors
		})
	})
	missing := bpf.FeatureProbe{Name: "missing", Fn: func() bool { return false }}
	RegisterHookFeatureRule("kprobes", HookFeatureRule{
		Desc:  "return probe",
		Match: func(spec any) bool { return spec.(*v1alpha1.KProbeSpec).Return },
		Feats: []bpf.FeatureProbe{missing},
	})
	RegisterFeatureRule("kprobes", FeatureRule{
		Desc:  "Set action",
		Match: selectors.HasSet,
		Feats: []bpf.FeatureProbe{missing},
	})

	spec := &v1alpha1.TracingPolicySpec{
		SelectorsMacros: map[string]v1alpha1.KProbeSelector{
			"set": {MatchActions: []v1alpha1.ActionSelector{{Action: "Set"}}},
		},
		KProbes: []v1alpha1.KProbeSpec{
			{Call: "a", Selectors: []v1alpha1.KProbeSelector{{}}},
			{Call: "b", Return: true},
			{Call: "c", Selectors: []v1alpha1.KProbeSelector{{}, {Macros: []string{"set"}}}},
		},
	}
	pf, err := ParsePolicyFeatures(spec)
	require.NoError(t, err)
	// the macros are expanded in place, and consumed
	require.Len(t, spec.KProbes[2].Selectors[1].MatchActions, 1)
	require.Empty(t, spec.KProbes[2].Selectors[1].Macros)
	require.EqualError(t, pf.Validate(),
		"kprobes[1] (b): missing kernel support for required bpf features: missing (return probe)\n"+
			"kprobes[2] (c): selectors[1]: missing kernel support for required bpf features: missing (Set action)")

	spec.KProbes = spec.KProbes[:1]
	pf, err = ParsePolicyFeatures(spec)
	require.NoError(t, err)
	require.NoError(t, pf.Validate())

	spec.KProbes[0].Selectors[0].Macros = []string{"undefined"}
	_, err = ParsePolicyFeatures(spec)
	require.EqualError(t, err, "spec.kprobes[0]: undefined macro 'undefined'")
}
