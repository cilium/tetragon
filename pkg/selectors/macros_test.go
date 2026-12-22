// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package selectors

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func TestExpandPolicyMacrosByHook(t *testing.T) {
	for _, test := range []struct {
		name         string
		addHook      func(*v1alpha1.TracingPolicySpec, []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector
		matchCmdArgs []v1alpha1.CmdArgSelector
	}{
		{
			name: "kprobe",
			addHook: func(spec *v1alpha1.TracingPolicySpec, selectors []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector {
				spec.KProbes = []v1alpha1.KProbeSpec{{Selectors: selectors}}
				return &spec.KProbes[0].Selectors
			},
		},
		{
			name: "fentry",
			addHook: func(spec *v1alpha1.TracingPolicySpec, selectors []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector {
				spec.Fentries = []v1alpha1.KProbeSpec{{Selectors: selectors}}
				return &spec.Fentries[0].Selectors
			},
		},
		{
			name: "uprobe",
			addHook: func(spec *v1alpha1.TracingPolicySpec, selectors []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector {
				spec.UProbes = []v1alpha1.UProbeSpec{{Selectors: selectors}}
				return &spec.UProbes[0].Selectors
			},
		},
		{
			name: "tracepoint",
			addHook: func(spec *v1alpha1.TracingPolicySpec, selectors []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector {
				spec.Tracepoints = []v1alpha1.TracepointSpec{{Selectors: selectors}}
				return &spec.Tracepoints[0].Selectors
			},
			matchCmdArgs: []v1alpha1.CmdArgSelector{{Index: 1, Operator: "Equal", Values: []string{"secondArg"}}},
		},
		{
			name: "lsm",
			addHook: func(spec *v1alpha1.TracingPolicySpec, selectors []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector {
				spec.LsmHooks = []v1alpha1.LsmHookSpec{{Selectors: selectors}}
				return &spec.LsmHooks[0].Selectors
			},
		},
		{
			name: "usdt",
			addHook: func(spec *v1alpha1.TracingPolicySpec, selectors []v1alpha1.KProbeSelector) *[]v1alpha1.KProbeSelector {
				spec.Usdts = []v1alpha1.UsdtSpec{{Selectors: selectors}}
				return &spec.Usdts[0].Selectors
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			const macroName = "process-filter"
			macro := v1alpha1.KProbeSelector{
				Label:        "macro-label",
				MatchPIDs:    []v1alpha1.PIDSelector{{Operator: "In", Values: []uint32{42}}},
				MatchCmdArgs: test.matchCmdArgs,
			}
			spec := v1alpha1.TracingPolicySpec{
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{macroName: macro},
			}

			inline := v1alpha1.KProbeSelector{Label: "inline-only"}
			ref := v1alpha1.KProbeSelector{Label: "explicit-label", Macros: []string{macroName}}
			actual := test.addHook(&spec, []v1alpha1.KProbeSelector{inline, ref})

			want := macro.DeepCopy()
			want.Label = ref.Label
			want.Macros = []string{macroName}

			require.NoError(t, ExpandPolicyMacros(&spec))
			require.Equal(t, []v1alpha1.KProbeSelector{inline, *want}, *actual)
		})
	}
}
