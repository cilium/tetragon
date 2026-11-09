// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/policyconf"
	"github.com/cilium/tetragon/pkg/policyfilter"
)

func TestPolicyModeWithMacros(t *testing.T) {
	const macroName = "enforce"

	hookSpecs := map[string]func(v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec{
		"kprobe": func(sel v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec {
			return &v1alpha1.TracingPolicySpec{
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "sys_lseek",
					Selectors: []v1alpha1.KProbeSelector{sel},
				}},
			}
		},
		"uprobe": func(sel v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec {
			return &v1alpha1.TracingPolicySpec{
				UProbes: []v1alpha1.UProbeSpec{{
					Symbols:   []string{"crypt"},
					Selectors: []v1alpha1.KProbeSelector{sel},
				}},
			}
		},
		"tracepoint": func(sel v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec {
			return &v1alpha1.TracingPolicySpec{
				Tracepoints: []v1alpha1.TracepointSpec{{
					Subsystem: "syscalls",
					Event:     "sys_enter_openat",
					Selectors: []v1alpha1.KProbeSelector{sel},
				}},
			}
		},
		"lsm": func(sel v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec {
			return &v1alpha1.TracingPolicySpec{
				LsmHooks: []v1alpha1.LsmHookSpec{{
					Hook:      "security_file_open",
					Selectors: []v1alpha1.KProbeSelector{sel},
				}},
			}
		},
		"usdt": func(sel v1alpha1.KProbeSelector) *v1alpha1.TracingPolicySpec {
			return &v1alpha1.TracingPolicySpec{
				Usdts: []v1alpha1.UsdtSpec{{
					Path:      "/usr/bin/python3",
					Provider:  "python",
					Name:      "function__entry",
					Selectors: []v1alpha1.KProbeSelector{sel},
				}},
			}
		},
	}

	enforcementActions := map[string]struct {
		selector v1alpha1.KProbeSelector
	}{
		"Sigkill": {
			selector: v1alpha1.KProbeSelector{
				MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}},
			},
		},
		"Signal": {
			selector: v1alpha1.KProbeSelector{
				MatchActions: []v1alpha1.ActionSelector{{Action: "Signal", ArgSig: 15}},
			},
		},
		"Set": {
			selector: v1alpha1.KProbeSelector{
				MatchActions: []v1alpha1.ActionSelector{{Action: "Set", ArgIndex: 0, ArgValue: 1}},
			},
		},
		"NotifyEnforcer": {
			selector: v1alpha1.KProbeSelector{
				MatchActions: []v1alpha1.ActionSelector{{Action: "NotifyEnforcer"}},
			},
		},
		"Override return": {
			selector: v1alpha1.KProbeSelector{
				MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Override", ArgError: -1}},
			},
		},
	}

	modes := map[string]policyconf.Mode{
		"":        policyconf.EnforceMode,
		"enforce": policyconf.EnforceMode,
		"monitor": policyconf.MonitorMode,
	}

	for hookName, hookSpec := range hookSpecs {
		for actionName, action := range enforcementActions {
			for mode, want := range modes {
				name := hookName + "/" + actionName + "/" + mode
				if mode == "" {
					name = hookName + "/" + actionName + "/unset"
				}
				t.Run(name, func(t *testing.T) {
					spec := hookSpec(v1alpha1.KProbeSelector{Macros: []string{macroName}})
					spec.SelectorsMacros = map[string]v1alpha1.KProbeSelector{
						macroName: action.selector,
					}
					if mode != "" {
						spec.Options = []v1alpha1.OptionSpec{{Name: "policy-mode", Value: mode}}
					}

					require.NoError(t, expandMacros(spec))
					pi, err := newPolicyInfoFromSpec("", "", "macro-mode", policyfilter.NoFilterID, spec, nil)
					require.NoError(t, err)
					require.Equal(t, want, pi.specOpts.policyMode)
				})
			}
		}
	}
}

func TestPolicyModeWithMacrosEdgeCases(t *testing.T) {
	inlineSigkill := v1alpha1.KProbeSelector{
		MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}},
	}

	for _, tc := range []struct {
		name    string
		spec    *v1alpha1.TracingPolicySpec
		want    policyconf.Mode
		wantErr bool
	}{
		{
			name: "macro defined but not referenced",
			spec: &v1alpha1.TracingPolicySpec{
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{
					"kill": {MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}}},
				},
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "sys_lseek",
					Selectors: []v1alpha1.KProbeSelector{{}},
				}},
			},
			want: policyconf.MonitorOnlyMode,
		},
		{
			name: "macro referenced with non-enforcement action",
			spec: &v1alpha1.TracingPolicySpec{
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{
					"log": {MatchActions: []v1alpha1.ActionSelector{{Action: "Post"}}},
				},
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "sys_lseek",
					Selectors: []v1alpha1.KProbeSelector{{Macros: []string{"log"}}},
				}},
			},
			want: policyconf.MonitorOnlyMode,
		},
		{
			name: "undefined macro reference",
			spec: &v1alpha1.TracingPolicySpec{
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{
					"kill": {MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}}},
				},
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "sys_lseek",
					Selectors: []v1alpha1.KProbeSelector{{Macros: []string{"missing"}}},
				}},
			},
			wantErr: true,
		},
		{
			name: "inline enforcement action",
			spec: &v1alpha1.TracingPolicySpec{
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "sys_lseek",
					Selectors: []v1alpha1.KProbeSelector{inlineSigkill},
				}},
			},
			want: policyconf.EnforceMode,
		},
		{
			name: "macro enforcement plus explicit monitor mode",
			spec: &v1alpha1.TracingPolicySpec{
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{
					"kill": {MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}}},
				},
				KProbes: []v1alpha1.KProbeSpec{{
					Call:      "sys_lseek",
					Selectors: []v1alpha1.KProbeSelector{{Macros: []string{"kill"}}},
				}},
				Options: []v1alpha1.OptionSpec{{Name: "policy-mode", Value: "monitor"}},
			},
			want: policyconf.MonitorMode,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := expandMacros(tc.spec)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			pi, err := newPolicyInfoFromSpec("", "", tc.name, policyfilter.NoFilterID, tc.spec, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, pi.specOpts.policyMode)
		})
	}
}

func TestPolicyHandlerPreservesSelectorsOnMacroError(t *testing.T) {
	policy := &v1alpha1.TracingPolicy{
		Spec: v1alpha1.TracingPolicySpec{
			KProbes: []v1alpha1.KProbeSpec{{
				Call: "security_file_open",
				Selectors: []v1alpha1.KProbeSelector{
					{Macros: []string{"deny"}},
					{Macros: []string{"missing"}},
				},
			}},
			SelectorsMacros: map[string]v1alpha1.KProbeSelector{
				"deny": {MatchActions: []v1alpha1.ActionSelector{{Action: "Override", ArgError: -1}}},
			},
		},
	}
	want := policy.Spec.DeepCopy()
	_, err := (policyHandler{}).PolicyHandler(policy, policyfilter.NoFilterID)
	require.ErrorContains(t, err, "undefined macro 'missing'")
	require.Equal(t, want, &policy.Spec)
}
