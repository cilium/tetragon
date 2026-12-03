// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func TestFentryRejectsMacroEnforcement(t *testing.T) {
	for name, selector := range map[string]v1alpha1.KProbeSelector{
		"macro": {
			Macros: []string{"kill"},
		},
		"inline": {
			MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec := &v1alpha1.TracingPolicySpec{
				SelectorsMacros: map[string]v1alpha1.KProbeSelector{
					"kill": {MatchActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}}},
				},
				Fentries: []v1alpha1.KProbeSpec{{
					Call:      "security_file_open",
					Selectors: []v1alpha1.KProbeSelector{selector},
				}},
			}

			_, err := createGenericFentrySensor(spec, "generic_fentry", &policyInfo{}, nil)
			require.ErrorContains(t, err, "enforcement is not supported for fentry yet")
		})
	}
}
