// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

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
