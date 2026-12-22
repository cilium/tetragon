// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHookFeaturesValidate(t *testing.T) {
	available := Feature{Name: "available", Fn: func() bool { return true }}
	missing := Feature{Name: "missing", Fn: func() bool { return false }, Reasons: []string{"rule A"}}
	hook := HookFeatures{
		Section:   "kprobes",
		Index:     1,
		Name:      "security_file_open",
		Selectors: [][]Feature{{available}, nil, {missing}},
	}
	require.EqualError(t, hook.Validate(),
		"kprobes[1] (security_file_open): selectors[2]: missing kernel support for required bpf features: missing (rule A)")

	hook.Selectors[2] = nil
	require.NoError(t, hook.Validate())
}
