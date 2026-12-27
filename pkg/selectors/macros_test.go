// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package selectors

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

// TestAppendMacrosSelectorsAllSelectorTypes checks that a macro expands over
// each selector field, one field at a time.
func TestAppendMacrosSelectorsAllSelectorTypes(t *testing.T) {
	macrosByField := map[string]v1alpha1.KProbeSelector{
		"label": {
			Label: "macro-label",
		},
		"matchPIDs": {
			MatchPIDs: []v1alpha1.PIDSelector{{Operator: "In", Values: []uint32{1234}}},
		},
		"matchArgs": {
			MatchArgs: []v1alpha1.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{"42"}}},
		},
		"matchCmdArgs": {
			MatchCmdArgs: []v1alpha1.CmdArgSelector{{Index: 1, Operator: "Equal", Values: []string{"arg"}}},
		},
		"matchData": {
			MatchData: []v1alpha1.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{"42"}}},
		},
		"matchActions": {
			MatchActions: []v1alpha1.ActionSelector{{Action: "Post"}},
		},
		"matchReturnArgs": {
			MatchReturnArgs: []v1alpha1.ArgSelector{{Index: 0, Operator: "Equal", Values: []string{"0"}}},
		},
		"matchReturnActions": {
			MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}},
		},
		"matchBinaries": {
			MatchBinaries: []v1alpha1.BinarySelector{{Operator: "In", Values: []string{"/usr/bin/test"}}},
		},
		"matchParentBinaries": {
			MatchParentBinaries: []v1alpha1.BinarySelector{{Operator: "In", Values: []string{"/usr/bin/parent"}}},
		},
		"matchNamespaces": {
			MatchNamespaces: []v1alpha1.NamespaceSelector{{Namespace: "Pid", Operator: "In", Values: []string{"host_ns"}}},
		},
		"matchNamespaceChanges": {
			MatchNamespaceChanges: []v1alpha1.NamespaceChangesSelector{{Operator: "In", Values: []string{"Mnt"}}},
		},
		"matchCapabilities": {
			MatchCapabilities: []v1alpha1.CapabilitiesSelector{{Type: "Effective", Operator: "In", Values: []string{"CAP_SYS_ADMIN"}}},
		},
		"matchCapabilityChanges": {
			MatchCapabilityChanges: []v1alpha1.CapabilitiesSelector{{Type: "Effective", Operator: "In", Values: []string{"CAP_NET_RAW"}}},
		},
		"matchWorkloads": {
			MatchWorkloads: &v1alpha1.WorkloadsSelector{},
		},
		"matchUserCallers": {
			MatchUserCallers: []v1alpha1.UserCallerSelector{{Depth: "1", Symbol: "main"}},
		},
		"matchStates": {
			MatchStates: []v1alpha1.StateSelector{{Name: "state", Operator: "Equal", Value: "1"}},
		},
		"matchCEL": {
			MatchCEL: &v1alpha1.CELExprSelector{Expr: "arg0 == 1"},
		},
	}

	for field, macro := range macrosByField {
		t.Run(field, func(t *testing.T) {
			sels := []v1alpha1.KProbeSelector{{Macros: []string{"testMacro"}}}
			require.NoError(t, AppendMacrosSelectors(sels, map[string]v1alpha1.KProbeSelector{"testMacro": macro}))

			expected := macro
			expected.Macros = []string{"testMacro"}
			require.Equal(t, expected, sels[0])
		})
	}
}
