// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package tracingpolicy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func policyDoc(name string) string {
	return `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: ` + name + `
spec:
  kprobes:
  - call: security_file_open
    syscall: false
`
}

func TestFromFileAll(t *testing.T) {
	cases := []struct {
		name  string
		data  string
		names []string
		err   string
	}{
		{
			name:  "single",
			data:  policyDoc("one"),
			names: []string{"one"},
		},
		{
			name:  "single with separators",
			data:  "---\n" + policyDoc("one") + "---\n",
			names: []string{"one"},
		},
		{
			name:  "comment header",
			data:  "# header\n---\n" + policyDoc("one"),
			names: []string{"one"},
		},
		{
			name:  "comment-only trailing document",
			data:  policyDoc("one") + "---\n# nothing here\n",
			names: []string{"one"},
		},
		{
			name:  "two",
			data:  policyDoc("one") + "---\n" + policyDoc("two"),
			names: []string{"one", "two"},
		},
		{
			name:  "separator with comment",
			data:  policyDoc("one") + "--- # second\n" + policyDoc("two"),
			names: []string{"one", "two"},
		},
		{
			name: "second is not a policy",
			data: policyDoc("one") + "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n",
			err:  "YAML document 2",
		},
		{
			name: "invalid after comment header",
			data: "# header\n---\n" + policyDoc("one") + "---\nkind: TracingPolicy\nspec: [\n",
			err:  "YAML document 3",
		},
		{
			name: "invalid separator",
			data: policyDoc("one") + "--- foo\n" + policyDoc("two"),
			err:  "invalid Yaml document separator",
		},
		{
			name: "empty",
			data: "",
			err:  "no policy found",
		},
		{
			name: "comments only",
			data: "# a\n---\n# b\n",
			err:  "no policy found",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tps, err := fromYAMLAll([]byte(c.data))
			if c.err != "" {
				require.ErrorContains(t, err, c.err)
				return
			}
			require.NoError(t, err)
			var names []string
			for _, tp := range tps {
				names = append(names, tp.TpName())
			}
			require.Equal(t, c.names, names)
		})
	}
}
