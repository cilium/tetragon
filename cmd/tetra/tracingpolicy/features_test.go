// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package tracingpolicy

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/encoder"
	"github.com/cilium/tetragon/pkg/sensors/tracing"
)

func testHookFeatures() []tracing.HookFeatures {
	available := bpf.FeatureProbe{Name: "available", Fn: func() bool { return true }}
	missing := bpf.FeatureProbe{Name: "missing", Fn: func() bool { return false }}
	return []tracing.HookFeatures{
		{
			Section:   "kprobes",
			Index:     0,
			Name:      "security_file_open",
			Selectors: [][]bpf.FeatureProbe{nil, {available, missing}},
		},
		{
			Section: "tracepoints",
			Index:   0,
			Name:    "raw_syscalls/sys_enter",
		},
	}
}

func TestPolicyFeaturesText(t *testing.T) {
	out, ok := newPolicyFeaturesOutput(testHookFeatures(), false)
	require.True(t, ok)
	var b bytes.Buffer
	require.NoError(t, out.writeText(&b, encoder.NewColorer(encoder.Never)))
	require.Equal(t, `kprobes[0] security_file_open:
	Selector 0 | requirements: none
	Selector 1 | requirements:
		available
		missing
tracepoints[0] raw_syscalls/sys_enter:
	no selectors
`, b.String())

	out, ok = newPolicyFeaturesOutput(testHookFeatures(), true)
	require.False(t, ok)
	b.Reset()
	require.NoError(t, out.writeText(&b, encoder.NewColorer(encoder.Never)))
	require.Equal(t, `kprobes[0] security_file_open:
	Selector 0 | requirements: none
	Selector 1 | requirements:
		available `+featureAvailableMark+`
		missing `+featureMissingMark+`
tracepoints[0] raw_syscalls/sys_enter:
	no selectors
`, b.String())

	b.Reset()
	always := encoder.NewColorer(encoder.Always)
	require.NoError(t, out.writeText(&b, always))
	require.Contains(t, b.String(), "available "+always.Green.Sprint(featureAvailableMark)+"\n")
	require.Contains(t, b.String(), "missing "+always.Red.Sprint(featureMissingMark)+"\n")
}

func TestPolicyFeaturesJSON(t *testing.T) {
	out, _ := newPolicyFeaturesOutput(testHookFeatures(), false)
	var b bytes.Buffer
	require.NoError(t, out.writeJSON(&b))
	require.JSONEq(t, `{"hooks": [
		{"section": "kprobes", "index": 0, "name": "security_file_open",
		 "selectors": [
			{"index": 0, "features": []},
			{"index": 1, "features": [{"name": "available"}, {"name": "missing"}]}
		 ]},
		{"section": "tracepoints", "index": 0, "name": "raw_syscalls/sys_enter",
		 "selectors": []}
	]}`, b.String())

	out, _ = newPolicyFeaturesOutput(testHookFeatures(), true)
	b.Reset()
	require.NoError(t, out.writeJSON(&b))
	require.Contains(t, b.String(), `"available": true`)
	require.Contains(t, b.String(), `"available": false`)

	// no hooks is an empty list, not null
	out, ok := newPolicyFeaturesOutput(nil, true)
	require.True(t, ok)
	b.Reset()
	require.NoError(t, out.writeJSON(&b))
	require.JSONEq(t, `{"hooks": []}`, b.String())
}

func TestPolicyFeaturesMarkdown(t *testing.T) {
	out, _ := newPolicyFeaturesOutput(testHookFeatures(), false)
	var b bytes.Buffer
	require.NoError(t, out.writeMarkdown(&b))
	require.Equal(t, `| Hook | Selector | Feature |
|---|---|---|
| kprobes[0] security_file_open | 0 | none |
| kprobes[0] security_file_open | 1 | available |
| kprobes[0] security_file_open | 1 | missing |
| tracepoints[0] raw_syscalls/sys_enter | - | none |
`, b.String())

	out, _ = newPolicyFeaturesOutput(testHookFeatures(), true)
	b.Reset()
	require.NoError(t, out.writeMarkdown(&b))
	require.Equal(t, `| Hook | Selector | Feature | Available |
|---|---|---|---|
| kprobes[0] security_file_open | 0 | none |  |
| kprobes[0] security_file_open | 1 | available | `+featureAvailableMark+` |
| kprobes[0] security_file_open | 1 | missing | `+featureMissingMark+` |
| tracepoints[0] raw_syscalls/sys_enter | - | none |  |
`, b.String())

	// cells can't break the table
	hooks := []tracing.HookFeatures{{Section: "uprobes", Name: "/bin/a|b"}}
	out, _ = newPolicyFeaturesOutput(hooks, false)
	b.Reset()
	require.NoError(t, out.writeMarkdown(&b))
	require.Contains(t, b.String(), `| uprobes[0] /bin/a\|b | - | none |`)
}

func TestPolicyFeaturesTab(t *testing.T) {
	out, _ := newPolicyFeaturesOutput(testHookFeatures(), false)
	var b bytes.Buffer
	require.NoError(t, out.writeTab(&b))
	require.Equal(t, `HOOK                                    SELECTOR   FEATURE
kprobes[0] security_file_open           0          none
kprobes[0] security_file_open           1          available
kprobes[0] security_file_open           1          missing
tracepoints[0] raw_syscalls/sys_enter   -          none
`, b.String())

	out, _ = newPolicyFeaturesOutput(testHookFeatures(), true)
	b.Reset()
	require.NoError(t, out.writeTab(&b))
	require.Equal(t, `HOOK                                    SELECTOR   FEATURE     AVAILABLE
kprobes[0] security_file_open           0          none
kprobes[0] security_file_open           1          available   `+featureAvailableMark+`
kprobes[0] security_file_open           1          missing     `+featureMissingMark+`
tracepoints[0] raw_syscalls/sys_enter   -          none
`, b.String())
}
