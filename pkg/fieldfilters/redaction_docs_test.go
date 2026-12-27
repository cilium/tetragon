// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package fieldfilters

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every redaction filter example in the docs has to hide exactly the secret it
// is meant to. Add a case here when adding an example.
func TestDocumentedRedactionExamples(t *testing.T) {
	// The secrets contain an "s" on purpose: an over-escaped `\\s` inside a
	// character class excludes that letter.
	const args = "--password=pass -p=bar --private-key=keys https://users:pass@host SSHPASS=pass x passwd"
	cases := []struct {
		marker          string // identifies the example
		old, keep, tail string // old becomes keep + replacement + tail
	}{
		{"--password(", "--password=pass", "--password=", ""},
		{"-p(", "-p=bar", "-p=", ""},
		{"SSHPASS", "SSHPASS=pass", "SSHPASS=", ""},
		{"private", "--private-key=keys", "--private-key=", ""},
		{"://", "users:pass@", "users:", "@"},
		{"passwd", "x passwd", "x ", ""},
	}
	example := regexp.MustCompile(`\{"(?:binary_regex|redact)"[^}]*\}`)

	for _, path := range []string{
		"../../docs/content/en/docs/concepts/events.md",
		"../../install/kubernetes/tetragon/values.yaml",
	} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)

		found := example.FindAllString(string(data), -1)
		assert.NotEmpty(t, found, "no examples found in %s", path)
		for _, text := range found {
			filters, err := ParseRedactionFilterList(text)
			require.NoError(t, err, "%s: %s", path, text)
			i := slices.IndexFunc(cases, func(c struct {
				marker          string
				old, keep, tail string
			}) bool {
				return strings.Contains(text, c.marker)
			})
			if !assert.GreaterOrEqual(t, i, 0, "no expected output for %s", text) {
				continue
			}
			c := cases[i]
			want := strings.Replace(args, c.old, c.keep+filters.list[0].redactStr+c.tail, 1)
			out, _ := filters.Redact("/usr/bin/foo", args, nil)
			assert.Equal(t, want, out, "%s: %s", path, text)
		}
	}
}
