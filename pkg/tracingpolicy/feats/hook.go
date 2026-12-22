// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"errors"
	"fmt"
)

// HookFeatures holds the bpf features required by the selectors of a hook of
// a tracing policy.
type HookFeatures struct {
	// Section is the section of the policy spec the hook is in, e.g.
	// "kprobes".
	Section string
	// Index is the index of the hook in Section.
	Index int
	// Name identifies the hook in its section, e.g. the kprobe call.
	Name string
	// Selectors holds, for each selector of the hook, the features it
	// requires. It is empty if the hook has no selectors.
	Selectors [][]Feature
}

// Validate checks that every bpf feature required by the selectors of the
// hook is available, and returns an error listing the missing ones.
// Each error starts with the hook, e.g. "kprobes[0] (security_file_open)".
func (h *HookFeatures) Validate() error {
	hook := fmt.Sprintf("%s[%d] (%s)", h.Section, h.Index, h.Name)
	var errs error
	for idx, feats := range h.Selectors {
		if err := missingFeatures(feats); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s: selectors[%d]: %w", hook, idx, err))
		}
	}
	return errs
}
