// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"errors"
	"fmt"
)

// hookFeatures returns the bpf features required by a hook of the given
// section, whose spec is spec, whatever its selectors: the ones of the
// HookFeatureRules of the section, in registration order.
func hookFeatures(section string, spec any) []Feature {
	var feats []Feature
	for _, rule := range registry.hookRules[section] {
		if rule.Match != nil && !rule.Match(spec) {
			continue
		}
		feats = addFeatures(feats, rule.Feats, rule.Desc)
	}
	return feats
}

// HookFeatures holds the bpf features required by a hook of a tracing policy
// and by its selectors.
type HookFeatures struct {
	// Section is the section of the policy spec the hook is in, e.g.
	// "kprobes".
	Section string
	// Index is the index of the hook in Section.
	Index int
	// Name identifies the hook in its section, e.g. the kprobe call.
	Name string
	// Features holds the features the hook requires whatever its selectors.
	Features []Feature
	// Selectors holds, for each selector of the hook, the features it
	// requires. It is empty if the hook has no selectors.
	Selectors [][]Feature
}

// Validate checks that every bpf feature required by the hook and by its
// selectors is available, and returns an error listing the missing ones.
// Each error starts with the hook, e.g. "kprobes[0] (security_file_open)".
func (h *HookFeatures) Validate() error {
	hook := fmt.Sprintf("%s[%d] (%s)", h.Section, h.Index, h.Name)
	var errs error
	if err := missingFeatures(h.Features); err != nil {
		errs = errors.Join(errs, fmt.Errorf("%s: %w", hook, err))
	}
	for idx, feats := range h.Selectors {
		if err := missingFeatures(feats); err != nil {
			errs = errors.Join(errs, fmt.Errorf("%s: selectors[%d]: %w", hook, idx, err))
		}
	}
	return errs
}
