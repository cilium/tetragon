// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

type SelectorsObj struct {
	spec []v1alpha1.KProbeSelector
	// int is the index in the above spec
	features map[int][]SelectorFeature
}

// selectorFeatures returns the bpf features required by a single selector of
// a hook of the given section, whose spec is spec: the ones of the global
// rules, then the ones of the rules of the section, in registration order. A
// feature required by several rules is listed once, with all their
// descriptions as reasons.
func selectorFeatures(section string, spec any, sel *v1alpha1.KProbeSelector) []SelectorFeature {
	sels := []v1alpha1.KProbeSelector{*sel}
	var feats []SelectorFeature
	for _, rules := range [][]FeatureRule{registry.globalRules, registry.sectionRules[section]} {
		for i := range rules {
			rule := &rules[i]
			if rule.Hook != nil && !rule.Hook(spec) {
				continue
			}
			if !rule.Match(sels) {
				continue
			}
			for _, f := range rule.Feats {
				idx := slices.IndexFunc(feats, func(e SelectorFeature) bool { return e.Name == f.Name })
				if idx < 0 {
					feats = append(feats, SelectorFeature{FeatureProbe: f})
					idx = len(feats) - 1
				}
				feats[idx].Reasons = append(feats[idx].Reasons, rule.Desc)
			}
		}
	}
	return feats
}

// ParseSelectorsObj computes, for each selector in selectorSpecs, the bpf
// features it requires when attached to a hook of the given section of the
// policy spec, e.g. "kprobes". spec is the spec of the hook, e.g. a
// *v1alpha1.KProbeSpec, passed to the FeatureRule.Hook filters.
func ParseSelectorsObj(section string, spec any, selectorSpecs []v1alpha1.KProbeSelector) *SelectorsObj {
	features := make(map[int][]SelectorFeature)
	for idx := range selectorSpecs {
		if feats := selectorFeatures(section, spec, &selectorSpecs[idx]); len(feats) > 0 {
			features[idx] = feats
		}
	}
	return &SelectorsObj{spec: selectorSpecs, features: features}
}

func (s *SelectorsObj) Features(idx int) []SelectorFeature {
	return s.features[idx]
}

// Validate checks that every bpf feature required by the selectors is
// available, and returns an error listing the missing ones for each selector.
func (s *SelectorsObj) Validate() error {
	var errs error
	for idx := range s.spec {
		var missing []string
		for _, feat := range s.Features(idx) {
			if !feat.Fn() {
				missing = append(missing, feat.String())
			}
		}
		if len(missing) > 0 {
			errs = errors.Join(errs, fmt.Errorf("selectors[%d]: missing kernel support for required bpf features: %s",
				idx, strings.Join(missing, ", ")))
		}
	}
	return errs
}
