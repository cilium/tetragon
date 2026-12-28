// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

// SelectorFeature is a bpf feature required by a selector, with the reasons
// it is required, i.e. the descriptions of the rules requiring it.
type SelectorFeature struct {
	bpf.FeatureProbe
	Reasons []string
}

// String returns the feature name followed by the reasons it is required.
func (f *SelectorFeature) String() string {
	if len(f.Reasons) == 0 {
		return f.Name
	}
	return fmt.Sprintf("%s (%s)", f.Name, strings.Join(f.Reasons, "; "))
}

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
	Selectors [][]SelectorFeature
}

// ParsePolicyFeatures returns, for each hook of the policy spec, the bpf
// features required by its selectors. The hooks are the ones listed by the
// registered PolicyHooksFuncs, in registration order (for the OSS sections,
// the file name order of the init() of their sensors). Selector macros are
// expanded first, the spec is not modified.
func ParsePolicyFeatures(spec *v1alpha1.TracingPolicySpec) ([]HookFeatures, error) {
	var hooks []HookFeatures
	for _, ph := range registry.policyHooks {
		for _, hook := range ph.fn(spec) {
			sels := slices.Clone(hook.Selectors)
			if err := selectors.AppendMacrosSelectors(sels, spec.SelectorsMacros); err != nil {
				return nil, fmt.Errorf("%s[%d]: append macros selectors: %w", ph.section, hook.Index, err)
			}
			obj := ParseSelectorsObj(ph.section, hook.Spec, sels)
			hf := HookFeatures{
				Section:   ph.section,
				Index:     hook.Index,
				Name:      hook.Name,
				Selectors: make([][]SelectorFeature, len(sels)),
			}
			for i := range sels {
				hf.Selectors[i] = obj.Features(i)
			}
			hooks = append(hooks, hf)
		}
	}
	return hooks, nil
}
