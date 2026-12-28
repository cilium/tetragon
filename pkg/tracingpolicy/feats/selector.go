// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

// selectorFeatures returns the bpf features required by a single selector of
// a hook of the given section, whose spec is spec: the ones of the global
// rules, then the ones of the rules of the section, in registration order. A
// feature required by several rules is listed once, with all their
// descriptions as reasons.
func selectorFeatures(section string, spec any, sel *v1alpha1.KProbeSelector) []Feature {
	sels := []v1alpha1.KProbeSelector{*sel}
	var feats []Feature
	for _, rules := range [][]FeatureRule{registry.globalRules, registry.sectionRules[section]} {
		for i := range rules {
			rule := &rules[i]
			if rule.Hook != nil && !rule.Hook(spec) {
				continue
			}
			if !rule.Match(sels) {
				continue
			}
			feats = addFeatures(feats, rule.Feats, rule.Desc)
		}
	}
	return feats
}
