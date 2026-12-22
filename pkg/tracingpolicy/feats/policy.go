// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"fmt"
	"slices"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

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
