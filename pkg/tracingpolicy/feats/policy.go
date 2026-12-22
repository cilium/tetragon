// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"errors"
	"fmt"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

// expandSelectorsMacros expands, in place, the selector macros used by the
// hooks of the policy spec, listed by the registered PolicyHooksFuncs. The
// expanded macros are consumed, so expanding them again does nothing.
func expandSelectorsMacros(spec *v1alpha1.TracingPolicySpec) error {
	for _, ph := range registry.policyHooks {
		for _, hook := range ph.fn(spec) {
			if err := selectors.AppendMacrosSelectors(hook.Selectors, spec.SelectorsMacros); err != nil {
				return fmt.Errorf("spec.%s[%d]: %w", ph.section, hook.Index, err)
			}
		}
	}
	return nil
}

// PolicyFeatures holds the bpf features required by the hooks of a tracing
// policy and by their selectors, one HookFeatures for each hook.
type PolicyFeatures []HookFeatures

// ParsePolicyFeatures returns, for each hook of the policy spec, the bpf
// features required by the hook and by its selectors. The hooks are the ones
// listed by the registered PolicyHooksFuncs, in registration order (for the
// OSS sections, the file name order of the init() of their sensors).
//
// The selector macros of the hooks are expanded first, in place, and
// consumed: the spec is then ready to be loaded, a macro can add actions
// that change how the policy is loaded, e.g. its enforcement mode, and
// parsing the spec again gives the same features.
func ParsePolicyFeatures(spec *v1alpha1.TracingPolicySpec) (PolicyFeatures, error) {
	if err := expandSelectorsMacros(spec); err != nil {
		return nil, err
	}
	var hooks PolicyFeatures
	for _, ph := range registry.policyHooks {
		for _, hook := range ph.fn(spec) {
			hf := HookFeatures{
				Section:   ph.section,
				Index:     hook.Index,
				Name:      hook.Name,
				Features:  hookFeatures(ph.section, hook.Spec),
				Selectors: make([][]Feature, len(hook.Selectors)),
			}
			for i := range hook.Selectors {
				hf.Selectors[i] = selectorFeatures(ph.section, hook.Spec, &hook.Selectors[i])
			}
			hooks = append(hooks, hf)
		}
	}
	return hooks, nil
}

// Validate checks that every bpf feature required by the hooks of the policy
// and by their selectors is available, and returns an error listing the
// missing ones for each hook, see HookFeatures.Validate.
func (p PolicyFeatures) Validate() error {
	var errs error
	for i := range p {
		errs = errors.Join(errs, p[i].Validate())
	}
	return errs
}
