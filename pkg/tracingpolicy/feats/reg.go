// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package feats

import (
	"strings"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

// The bpf features required by selectors are described by FeatureRules, and
// the ones required by hooks whatever their selectors by HookFeatureRules.
// They are kept in a registry together with the sections of the policy spec
// they apply to and the functions listing the hooks of each section (see
// RegisterPolicyHooks).
//
// The OSS rules for all sections are registered by the init() below, and
// each OSS sensor registers its sections and their rules from its own
// init(). Other modules, e.g. with sensors of their own, can do the same with
// RegisterPolicyHooks, RegisterFeatureRule, RegisterGlobalFeatureRule and
// RegisterHookFeatureRule, which must only be called from init() functions.

func init() {
	// Rules for all sections. The sections and their rules are registered
	// by the init() of their sensor.
	RegisterGlobalFeatureRule(FeatureRule{
		Desc:  "SubString operator",
		Match: MatchOperator(selectors.SelectorOpSubString),
		Feats: []bpf.FeatureProbe{bpf.SubStringKfuncFeature},
	})
	RegisterGlobalFeatureRule(FeatureRule{
		Desc:  "SubStringIgnCase operator",
		Match: MatchOperator(selectors.SelectorOpSubStringIgnCase),
		Feats: []bpf.FeatureProbe{bpf.SubStringCaseKfuncFeature},
	})
	// The BPF code that evaluates CEL filters uses BPF-to-BPF calls and is
	// only in the large programs, which would otherwise handle the filter as
	// a regular argument filter, so its selector would never match.
	RegisterGlobalFeatureRule(FeatureRule{
		Desc:  "matchCEL selector or CelExpr operator",
		Match: AnyMatcher(selectors.HasMatchCEL, MatchOperator(selectors.SelectorOpCelExpr)),
		Feats: []bpf.FeatureProbe{LargeProgsEnabledFeature, bpf.MixBPFAndTailCallsFeature},
	})
	// The small BPF programs only have the filters and the operators
	// below in their large versions.
	for _, rule := range []struct {
		desc  string
		match SelectorMatcher
	}{
		{"matchCmdArgs selector", selectors.HasMatchCmdArgs},
		{"matchStates selector", selectors.HasMatchStates},
		{"matchNamespaceChanges selector", selectors.HasMatchNamespaceChanges},
		{"matchUserCallers selector", selectors.HasMatchUserCallers},
		{"more than one argument filter", selectors.HasMultipleArgFilters},
		{"more than 4 matchNamespaces", selectors.HasManyMatchNamespaces},
		{"GT, LT or CapabilitiesGained operator", AnyMatcher(
			MatchOperator(selectors.SelectorOpGT),
			MatchOperator(selectors.SelectorOpLT),
			MatchOperator(selectors.SelectorOpCapabilitiesGained),
		)},
		{"Prefix, NotPrefix, Postfix or NotPostfix matchBinaries operator", func(sels []v1alpha1.KProbeSelector) bool {
			return selectors.HasBinariesOperator(sels,
				selectors.SelectorOpPrefix, selectors.SelectorOpNotPrefix,
				selectors.SelectorOpPostfix, selectors.SelectorOpNotPostfix)
		}},
	} {
		RegisterGlobalFeatureRule(FeatureRule{
			Desc:  rule.desc,
			Match: rule.match,
			Feats: []bpf.FeatureProbe{LargeProgsEnabledFeature},
		})
	}
	// The small BPF programs don't send signals at all, so these actions
	// would silently do nothing.
	RegisterGlobalFeatureRule(FeatureRule{
		Desc:  "Sigkill or Signal action",
		Match: selectors.HasSignalAction,
		Feats: []bpf.FeatureProbe{LargeProgsEnabledFeature, bpf.SignalHelperFeature},
	})
}

// LargeProgsEnabledFeature reports whether the agent loads the large BPF
// programs. It is not one of the bpf.FeatureProbes: unlike
// bpf.LargeProgsFeature, which reports whether the kernel supports them, it
// also depends on --force-small-progs.
var LargeProgsEnabledFeature = bpf.FeatureProbe{Name: "large_progs_enabled", Fn: config.EnableLargeProgs}

// SelectorMatcher reports whether selectors use some construct. The
// selectors.Has* helpers can be used as matchers.
type SelectorMatcher func(sels []v1alpha1.KProbeSelector) bool

// MatchOperator matches selectors using the op operator, e.g.
// selectors.SelectorOpSubString.
func MatchOperator(op uint32) SelectorMatcher {
	return func(sels []v1alpha1.KProbeSelector) bool {
		return selectors.HasOperator(sels, op)
	}
}

// AnyMatcher matches selectors matched by any of matchers.
func AnyMatcher(matchers ...SelectorMatcher) SelectorMatcher {
	return func(sels []v1alpha1.KProbeSelector) bool {
		for _, m := range matchers {
			if m(sels) {
				return true
			}
		}
		return false
	}
}

// AllMatchers matches selectors matched by all of matchers.
func AllMatchers(matchers ...SelectorMatcher) SelectorMatcher {
	return func(sels []v1alpha1.KProbeSelector) bool {
		for _, m := range matchers {
			if !m(sels) {
				return false
			}
		}
		return true
	}
}

// FeatureRule states that a selector matched by Match, of a hook accepted by
// Hook, requires Feats.
type FeatureRule struct {
	// Desc describes what the selector uses, e.g. "SubString operator". It
	// is shown as the reason the features are required, and must be unique.
	Desc string
	// Hook, if set, restricts the rule to the hooks whose spec, e.g. a
	// *v1alpha1.KProbeSpec, it returns true for.
	Hook  func(spec any) bool
	Match SelectorMatcher
	Feats []bpf.FeatureProbe
}

// HookFeatureRule states that a hook accepted by Match requires Feats,
// whatever its selectors, e.g. because of its arguments.
type HookFeatureRule struct {
	// Desc describes what the hook uses, e.g. "resolve on an argument". It
	// is shown as the reason the features are required, and must be unique.
	Desc string
	// Match is called with the spec of the hook, e.g. a
	// *v1alpha1.KProbeSpec. If nil, the rule applies to every hook of its
	// section.
	Match func(spec any) bool
	Feats []bpf.FeatureProbe
}

// anyFeatureSep separates the names of the alternatives in the name of the
// features returned by AnyFeature.
const anyFeatureSep = "|"

// AnyFeature returns a feature that is available if any of probes is, for
// requirements that can be met in different ways. Its name joins the names of
// probes, e.g. "override_return|fmodret_syscall": use Feature.Alternatives to
// get them back.
func AnyFeature(probes ...bpf.FeatureProbe) bpf.FeatureProbe {
	if len(probes) == 1 {
		return probes[0]
	}
	names := make([]string, 0, len(probes))
	for _, p := range probes {
		names = append(names, p.Name)
	}
	return bpf.FeatureProbe{
		Name: strings.Join(names, anyFeatureSep),
		Fn: func() bool {
			for _, p := range probes {
				if p.Fn() {
					return true
				}
			}
			return false
		},
	}
}

// PolicyHook is a hook of a tracing policy, with its selectors.
type PolicyHook struct {
	// Index is the index of the hook in its section of the policy spec.
	Index int
	// Name identifies the hook in its section, e.g. the kprobe call.
	Name string
	// Spec is the spec of the hook, e.g. a *v1alpha1.KProbeSpec, passed to
	// the FeatureRule.Hook filters and to the HookFeatureRule matchers.
	Spec any
	// Selectors are the selectors of the hook in the policy spec, not a
	// copy: ParsePolicyFeatures expands their macros in place.
	Selectors []v1alpha1.KProbeSelector
}

// PolicyHooksFunc lists the hooks of a section of a policy spec, e.g. its
// kprobes. Register it with RegisterPolicyHooks.
type PolicyHooksFunc func(spec *v1alpha1.TracingPolicySpec) []PolicyHook

// HooksOf returns a PolicyHook for each item of a section of the policy spec,
// e.g. spec.KProbes, with the name and the selectors fn returns for it. The
// Spec of each hook points to its item, e.g. a *v1alpha1.KProbeSpec. It is
// meant to write PolicyHooksFuncs.
func HooksOf[T any](items []T, fn func(item *T) (name string, sels []v1alpha1.KProbeSelector)) []PolicyHook {
	hooks := make([]PolicyHook, 0, len(items))
	for i := range items {
		item := &items[i]
		name, sels := fn(item)
		hooks = append(hooks, PolicyHook{Index: i, Name: name, Spec: item, Selectors: sels})
	}
	return hooks
}

type policyHooks struct {
	section string
	fn      PolicyHooksFunc
}

// featureRegistry holds the registered sections with their policy hooks, and
// the rules.
type featureRegistry struct {
	policyHooks  []policyHooks
	globalRules  []FeatureRule
	sectionRules map[string][]FeatureRule
	hookRules    map[string][]HookFeatureRule
}

func newFeatureRegistry() featureRegistry {
	return featureRegistry{
		sectionRules: map[string][]FeatureRule{},
		hookRules:    map[string][]HookFeatureRule{},
	}
}

var registry = newFeatureRegistry()

// RegisterPolicyHooks registers a section of the policy spec, e.g. "kprobes",
// with the function listing its hooks, see ParsePolicyFeatures. Rules can
// then be registered for the section. It must be called from init().
func RegisterPolicyHooks(section string, fn PolicyHooksFunc) {
	registry.policyHooks = append(registry.policyHooks, policyHooks{section: section, fn: fn})
}

// RegisterGlobalFeatureRule registers a rule for the hooks of every section.
// It must be called from init().
func RegisterGlobalFeatureRule(rule FeatureRule) {
	registry.globalRules = append(registry.globalRules, rule)
}

// RegisterFeatureRule registers a rule for the hooks of a section of the
// policy spec, registered with RegisterPolicyHooks. It must be called from
// init().
func RegisterFeatureRule(section string, rule FeatureRule) {
	registry.sectionRules[section] = append(registry.sectionRules[section], rule)
}

// RegisterHookFeatureRule registers a rule for the hooks of a section of the
// policy spec, registered with RegisterPolicyHooks. It must be called from
// init().
func RegisterHookFeatureRule(section string, rule HookFeatureRule) {
	registry.hookRules[section] = append(registry.hookRules[section], rule)
}
