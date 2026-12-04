// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

// The bpf features required by selectors are described by FeatureRules, kept
// in a registry together with the sections of the policy spec they apply to
// and the functions listing the hooks of each section (see
// RegisterPolicyHooks).
//
// The OSS rules for all sections are registered by the init() below, and
// each OSS sensor registers its sections and their rules from its own
// init(). Other modules, e.g. with sensors of their own, can do the same with
// RegisterPolicyHooks, RegisterFeatureRule and RegisterDefaultFeatureRule. Registering is only allowed before the
// registry is first used, and invalid or duplicate registrations panic.

// The OSS sections of the policy spec.
const (
	sectionKprobes     = "kprobes"
	sectionFentries    = "fentries"
	sectionTracepoints = "tracepoints"
	sectionUprobes     = "uprobes"
	sectionUsdts       = "usdts"
	sectionLsmHooks    = "lsmhooks"
)

func init() {
	// Rules for all sections. The sections and their rules are registered
	// by the init() of their sensor.
	RegisterDefaultFeatureRule(FeatureRule{
		Desc:  "SubString operator",
		Match: MatchOperator(selectors.SelectorOpSubString),
		Feats: Kfuncs("bpf_strnstr"),
	})
	RegisterDefaultFeatureRule(FeatureRule{
		Desc:  "SubStringIgnCase operator",
		Match: MatchOperator(selectors.SelectorOpSubStringIgnCase),
		Feats: Kfuncs("bpf_strncasestr"),
	})
	// The small BPF programs don't send signals at all, so these actions
	// would silently do nothing.
	RegisterDefaultFeatureRule(FeatureRule{
		Desc:  "Sigkill or Signal action",
		Match: selectors.HasSignalAction,
		Feats: []bpf.FeatureProbe{LargeProgsEnabledFeature, bpf.SignalHelperFeature},
	})
}

// largeProgsEnabledProbe is the name of LargeProgsEnabledFeature.
const largeProgsEnabledProbe = "large_progs_enabled"

// LargeProgsEnabledFeature reports whether the agent loads the large BPF
// programs. It is not one of the bpf.FeatureProbes: unlike
// bpf.LargeProgsFeature, which reports whether the kernel supports them, it
// also depends on --force-small-progs.
var LargeProgsEnabledFeature = bpf.FeatureProbe{Name: largeProgsEnabledProbe, Fn: config.EnableLargeProgs}

// Kfuncs returns in-place FeatureProbes checking for the availability of the
// given kfuncs.
func Kfuncs(names ...string) []bpf.FeatureProbe {
	feats := make([]bpf.FeatureProbe, 0, len(names))
	for _, name := range names {
		feats = append(feats, bpf.FeatureProbe{
			Name: name,
			Fn:   func() bool { return bpf.HasKfunc(name) },
		})
	}
	return feats
}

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

// AnyOf matches selectors matched by any of matchers.
func AnyOf(matchers ...SelectorMatcher) SelectorMatcher {
	return func(sels []v1alpha1.KProbeSelector) bool {
		for _, m := range matchers {
			if m(sels) {
				return true
			}
		}
		return false
	}
}

// AllOf matches selectors matched by all of matchers.
func AllOf(matchers ...SelectorMatcher) SelectorMatcher {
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

type policyHooks struct {
	section string
	fn      PolicyHooksFunc
}

// featureRegistry holds the registered sections with their policy hooks, and
// the rules.
type featureRegistry struct {
	policyHooks  []policyHooks
	defaultRules []FeatureRule
	sectionRules map[string][]FeatureRule
}

var (
	registry = featureRegistry{sectionRules: map[string][]FeatureRule{}}
	// registryUsed is set when the registry is first used, after which
	// registering panics.
	registryUsed atomic.Bool
)

// useRegistry returns the registry, which can't be registered to anymore.
func useRegistry() *featureRegistry {
	registryUsed.Store(true)
	return &registry
}

func checkRegistrable(what string) {
	if registryUsed.Load() {
		panic(fmt.Sprintf("tracing: %s registered after the selector features registry was used, register from init()", what))
	}
}

func (r *featureRegistry) hasSection(section string) bool {
	return slices.ContainsFunc(r.policyHooks, func(ph policyHooks) bool { return ph.section == section })
}

// RegisterPolicyHooks registers a section of the policy spec, e.g. "kprobes",
// with the function listing its hooks, see ParsePolicyFeatures. Rules can
// then be registered for the section. It must be called from init().
func RegisterPolicyHooks(section string, fn PolicyHooksFunc) {
	if section == "" {
		panic("tracing: empty policy section")
	}
	if fn == nil {
		panic(fmt.Sprintf("tracing: nil policy hooks function for section %q", section))
	}
	checkRegistrable(fmt.Sprintf("policy section %q", section))
	if registry.hasSection(section) {
		panic(fmt.Sprintf("tracing: policy section %q registered twice", section))
	}
	registry.policyHooks = append(registry.policyHooks, policyHooks{section: section, fn: fn})
}

func checkFeatureRule(rule *FeatureRule) {
	if rule.Desc == "" {
		panic("tracing: feature rule without Desc")
	}
	if rule.Match == nil {
		panic(fmt.Sprintf("tracing: feature rule %q without Match", rule.Desc))
	}
	if len(rule.Feats) == 0 {
		panic(fmt.Sprintf("tracing: feature rule %q without Feats", rule.Desc))
	}
	for _, f := range rule.Feats {
		if f.Name == "" || f.Fn == nil {
			panic(fmt.Sprintf("tracing: feature rule %q with a feature without Name or Fn", rule.Desc))
		}
	}
	checkRegistrable(fmt.Sprintf("feature rule %q", rule.Desc))
	descs := func(rules []FeatureRule) bool {
		return slices.ContainsFunc(rules, func(r FeatureRule) bool { return r.Desc == rule.Desc })
	}
	duplicate := descs(registry.defaultRules)
	for _, rules := range registry.sectionRules {
		duplicate = duplicate || descs(rules)
	}
	if duplicate {
		panic(fmt.Sprintf("tracing: feature rule %q registered twice", rule.Desc))
	}
}

// RegisterDefaultFeatureRule registers a rule for the hooks of every section.
// It must be called from init().
func RegisterDefaultFeatureRule(rule FeatureRule) {
	checkFeatureRule(&rule)
	registry.defaultRules = append(registry.defaultRules, rule)
}

// RegisterFeatureRule registers a rule for the hooks of a section of the
// policy spec, which must be registered with RegisterPolicyHooks. It must be
// called from init().
func RegisterFeatureRule(section string, rule FeatureRule) {
	checkFeatureRule(&rule)
	if !registry.hasSection(section) {
		panic(fmt.Sprintf("tracing: feature rule %q registered for unknown policy section %q", rule.Desc, section))
	}
	registry.sectionRules[section] = append(registry.sectionRules[section], rule)
}

// selectorFeatures returns the bpf features required by a single selector of
// a hook of the given section, whose spec is spec: the ones of the default
// rules, then the ones of the rules of the section, in registration order. A
// feature required by several rules is listed once, with all their
// descriptions as reasons.
func selectorFeatures(section string, spec any, sel *v1alpha1.KProbeSelector) []SelectorFeature {
	reg := useRegistry()
	sels := []v1alpha1.KProbeSelector{*sel}
	var feats []SelectorFeature
	for _, rules := range [][]FeatureRule{reg.defaultRules, reg.sectionRules[section]} {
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
