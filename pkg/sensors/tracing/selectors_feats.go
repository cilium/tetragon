// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
	"github.com/cilium/tetragon/pkg/selectors"
)

// The sections of the policy spec. Some selector requirements depend on the
// section of the hook the selectors are attached to, e.g. the Override action
// needs uprobe regs change support on uprobes.
const (
	sectionKprobes     = "kprobes"
	sectionFentries    = "fentries"
	sectionTracepoints = "tracepoints"
	sectionUprobes     = "uprobes"
	sectionUsdts       = "usdts"
	sectionLsmHooks    = "lsmhooks"
)

// isSecurityKprobe reports whether spec is a kprobe on a security_ function,
// following the same precedence as validateOverride (security_ first, then
// syscall).
func isSecurityKprobe(spec any) bool {
	kp, ok := spec.(*v1alpha1.KProbeSpec)
	return ok && strings.HasPrefix(kp.Call, "security_")
}

// isSyscallKprobe reports whether spec is a kprobe on a syscall, that is not
// a security_ function.
func isSyscallKprobe(spec any) bool {
	kp, ok := spec.(*v1alpha1.KProbeSpec)
	return ok && kp.Syscall && !isSecurityKprobe(spec)
}

type SelectorsObj struct {
	spec []v1alpha1.KProbeSelector
	// int is the index in the above spec
	features map[int][]bpf.FeatureProbe
}

// largeProgsEnabledProbe is the name of largeProgsEnabledFeature.
const largeProgsEnabledProbe = "large_progs_enabled"

// largeProgsEnabledFeature reports whether the agent loads the large BPF
// programs. It is not one of the bpf.FeatureProbes: unlike
// bpf.LargeProgsFeature, which reports whether the kernel supports them, it
// also depends on --force-small-progs.
var largeProgsEnabledFeature = bpf.FeatureProbe{Name: largeProgsEnabledProbe, Fn: config.EnableLargeProgs}

// kfuncFeatureProbe returns an in-place FeatureProbe checking for the
// availability of the given kfunc.
func kfuncFeatureProbe(name string) bpf.FeatureProbe {
	return bpf.FeatureProbe{
		Name: name,
		Fn:   func() bool { return bpf.HasKfunc(name) },
	}
}

// selectorFeatures returns the bpf features required by a single selector of
// a hook of the given section, whose spec is spec.
//
// Errors that are not about missing bpf features (e.g. Override on a kprobe
// that is neither a syscall nor a security_ hook, or Override on a
// security_ hook with kprobe_multi) are still reported by the sensors.
func selectorFeatures(section string, spec any, sel *v1alpha1.KProbeSelector) []bpf.FeatureProbe {
	var feats []bpf.FeatureProbe
	add := func(f bpf.FeatureProbe) {
		for _, existing := range feats {
			if existing.Name == f.Name {
				return
			}
		}
		feats = append(feats, f)
	}

	sels := []v1alpha1.KProbeSelector{*sel}

	// SubString operators
	if selectors.HasOperator(sels, selectors.SelectorOpSubString) {
		add(kfuncFeatureProbe("bpf_strnstr"))
	}
	if selectors.HasOperator(sels, selectors.SelectorOpSubStringIgnCase) {
		add(kfuncFeatureProbe("bpf_strncasestr"))
	}

	// Sigkill and Signal actions. The small BPF programs don't send signals
	// at all, so these actions would silently do nothing.
	if selectors.HasSignalAction(sels) {
		add(largeProgsEnabledFeature)
		add(bpf.SignalHelperFeature)
	}

	hasOverride := selectors.HasOverride(sels)
	switch section {
	case sectionKprobes:
		if hasOverride && isSyscallKprobe(spec) {
			add(bpf.OverrideReturnFeature)
		}
		if hasOverride && isSecurityKprobe(spec) {
			add(bpf.FmodRetFeature)
		}
	case sectionUprobes:
		// see setUprobeFeatures
		if hasOverride || selectors.HasReturnOverride(sels) || selectors.HasSet(sels) {
			add(bpf.UprobeRegsChangeFeature)
		}
		if hasOverride && IsSODynamic(sels) {
			add(bpf.ProbeWriteUserFeature)
			add(kfuncFeatureProbe("bpf_iter_task_vma_new"))
		}
	}

	return feats
}

// ParseSelectorsObj computes, for each selector in selectorSpecs, the bpf
// features it requires when attached to a hook of the given section of the
// policy spec, e.g. "kprobes". spec is the spec of the hook, e.g. a
// *v1alpha1.KProbeSpec.
func ParseSelectorsObj(section string, spec any, selectorSpecs []v1alpha1.KProbeSelector) *SelectorsObj {
	features := make(map[int][]bpf.FeatureProbe)
	for idx := range selectorSpecs {
		if feats := selectorFeatures(section, spec, &selectorSpecs[idx]); len(feats) > 0 {
			features[idx] = feats
		}
	}
	return &SelectorsObj{spec: selectorSpecs, features: features}
}

func (s *SelectorsObj) Features(idx int) []bpf.FeatureProbe {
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
				missing = append(missing, feat.Name)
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
	Selectors [][]bpf.FeatureProbe
}

// policyHook is a hook of a tracing policy, with its selectors.
type policyHook struct {
	// Index is the index of the hook in its section of the policy spec.
	Index int
	// Name identifies the hook in its section, e.g. the kprobe call.
	Name string
	// Spec is the spec of the hook, e.g. a *v1alpha1.KProbeSpec.
	Spec      any
	Selectors []v1alpha1.KProbeSelector
}

// policyHooksFunc lists the hooks of a section of a policy spec, e.g. its
// kprobes.
type policyHooksFunc func(spec *v1alpha1.TracingPolicySpec) []policyHook

type policyHooks struct {
	section string
	fn      policyHooksFunc
}

// policySections lists the sections of the policy spec with the functions
// listing their hooks, in output order.
var policySections = []policyHooks{
	{sectionKprobes, kprobePolicyHooks},
	{sectionFentries, fentryPolicyHooks},
	{sectionTracepoints, tracepointPolicyHooks},
	{sectionUprobes, uprobePolicyHooks},
	{sectionUsdts, usdtPolicyHooks},
	{sectionLsmHooks, lsmPolicyHooks},
}

// ParsePolicyFeatures returns, for each hook of the policy spec, the bpf
// features required by its selectors, in policySections order. Selector
// macros are expanded first, the spec is not modified.
func ParsePolicyFeatures(spec *v1alpha1.TracingPolicySpec) ([]HookFeatures, error) {
	var hooks []HookFeatures
	for _, ph := range policySections {
		for _, hook := range ph.fn(spec) {
			sels := slices.Clone(hook.Selectors)
			if err := appendMacrosSelectors(sels, spec.SelectorsMacros); err != nil {
				return nil, fmt.Errorf("%s[%d]: append macros selectors: %w", ph.section, hook.Index, err)
			}
			obj := ParseSelectorsObj(ph.section, hook.Spec, sels)
			hf := HookFeatures{
				Section:   ph.section,
				Index:     hook.Index,
				Name:      hook.Name,
				Selectors: make([][]bpf.FeatureProbe, len(sels)),
			}
			for i := range sels {
				hf.Selectors[i] = obj.Features(i)
			}
			hooks = append(hooks, hf)
		}
	}
	return hooks, nil
}

func kprobePolicyHooks(spec *v1alpha1.TracingPolicySpec) []policyHook {
	var hooks []policyHook
	for i := range spec.KProbes {
		kp := &spec.KProbes[i]
		hooks = append(hooks, policyHook{
			Index: i, Name: kp.Call, Spec: kp,
			Selectors: kp.Selectors,
		})
	}
	return hooks
}

func fentryPolicyHooks(spec *v1alpha1.TracingPolicySpec) []policyHook {
	var hooks []policyHook
	for i := range spec.Fentries {
		fe := &spec.Fentries[i]
		hooks = append(hooks, policyHook{
			Index: i, Name: fe.Call, Spec: fe,
			Selectors: fe.Selectors,
		})
	}
	return hooks
}

func tracepointPolicyHooks(spec *v1alpha1.TracingPolicySpec) []policyHook {
	var hooks []policyHook
	for i := range spec.Tracepoints {
		tp := &spec.Tracepoints[i]
		hooks = append(hooks, policyHook{
			Index: i, Name: tp.Subsystem + "/" + tp.Event, Spec: tp,
			Selectors: tp.Selectors,
		})
	}
	return hooks
}

func uprobePolicyHooks(spec *v1alpha1.TracingPolicySpec) []policyHook {
	var hooks []policyHook
	for i := range spec.UProbes {
		up := &spec.UProbes[i]
		name := up.Path
		if len(up.Symbols) > 0 {
			name += " " + strings.Join(up.Symbols, ",")
		}
		hooks = append(hooks, policyHook{
			Index: i, Name: name, Spec: up,
			Selectors: up.Selectors,
		})
	}
	return hooks
}

func usdtPolicyHooks(spec *v1alpha1.TracingPolicySpec) []policyHook {
	var hooks []policyHook
	for i := range spec.Usdts {
		us := &spec.Usdts[i]
		hooks = append(hooks, policyHook{
			Index: i, Name: fmt.Sprintf("%s %s/%s", us.Path, us.Provider, us.Name), Spec: us,
			Selectors: us.Selectors,
		})
	}
	return hooks
}

func lsmPolicyHooks(spec *v1alpha1.TracingPolicySpec) []policyHook {
	var hooks []policyHook
	for i := range spec.LsmHooks {
		lsm := &spec.LsmHooks[i]
		hooks = append(hooks, policyHook{
			Index: i, Name: lsm.Hook, Spec: lsm,
			Selectors: lsm.Selectors,
		})
	}
	return hooks
}
