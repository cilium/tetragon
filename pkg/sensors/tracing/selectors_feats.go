// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tracing

import (
	"errors"
	"fmt"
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
