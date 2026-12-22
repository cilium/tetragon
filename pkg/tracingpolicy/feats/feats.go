// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

// Package feats describes the bpf features required by tracing policies, and
// validates that they are available.
//
// The features are described by the rules registered in reg.go, for the
// selectors of the hooks (see selector.go), and for the hooks whatever their
// selectors (see hook.go). The features of a policy are listed with
// ParsePolicyFeatures, which also expands its selector macros, and validated
// with PolicyFeatures.Validate (see policy.go).
package feats

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cilium/tetragon/pkg/bpf"
)

// Feature is a bpf feature required by a hook or by a selector, with the
// reasons it is required, i.e. the descriptions of the rules requiring it.
type Feature struct {
	bpf.FeatureProbe
	Reasons []string
}

// String returns the feature name followed by the reasons it is required.
func (f *Feature) String() string {
	if len(f.Reasons) == 0 {
		return f.Name
	}
	return fmt.Sprintf("%s (%s)", f.Name, strings.Join(f.Reasons, "; "))
}

// Alternatives returns the names of the features any of which meets the
// requirement: the names joined by AnyFeature, or just the feature name.
func (f *Feature) Alternatives() []string {
	return strings.Split(f.Name, anyFeatureSep)
}

// addFeatures adds probes to feats, with desc as a reason. A feature already
// in feats is not added again, desc is added to its reasons instead.
func addFeatures(feats []Feature, probes []bpf.FeatureProbe, desc string) []Feature {
	for _, p := range probes {
		idx := slices.IndexFunc(feats, func(e Feature) bool { return e.Name == p.Name })
		if idx < 0 {
			feats = append(feats, Feature{FeatureProbe: p})
			idx = len(feats) - 1
		}
		feats[idx].Reasons = append(feats[idx].Reasons, desc)
	}
	return feats
}

// missingFeatures returns an error listing the features of feats that are
// not available, or nil.
func missingFeatures(feats []Feature) error {
	var missing []string
	for _, feat := range feats {
		if !feat.Fn() {
			missing = append(missing, feat.String())
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("missing kernel support for required bpf features: %s", strings.Join(missing, ", "))
}
