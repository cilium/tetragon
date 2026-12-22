// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

// Package feats describes the bpf features required by tracing policies, and
// validates that they are available.
//
// The features are described by the rules registered in reg.go, for the
// selectors of the hooks (see selector.go). The features of a policy are
// listed with ParsePolicyFeatures, which also expands its selector macros,
// and validated with PolicyFeatures.Validate (see policy.go).
package feats

import (
	"fmt"
	"strings"

	"github.com/cilium/tetragon/pkg/bpf"
)

// Feature is a bpf feature required by a selector, with the reasons
// it is required, i.e. the descriptions of the rules requiring it.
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
