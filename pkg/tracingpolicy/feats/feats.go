// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

// Package feats describes the bpf features required by tracing policies, and
// validates that they are available.
//
// The features are described by the rules registered in reg.go, for the
// selectors of the hooks (see selector.go). The features of a policy are
// listed with ParsePolicyFeatures (see policy.go).
package feats

import (
	"fmt"
	"strings"

	"github.com/cilium/tetragon/pkg/bpf"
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
