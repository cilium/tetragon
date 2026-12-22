// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package sensors

import (
	"fmt"

	"github.com/cilium/tetragon/pkg/tracingpolicy"
	"github.com/cilium/tetragon/pkg/tracingpolicy/feats"
)

// preparePolicy expands the selector macros of the policy, in place, using
// the hooks registered by the sensors, see feats.ParsePolicyFeatures.
func preparePolicy(tp tracingpolicy.TracingPolicy) error {
	if _, err := feats.ParsePolicyFeatures(tp.TpSpec()); err != nil {
		return fmt.Errorf("failed to parse the bpf features: %w", err)
	}
	return nil
}
