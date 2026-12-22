// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package sensors

import (
	"fmt"

	"github.com/cilium/tetragon/pkg/tracingpolicy"
	"github.com/cilium/tetragon/pkg/tracingpolicy/feats"
)

// preparePolicy expands the selector macros of the policy, in place, then
// checks that the bpf features it requires are available, using the hooks
// and the rules registered by the sensors, see feats.ParsePolicyFeatures.
func preparePolicy(tp tracingpolicy.TracingPolicy) error {
	pf, err := feats.ParsePolicyFeatures(tp.TpSpec())
	if err != nil {
		return fmt.Errorf("failed to parse the bpf features: %w", err)
	}
	if err := pf.Validate(); err != nil {
		return fmt.Errorf("failed validating bpf features: %w", err)
	}
	return nil
}
