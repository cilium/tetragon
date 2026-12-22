// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package sensors

import (
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// preparePolicy does nothing: the policy hooks are not registered on
// windows.
func preparePolicy(_ tracingpolicy.TracingPolicy) error {
	return nil
}
