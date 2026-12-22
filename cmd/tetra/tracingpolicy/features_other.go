// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !linux && !windows

package tracingpolicy

import "github.com/spf13/cobra"

// tpFeaturesCmd returns nil: the bpf features of a policy are computed by the
// tracing sensors, which are only built on linux.
func tpFeaturesCmd() *cobra.Command {
	return nil
}
