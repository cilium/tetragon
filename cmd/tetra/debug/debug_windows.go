// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package debug

import (
	"github.com/spf13/cobra"

	"github.com/cilium/tetragon/cmd/tetra/glob"
)

func New() *cobra.Command {
	cmd := cobra.Command{
		Use:    "debug",
		Short:  "Tools to debug tetragon",
		Hidden: true,
	}
	cmd.AddCommand(glob.New())
	return &cmd
}
