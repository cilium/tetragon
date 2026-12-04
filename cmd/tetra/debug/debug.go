// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package debug

import (
	"github.com/spf13/cobra"

	"github.com/cilium/tetragon/cmd/tetra/common"
	"github.com/cilium/tetragon/cmd/tetra/cri"
	"github.com/cilium/tetragon/cmd/tetra/glob"
)

func New() *cobra.Command {
	cmd := cobra.Command{
		Use:    "debug",
		Short:  "Tools to debug tetragon",
		Hidden: true,
	}
	cmd.AddCommand(NewMapCmd())
	cmd.AddCommand(NewDumpCommand())
	cmd.AddCommand(NewProgsCmd())
	cmd.AddCommand(NewEnableStatsCmd())
	common.AddSubCommandIfNotNil(&cmd, cri.New())
	cmd.AddCommand(glob.New())
	return &cmd
}
