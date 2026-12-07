// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package upatch

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/cilium/tetragon/pkg/upatch"
)

func New() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upatch",
		Short: "Inspect upatch files",
	}
	cmd.AddCommand(newInfoCmd())
	return cmd
}

func newInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "info <file>",
		Aliases: []string{"inspect"},
		Short:   "Print the upatch header",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			up, err := upatch.Open(args[0])
			if err != nil {
				return fmt.Errorf("open upatch %q: %w", args[0], err)
			}
			defer up.Close()
			h := up.Header()

			_, err = fmt.Fprintf(cmd.OutOrStdout(), `Name: %q
Version: %d
Payload type: %s
Flags: %#x
Maps: %d
Programs: %d
Payload SHA-256: %x
Loader instructions: %s
Signature: %s
Data: %s
`,
				h.NameString(),
				h.Version,
				h.Type,
				h.Flags,
				h.NumMaps,
				h.NumPrograms,
				h.PayloadSHA256,
				h.LoaderInsns,
				h.Signature,
				h.Data)
			return err
		},
	}
}
