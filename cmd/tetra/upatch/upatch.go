// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package upatch

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/cmd/tetra/common"
	"github.com/cilium/tetragon/pkg/upatch"
)

func New() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upatch",
		Short: "Inspect, extract, or load upatch files",
	}
	cmd.AddCommand(newInfoCmd(), newAddCmd(), newExtractCmd())
	return cmd
}

func newInfoCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "info <file>",
		Short: "Print the upatch header",
		Args:  cobra.ExactArgs(1),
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

func newAddCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "add <file>",
		Aliases: []string{"load"},
		Short:   "Load the upatch as a sensor in the Tetragon agent",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			header, elf, err := readELF(args[0])
			if err != nil {
				return err
			}

			client, err := common.NewClient(cmd.Context(), common.ResolveServerAddress(), common.Timeout)
			if err != nil {
				return err
			}
			defer client.Close()

			if _, err := client.Client.AddUpatch(client.Ctx, &tetragon.AddUpatchRequest{Name: header.NameString(), Elf: elf}); err != nil {
				return fmt.Errorf("add upatch: %w", err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Upatch loaded by the Tetragon agent.")
			return err
		},
	}
}

func newExtractCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "extract <file>",
		Short: "Write the BPF ELF object to stdout",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, elf, err := readELF(args[0])
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(elf)
			return err
		},
	}
}

func readELF(path string) (upatch.Header, []byte, error) {
	up, err := upatch.Open(path)
	if err != nil {
		return upatch.Header{}, nil, fmt.Errorf("open upatch %q: %w", path, err)
	}
	defer up.Close()
	elf, err := up.ReadELF()
	return up.Header(), elf, err
}
