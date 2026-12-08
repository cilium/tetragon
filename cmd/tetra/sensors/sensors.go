// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package sensors

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/cmd/tetra/common"
)

// New returns the command for managing sensors in a running Tetragon agent.
func New() *cobra.Command {
	sensorsCmd := &cobra.Command{
		Use:     "sensors",
		Aliases: []string{"sensor"},
		Short:   "List and manage Tetragon sensors",
		Long: `List sensors loaded or registered with the Tetragon agent.

Use the SENSOR column to enable, disable, or remove standalone sensors such as
upatches. Use tetra tracingpolicy to manage sensors owned by a tracing policy.
These commands use the deprecated sensor RPCs.`,
	}

	sensorsListCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List registered sensors, their status, and their collections",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := common.NewClient(cmd.Context(), common.ResolveServerAddress(), common.Timeout)
			if err != nil {
				return err
			}
			defer c.Close()
			return listSensors(c.Ctx, cmd, c.Client)
		},
	}
	sensorEnableCmd := &cobra.Command{
		Use:   "enable <sensor>",
		Short: "Load and enable a registered standalone sensor",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := common.NewClient(cmd.Context(), common.ResolveServerAddress(), common.Timeout)
			if err != nil {
				return err
			}
			defer c.Close()
			return enableSensor(c.Ctx, cmd, c.Client, args[0])
		},
	}
	sensorDisableCmd := &cobra.Command{
		Use:   "disable <sensor>",
		Short: "Unload a standalone sensor so it can be enabled again",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := common.NewClient(cmd.Context(), common.ResolveServerAddress(), common.Timeout)
			if err != nil {
				return err
			}
			defer c.Close()
			return disableSensor(c.Ctx, cmd, c.Client, args[0])
		},
	}
	sensorRemoveCmd := &cobra.Command{
		Use:     "remove <sensor>",
		Aliases: []string{"rm"},
		Short:   "Unload and unregister a standalone sensor",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := common.NewClient(cmd.Context(), common.ResolveServerAddress(), common.Timeout)
			if err != nil {
				return err
			}
			defer c.Close()
			return removeSensor(c.Ctx, cmd, c.Client, args[0])
		},
	}
	sensorsCmd.AddCommand(sensorsListCmd, sensorEnableCmd, sensorDisableCmd, sensorRemoveCmd)

	return sensorsCmd
}

func listSensors(ctx context.Context, cmd *cobra.Command, client tetragon.FineGuidanceSensorsClient) error {
	//nolint:staticcheck // The standalone sensor API is deprecated.
	sensors, err := client.ListSensors(ctx, &tetragon.ListSensorsRequest{})
	if err != nil {
		return fmt.Errorf("failed to list sensors: %w", err)
	}
	if sensors == nil {
		return errors.New("empty sensor list response")
	}

	out := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 3, ' ', 0)
	if _, err := fmt.Fprintln(out, "SENSOR\tSTATUS\tCOLLECTION"); err != nil {
		return err
	}
	for _, sensor := range sensors.Sensors {
		status := "disabled"
		if sensor.Enabled {
			status = "enabled"
		}
		if _, err := fmt.Fprintf(out, "%s\t%s\t%s\n", sensor.Name, status, sensor.Collection); err != nil {
			return err
		}
	}
	return out.Flush()
}

func removeSensor(ctx context.Context, cmd *cobra.Command, client tetragon.FineGuidanceSensorsClient, sensor string) error {
	//nolint:staticcheck // The standalone sensor API is deprecated.
	_, err := client.RemoveSensor(ctx, &tetragon.RemoveSensorRequest{
		Name: sensor,
	})
	if err != nil {
		return fmt.Errorf("failed to remove sensor %q: %w", sensor, err)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Sensor %q removed.\n", sensor)
	return err
}

func enableSensor(ctx context.Context, cmd *cobra.Command, client tetragon.FineGuidanceSensorsClient, sensor string) error {
	//nolint:staticcheck // The standalone sensor API is deprecated.
	_, err := client.EnableSensor(ctx, &tetragon.EnableSensorRequest{Name: sensor})
	if err != nil {
		return fmt.Errorf("failed to enable sensor %q: %w", sensor, err)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Sensor %q enabled.\n", sensor)
	return err
}

func disableSensor(ctx context.Context, cmd *cobra.Command, client tetragon.FineGuidanceSensorsClient, sensor string) error {
	//nolint:staticcheck // The standalone sensor API is deprecated.
	_, err := client.DisableSensor(ctx, &tetragon.DisableSensorRequest{Name: sensor})
	if err != nil {
		return fmt.Errorf("failed to disable sensor %q: %w", sensor, err)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Sensor %q disabled.\n", sensor)
	return err
}
