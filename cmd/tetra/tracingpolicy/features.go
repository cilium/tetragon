// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package tracingpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/bugtool"
	"github.com/cilium/tetragon/pkg/tetragoninfo"

	"github.com/cilium/tetragon/cmd/tetra/common"
	"github.com/cilium/tetragon/pkg/btf"
	"github.com/cilium/tetragon/pkg/defaults"
	"github.com/cilium/tetragon/pkg/encoder"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/selectors/feats"

	// required to register all selectors/feats rules from sensors
	_ "github.com/cilium/tetragon/pkg/sensors/tracing"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

const (
	featureAvailableMark = "✔"
	featureMissingMark   = "✘"
)

// The types below are the output of "tetra tracingpolicy features", the
// json tags are part of its json format.

type featureOutput struct {
	Name string `json:"name"`
	// Reasons are the descriptions of what in the selector requires the
	// feature.
	Reasons []string `json:"reasons,omitempty"`
	// Available is only set with --verify.
	Available *bool `json:"available,omitempty"`
}

type selectorOutput struct {
	Index    int             `json:"index"`
	Features []featureOutput `json:"features"`
}

type hookOutput struct {
	Section   string           `json:"section"`
	Index     int              `json:"index"`
	Name      string           `json:"name"`
	Selectors []selectorOutput `json:"selectors"`
}

type policyFeaturesOutput struct {
	Hooks []hookOutput `json:"hooks"`
	// verify is true if the features were probed.
	verify bool
}

// newPolicyFeaturesOutput converts hooks to the command output. With verify,
// each feature is probed once, and the returned bool is false if any feature
// is missing.
func newPolicyFeaturesOutput(hooks []feats.HookFeatures, verifyFn func(f feats.SelectorFeature) bool) (*policyFeaturesOutput, bool) {
	out := &policyFeaturesOutput{Hooks: []hookOutput{}, verify: verifyFn != nil}
	allAvailable := true
	for _, hook := range hooks {
		ho := hookOutput{
			Section:   hook.Section,
			Index:     hook.Index,
			Name:      hook.Name,
			Selectors: []selectorOutput{},
		}
		for idx, features := range hook.Selectors {
			so := selectorOutput{Index: idx, Features: []featureOutput{}}
			for _, feat := range features {
				fo := featureOutput{Name: feat.Name, Reasons: feat.Reasons}
				if verifyFn != nil {
					available := verifyFn(feat)
					allAvailable = allAvailable && available
					fo.Available = &available
				}
				so.Features = append(so.Features, fo)
			}
			ho.Selectors = append(ho.Selectors, so)
		}
		out.Hooks = append(out.Hooks, ho)
	}
	return out, allAvailable
}

// availableMark returns the mark of an available or missing feature, colored
// by c.
func availableMark(available bool, c *encoder.Colorer) string {
	if available {
		return c.Green.Sprint(featureAvailableMark)
	}
	return c.Red.Sprint(featureMissingMark)
}

func (f *featureOutput) reasons() string {
	return strings.Join(f.Reasons, "; ")
}

func (h *hookOutput) id() string {
	return fmt.Sprintf("%s[%d]", h.Section, h.Index)
}

func (o *policyFeaturesOutput) writeText(w io.Writer, c *encoder.Colorer) error {
	var b strings.Builder
	for _, hook := range o.Hooks {
		fmt.Fprintf(&b, "%s %s:\n", hook.id(), hook.Name)
		if len(hook.Selectors) == 0 {
			b.WriteString("\tno selectors\n")
			continue
		}
		for _, sel := range hook.Selectors {
			if len(sel.Features) == 0 {
				fmt.Fprintf(&b, "\tSelector %d | requirements: none\n", sel.Index)
				continue
			}
			fmt.Fprintf(&b, "\tSelector %d | requirements:\n", sel.Index)
			for _, feat := range sel.Features {
				line := feat.Name
				if feat.Available != nil {
					line += " " + availableMark(*feat.Available, c)
				}
				if len(feat.Reasons) > 0 {
					line += " (" + feat.reasons() + ")"
				}
				b.WriteString("\t\t" + line + "\n")
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (o *policyFeaturesOutput) writeJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(o)
}

// tableRows returns the header and the rows of the tab and markdown outputs,
// with a row for each feature required by each selector of each hook.
func (o *policyFeaturesOutput) tableRows() [][]string {
	noColor := encoder.NewColorer(encoder.Never)
	header := []string{"Hook", "Selector", "Feature", "Reasons"}
	if o.verify {
		header = append(header, "Available")
	}
	rows := [][]string{header}
	add := func(hook *hookOutput, selector, feature, reasons, available string) {
		row := []string{hook.id() + " " + hook.Name, selector, feature, reasons}
		if o.verify {
			row = append(row, available)
		}
		rows = append(rows, row)
	}

	for i := range o.Hooks {
		hook := &o.Hooks[i]
		if len(hook.Selectors) == 0 {
			add(hook, "-", "none", "", "")
			continue
		}
		for _, sel := range hook.Selectors {
			selector := strconv.Itoa(sel.Index)
			if len(sel.Features) == 0 {
				add(hook, selector, "none", "", "")
				continue
			}
			for _, feat := range sel.Features {
				available := ""
				if feat.Available != nil {
					available = availableMark(*feat.Available, noColor)
				}
				add(hook, selector, feat.Name, feat.reasons(), available)
			}
		}
	}
	return rows
}

// writeTab writes the table rows as aligned columns, like the other tetra tab
// outputs.
func (o *policyFeaturesOutput) writeTab(w io.Writer) error {
	var buf bytes.Buffer
	// tabwriter config imitates kubectl default output, i.e. 3 spaces padding
	tw := tabwriter.NewWriter(&buf, 0, 0, 3, ' ', 0)
	for i, row := range o.tableRows() {
		if i == 0 {
			row = slices.Clone(row)
			for j := range row {
				row[j] = strings.ToUpper(row[j])
			}
		}
		fmt.Fprintln(tw, strings.Join(row, "\t"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	// empty trailing cells leave the padding of the previous one
	var b strings.Builder
	for line := range strings.Lines(buf.String()) {
		b.WriteString(strings.TrimRight(line, " \n") + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeMarkdown writes the table rows as a markdown table.
func (o *policyFeaturesOutput) writeMarkdown(w io.Writer) error {
	var b strings.Builder
	for i, row := range o.tableRows() {
		cells := make([]string, len(row))
		for j, cell := range row {
			cells[j] = strings.ReplaceAll(cell, "|", `\|`)
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		if i == 0 {
			b.WriteString(strings.Repeat("|---", len(row)) + "|\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func tpFeaturesCmd() *cobra.Command {
	var (
		verify    bool
		btfPath   string
		output    *option.Enum
		colorMode *option.Enum
	)
	ret := &cobra.Command{
		Use:   "features <yaml_file>",
		Short: "list the bpf features required by the selectors of a tracing policy",
		Long: `List, for each hook of a tracing policy, the bpf features required by its selectors.

The policy is only parsed, it is not loaded. With --verify, each feature is
also probed on the current kernel and the command fails if any is missing.
Probing requires the same privileges as the Tetragon agent.

The tab output is a table with a row for each required feature, and the
markdown output is the same table in markdown.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			tp, err := tracingpolicy.FromFile(args[0])
			if err != nil {
				return fmt.Errorf("failed to parse tracing policy %s: %w", args[0], err)
			}
			hooks, err := feats.ParsePolicyFeatures(tp.TpSpec())
			if err != nil {
				return fmt.Errorf("failed to parse the features of tracing policy %s: %w", args[0], err)
			}

			var verifyFn func(f feats.SelectorFeature) bool
			if verify {
				agentInfo, err := getInfoFromRunningAgent(cmd.Context())
				if agentInfo == nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "failed to obtain agent info. Agent not running?", err)
					if os.Geteuid() != 0 {
						fmt.Fprintln(cmd.ErrOrStderr(), "warning: not running as root, features may be reported as missing because they can't be probed")
					}
					// kfunc detection only works with the kernel BTF, as
					// the agent does, find the BTF file the same way.
					if err := btf.InitCachedBTF(defaults.DefaultTetragonLib, btfPath); err != nil {
						return fmt.Errorf("failed to initialize BTF: %w", err)
					}
					verifyFn = func(f feats.SelectorFeature) bool {
						return f.Fn()
					}
				} else {
					fmt.Fprintln(cmd.OutOrStdout(), "using running agent info")
					verifyFn = func(f feats.SelectorFeature) bool {
						// large_progs_enabled is config.EnableLargeProgs at runtime;
						// see pkg/selectors/feats/selectors_reg.go.
						if f.Name == "large_progs_enabled" {
							return agentInfo.Probes["large"] && !agentInfo.Conf["force-small-progs"].(bool)
						}
						return agentInfo.Probes[f.Name]
					}
				}
			}

			res, allAvailable := newPolicyFeaturesOutput(hooks, verifyFn)
			w := cmd.OutOrStdout()
			switch output.Value {
			case "json":
				err = res.writeJSON(w)
			case "tab":
				err = res.writeTab(w)
			case "markdown":
				err = res.writeMarkdown(w)
			default:
				err = res.writeText(w, encoder.NewColorer(encoder.ColorMode(colorMode.Value)))
			}
			if err != nil {
				return err
			}
			if !allAvailable {
				return errors.New("some required bpf features are missing")
			}
			return nil
		},
	}

	output, _ = option.NewEnum([]string{"text", "json", "tab", "markdown"}, "text")
	colorMode, _ = option.NewEnum([]string{"auto", "always", "never"}, "auto")
	flags := ret.Flags()
	flags.VarP(output, common.KeyOutput, "o", "Output format "+output.Allowed())
	flags.Var(colorMode, common.KeyColor, "Colorize text output "+colorMode.Allowed())
	flags.BoolVar(&verify, "verify", false, "Probe the required bpf features on the current kernel")
	flags.StringVar(&btfPath, "btf", "", "BTF file used to detect kfuncs with --verify (default: kernel BTF)")
	return ret
}

// manages any error as "no agent running, fallback at actually checking bpf"
func getInfoFromRunningAgent(ctx context.Context) (*tetragoninfo.Info, error) {
	initInfo, err := bugtool.LoadInitInfo()
	if err != nil {
		return nil, err
	}

	cli, err := common.NewClient(ctx, initInfo.ServerAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer cli.Close()

	res, err := cli.Client.GetInfo(ctx, &tetragon.GetInfoRequest{})
	if err != nil {
		return nil, err
	}
	info := tetragoninfo.Decode(res)
	return info, nil
}
