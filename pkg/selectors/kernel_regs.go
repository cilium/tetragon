// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux && (amd64 || arm64)

package selectors

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/tetragon/pkg/api/processapi"
	"github.com/cilium/tetragon/pkg/asm"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func OverrideWrittenRegs(action v1alpha1.ActionSelector) ([]string, error) {
	var regs []string

	// Get the left hand side of any explicit register overrides
	for _, val := range action.ArgRegs {
		dst, _, found := strings.Cut(val, "=")
		if !found {
			return nil, fmt.Errorf("failed to parse register assignment '%s'", val)
		}

		regs = append(regs, strings.TrimSpace(dst))
	}

	// Add the ip register to the list if execution is redirected
	if action.ArgNewSymbol != "" || action.ArgNewAddr != 0 || action.ArgNewOffset != 0 {
		regs = append(regs, overrideIPReg)
	}

	// Last possible configuration is when a function returns a defined value
	// without running the actual code
	if len(regs) == 0 {
		regs = append(regs, defaultOverrideRegs...)
	}

	return regs, nil
}

var ErrReturnOverrideCEL = errors.New("CEL expressions are not supported in the argRegs of a return Override")

// parseReturnOverrideRegs parses the register assignments of an Override in
// the matchReturnActions of a uprobe. The return program applies them when
// the function returns, see uprobe_offload() in bpf/process/uprobe_offload.h.
// Without argRegs, the return value register is set to argError, sign
// extended to 64 bits.
func parseReturnOverrideRegs(k *KernelSelectorState, selIdx int, values []string, errValue uint64) error {
	if _, exists := k.regs[selIdx]; exists {
		return errors.New("only single instance of regs action is allowed")
	}

	if len(values) == 0 {
		values = []string{fmt.Sprintf("%s=%d", returnValueReg, errValue)}
	}

	regs := []processapi.RegAssignment{}
	for _, val := range values {
		if _, _, found := cutCelAssignment(val); found {
			return fmt.Errorf("%w: '%s'", ErrReturnOverrideCEL, val)
		}

		ass, err := asm.ParseAssignment(val)
		if err != nil {
			return err
		}

		regs = append(regs, processapi.RegAssignment{
			Type:    ass.Type,
			Src:     ass.Src,
			Dst:     ass.Dst,
			SrcSize: ass.SrcSize,
			DstSize: ass.DstSize,
			Off:     ass.Off,
		})
	}

	k.regs[selIdx] = regs
	return nil
}
