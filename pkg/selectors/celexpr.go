// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package selectors

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/cilium/tetragon/pkg/api/processapi"
	tasm "github.com/cilium/tetragon/pkg/asm"
	"github.com/cilium/tetragon/pkg/celbpf"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

const (
	// maximum number of CelExpr functions supported in the datapath
	MaxCelExprFunctions = 8 // see bpf/process/cel_expr.h
)

func CelExprFuncName(idx int) string {
	return fmt.Sprintf("cel_expr_%d", idx)
}

// CelExprFunctions holds all the generated instructions for the CEL expressions
type CelExprFunctions []asm.Instructions

func addMatchCelExpr(
	exprs *CelExprFunctions,
	arg *v1alpha1.ArgSelector,
	sig, data []v1alpha1.KProbeArg,
) ([]uint16, error) {
	if len(arg.Values) != 1 {
		return nil, errors.New("addMatchCelExpr: only a single CelExpr value is supported")
	}

	nExprs := len(*exprs)
	if nExprs >= MaxCelExprFunctions {
		return nil, fmt.Errorf("addMatchCelExpr: cannot allocate new cel expression function. No more than %d CelExpr allowed per policy", MaxCelExprFunctions)
	}

	idx := nExprs
	celExpr := arg.Values[0]

	insts, arg_indexes, err := celbpf.CompileFn(CelExprFuncName(idx), celExpr, sig, data, celbpf.RetBool)
	if err != nil {
		return nil, err
	}

	*exprs = append(*exprs, insts)
	return arg_indexes, nil
}

func addRegCelExpr(
	exprs *CelExprFunctions,
	expr string,
	sig, data []v1alpha1.KProbeArg,
) (int, error) {
	if !celbpf.Supported() {
		return 0, errors.New("celbpf not supported in this kernel")
	}
	idx := len(*exprs)
	if idx >= MaxCelExprFunctions {
		return 0, fmt.Errorf("no more than %d CelExpr allowed per policy", MaxCelExprFunctions)
	}
	insts, _, err := celbpf.CompileFn(CelExprFuncName(idx), expr, sig, data, celbpf.RetInt64)
	if err != nil {
		return 0, err
	}
	*exprs = append(*exprs, insts)
	return idx, nil
}

// ErrCelLargeProgs is returned for a CEL filter when large BPF programs are
// not used, since only they evaluate CEL filters.
var ErrCelLargeProgs = errors.New("CEL expressions in selectors require kernels supporting large BPF programs (normally versions >= 5.3)")

func parseMatchCelExpr(
	k *KernelSelectorState,
	arg *v1alpha1.ArgSelector,
	sig, data []v1alpha1.KProbeArg,
) error {
	if !celbpf.Supported() {
		return errors.New("celbpf not supported in this kernel")
	}
	// The BPF code that evaluates CEL filters is only in the large programs.
	if !celbpf.EnabledInBPF() {
		return ErrCelLargeProgs
	}

	arg_indexes, err := addMatchCelExpr(k.celExprFunctions, arg, sig, data)
	if err != nil {
		return err
	}
	idx := len(*(k.celExprFunctions)) - 1
	// for the CelExpr selector, we use ->index to indicate the celExpr function to use
	WriteSelectorUint32(&k.data, uint32(idx))
	WriteSelectorUint32(&k.data, SelectorOpCelExpr)
	moff := AdvanceSelectorLength(&k.data)
	WriteSelectorUint32(&k.data, 0)
	for _, idx := range arg_indexes {
		WriteSelectorUint32(&k.data, uint32(idx))
	}
	WriteSelectorLength(&k.data, moff)
	k.usage.MatchCEL = true
	return nil
}

func parseCelAssignment(
	k *KernelSelectorState,
	reg, expr string,
	args, data []v1alpha1.KProbeArg,
) (processapi.RegAssignment, error) {
	dst, dstSize, ok := tasm.RegOffsetSize(reg)
	if !ok {
		return processapi.RegAssignment{},
			fmt.Errorf("failed to parse register %q", reg)
	}

	idx, err := addRegCelExpr(k.CelExprFunctions(), expr, args, data)
	if err != nil {
		return processapi.RegAssignment{}, err
	}

	return processapi.RegAssignment{
		Type:    tasm.ASM_ASSIGNMENT_TYPE_CEL,
		Dst:     dst,
		DstSize: dstSize,
		Off:     uint64(idx),
	}, nil
}

func removeCelFunction(prog *ebpf.ProgramSpec) {
	newInstructions := make(asm.Instructions, 0, len(prog.Instructions))
	skip := false
	for _, ins := range prog.Instructions {
		sym := ins.Symbol()
		if sym == "cel_expr" {
			skip = true
			// skip cel_expr()
			continue
		} else if skip && sym == "" {
			// continue skipping cel_expr()
			continue
		}

		// found new symbol (new func), stop skipping if we were
		skip = false

		if ins.IsFunctionCall() && ins.Reference() == "cel_expr" {
			ins = asm.Mov.Imm(asm.R0, 0)
		}
		newInstructions = append(newInstructions, ins)
	}
	prog.Instructions = newInstructions
}

func cutCelAssignment(str string) (reg, expr string, ok bool) {
	dst, src, found := strings.Cut(str, "=")
	if !found {
		return "", "", false
	}

	src = strings.TrimSpace(src)
	celPart, isCel := strings.CutPrefix(src, "cel(")
	if !isCel || !strings.HasSuffix(celPart, ")") {
		return "", "", false
	}

	return strings.TrimSpace(dst), celPart[:len(celPart)-1], true
}

func (cefs CelExprFunctions) RewriteProg(prog *ebpf.ProgramSpec) error {
	if !celbpf.Supported() {
		removeCelFunction(prog)
		return nil
	}

	// add the generated functions as new instructions
	for _, insns := range cefs.functions() {
		prog.Instructions = append(prog.Instructions, insns...)
	}
	return nil
}

func (cefs CelExprFunctions) functions() map[string]asm.Instructions {
	fns := make(map[string]asm.Instructions)
	// first, fill in the functions for which we have an expression
	for i, insns := range cefs {
		fns[CelExprFuncName(i)] = insns
	}
	// next, fill in default functions (returning zero) for the rest of expressions
	// NB: this is needed, because otherwise loading will fail due to unresolved symbols.
	for i := len(fns); i < MaxCelExprFunctions; i++ {
		fnName := CelExprFuncName(i)
		fns[fnName] = celbpf.CompileEmptyFunction(fnName)
	}

	return fns
}
