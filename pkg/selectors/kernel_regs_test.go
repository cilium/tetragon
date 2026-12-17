// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux && (amd64 || arm64)

package selectors

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/api/processapi"
	"github.com/cilium/tetragon/pkg/asm"
	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"
)

func TestUprobeOverridePerSelectorIPDelta(t *testing.T) {
	sels := []v1alpha1.KProbeSelector{
		{MatchActions: []v1alpha1.ActionSelector{{Action: "Override", ArgNewSymbol: "first"}}},
		{MatchActions: []v1alpha1.ActionSelector{{Action: "Override", ArgNewSymbol: "second"}}},
		{MatchActions: []v1alpha1.ActionSelector{{Action: "Override", ArgError: 5}}},
	}

	state, err := InitKernelSelectorState(&KernelSelectorArgs{
		Selectors:              sels,
		IsUprobe:               true,
		OverrideActionIPDeltas: map[int]int64{0: 0x100, 1: 0x200},
	})
	require.NoError(t, err)

	// Each selector gets its own delta, and a selector without a new target
	// keeps the default return value override.
	expected := NewKernelSelectorState(nil, nil, true, 0, nil, nil)
	require.NoError(t, parseOverrideRegs(expected, 0, nil, 0, 0x100, nil, nil))
	require.NoError(t, parseOverrideRegs(expected, 1, nil, 0, 0x200, nil, nil))
	require.NoError(t, parseOverrideRegs(expected, 2, nil, 5, 0, nil, nil))
	require.Equal(t, expected.Regs(), state.Regs())
}

func TestCountOverrideArgNewSymbolAddrOffset(t *testing.T) {
	override := func(action v1alpha1.ActionSelector) v1alpha1.KProbeSelector {
		action.Action = "Override"
		return v1alpha1.KProbeSelector{MatchActions: []v1alpha1.ActionSelector{action}}
	}

	require.Equal(t, 0, CountOverrideArgNewSymbolAddrOffset([]v1alpha1.KProbeSelector{
		override(v1alpha1.ActionSelector{ArgError: 5}),
	}))
	// Targets in different selectors are counted per action.
	require.Equal(t, 1, CountOverrideArgNewSymbolAddrOffset([]v1alpha1.KProbeSelector{
		override(v1alpha1.ActionSelector{ArgError: 5}),
		override(v1alpha1.ActionSelector{ArgNewSymbol: "first"}),
		override(v1alpha1.ActionSelector{ArgNewAddr: 0x1000}),
	}))
	// Conflicting targets in an action that is not the first one are found.
	require.Equal(t, 2, CountOverrideArgNewSymbolAddrOffset([]v1alpha1.KProbeSelector{
		override(v1alpha1.ActionSelector{ArgNewSymbol: "first"}),
		override(v1alpha1.ActionSelector{ArgNewSymbol: "second", ArgNewOffset: 0x10}),
	}))
}

func TestUprobeReturnOverrideRegs(t *testing.T) {
	override := func(action v1alpha1.ActionSelector) []v1alpha1.KProbeSelector {
		action.Action = "Override"
		return []v1alpha1.KProbeSelector{{MatchReturnActions: []v1alpha1.ActionSelector{action}}}
	}
	retArg := &v1alpha1.KProbeArg{Index: 0, Type: "int"}
	assignment := func(s string) processapi.RegAssignment {
		ass, err := asm.ParseAssignment(s)
		require.NoError(t, err)
		return processapi.RegAssignment{Type: ass.Type, Src: ass.Src, Dst: ass.Dst,
			SrcSize: ass.SrcSize, DstSize: ass.DstSize, Off: ass.Off}
	}

	// Without argRegs, argError is sign extended into the return value register.
	state, err := InitKernelUprobeReturnSelectorState(override(v1alpha1.ActionSelector{ArgError: -1}), retArg, nil, nil, 3)
	require.NoError(t, err)
	require.Equal(t, map[int][]processapi.RegAssignment{
		0: {assignment(returnValueReg + "=0xffffffffffffffff")},
	}, state.Regs())
	require.Equal(t, uint32(3<<16), state.UprobeRegsMapID(0))

	regs := []string{returnValueReg + "=0x1122334455667788"}
	state, err = InitKernelUprobeReturnSelectorState(override(v1alpha1.ActionSelector{ArgRegs: regs}), retArg, nil, nil, 3)
	require.NoError(t, err)
	require.Equal(t, map[int][]processapi.RegAssignment{0: {assignment(regs[0])}}, state.Regs())

	_, err = InitKernelUprobeReturnSelectorState(override(v1alpha1.ActionSelector{
		ArgRegs: []string{returnValueReg + "=cel(1+1)"},
	}), retArg, nil, nil, 3)
	require.ErrorIs(t, err, ErrReturnOverrideCEL)

	// Other return selectors keep writing argError into the selector.
	state, err = InitKernelReturnSelectorState(override(v1alpha1.ActionSelector{ArgError: -1}), retArg, nil, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, state.Regs())
}
