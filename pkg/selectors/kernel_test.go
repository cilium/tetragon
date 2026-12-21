// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

// go test -gcflags="" -c ./pkg/selectors -o go-tests/selectors.test
// sudo ./go-tests/selectors.test  [ -test.run TestCopyFileRange ]

package selectors

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/k8s/apis/cilium.io/v1alpha1"

	"github.com/cilium/tetragon/pkg/config"
	gt "github.com/cilium/tetragon/pkg/generictypes"
	"github.com/cilium/tetragon/pkg/idtable"
	"github.com/cilium/tetragon/pkg/option"
)

func TestWriteSelectorUint32(t *testing.T) {
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	v := uint32(0x1234abcd)

	WriteSelectorUint32(d, v)
	if d.e[3] != 0x12 || d.e[2] != 0x34 || d.e[1] != 0xab || d.e[0] != 0xcd {
		t.Errorf("SelectorStateWrite failed: %x %x %x %x\n",
			d.e[0], d.e[1], d.e[2], d.e[3])
	}

	// grow by 1020 from offset 4 to reach offset 1024, then write uint32 at [1024:1028]
	d.grow(1020)
	WriteSelectorUint32(d, v)
	if d.e[1027] != 0x12 || d.e[1026] != 0x34 || d.e[1025] != 0xab || d.e[1024] != 0xcd {
		t.Errorf("SelectorStateWrite offset(1024) failed: %x %x %x %x\n",
			d.e[1027], d.e[1026], d.e[1025], d.e[1024])
	}
}

func TestWriteSelectorLength(t *testing.T) {
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	v := uint32(0x1234abcd)

	e1 := 8
	e2 := 12

	off := AdvanceSelectorLength(d)
	WriteSelectorUint32(d, v)
	WriteSelectorLength(d, off)

	off = AdvanceSelectorLength(d)
	WriteSelectorUint32(d, v)
	WriteSelectorUint32(d, v)
	WriteSelectorLength(d, off)

	// Length fields include the length value
	if d.e[3] != 0 || d.e[2] != 0 || d.e[1] != 0 || d.e[0] != 8 {
		t.Errorf("WriteSelectorLength(0): expected %d actual 0X%x%x%x%x\n", e1, d.e[0], d.e[1], d.e[2], d.e[3])
	}
	if d.e[11] != 0 || d.e[10] != 0 || d.e[9] != 0 || d.e[8] != 12 {
		t.Errorf("WriteSelectorLength(8): expected %d actual 0X%x%x%x%x\n", e2, d.e[8], d.e[9], d.e[10], d.e[11])
	}
}

func TestWriteSelectorByteArray(t *testing.T) {
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	v := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf}

	off1 := AdvanceSelectorLength(d)
	off2 := AdvanceSelectorLength(d)
	WriteSelectorByteArray(d, v, uint32(len(v)))
	WriteSelectorLength(d, off2)
	WriteSelectorLength(d, off1)

	// Length fields include the length value
	if d.e[3] != 0 || d.e[2] != 0 || d.e[1] != 0 || d.e[0] != 23 {
		t.Errorf("WriteSelectorLength(0): expected 0X%x actual 0X%x%x%x%x\n", 23, d.e[0], d.e[1], d.e[2], d.e[3])
	}
	if d.e[7] != 0 || d.e[6] != 0 || d.e[5] != 0 || d.e[4] != 19 {
		t.Errorf("WriteSelectorLength(8): expected 0X%x actual 0X%x%x%x%x\n", 19, d.e[4], d.e[5], d.e[6], d.e[7])
	}
	// Byte array
	if d.e[8] != 1 || d.e[9] != 2 || d.e[10] != 3 || d.e[11] != 4 ||
		d.e[12] != 5 || d.e[13] != 6 || d.e[14] != 7 || d.e[15] != 8 ||
		d.e[16] != 9 || d.e[17] != 0xa || d.e[18] != 0xb || d.e[19] != 0xc ||
		d.e[20] != 0xd || d.e[21] != 0xe || d.e[22] != 0xf {
		t.Errorf("WriteSelectorLength(8): expected %x actual 0X%x\n", v, d.e[8:])
	}

}

func TestArgSelectorValue(t *testing.T) {
	astring := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"foobar"}}

	b, l := ArgSelectorValue(astring.Values[0])
	if bytes.Equal(b, []byte("foobar")) == false || l != 6 {
		t.Errorf("argSelectorValue: expected %v %v actual %v %v\n", []byte("foobar"), 6, b, l)
	}
}

func TestSelectorOp(t *testing.T) {
	if op, err := SelectorOp("gt"); op != SelectorOpGT || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpGT, op, err)
	}
	if op, err := SelectorOp("lt"); op != SelectorOpLT || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpLT, op, err)
	}
	if op, err := SelectorOp("eq"); op != SelectorOpEQ || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpEQ, op, err)
	}
	if op, err := SelectorOp("Equal"); op != SelectorOpEQ || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpEQ, op, err)
	}
	if op, err := SelectorOp("neq"); op != SelectorOpNEQ || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNEQ, op, err)
	}
	if op, err := SelectorOp("Mask"); op != SelectorOpMASK || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpMASK, op, err)
	}
	if op, err := SelectorOp("In"); op != SelectorOpIn || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpIn, op, err)
	}
	if op, err := SelectorOp("NotIn"); op != SelectorOpNotIn || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotIn, op, err)
	}
	if op, err := SelectorOp("SPort"); op != SelectorOpSport || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpSport, op, err)
	}
	if op, err := SelectorOp("DPort"); op != SelectorOpDport || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpDport, op, err)
	}
	if op, err := SelectorOp("NotSPort"); op != SelectorOpNotSport || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotSport, op, err)
	}
	if op, err := SelectorOp("NotDPort"); op != SelectorOpNotDport || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotDport, op, err)
	}
	if op, err := SelectorOp("SPortPriv"); op != SelectorOpSportPriv || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpSportPriv, op, err)
	}
	if op, err := SelectorOp("DPortPriv"); op != SelectorOpDportPriv || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpDportPriv, op, err)
	}
	if op, err := SelectorOp("NotSPortPriv"); op != SelectorOpNotSportPriv || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotSportPriv, op, err)
	}
	if op, err := SelectorOp("NotDPortPriv"); op != SelectorOpNotDportPriv || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotDportPriv, op, err)
	}
	if op, err := SelectorOp("foo"); op != 0 || err == nil {
		t.Errorf("selectorOp: expected error actual %d %v\n", op, err)
	}
	if op, err := SelectorOp("SAddr"); op != SelectorOpSaddr || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpSaddr, op, err)
	}
	if op, err := SelectorOp("DAddr"); op != SelectorOpDaddr || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpDaddr, op, err)
	}
	if op, err := SelectorOp("NotSAddr"); op != SelectorOpNotSaddr || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotSaddr, op, err)
	}
	if op, err := SelectorOp("NotDAddr"); op != SelectorOpNotDaddr || err != nil {
		t.Errorf("selectorOp: expected %d actual %d %v\n", SelectorOpNotDaddr, op, err)
	}
}

func TestPidSelectorFlags(t *testing.T) {
	pid := &v1alpha1.PIDSelector{Operator: "In", Values: []uint32{1, 2, 3}, IsNamespacePID: true, FollowForks: true}
	if flags := pidSelectorFlags(pid); flags != 0x3 {
		t.Errorf("pidSelectorFlags: expected: 0x3 actual %v\n", flags)
	}
	pid.IsNamespacePID = false
	if flags := pidSelectorFlags(pid); flags != 0x2 {
		t.Errorf("pidSelectorFlags: expected: 0x2 actual %v\n", flags)
	}
	pid.IsNamespacePID = true
	pid.FollowForks = false
	if flags := pidSelectorFlags(pid); flags != 0x1 {
		t.Errorf("pidSelectorFlags: expected: 0x1 actual %v\n", flags)
	}
	pid.IsNamespacePID = false
	pid.FollowForks = false
	if flags := pidSelectorFlags(pid); flags != 0x0 {
		t.Errorf("pidSelectorFlags: expected: 0x0 actual %v\n", flags)
	}
}

func TestPidSelectorValue(t *testing.T) {
	pid := &v1alpha1.PIDSelector{Operator: "In", Values: []uint32{1, 2, 3}, IsNamespacePID: true, FollowForks: true}
	expected := []byte{0x1, 0x0, 0x0, 0x0, 0x2, 0x0, 0x0, 0x0, 0x3, 0x0, 0x0, 0x0}
	if b, l, err := pidSelectorValue(pid); err != nil || bytes.Equal(b, expected) == false || l != 12 {
		t.Errorf("pidSelectorValue: expected %v actual %v (err: %v)", expected, b, err)
	}
}

func TestPidSelectorValueTooManyValues(t *testing.T) {
	pid := &v1alpha1.PIDSelector{Operator: "In", Values: []uint32{1, 2, 3, 4, 5}, IsNamespacePID: true, FollowForks: true}
	_, _, err := pidSelectorValue(pid)
	require.Error(t, err)
}

func TestNamespaceValue(t *testing.T) {
	nstype := "Pid"
	ns := &v1alpha1.NamespaceSelector{Namespace: nstype, Operator: "In", Values: []string{"1", "2", "3"}}
	expected := []byte{0x1, 0x0, 0x0, 0x0, 0x2, 0x0, 0x0, 0x0, 0x3, 0x0, 0x0, 0x0}
	if b, l, _ := namespaceSelectorValue(ns, strings.ToLower(nstype)); bytes.Equal(b, expected) == false || l != 12 {
		t.Errorf("namespaceSelectorValue: expected %v actual %v\n", expected, b)
	}
}

func TestNamespaceValueStr(t *testing.T) {
	nstype := "Pid"
	ns := &v1alpha1.NamespaceSelector{Namespace: nstype, Operator: "In", Values: []string{"host_ns"}}
	expected := []byte{252, 255, 255, 239}
	b, l, err := namespaceSelectorValue(ns, strings.ToLower(nstype))
	if err != nil && errors.Is(err, syscall.EACCES) {
		// we probably did not run as root, skip the test (do not fail)
		t.Skip("permission denied error, skipping test", err)
	}
	if bytes.Equal(b, expected) == false || l != 4 {
		t.Errorf("namespaceSelectorValue: expected %v actual %v\n", expected, b)
	}
}

func TestParseMatchCmdArgs(t *testing.T) {
	origForceLargeProgs := option.Config.ForceLargeProgs
	origForceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceLargeProgs = true
	option.Config.ForceSmallProgs = false
	t.Cleanup(func() {
		option.Config.ForceLargeProgs = origForceLargeProgs
		option.Config.ForceSmallProgs = origForceSmallProgs
	})

	t.Run("empty", func(t *testing.T) {
		// An empty section still includes all filter offsets. The BPF side
		// reads this section as struct selector_arg_filters and expects its
		// full header.
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		require.NoError(t, ParseMatchCmdArgs(ks, nil))
		data := ks.data.e
		require.Len(t, data, 24)
		assert.Equal(t, uint32(len(data)), binary.LittleEndian.Uint32(data[:4]))
		for off := 4; off < 24; off += 4 {
			assert.Zero(t, binary.LittleEndian.Uint32(data[off:off+4]))
		}
	})

	t.Run("non-empty", func(t *testing.T) {
		// Serialized matchCmdArgs layout:
		//
		//   offset  size       field                       value
		//   ------  ---------  --------------------------  --------------
		//        0          4  section length              >= 40
		//        4          4  filter offset[0]            24
		//        8         16  filter offsets[1..4]        0
		//       24          4  command argument index      3
		//       28          8  serialized matchArg header  opaque
		//       36          4  matchArg type               string
		//       40  remaining  serialized matchArg values  opaque
		cmdArgs := []v1alpha1.CmdArgSelector{
			{
				Index:    3,
				Operator: "Equal",
				Values:   []string{"pizza"},
			},
		}
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		require.NoError(t, ParseMatchCmdArgs(ks, cmdArgs))

		data := ks.data.e
		require.GreaterOrEqual(t, len(data), 24)
		sectionLength := binary.LittleEndian.Uint32(data[0:4])
		assert.Equal(t, uint32(len(data)), sectionLength)
		assert.GreaterOrEqual(t, sectionLength, uint32(40))

		firstFilterOffset := binary.LittleEndian.Uint32(data[4:8])
		assert.Equal(t, uint32(24), firstFilterOffset)
		require.LessOrEqual(t, uint64(firstFilterOffset)+16, uint64(len(data)))
		for off := 8; off < 24; off += 4 {
			assert.Zero(t, binary.LittleEndian.Uint32(data[off:off+4]))
		}

		assert.Equal(t, uint32(3), binary.LittleEndian.Uint32(data[firstFilterOffset:firstFilterOffset+4]))
		// ParseMatchCmdArgs reuses parseMatchArg for the string type. Do not
		// re-test this facility here, except for the type encoding.
		assert.Equal(t, uint32(gt.GenericStringType), binary.LittleEndian.Uint32(data[firstFilterOffset+12:firstFilterOffset+16]))
	})

	t.Run("maximum index", func(t *testing.T) {
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		err := ParseMatchCmdArgs(ks, []v1alpha1.CmdArgSelector{
			{Index: 31, Operator: "Equal", Values: []string{"pizza"}},
		})
		require.NoError(t, err)
	})

	t.Run("index too large", func(t *testing.T) {
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		err := ParseMatchCmdArgs(ks, []v1alpha1.CmdArgSelector{
			{Index: 32, Operator: "Equal", Values: []string{"pizza"}},
		})
		assert.ErrorContains(t, err, "matchCmdArgs index 32 exceeds maximum 31")
	})
}

func TestParseMatchCmdArgsRejects(t *testing.T) {
	if !matchCmdArgsEnabled() {
		t.Skip("matchCmdArgs requires large BPF programs")
	}

	t.Run("unsupported operator", func(t *testing.T) {
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		err := ParseMatchCmdArgs(ks, []v1alpha1.CmdArgSelector{
			{Index: 0, Operator: "Mask", Values: []string{"1"}},
		})
		assert.ErrorContains(t, err, `matchCmdArgs operator "Mask" is not supported`)
	})

	t.Run("too many filters", func(t *testing.T) {
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		err := ParseMatchCmdArgs(ks, make([]v1alpha1.CmdArgSelector, 6))
		assert.ErrorContains(t, err, "matchCmdArgs supports up to 5 filters (6 provided)")
	})
}

// Test the placement of matchCmdArgs in a complete kernel selector:
//
//	[selector header and entry sections]
//	[matchStates]
//	[matchCmdArgs: length + filter offsets + filters]
//	[matchCallers: length + filter offsets + filters]
//	[matchArgs:    length + filter offsets]
//	[actions]
//
// In particular, matchCmdArgs must be part of the process-filter portion of
// the selector.
func TestInitKernelSelectorsMatchCmdArgsLayout(t *testing.T) {
	origForceLargeProgs := option.Config.ForceLargeProgs
	origForceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceLargeProgs = true
	option.Config.ForceSmallProgs = false
	t.Cleanup(func() {
		option.Config.ForceLargeProgs = origForceLargeProgs
		option.Config.ForceSmallProgs = origForceSmallProgs
	})

	state, err := InitKernelSelectorState(&KernelSelectorArgs{
		Selectors: []v1alpha1.KProbeSelector{
			{
				MatchCmdArgs: []v1alpha1.CmdArgSelector{
					{Index: 1, Operator: "Equal", Values: []string{"download"}},
				},
			},
		},
	})
	require.NoError(t, err)

	data := state.data.e
	readUint32 := func(offset int) uint32 {
		return binary.LittleEndian.Uint32(data[offset : offset+4])
	}

	require.Equal(t, uint32(1), readUint32(0))
	require.Equal(t, uint32(4), readUint32(4))
	for offset := 12; offset < 32; offset += 4 {
		require.Equal(t, uint32(4), readUint32(offset))
	}
	require.Equal(t, uint32(4), readUint32(32))

	const matchCmdArgsOffset = 36
	matchCmdArgsLength := readUint32(matchCmdArgsOffset)
	require.Greater(t, matchCmdArgsLength, uint32(24))
	require.Equal(t, uint32(24), readUint32(matchCmdArgsOffset+4))
	for offset := matchCmdArgsOffset + 8; offset < matchCmdArgsOffset+24; offset += 4 {
		require.Zero(t, readUint32(offset))
	}

	const filterOffset = matchCmdArgsOffset + 24
	require.Equal(t, uint32(1), readUint32(filterOffset))
	require.Equal(t, uint32(SelectorOpEQ), readUint32(filterOffset+4))
	require.Equal(t, uint32(gt.GenericStringType), readUint32(filterOffset+12))

	// Skip over matchCallers section
	matchCallersLength := readUint32(matchCmdArgsOffset + int(matchCmdArgsLength))
	matchArgsOffset := matchCmdArgsOffset + int(matchCmdArgsLength) + int(matchCallersLength)

	require.Equal(t, uint32(24), readUint32(matchArgsOffset))
	actionsOffset := matchArgsOffset + 24
	require.Equal(t, uint32(4), readUint32(actionsOffset))
}

func TestParseMatchArgs(t *testing.T) {
	if !config.EnableLargeProgs() { // multiple match args are supported only in kernels >= 5.4
		t.Skip("Test requires kernel 5.4")
	}

	args := []v1alpha1.KProbeArg{
		v1alpha1.KProbeArg{Index: 1, Type: "string", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 2, Type: "int", ReturnCopy: false},
	}

	data := []v1alpha1.KProbeArg{
		v1alpha1.KProbeArg{ /* index 0 */ Type: "string"},
		v1alpha1.KProbeArg{ /* index 1 */ Type: "int"},
	}

	arg1 := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"foobar"}}
	arg1Expected := []byte{
		0x00, 0x00, 0x00, 0x00, // Index == 0
		0x03, 0x00, 0x00, 0x00, // operator == equal
		52, 0x00, 0x00, 0x00, // length == 32
		0x06, 0x00, 0x00, 0x00, // value type == string
		0x00, 0x00, 0x00, 0x00, // map ID for strings <25
		0xff, 0xff, 0xff, 0xff, // map ID for strings 25-48
		0xff, 0xff, 0xff, 0xff, // map ID for strings 49-72
		0xff, 0xff, 0xff, 0xff, // map ID for strings 73-96
		0xff, 0xff, 0xff, 0xff, // map ID for strings 97-120
		0xff, 0xff, 0xff, 0xff, // map ID for strings 121-144
		0xff, 0xff, 0xff, 0xff, // map ID for strings 145-256
		0xff, 0xff, 0xff, 0xff, // map ID for strings 257-512
		0xff, 0xff, 0xff, 0xff, // map ID for strings 513-1024
		0xff, 0xff, 0xff, 0xff, // map ID for strings 1025-2048
		0xff, 0xff, 0xff, 0xff, // map ID for strings 2049-4096
	}

	arg2 := &v1alpha1.ArgSelector{Index: 2, Operator: "Equal", Values: []string{"1", "2"}}
	arg2Expected := []byte{
		0x01, 0x00, 0x00, 0x00, // Index == 1
		0x03, 0x00, 0x00, 0x00, // operator == equal
		16, 0x00, 0x00, 0x00, // length == 16
		0x01, 0x00, 0x00, 0x00, // value type == int
		0x01, 0x00, 0x00, 0x00, // value 1
		0x02, 0x00, 0x00, 0x00, // value 2
	}

	data1 := &v1alpha1.ArgSelector{Index: 0, Operator: "Equal", Values: []string{"ex"}}
	data1Expected := []byte{
		0x02, 0x00, 0x00, 0x00, // Index == 2 (0 + base 2)
		0x03, 0x00, 0x00, 0x00, // operator == equal
		52, 0x00, 0x00, 0x00, // length == 32
		0x06, 0x00, 0x00, 0x00, // value type == string
		0x01, 0x00, 0x00, 0x00, // map ID for strings <25
		0xff, 0xff, 0xff, 0xff, // map ID for strings 25-48
		0xff, 0xff, 0xff, 0xff, // map ID for strings 49-72
		0xff, 0xff, 0xff, 0xff, // map ID for strings 73-96
		0xff, 0xff, 0xff, 0xff, // map ID for strings 97-120
		0xff, 0xff, 0xff, 0xff, // map ID for strings 121-144
		0xff, 0xff, 0xff, 0xff, // map ID for strings 145-256
		0xff, 0xff, 0xff, 0xff, // map ID for strings 257-512
		0xff, 0xff, 0xff, 0xff, // map ID for strings 513-1024
		0xff, 0xff, 0xff, 0xff, // map ID for strings 1025-2048
		0xff, 0xff, 0xff, 0xff, // map ID for strings 2049-4096
	}

	data2 := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"1", "2"}}
	data2Expected := []byte{
		0x03, 0x00, 0x00, 0x00, // Index == 3 (1 + base 2)
		0x03, 0x00, 0x00, 0x00, // operator == equal
		16, 0x00, 0x00, 0x00, // length == 16
		0x01, 0x00, 0x00, 0x00, // value type == int
		0x01, 0x00, 0x00, 0x00, // value 1
		0x02, 0x00, 0x00, 0x00, // value 2
	}

	argsSel := []v1alpha1.ArgSelector{*arg1, *arg2}
	dataSel := []v1alpha1.ArgSelector{*data1, *data2}

	length := []byte{
		192, 0x00, 0x00, 0x00, // total length
		24, 0x00, 0x00, 0x00, // selector 1 offset
		84, 0x00, 0x00, 0x00, // selector 2 offset
		108, 0x00, 0x00, 0x00, // selector 3 offset
		168, 0x00, 0x00, 0x00, // selector 4 offset
		0x00, 0x00, 0x00, 0x00,
	}
	expected := append(length, arg1Expected[:]...)
	expected = append(expected, arg2Expected[:]...)
	expected = append(expected, data1Expected[:]...)
	expected = append(expected, data2Expected[:]...)

	ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
	d := &ks.data
	if err := ParseMatchArgs(ks, argsSel, dataSel, nil, args, data); err != nil || bytes.Equal(expected, d.e) == false {
		t.Errorf("parseMatchArgs: error %v expected:\n%v\nbytes:\n%v\n", err, expected, d.e)
	}
}

func TestParseMatchArgs_EmptyValuesRejected(t *testing.T) {
	stringArgs := []v1alpha1.KProbeArg{
		v1alpha1.KProbeArg{Index: 1, Type: "string", SizeArgIndex: 0, ReturnCopy: false},
	}

	tests := []struct {
		name      string
		matchArgs []v1alpha1.ArgSelector
	}{
		{
			name:      "postfix empty value rejected",
			matchArgs: []v1alpha1.ArgSelector{{Index: 1, Operator: "Postfix", Values: []string{""}}},
		},
		{
			name:      "postfix nul-only value rejected",
			matchArgs: []v1alpha1.ArgSelector{{Index: 1, Operator: "Postfix", Values: []string{"\x00\x00"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Empty (or stripped-to-empty) postfix values must be rejected
			// with an error. Without the fix these cases panic the parser
			// with index out of range, crashing the agent on policy load.
			ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
			err := ParseMatchArgs(ks, tt.matchArgs, nil, nil, stringArgs, nil)
			require.ErrorContains(t, err, "empty value")
		})
	}

	// Empty string values are legitimate for matching operators: the
	// uprobe e2e policy test (tests/policytests/uprobes.go) matches an
	// empty string argument with Equal [""]. These must keep working.
	accepted := []struct {
		name      string
		matchArgs []v1alpha1.ArgSelector
	}{
		{
			name:      "equal empty value accepted",
			matchArgs: []v1alpha1.ArgSelector{{Index: 1, Operator: "Equal", Values: []string{""}}},
		},
		{
			name:      "equal nul-only value accepted as empty",
			matchArgs: []v1alpha1.ArgSelector{{Index: 1, Operator: "Equal", Values: []string{"\x00"}}},
		},
		{
			name:      "healthy values accepted",
			matchArgs: []v1alpha1.ArgSelector{{Index: 1, Operator: "Equal", Values: []string{"test-string"}}},
		},
	}
	for _, tt := range accepted {
		t.Run(tt.name, func(t *testing.T) {
			ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
			require.NoError(t, ParseMatchArgs(ks, tt.matchArgs, nil, nil, stringArgs, nil))
		})
	}
}

func TestParseMatchData(t *testing.T) {
	sig := []v1alpha1.KProbeArg{
		v1alpha1.KProbeArg{ /* index 0 */ Type: "string"},
		v1alpha1.KProbeArg{ /* index 1 */ Type: "int"},
		v1alpha1.KProbeArg{ /* index 2 */ Type: "char_buf"},
		v1alpha1.KProbeArg{ /* index 3 */ Type: "char_iovec"},
		v1alpha1.KProbeArg{ /* index 4 */ Type: "sock"},
		v1alpha1.KProbeArg{ /* index 5 */ Type: "skb"},
		v1alpha1.KProbeArg{ /* index 6 */ Type: "skb"},
		v1alpha1.KProbeArg{ /* index 7 */ Type: "sock"},
		v1alpha1.KProbeArg{ /* index 8 */ Type: "sockaddr"},
		v1alpha1.KProbeArg{ /* index 9 */ Type: "socket"},
	}

	if config.EnableLargeProgs() {
		sig = append(sig, v1alpha1.KProbeArg{ /* index 10 */ Type: "uint16"},
			v1alpha1.KProbeArg{ /* index 11 */ Type: "uint8"})
	}

	arg1 := &v1alpha1.ArgSelector{Index: 0, Operator: "Equal", Values: []string{"ex"}}
	k := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
	d := &k.data

	expected1 := []byte{
		0x02, 0x00, 0x00, 0x00, // Index == 2 (0 + base 2)
		0x03, 0x00, 0x00, 0x00, // operator == equal
		52, 0x00, 0x00, 0x00, // length == 32
		0x06, 0x00, 0x00, 0x00, // value type == string
		0x00, 0x00, 0x00, 0x00, // map ID for strings <25
		0xff, 0xff, 0xff, 0xff, // map ID for strings 25-48
		0xff, 0xff, 0xff, 0xff, // map ID for strings 49-72
		0xff, 0xff, 0xff, 0xff, // map ID for strings 73-96
		0xff, 0xff, 0xff, 0xff, // map ID for strings 97-120
		0xff, 0xff, 0xff, 0xff, // map ID for strings 121-144
		0xff, 0xff, 0xff, 0xff, // map ID for strings 145-256
		0xff, 0xff, 0xff, 0xff, // map ID for strings 257-512
		0xff, 0xff, 0xff, 0xff, // map ID for strings 513-1024
		0xff, 0xff, 0xff, 0xff, // map ID for strings 1025-2048
		0xff, 0xff, 0xff, 0xff, // map ID for strings 2049-4096
	}
	if err := ParseMatchData(k, arg1, sig, 2); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchArg: error %v expected:\n%v\nbytes:\n%v\nparsing %v\n", err, expected1, d.e, arg1)
	}

	nextArg := len(d.e)
	arg2 := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"1", "2"}}
	expected2 := []byte{
		0x03, 0x00, 0x00, 0x00, // Index == 3 (1 + base 2)
		0x03, 0x00, 0x00, 0x00, // operator == equal
		16, 0x00, 0x00, 0x00, // length == 16
		0x01, 0x00, 0x00, 0x00, // value type == int
		0x01, 0x00, 0x00, 0x00, // value 1
		0x02, 0x00, 0x00, 0x00, // value 2
	}
	if err := ParseMatchData(k, arg2, sig, 2); err != nil || bytes.Equal(expected2, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected2, d.e[nextArg:], arg2)
	}

	nextArg = len(d.e)
	arg3 := &v1alpha1.ArgSelector{Index: 4, Operator: "SAddr", Values: []string{"127.0.0.1", "10.1.2.3/24", "192.168.254.254/20"}}
	expected3 := []byte{
		0x06, 0x00, 0x00, 0x00, // Index == 6 (4 + base 2)
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x07, 0x00, 0x00, 0x00, // value type == sock
		0x00, 0x00, 0x00, 0x00, // Addr4LPM mapid = 0
		0xff, 0xff, 0xff, 0xff, // Addr6LPM no map
	}
	if err := ParseMatchData(k, arg3, sig, 2); err != nil || bytes.Equal(expected3, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected3, d.e[nextArg:], arg3)
	}

	nextArg = len(d.e)
	arg4 := &v1alpha1.ArgSelector{Index: 5, Operator: "SPort", Values: []string{"8081", "25", "31337"}}
	expected4 := []byte{
		0x07, 0x00, 0x00, 0x00, // Index == 7 (5 + base 2)
		15, 0x00, 0x00, 0x00, // operator == sport
		12, 0x00, 0x00, 0x00, // length == 12
		0x05, 0x00, 0x00, 0x00, // value type == skb
		0x00, 0x00, 0x00, 0x00, // argfilter mapid = 0
	}
	if err := ParseMatchData(k, arg4, sig, 2); err != nil || bytes.Equal(expected4, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected4, d.e[nextArg:], arg4)
	}

	nextArg = len(d.e)
	arg5 := &v1alpha1.ArgSelector{Index: 6, Operator: "Protocol", Values: []string{"3", "IPPROTO_UDP", "IPPROTO_TCP"}}
	expected5 := []byte{
		0x08, 0x00, 0x00, 0x00, // Index == 8 (6 + base 2)
		17, 0x00, 0x00, 0x00, // operator == protocol
		12, 0x00, 0x00, 0x00, // length == 12
		0x05, 0x00, 0x00, 0x00, // value type == skb
		1, 0x00, 0x00, 0x00, // argfilter mapid = 1
	}
	if err := ParseMatchData(k, arg5, sig, 2); err != nil || bytes.Equal(expected5, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected5, d.e[nextArg:], arg5)
	}

	nextArg = len(d.e)
	arg6 := &v1alpha1.ArgSelector{Index: 7, Operator: "SAddr", Values: []string{"127.0.0.1", "::1/128"}}
	expected6 := []byte{
		0x09, 0x00, 0x00, 0x00, // Index == 9 (7 + base 2)
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x07, 0x00, 0x00, 0x00, // value type == sock
		1, 0x00, 0x00, 0x00, // Addr4LPM mapid = 1
		0x00, 0x00, 0x00, 0x00, // Addr6LPM mapid = 0
	}
	if err := ParseMatchData(k, arg6, sig, 2); err != nil || bytes.Equal(expected6, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected6, d.e[nextArg:], arg6)
	}

	nextArg = len(d.e)
	arg7 := &v1alpha1.ArgSelector{Index: 8, Operator: "SAddr", Values: []string{"127.0.0.1", "::1/128"}}
	expected7 := []byte{
		0x0a, 0x00, 0x00, 0x00, // Index == 10 (8 + base 2)
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x28, 0x00, 0x00, 0x00, // value type == sockaddr
		2, 0x00, 0x00, 0x00, // Addr4LPM mapid = 2
		1, 0x00, 0x00, 0x00, // Addr6LPM mapid = 1
	}
	if err := ParseMatchData(k, arg7, sig, 2); err != nil || bytes.Equal(expected7, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected7, d.e[nextArg:], arg7)
	}

	nextArg = len(d.e)
	arg8 := &v1alpha1.ArgSelector{Index: 9, Operator: "SAddr", Values: []string{"127.0.0.1", "::1/128"}}
	expected8 := []byte{
		0x0b, 0x00, 0x00, 0x00, // Index == 11 (9 + base 2)
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x29, 0x00, 0x00, 0x00, // value type == socket
		3, 0x00, 0x00, 0x00, // Addr4LPM mapid = 3
		2, 0x00, 0x00, 0x00, // Addr6LPM mapid = 2
	}
	if err := ParseMatchData(k, arg8, sig, 2); err != nil || bytes.Equal(expected8, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected8, d.e[nextArg:], arg8)
	}

	if config.EnableLargeProgs() {
		nextArg = len(d.e)
		arg9 := &v1alpha1.ArgSelector{Index: 10, Operator: "Equal", Values: []string{"1", "2"}}
		expected9 := []byte{
			0x0c, 0x00, 0x00, 0x00, // Index == 12 (10 + base 2)
			0x03, 0x00, 0x00, 0x00, // operator == equal
			16, 0x00, 0x00, 0x00, // length == 16
			0x1e, 0x00, 0x00, 0x00, // value type == uint16
			0x01, 0x00, 0x00, 0x00, // value 1
			0x02, 0x00, 0x00, 0x00, // value 2
		}
		if err := ParseMatchData(k, arg9, sig, 2); err != nil || bytes.Equal(expected9, d.e[nextArg:]) == false {
			t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected9, d.e[nextArg:], arg9)
		}

		nextArg = len(d.e)
		arg10 := &v1alpha1.ArgSelector{Index: 11, Operator: "Equal", Values: []string{"1", "2"}}
		expected10 := []byte{
			0x0d, 0x00, 0x00, 0x00, // Index == 13 (11 + base 2)
			0x03, 0x00, 0x00, 0x00, // operator == equal
			16, 0x00, 0x00, 0x00, // length == 16
			0x20, 0x00, 0x00, 0x00, // value type == uint8
			0x01, 0x00, 0x00, 0x00, // value 1
			0x02, 0x00, 0x00, 0x00, // value 2
		}
		if err := ParseMatchData(k, arg10, sig, 2); err != nil || bytes.Equal(expected10, d.e[nextArg:]) == false {
			t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected10, d.e[nextArg:], arg10)
		}
	}
}

func TestParseMatchArg(t *testing.T) {
	sig := []v1alpha1.KProbeArg{
		v1alpha1.KProbeArg{Index: 1, Type: "string", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 2, Type: "int", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 3, Type: "char_buf", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 4, Type: "char_iovec", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 5, Type: "sock", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 6, Type: "skb", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 7, Type: "skb", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 8, Type: "sock", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 9, Type: "sockaddr", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 10, Type: "socket", ReturnCopy: false},
	}

	if config.EnableLargeProgs() {
		sig = append(sig, v1alpha1.KProbeArg{Index: 11, Type: "uint16", ReturnCopy: false},
			v1alpha1.KProbeArg{Index: 12, Type: "uint8", ReturnCopy: false})
	}

	arg1 := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"foobar"}}
	k := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
	d := &k.data

	expected1 := []byte{
		0x00, 0x00, 0x00, 0x00, // Index == 0
		0x03, 0x00, 0x00, 0x00, // operator == equal
		52, 0x00, 0x00, 0x00, // length == 32
		0x06, 0x00, 0x00, 0x00, // value type == string
		0x00, 0x00, 0x00, 0x00, // map ID for strings <25
		0xff, 0xff, 0xff, 0xff, // map ID for strings 25-48
		0xff, 0xff, 0xff, 0xff, // map ID for strings 49-72
		0xff, 0xff, 0xff, 0xff, // map ID for strings 73-96
		0xff, 0xff, 0xff, 0xff, // map ID for strings 97-120
		0xff, 0xff, 0xff, 0xff, // map ID for strings 121-144
		0xff, 0xff, 0xff, 0xff, // map ID for strings 145-256
		0xff, 0xff, 0xff, 0xff, // map ID for strings 257-512
		0xff, 0xff, 0xff, 0xff, // map ID for strings 513-1024
		0xff, 0xff, 0xff, 0xff, // map ID for strings 1025-2048
		0xff, 0xff, 0xff, 0xff, // map ID for strings 2049-4096
	}
	if err := ParseMatchArg(k, arg1, sig); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchArg: error %v expected:\n%v\nbytes:\n%v\nparsing %v\n", err, expected1, d.e, arg1)
	}

	nextArg := len(d.e)
	arg2 := &v1alpha1.ArgSelector{Index: 2, Operator: "Equal", Values: []string{"1", "2"}}
	expected2 := []byte{
		0x01, 0x00, 0x00, 0x00, // Index == 1
		0x03, 0x00, 0x00, 0x00, // operator == equal
		16, 0x00, 0x00, 0x00, // length == 16
		0x01, 0x00, 0x00, 0x00, // value type == int
		0x01, 0x00, 0x00, 0x00, // value 1
		0x02, 0x00, 0x00, 0x00, // value 2
	}
	if err := ParseMatchArg(k, arg2, sig); err != nil || bytes.Equal(expected2, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected2, d.e[nextArg:], arg2)
	}

	nextArg = len(d.e)
	arg3 := &v1alpha1.ArgSelector{Index: 5, Operator: "SAddr", Values: []string{"127.0.0.1", "10.1.2.3/24", "192.168.254.254/20"}}
	expected3 := []byte{
		0x04, 0x00, 0x00, 0x00, // Index == 4
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x07, 0x00, 0x00, 0x00, // value type == sock
		0x00, 0x00, 0x00, 0x00, // Addr4LPM mapid = 0
		0xff, 0xff, 0xff, 0xff, // Addr6LPM no map
	}
	if err := ParseMatchArg(k, arg3, sig); err != nil || bytes.Equal(expected3, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected3, d.e[nextArg:], arg3)
	}

	nextArg = len(d.e)
	arg4 := &v1alpha1.ArgSelector{Index: 6, Operator: "SPort", Values: []string{"8081", "25", "31337"}}
	expected4 := []byte{
		0x05, 0x00, 0x00, 0x00, // Index == 5
		15, 0x00, 0x00, 0x00, // operator == sport
		12, 0x00, 0x00, 0x00, // length == 12
		0x05, 0x00, 0x00, 0x00, // value type == skb
		0x00, 0x00, 0x00, 0x00, // argfilter mapid = 0
	}
	if err := ParseMatchArg(k, arg4, sig); err != nil || bytes.Equal(expected4, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected4, d.e[nextArg:], arg4)
	}

	nextArg = len(d.e)
	arg5 := &v1alpha1.ArgSelector{Index: 7, Operator: "Protocol", Values: []string{"3", "IPPROTO_UDP", "IPPROTO_TCP"}}
	expected5 := []byte{
		0x06, 0x00, 0x00, 0x00, // Index == 6
		17, 0x00, 0x00, 0x00, // operator == protocol
		12, 0x00, 0x00, 0x00, // length == 12
		0x05, 0x00, 0x00, 0x00, // value type == skb
		1, 0x00, 0x00, 0x00, // argfilter mapid = 1
	}
	if err := ParseMatchArg(k, arg5, sig); err != nil || bytes.Equal(expected5, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected5, d.e[nextArg:], arg5)
	}

	nextArg = len(d.e)
	arg6 := &v1alpha1.ArgSelector{Index: 8, Operator: "SAddr", Values: []string{"127.0.0.1", "::1/128"}}
	expected6 := []byte{
		0x07, 0x00, 0x00, 0x00, // Index == 7
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x07, 0x00, 0x00, 0x00, // value type == sock
		1, 0x00, 0x00, 0x00, // Addr4LPM mapid = 1
		0x00, 0x00, 0x00, 0x00, // Addr6LPM mapid = 0
	}
	if err := ParseMatchArg(k, arg6, sig); err != nil || bytes.Equal(expected6, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected6, d.e[nextArg:], arg6)
	}

	nextArg = len(d.e)
	arg7 := &v1alpha1.ArgSelector{Index: 9, Operator: "SAddr", Values: []string{"127.0.0.1", "::1/128"}}
	expected7 := []byte{
		0x08, 0x00, 0x00, 0x00, // Index == 8
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x28, 0x00, 0x00, 0x00, // value type == sockaddr
		2, 0x00, 0x00, 0x00, // Addr4LPM mapid = 2
		1, 0x00, 0x00, 0x00, // Addr6LPM mapid = 1
	}
	if err := ParseMatchArg(k, arg7, sig); err != nil || bytes.Equal(expected7, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected7, d.e[nextArg:], arg7)
	}

	nextArg = len(d.e)
	arg8 := &v1alpha1.ArgSelector{Index: 10, Operator: "SAddr", Values: []string{"127.0.0.1", "::1/128"}}
	expected8 := []byte{
		0x09, 0x00, 0x00, 0x00, // Index == 9
		13, 0x00, 0x00, 0x00, // operator == saddr
		16, 0x00, 0x00, 0x00, // length == 16
		0x29, 0x00, 0x00, 0x00, // value type == socket
		3, 0x00, 0x00, 0x00, // Addr4LPM mapid = 3
		2, 0x00, 0x00, 0x00, // Addr6LPM mapid = 2
	}
	if err := ParseMatchArg(k, arg8, sig); err != nil || bytes.Equal(expected8, d.e[nextArg:]) == false {
		t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected8, d.e[nextArg:], arg8)
	}

	if config.EnableLargeProgs() { // (u)int8/16 and multiple match args are supported only in kernels >= 5.4
		nextArg = len(d.e)
		arg9 := &v1alpha1.ArgSelector{Index: 11, Operator: "Equal", Values: []string{"1", "2"}}
		expected9 := []byte{
			0x0a, 0x00, 0x00, 0x00, // Index == 10
			0x03, 0x00, 0x00, 0x00, // operator == equal
			16, 0x00, 0x00, 0x00, // length == 16
			0x1e, 0x00, 0x00, 0x00, // value type == uint16
			0x01, 0x00, 0x00, 0x00, // value 1
			0x02, 0x00, 0x00, 0x00, // value 2
		}
		if err := ParseMatchArg(k, arg9, sig); err != nil || bytes.Equal(expected9, d.e[nextArg:]) == false {
			t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected9, d.e[nextArg:], arg9)
		}

		nextArg = len(d.e)
		arg10 := &v1alpha1.ArgSelector{Index: 12, Operator: "Equal", Values: []string{"1", "2"}}
		expected10 := []byte{
			0x0b, 0x00, 0x00, 0x00, // Index == 11
			0x03, 0x00, 0x00, 0x00, // operator == equal
			16, 0x00, 0x00, 0x00, // length == 16
			0x20, 0x00, 0x00, 0x00, // value type == uint8
			0x01, 0x00, 0x00, 0x00, // value 1
			0x02, 0x00, 0x00, 0x00, // value 2
		}
		if err := ParseMatchArg(k, arg10, sig); err != nil || bytes.Equal(expected10, d.e[nextArg:]) == false {
			t.Errorf("parseMatchArg: error %v expected %v bytes %v parsing %v\n", err, expected10, d.e[nextArg:], arg10)
		}

		length := []byte{
			108, 0x00, 0x00, 0x00,
			24, 0x00, 0x00, 0x00,
			84, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
		}
		expected3 := append(length, expected1[:]...)
		expected3 = append(expected3, expected2[:]...)
		arg12 := []v1alpha1.ArgSelector{*arg1, *arg2}
		ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		d = &ks.data
		if err := ParseMatchArgs(ks, arg12, []v1alpha1.ArgSelector{}, nil, sig, []v1alpha1.KProbeArg{}); err != nil || bytes.Equal(expected3, d.e) == false {
			t.Errorf("parseMatchArgs: error %v expected:\n%v\nbytes:\n%v\nparsing %v\n", err, expected3, d.e, arg3)
		}

		// Regression test for https://github.com/cilium/tetragon/issues/4699
		rangeLower := uint64(math.MaxUint64 - 5)
		rangeUpper := uint64(math.MaxUint64)

		arg13 := &v1alpha1.ArgSelector{Index: 11, Operator: "InMap", Values: []string{fmt.Sprintf("%d:%d", rangeLower, rangeUpper)}}
		expected12 := []byte{
			0x0a, 0x00, 0x00, 0x00, // Index == 10
			0x0a, 0x00, 0x00, 0x00, // operator == InMap
			0x0c, 0x00, 0x00, 0x00, // length == 12
			0x1e, 0x00, 0x00, 0x00, // value type == 30 == GenericU16Type
			0x00, 0x00, 0x00, 0x00, // map idx == 0
		}
		expectMap := map[[8]byte]struct{}{
			{0xfa, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}: {},
			{0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}: {},
			{0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}: {},
			{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}: {},
			{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}: {},
			{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}: {},
		}

		ks = NewKernelSelectorState(nil, nil, false, 0, nil, nil)
		d = &ks.data
		if err := ParseMatchArg(ks, arg13, sig); err != nil ||
			bytes.Equal(expected12, d.e) == false ||
			maps.Equal(ks.valueMaps[0].Data, expectMap) == false {
			t.Errorf("parseMatchArg: error %v expected %v bytes %v expected map %v got %v parsing %v\n",
				err, expected12, d.e, expectMap, ks.valueMaps[0].Data, arg13)
		}
	}
}

func TestParseMatchPid(t *testing.T) {
	pid1 := &v1alpha1.PIDSelector{Operator: "In", Values: []uint32{1, 2, 3}, IsNamespacePID: true, FollowForks: true}
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	expected1 := []byte{
		0x05, 0x00, 0x00, 0x00, // op == In
		0x03, 0x00, 0x00, 0x00, // flags == 0x3
		0x03, 0x00, 0x00, 0x00, // length == 0x3
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3
	}
	if err := ParseMatchPid(k, pid1); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchPid: error %v expected %v bytes %v parsing %v\n", err, expected1, d.e, pid1)
	}

	nextPid := len(d.e)
	pid2 := &v1alpha1.PIDSelector{Operator: "NotIn", Values: []uint32{1, 2, 3, 4}, IsNamespacePID: false, FollowForks: false}
	expected2 := []byte{
		0x06, 0x00, 0x00, 0x00, // op == NotIn
		0x00, 0x00, 0x00, 0x00, // flags == 0x0
		0x04, 0x00, 0x00, 0x00, // length == 0x4
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3
		0x04, 0x00, 0x00, 0x00, // Values[2] == 3
	}
	if err := ParseMatchPid(k, pid2); err != nil || bytes.Equal(expected2, d.e[nextPid:]) == false {
		t.Errorf("parseMatchPid: error %v expected %v bytes %v parsing %v\n", err, expected2, d.e[nextPid:], pid2)
	}

	length := []byte{56, 0x00, 0x00, 0x00}
	expected3 := append(length, expected1[:]...)
	expected3 = append(expected3, expected2[:]...)
	pid3 := []v1alpha1.PIDSelector{*pid1, *pid2}
	ks := &KernelSelectorState{data: KernelSelectorData{}}
	d = &ks.data
	if err := ParseMatchPids(ks, pid3); err != nil || bytes.Equal(expected3, d.e) == false {
		t.Errorf("parseMatchPid: error %v expected %v bytes %v parsing %v\n", err, expected3, d.e, pid3)
	}
}

func TestParseMatchNamespaces(t *testing.T) {
	ns1 := &v1alpha1.NamespaceSelector{Namespace: "Pid", Operator: "In", Values: []string{"1", "2", "3"}}
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	expected1 := []byte{
		0x03, 0x00, 0x00, 0x00, // namespace == Pid
		0x05, 0x00, 0x00, 0x00, // op == In
		0x03, 0x00, 0x00, 0x00, // length == 0x3
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3
	}
	if err := ParseMatchNamespace(k, ns1); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchNamespace: error %v expected %v bytes %v parsing %v\n", err, expected1, d.e, ns1)
	}

	nextPid := len(d.e)
	ns2 := &v1alpha1.NamespaceSelector{Namespace: "Mnt", Operator: "NotIn", Values: []string{"1", "2", "3", "4"}}
	expected2 := []byte{
		0x02, 0x00, 0x00, 0x00, // namespace == Mnt
		0x06, 0x00, 0x00, 0x00, // op == NotIn
		0x04, 0x00, 0x00, 0x00, // length == 0x4
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3
		0x04, 0x00, 0x00, 0x00, // Values[2] == 3
	}
	if err := ParseMatchNamespace(k, ns2); err != nil || bytes.Equal(expected2, d.e[nextPid:]) == false {
		t.Errorf("parseMatchNamespace: error %v expected %v bytes %v parsing %v\n", err, expected2, d.e[nextPid:], ns2)
	}

	length := []byte{56, 0x00, 0x00, 0x00}
	expected3 := append(length, expected1[:]...)
	expected3 = append(expected3, expected2[:]...)
	ns3 := []v1alpha1.NamespaceSelector{*ns1, *ns2}
	ks := &KernelSelectorState{data: KernelSelectorData{}}
	d = &ks.data
	if err := ParseMatchNamespaces(ks, ns3); err != nil || bytes.Equal(expected3, d.e) == false {
		t.Errorf("parseMatchNamespaces: error %v expected %v bytes %v parsing %v\n", err, expected3, d.e, ns3)
	}
}

func TestParseMatchNamespaceChanges(t *testing.T) {
	ns1 := &v1alpha1.NamespaceChangesSelector{Operator: "In", Values: []string{"Uts", "Mnt"}}
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	expected1 := []byte{
		0x05, 0x00, 0x00, 0x00, // op == In
		0x05, 0x00, 0x00, 0x00, // values
	}
	if err := ParseMatchNamespaceChange(k, ns1); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchNamespaceChange: error %v expected %v bytes %v parsing %v\n", err, expected1, d.e, ns1)
	}
}

func TestParseMatchCapabilities(t *testing.T) {
	cap1 := &v1alpha1.CapabilitiesSelector{Type: "Effective", Operator: "In", IsNamespaceCapability: false, Values: []string{"CAP_CHOWN", "CAP_NET_RAW"}}
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	expected1 := []byte{
		0x01, 0x00, 0x00, 0x00, // Type == Effective
		0x05, 0x00, 0x00, 0x00, // op == In
		0x00, 0x00, 0x00, 0x00, // IsNamespaceCapability = false
		0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Values (uint64)
	}
	if err := ParseMatchCaps(k, cap1); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchCaps: error %v expected %v bytes %v parsing %v\n", err, expected1, d.e, cap1)
	}

	nextPid := len(d.e)
	cap2 := &v1alpha1.CapabilitiesSelector{Type: "Inheritable", Operator: "NotIn", IsNamespaceCapability: false, Values: []string{"CAP_SETPCAP", "CAP_SYS_ADMIN"}}
	expected2 := []byte{
		0x02, 0x00, 0x00, 0x00, // Type == Inheritable
		0x06, 0x00, 0x00, 0x00, // op == In
		0x00, 0x00, 0x00, 0x00, // IsNamespaceCapability = false
		0x00, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // Values (uint64)
	}
	if err := ParseMatchCaps(k, cap2); err != nil || bytes.Equal(expected2, d.e[nextPid:]) == false {
		t.Errorf("parseMatchCaps: error %v expected %v bytes %v parsing %v\n", err, expected2, d.e[nextPid:], cap2)
	}

	length := []byte{44, 0x00, 0x00, 0x00}
	expected3 := append(length, expected1[:]...)
	expected3 = append(expected3, expected2[:]...)
	cap3 := []v1alpha1.CapabilitiesSelector{*cap1, *cap2}
	ks := &KernelSelectorState{data: KernelSelectorData{}}
	d = &ks.data
	if err := ParseMatchCapabilities(ks, cap3); err != nil || bytes.Equal(expected3, d.e) == false {
		t.Errorf("parseMatchCapabilities: error %v expected %v bytes %v parsing %v\n", err, expected3, d.e, cap3)
	}
}

func TestParseMatchAction(t *testing.T) {
	// Create URL and FQDN tables to store URLs and FQDNs for this kprobe
	var actionArgTable idtable.Table

	act1 := &v1alpha1.ActionSelector{Action: "post"}
	act2 := &v1alpha1.ActionSelector{Action: "post"}
	k := &KernelSelectorState{data: KernelSelectorData{}}
	d := &k.data
	expected1 := []byte{
		0x00, 0x00, 0x00, 0x00, // Action = "post"
		0x00, 0x00, 0x00, 0x00, // DontRepeatFor = 0
		0x00, 0x00, 0x00, 0x00, // DontRepeatForScope = 0
		0x00, 0x00, 0x00, 0x00, // StackTrace = 0
		0x00, 0x00, 0x00, 0x00, // UserStackTrace = 0
		0x00, 0x00, 0x00, 0x00, // ImaHash = 0
	}
	if err := ParseMatchAction(k, act1, &actionArgTable, 0, nil, nil, nil); err != nil || bytes.Equal(expected1, d.e) == false {
		t.Errorf("parseMatchAction: error %v expected %v bytes %v parsing %v\n", err, expected1, d.e, act1)
	}
	// This is a bit contrived because we only have single action so far
	// but once we get two we will update this. Point being we want to
	// test multiple actions.
	expected2 := []byte{
		0x00, 0x00, 0x00, 0x00, // Action = "post"
		0x00, 0x00, 0x00, 0x00, // DontRepeatFor = 0
		0x00, 0x00, 0x00, 0x00, // DontRepeatForScope = 0
		0x00, 0x00, 0x00, 0x00, // StackTrace = 0
		0x00, 0x00, 0x00, 0x00, // UserStackTrace = 0
		0x00, 0x00, 0x00, 0x00, // ImaHash = 0
	}
	length := []byte{52, 0x00, 0x00, 0x00}
	expected := append(length, expected1[:]...)
	expected = append(expected, expected2[:]...)

	act := []v1alpha1.ActionSelector{*act1, *act2}
	ks := &KernelSelectorState{data: KernelSelectorData{}}
	d = &ks.data
	if err := ParseMatchActions(ks, act, &actionArgTable, 0, nil, nil, nil); err != nil || bytes.Equal(expected, d.e) == false {
		t.Errorf("parseMatchActions: error %v expected %v bytes %v parsing %v\n", err, expected, d.e, act)
	}
}

func TestParseUpdateStateAction(t *testing.T) {
	setValue := "1161981756646125696"
	setAction := &v1alpha1.ActionSelector{
		Action: "UpdateState",
		State: &v1alpha1.StateAction{
			Operator: "Set",
			Name:     "state_exists",
			Value:    &setValue,
		},
	}
	deleteAction := &v1alpha1.ActionSelector{
		Action: "UpdateState",
		State: &v1alpha1.StateAction{
			Operator: "Delete",
			Name:     "state_exists",
		},
	}

	for _, scope := range []struct {
		name    string
		value   uint32
		encoded byte
	}{
		{"System", StateScopeSystem, 0},
		{"Process", StateScopeProcess, 1},
		{"Thread", StateScopeThread, 2},
	} {
		t.Run(scope.name, func(t *testing.T) {
			stateIDs := map[string]StateInfo{"state_exists": {ID: 3, Scope: scope.value}}
			state := &KernelSelectorState{data: KernelSelectorData{}}
			expectedSet := []byte{
				0x0f, 0x00, 0x00, 0x00, // Action = "UpdateState"
				0x00, 0x00, 0x00, 0x00, // State operator = "Set"
				0x03, 0x00, 0x00, 0x00, // State ID = 3
				scope.encoded, 0x00, 0x00, 0x00, // Scope
				0x80, 0x70, 0x60, 0x50, 0x40, 0x30, 0x20, 0x10, // State value
			}
			if err := ParseMatchAction(state, setAction, nil, 0, nil, nil, stateIDs); err != nil || !bytes.Equal(expectedSet, state.data.e) {
				t.Errorf("parseMatchAction: error %v expected %v bytes %v parsing %v\n", err, expectedSet, state.data.e, setAction)
			}

			state = &KernelSelectorState{data: KernelSelectorData{}}
			expectedDelete := []byte{
				0x0f, 0x00, 0x00, 0x00, // Action = "UpdateState"
				0x01, 0x00, 0x00, 0x00, // State operator = "Delete"
				0x03, 0x00, 0x00, 0x00, // State ID = 3
				scope.encoded, 0x00, 0x00, 0x00, // Scope
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // State value
			}
			if err := ParseMatchAction(state, deleteAction, nil, 0, nil, nil, stateIDs); err != nil || !bytes.Equal(expectedDelete, state.data.e) {
				t.Errorf("parseMatchAction: error %v expected %v bytes %v parsing %v\n", err, expectedDelete, state.data.e, deleteAction)
			}
		})
	}

	stateIDs := map[string]StateInfo{"state_exists": {ID: 3}}
	deleteAction.State.Name = "missing"
	require.ErrorContains(t, ParseMatchAction(&KernelSelectorState{}, deleteAction, nil, 0, nil, nil, stateIDs), "undefined state")

	deleteAction.State.Name = "state_exists"
	deleteAction.State.Operator = ""
	require.ErrorContains(t, ParseMatchAction(&KernelSelectorState{}, deleteAction, nil, 0, nil, nil, stateIDs), "requires state.operator Set or Delete")

	setValue = "not-a-number"
	require.ErrorContains(t, ParseMatchAction(&KernelSelectorState{}, setAction, nil, 0, nil, nil, stateIDs), "not a valid u64")

	deleteAction.State.Operator = "Delete"
	deleteAction.State.Value = &setValue
	require.ErrorContains(t, ParseMatchAction(&KernelSelectorState{}, deleteAction, nil, 0, nil, nil, stateIDs), "does not accept state.value")

	setAction.State.Value = nil
	require.ErrorContains(t, ParseMatchAction(&KernelSelectorState{}, setAction, nil, 0, nil, nil, stateIDs), "requires state.value")

	setAction.State = nil
	require.ErrorContains(t, ParseMatchAction(&KernelSelectorState{}, setAction, nil, 0, nil, nil, stateIDs), "requires state")

	setValue = "0"
	setAction.State = &v1alpha1.StateAction{Name: "state_exists", Operator: "Set", Value: &setValue}
	require.NoError(t, ParseMatchAction(&KernelSelectorState{}, setAction, nil, 0, nil, nil, stateIDs))
}

func TestParseMatchStates(t *testing.T) {
	origForceLargeProgs := option.Config.ForceLargeProgs
	origForceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceLargeProgs = true
	option.Config.ForceSmallProgs = false
	t.Cleanup(func() {
		option.Config.ForceLargeProgs = origForceLargeProgs
		option.Config.ForceSmallProgs = origForceSmallProgs
	})

	states := []v1alpha1.StateSelector{
		{Name: "authenticated", Operator: "Equal", Value: "42"},
		{Name: "authorized", Operator: "NotEqual", Value: strconv.FormatUint(math.MaxUint64, 10)},
	}
	for _, scope := range []struct {
		name    string
		value   uint32
		encoded byte
	}{
		{"System", StateScopeSystem, 0},
		{"Process", StateScopeProcess, 1},
		{"Thread", StateScopeThread, 2},
	} {
		t.Run(scope.name, func(t *testing.T) {
			stateIDs := map[string]StateInfo{
				"authenticated": {ID: 3, Scope: scope.value},
				"authorized":    {ID: 5, Scope: scope.value},
			}
			state := &KernelSelectorState{data: KernelSelectorData{}}
			expected := []byte{
				0x2c, 0x00, 0x00, 0x00, // MatchStates length
				0x03, 0x00, 0x00, 0x00, // State ID = 3
				scope.encoded, 0x00, 0x00, 0x00, // Scope
				0x03, 0x00, 0x00, 0x00, // Operator = "Equal"
				0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Value = 42
				0x05, 0x00, 0x00, 0x00, // State ID = 5
				scope.encoded, 0x00, 0x00, 0x00, // Scope
				0x04, 0x00, 0x00, 0x00, // Operator = "NotEqual"
				0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Value = math.MaxUint64
			}
			if err := ParseMatchStates(state, states, stateIDs); err != nil || !bytes.Equal(expected, state.data.e) {
				t.Errorf("parseMatchStates: error %v expected %v bytes %v parsing %v\n", err, expected, state.data.e, states)
			}
		})
	}

	stateIDs := map[string]StateInfo{"authenticated": {ID: 3}, "authorized": {ID: 5}}
	require.ErrorContains(t, ParseMatchStates(&KernelSelectorState{}, states[:1], nil), "undefined state")
	states[0].Operator = "GreaterThan"
	require.ErrorContains(t, ParseMatchStates(&KernelSelectorState{}, states[:1], stateIDs), "operator")
	states[0].Operator = "Equal"
	states[0].Value = "invalid"
	require.ErrorContains(t, ParseMatchStates(&KernelSelectorState{}, states[:1], stateIDs), "not a valid u64")

	option.Config.ForceLargeProgs = false
	option.Config.ForceSmallProgs = true
	require.NoError(t, ParseMatchStates(&KernelSelectorState{}, nil, stateIDs))
	// the small programs have no matchStates, the selectors that have some
	// are rejected by the policy validation
	state := &KernelSelectorState{}
	require.NoError(t, ParseMatchStates(state, states[:1], stateIDs))
	require.Empty(t, state.data.e)
}

func TestParseMatchActionMax(t *testing.T) {
	var actionArgTable idtable.Table

	actions := []v1alpha1.ActionSelector{
		v1alpha1.ActionSelector{Action: "post"},
		v1alpha1.ActionSelector{Action: "post"},
		v1alpha1.ActionSelector{Action: "post"},
		v1alpha1.ActionSelector{Action: "post"},
	}

	k := &KernelSelectorState{data: KernelSelectorData{}}

	err := ParseMatchActions(k, actions, &actionArgTable, 0, nil, nil, nil)
	if err == nil {
		t.Errorf("ParseMatchActions expected to fail")
	}
}

// NB(kkourt):
func TestMultipleSelectorsExample(t *testing.T) {
	// Create URL and FQDN tables to store URLs and FQDNs for this kprobe
	var actionArgTable idtable.Table

	args := []v1alpha1.KProbeArg{
		{Index: 1, Type: "int", ReturnCopy: false},
	}

	pidSelector := []v1alpha1.PIDSelector{
		{Operator: "NotIn", Values: []uint32{33, 44}},
	}
	matchArgs := []v1alpha1.ArgSelector{
		{Index: 1, Operator: "Equal", Values: []string{"10", "20"}},
	}
	selectors := []v1alpha1.KProbeSelector{
		{MatchArgs: matchArgs, MatchPIDs: pidSelector},
		{MatchArgs: matchArgs, MatchPIDs: pidSelector},
	}
	b, _ := InitKernelSelectors(selectors, args, []v1alpha1.KProbeArg{}, &actionArgTable)

	expected := make([]byte, 4096)
	expectedLen := 0
	expU32Push := func(i int) {
		binary.LittleEndian.PutUint32(expected[expectedLen:], uint32(i))
		expectedLen += 4
	}

	selectorLen := 104
	secondOff := 108

	if config.EnableLargeProgs() {
		selectorLen += 4 // matchStates length
		secondOff += 4
	}
	if matchCmdArgsEnabled() {
		selectorLen += 24
		secondOff += 24
	}

	// value               absolute offset    explanation
	expU32Push(2)               // off: 0       number of selectors
	expU32Push(8)               // off: 4       relative ofset of 1st selector (4 + 8 = 12)
	expU32Push(secondOff)       // off: 8       relative offset of second selector
	expU32Push(selectorLen)     // off: 12      selector1: length
	expU32Push(24)              // off: 16      selector1: MatchPIDs: len
	expU32Push(SelectorOpNotIn) // off: 20      selector1: MatchPIDs[0]: op
	expU32Push(0)               // off: 24      selector1: MatchPIDs[0]: flags
	expU32Push(2)               // off: 28      selector1: MatchPIDs[0]: number of values
	expU32Push(33)              // off: 32      selector1: MatchPIDs[0]: val1
	expU32Push(44)              // off: 36      selector1: MatchPIDs[0]: val2
	expU32Push(4)               // off: 40      selector1: MatchNamespaces: len
	expU32Push(4)               // off: 44      selector1: MatchCapabilities: len
	expU32Push(4)               // off: 48      selector1: MatchNamespaceChanges: len
	expU32Push(4)               // off: 52      selector1: MatchCapabilityChanges: len
	if config.EnableLargeProgs() {
		expU32Push(4) // selector1: matchStates: length
	}
	if matchCmdArgsEnabled() {
		expU32Push(24) // selector1: matchCmdArgs: len
		for range 5 {
			expU32Push(0) // selector1: matchCmdArgs offsets
		}
	}
	expU32Push(8)                 // selector1: matchCaller: len
	expU32Push(4)                 // selector1: matchCaller: BuildIDlen
	expU32Push(48)                // selector1: matchArgs: len
	expU32Push(24)                // selector1: matchArgs[0]: offset
	expU32Push(0)                 // selector1: matchArgs[1]: offset
	expU32Push(0)                 // selector1: matchArgs[2]: offset
	expU32Push(0)                 // selector1: matchArgs[3]: offset
	expU32Push(0)                 // selector1: matchArgs[4]: offset
	expU32Push(0)                 // selector1: matchArgs: arg0: index
	expU32Push(SelectorOpEQ)      // selector1: matchArgs: arg0: operator
	expU32Push(16)                // selector1: matchArgs: arg0: len of vals
	expU32Push(gt.GenericIntType) // selector1: matchArgs: arg0: type
	expU32Push(10)                // selector1: matchArgs: arg0: val0: 10
	expU32Push(20)                // selector1: matchArgs: arg0: val1: 20
	expU32Push(4)                 // selector1: matchActions: length
	expU32Push(selectorLen)       // selector2: length
	// ... everything else should be the same as selector1 ...

	if bytes.Equal(expected[:expectedLen], b[:expectedLen]) == false {
		t.Errorf("\ngot: %v\nexp: %v\n", b[:expectedLen], expected[:expectedLen])
	}
}

func TestMatchUserCallersRequireUprobe(t *testing.T) {
	_, err := InitKernelSelectorState(&KernelSelectorArgs{
		Selectors: []v1alpha1.KProbeSelector{{
			MatchUserCallers: []v1alpha1.UserCallerSelector{{
				Depth:  "1",
				Symbol: "caller",
			}},
		}},
	})
	require.ErrorContains(t, err, "matchUserCallers is only supported for uprobes")
}

func TestInitKernelSelectors(t *testing.T) {
	expectedHeader := []byte{
		// spec header
		0x01, 0x00, 0x00, 0x00, // single selector

		0x04, 0x00, 0x00, 0x00, // selector offset list
	}

	expectedSelsizeSmall := []byte{
		0x14, 0x01, 0x00, 0x00, // size = pids + args + matchCallers + actions + namespaces + capabilities  + 4
	}

	expectedSelsizeLarge := []byte{
		0x64, 0x01, 0x00, 0x00, // size = pids + args + cmdArgs + matchCallers + state + actions + namespaces + namespacesChanges + capabilities + capabilityChanges + 4
	}

	expectedFilters := []byte{
		// pid header
		56, 0x00, 0x00, 0x00, // size = sizeof(pid2) + sizeof(pid1) + 4

		//pid1 size = 24
		0x05, 0x00, 0x00, 0x00, // op == In
		0x03, 0x00, 0x00, 0x00, // flags == 0x3
		0x03, 0x00, 0x00, 0x00, // length == 0x3
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3

		//pid2 size = 28
		0x06, 0x00, 0x00, 0x00, // op == NotIn
		0x00, 0x00, 0x00, 0x00, // flags == 0x0
		0x04, 0x00, 0x00, 0x00, // length == 0x4
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3
		0x04, 0x00, 0x00, 0x00, // Values[2] == 3

		// namespace header
		44, 0x00, 0x00, 0x00, // size = sizeof(ns1) + sizeof(ns2) + 4

		// ns1 size = 24
		0x03, 0x00, 0x00, 0x00, // namespace == Pid
		0x05, 0x00, 0x00, 0x00, // op == In
		0x03, 0x00, 0x00, 0x00, // length == 0x3
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1
		0x02, 0x00, 0x00, 0x00, // Values[1] == 2
		0x03, 0x00, 0x00, 0x00, // Values[2] == 3

		// ns2 size = 16
		0x05, 0x00, 0x00, 0x00, // namespace == Net
		0x06, 0x00, 0x00, 0x00, // op == NotIn
		0x01, 0x00, 0x00, 0x00, // length == 0x1
		0x01, 0x00, 0x00, 0x00, // Values[0] == 1

		// capabilities header
		44, 0x00, 0x00, 0x00, // size = sizeof(cap1) + sizeof(cap2) + 4

		// cap1 size = 20
		0x01, 0x00, 0x00, 0x00, // Type == Effective
		0x05, 0x00, 0x00, 0x00, // op == In
		0x00, 0x00, 0x00, 0x00, // IsNamespaceCapability = false
		0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Values (uint64)

		// cap2 size = 20
		0x02, 0x00, 0x00, 0x00, // Type == Inheritable
		0x06, 0x00, 0x00, 0x00, // op == In
		0x00, 0x00, 0x00, 0x00, // IsNamespaceCapability = false
		0x00, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // Values (uint64)
	}

	expectedChangesEmpty := []byte{
		// namespace changes header
		0x04, 0x00, 0x00, 0x00,

		// capability changes header
		0x04, 0x00, 0x00, 0x00,
	}

	expectedChanges := []byte{
		// namespace changes header
		12, 0x00, 0x00, 0x00, // size = sizeof(nc1) + sizeof(nc2) + 4

		// nc1 size = 8
		0x05, 0x00, 0x00, 0x00, // op == In
		0x05, 0x00, 0x00, 0x00, // values

		// capability changes header
		24, 0x00, 0x00, 0x00, // size = sizeof(cap1) + sizeof(cap2) + 4

		// cap size = 20
		0x01, 0x00, 0x00, 0x00, // Type == Effective
		0x05, 0x00, 0x00, 0x00, // op == In
		0x00, 0x00, 0x00, 0x00, // IsNamespaceCapability = false
		0x00, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, // Values (uint64)
	}

	expectedMatchStates := []byte{
		// state header
		4, 0x00, 0x00, 0x00,
	}

	expectedMatchCmdArgs := []byte{
		// matchCmdArgs header: five empty filter offsets
		24, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}

	expectedLastLarge := []byte{
		// matchCaller header
		8, 0x00, 0x00, 0x00, // size = sizeof(matchCaller)
		4, 0x00, 0x00, 0x00, // matchCaller: offset of buildID

		// arg header
		108, 0x00, 0x00, 0x00, // size = sizeof(arg2) + sizeof(arg1) + 24
		24, 0x00, 0x00, 0x00, // arg[0] offset
		84, 0x00, 0x00, 0x00, // arg[1] offset
		0x00, 0x00, 0x00, 0x00, // arg[2] offset
		0x00, 0x00, 0x00, 0x00, // arg[3] offset
		0x00, 0x00, 0x00, 0x00, // arg[4] offset

		//arg1 size = 60
		0x00, 0x00, 0x00, 0x00, // Index == 0
		0x03, 0x00, 0x00, 0x00, // operator == equal
		52, 0x00, 0x00, 0x00, // length == 32
		0x06, 0x00, 0x00, 0x00, // value type == string
		0x00, 0x00, 0x00, 0x00, // map ID for strings <25
		0xff, 0xff, 0xff, 0xff, // map ID for strings 25-48
		0xff, 0xff, 0xff, 0xff, // map ID for strings 49-72
		0xff, 0xff, 0xff, 0xff, // map ID for strings 73-96
		0xff, 0xff, 0xff, 0xff, // map ID for strings 97-120
		0xff, 0xff, 0xff, 0xff, // map ID for strings 121-144
		0xff, 0xff, 0xff, 0xff, // map ID for strings 145-256
		0xff, 0xff, 0xff, 0xff, // map ID for strings 257-512
		0xff, 0xff, 0xff, 0xff, // map ID for strings 513-1024
		0xff, 0xff, 0xff, 0xff, // map ID for strings 1025-2048
		0xff, 0xff, 0xff, 0xff, // map ID for strings 2049-4096

		//arg2 size = 24
		0x01, 0x00, 0x00, 0x00, // Index == 1
		0x03, 0x00, 0x00, 0x00, // operator == equal
		16, 0x00, 0x00, 0x00, // length == 0x10
		0x01, 0x00, 0x00, 0x00, // value type == int
		0x01, 0x00, 0x00, 0x00, // value 1
		0x02, 0x00, 0x00, 0x00, // value 2

		// actions header
		28, 0x00, 0x00, 0x00, // size = (6 * sizeof(uint32) * number of actions) + args
		0x00, 0x00, 0x00, 0x00, // post to userspace
		0x00, 0x00, 0x00, 0x00, // DontRepeatFor = 0
		0x00, 0x00, 0x00, 0x00, // DontRepeatForScope = 0
		0x00, 0x00, 0x00, 0x00, // StackTrace = 0
		0x00, 0x00, 0x00, 0x00, // UserStackTrace = 0
		0x00, 0x00, 0x00, 0x00, // ImaHash = 0
	}

	expectedLastSmall := []byte{
		// matchCaller header
		8, 0x00, 0x00, 0x00, // size = sizeof(matchCaller)
		4, 0x00, 0x00, 0x00, // matchCaller: offset of buildID

		// arg header
		84, 0x00, 0x00, 0x00, // size = sizeof(arg1) + 24
		24, 0x00, 0x00, 0x00, // arg[0] offset
		0x00, 0x00, 0x00, 0x00, // arg[1] offset
		0x00, 0x00, 0x00, 0x00, // arg[2] offset
		0x00, 0x00, 0x00, 0x00, // arg[3] offset
		0x00, 0x00, 0x00, 0x00, // arg[4] offset

		//arg1 size = 60
		0x00, 0x00, 0x00, 0x00, // Index == 0
		0x03, 0x00, 0x00, 0x00, // operator == equal
		52, 0x00, 0x00, 0x00, // length == 32
		0x06, 0x00, 0x00, 0x00, // value type == string
		0x00, 0x00, 0x00, 0x00, // map ID for strings <25
		0xff, 0xff, 0xff, 0xff, // map ID for strings 25-48
		0xff, 0xff, 0xff, 0xff, // map ID for strings 49-72
		0xff, 0xff, 0xff, 0xff, // map ID for strings 73-96
		0xff, 0xff, 0xff, 0xff, // map ID for strings 97-120
		0xff, 0xff, 0xff, 0xff, // map ID for strings 121-144
		0xff, 0xff, 0xff, 0xff, // map ID for strings 145-256
		0xff, 0xff, 0xff, 0xff, // map ID for strings 257-512
		0xff, 0xff, 0xff, 0xff, // map ID for strings 513-1024
		0xff, 0xff, 0xff, 0xff, // map ID for strings 1025-2048
		0xff, 0xff, 0xff, 0xff, // map ID for strings 2049-4096

		// actions header
		28, 0x00, 0x00, 0x00, // size = (6 * sizeof(uint32) * number of actions) + args + 4
		0x00, 0x00, 0x00, 0x00, // post to userspace
		0x00, 0x00, 0x00, 0x00, // DontRepeatFor = 0
		0x00, 0x00, 0x00, 0x00, // DontRepeatForScope = 0
		0x00, 0x00, 0x00, 0x00, // StackTrace = 0
		0x00, 0x00, 0x00, 0x00, // UserStackTrace = 0
		0x00, 0x00, 0x00, 0x00, // ImaHash = 0
	}

	expected := expectedHeader
	if config.EnableLargeProgs() {
		expected = append(expected, expectedSelsizeLarge...)
		expected = append(expected, expectedFilters...)
		expected = append(expected, expectedChanges...)
		expected = append(expected, expectedMatchStates...)
		expected = append(expected, expectedMatchCmdArgs...)
		expected = append(expected, expectedLastLarge...)
	} else {
		expected = append(expected, expectedSelsizeSmall...)
		expected = append(expected, expectedFilters...)
		expected = append(expected, expectedChangesEmpty...)
		expected = append(expected, expectedLastSmall...)
	}

	pid1 := &v1alpha1.PIDSelector{Operator: "In", Values: []uint32{1, 2, 3}, IsNamespacePID: true, FollowForks: true}
	pid2 := &v1alpha1.PIDSelector{Operator: "NotIn", Values: []uint32{1, 2, 3, 4}, IsNamespacePID: false, FollowForks: false}
	matchPids := []v1alpha1.PIDSelector{*pid1, *pid2}
	ns1 := &v1alpha1.NamespaceSelector{Namespace: "Pid", Operator: "In", Values: []string{"1", "2", "3"}}
	ns2 := &v1alpha1.NamespaceSelector{Namespace: "Net", Operator: "NotIn", Values: []string{"1"}}
	matchNamespaces := []v1alpha1.NamespaceSelector{*ns1, *ns2}
	cap1 := &v1alpha1.CapabilitiesSelector{Type: "Effective", Operator: "In", IsNamespaceCapability: false, Values: []string{"CAP_CHOWN", "CAP_NET_RAW"}}
	cap2 := &v1alpha1.CapabilitiesSelector{Type: "Inheritable", Operator: "NotIn", IsNamespaceCapability: false, Values: []string{"CAP_SETPCAP", "CAP_SYS_ADMIN"}}
	matchCapabilities := []v1alpha1.CapabilitiesSelector{*cap1, *cap2}
	matchNamespaceChanges := []v1alpha1.NamespaceChangesSelector{}
	if config.EnableLargeProgs() {
		nc := &v1alpha1.NamespaceChangesSelector{Operator: "In", Values: []string{"Uts", "Mnt"}}
		matchNamespaceChanges = append(matchNamespaceChanges, *nc)
	}
	matchCapabilityChanges := []v1alpha1.CapabilitiesSelector{}
	if config.EnableLargeProgs() {
		cc := &v1alpha1.CapabilitiesSelector{Type: "Effective", Operator: "In", IsNamespaceCapability: false, Values: []string{"CAP_SYS_ADMIN", "CAP_NET_RAW"}}
		matchCapabilityChanges = append(matchCapabilityChanges, *cc)
	}
	var matchArgs []v1alpha1.ArgSelector
	if config.EnableLargeProgs() {
		arg1 := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"foobar"}}
		arg2 := &v1alpha1.ArgSelector{Index: 2, Operator: "Equal", Values: []string{"1", "2"}}
		matchArgs = []v1alpha1.ArgSelector{*arg1, *arg2}
	} else {
		arg1 := &v1alpha1.ArgSelector{Index: 1, Operator: "Equal", Values: []string{"foobar"}}
		matchArgs = []v1alpha1.ArgSelector{*arg1}
	}
	act1 := &v1alpha1.ActionSelector{Action: "post"}
	matchActions := []v1alpha1.ActionSelector{*act1}

	selectors := []v1alpha1.KProbeSelector{
		{
			MatchPIDs:              matchPids,
			MatchNamespaces:        matchNamespaces,
			MatchCapabilities:      matchCapabilities,
			MatchNamespaceChanges:  matchNamespaceChanges,
			MatchCapabilityChanges: matchCapabilityChanges,
			MatchArgs:              matchArgs,
			MatchActions:           matchActions,
		},
	}
	args := []v1alpha1.KProbeArg{
		v1alpha1.KProbeArg{Index: 1, Type: "string", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 2, Type: "int", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 3, Type: "char_buf", ReturnCopy: false},
		v1alpha1.KProbeArg{Index: 4, Type: "char_iovec", ReturnCopy: false},
	}

	// Create URL and FQDN tables to store URLs and FQDNs for this kprobe
	var actionArgTable idtable.Table

	b, _ := InitKernelSelectors(selectors, args, []v1alpha1.KProbeArg{}, &actionArgTable)
	if bytes.Equal(expected[0:], b[0:len(expected)]) == false {
		t.Errorf("InitKernelSelectors:\nexpected %v\nbytes    %v\n", expected, b[0:len(expected)])
	}
}

func TestReturnSelectorEmpty(t *testing.T) {
	var actionArgTable idtable.Table

	// empty selector
	// - MatchReturnArgs:    no matching return args
	// - MatchReturnActions: no return actions
	selectors := []v1alpha1.KProbeSelector{}

	b, _ := InitKernelReturnSelectors(selectors, nil, &actionArgTable)

	expected := make([]byte, 4096)
	expectedLen := 0
	expU32Push := func(i int) {
		binary.LittleEndian.PutUint32(expected[expectedLen:], uint32(i))
		expectedLen += 4
	}

	expU32Push(0) // off: 0       number of selectors

	if bytes.Equal(expected[:expectedLen], b[:expectedLen]) == false {
		t.Errorf("\ngot: %v\nexp: %v\n", b[:expectedLen], expected[:expectedLen])
	}
}

func TestReturnSelectorArgInt(t *testing.T) {
	var actionArgTable idtable.Table

	returnArg := v1alpha1.KProbeArg{Index: 0, Type: "int", ReturnCopy: false}

	matchReturnArgs := []v1alpha1.ArgSelector{
		{Index: 0, Operator: "Equal", Values: []string{"10", "20"}},
	}

	// selector
	// - MatchReturnArgs:    matching return int argument for 10,20 values
	// - MatchReturnActions: no return actions
	selectors := []v1alpha1.KProbeSelector{
		{MatchReturnArgs: matchReturnArgs},
	}

	b, _ := InitKernelReturnSelectors(selectors, &returnArg, &actionArgTable)

	expected := make([]byte, 4096)
	expectedLen := 0
	expU32Push := func(i int) {
		binary.LittleEndian.PutUint32(expected[expectedLen:], uint32(i))
		expectedLen += 4
	}

	selectorLength := 56
	if matchCmdArgsEnabled() {
		selectorLength += 28
	}

	expU32Push(1)              // off: 0       number of selectors
	expU32Push(4)              // off: 4       relative ofset of selector (4 + 4 = 8)
	expU32Push(selectorLength) // off: 8       selector: length
	if config.EnableLargeProgs() {
		expU32Push(4) // off: 12      selector: matchStates length
	}
	if matchCmdArgsEnabled() {
		expU32Push(24) // off: 16      selector: matchCmdArgs length
		for range 5 {
			expU32Push(0) // off: 20-36   selector: matchCmdArgs offsets
		}
	}
	expU32Push(48)                // off: 40/16   selector: matchReturnArgs length
	expU32Push(24)                // off: 44/20   selector: matchReturnArgs arg offset[0]
	expU32Push(0)                 // off: 48/24   selector: matchReturnArgs arg offset[1]
	expU32Push(0)                 // off: 52/28   selector: matchReturnArgs arg offset[2]
	expU32Push(0)                 // off: 56/32   selector: matchReturnArgs arg offset[3]
	expU32Push(0)                 // off: 60/36   selector: matchReturnArgs arg offset[4]
	expU32Push(0)                 // off: 64/40   selector: matchReturnArgs[0].Index
	expU32Push(SelectorOpEQ)      // off: 68/44   selector: matchReturnArgs[0].Operator
	expU32Push(16)                // off: 72/48   selector: length (4 + 3*4) = 16
	expU32Push(gt.GenericIntType) // off: 76/52   selector: matchReturnArgs[0].Type
	expU32Push(10)                // off: 80/56   selector: matchReturnArgs[0].Values[0]
	expU32Push(20)                // off: 84/60   selector: matchReturnArgs[0].Values[1]
	expU32Push(4)                 // off: 88/64   selector: MatchActions length

	if bytes.Equal(expected[:expectedLen], b[:expectedLen]) == false {
		t.Errorf("\ngot: %v\nexp: %v\n", b[:expectedLen], expected[:expectedLen])
	}
}

func TestParseAddr(t *testing.T) {
	tests := map[string]struct {
		addrStr         string
		expectedAddr    []byte
		expectedMaskLen uint32
		expectedErr     string
	}{
		"invalid address format": {
			addrStr:     "1.2.3.4/16/16",
			expectedErr: "CIDR is invalid",
		},
		"invalid ipv4 cidr": {
			addrStr:     "a.b.c.d/16",
			expectedErr: "CIDR is invalid",
		},
		"invalid ipv6 cidr": {
			addrStr:     "::gg/16",
			expectedErr: "CIDR is invalid",
		},
		"invalid mask value": {
			addrStr:     "1.2.3.4/invalid",
			expectedErr: "CIDR is invalid",
		},
		"invalid ipv4 mask len": {
			addrStr:     "1.2.3.4/33",
			expectedErr: "CIDR is invalid",
		},
		"invalid ipv6 mask len": {
			addrStr:     "::1/256",
			expectedErr: "CIDR is invalid",
		},
		"invalid ipv4 address": {
			addrStr:     "a.b.c.d",
			expectedErr: "IP address is invalid",
		},
		"invalid ipv6 address": {
			addrStr:     "::gg",
			expectedErr: "IP address is invalid",
		},
		"valid ipv4": {
			addrStr:         "1.2.3.4",
			expectedAddr:    []byte{1, 2, 3, 4},
			expectedMaskLen: 32,
		},
		"valid ipv4 cidr": {
			addrStr:         "1.2.3.4/16",
			expectedAddr:    []byte{1, 2, 3, 4},
			expectedMaskLen: 16,
		},
		"valid ipv6": {
			addrStr:         "0102::0304",
			expectedAddr:    []byte{1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 4},
			expectedMaskLen: 128,
		},
		"valid ipv6 cidr": {
			addrStr:         "0102::0304/64",
			expectedAddr:    []byte{1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 4},
			expectedMaskLen: 64,
		},
		"valid ipv4-mapped ipv6": {
			addrStr:         "::ffff:1.2.3.4",
			expectedAddr:    []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 1, 2, 3, 4},
			expectedMaskLen: 128,
		},
		"valid ipv4-mapped ipv6 cidr": {
			addrStr:         "::ffff:1.2.3.4/96",
			expectedAddr:    []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 1, 2, 3, 4},
			expectedMaskLen: 96,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			addr, maskLen, err := parseAddr(test.addrStr)
			if test.expectedErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), test.expectedErr)
			} else {
				require.Equal(t, test.expectedAddr, addr)
				require.Equal(t, test.expectedMaskLen, maskLen)
			}
		})
	}
}

func TestParseMatchArgSubString(t *testing.T) {
	tests := []struct {
		name   string
		tyName string
		tyVal  uint32
	}{
		{"fd", "fd", gt.GenericFdType},
		{"dentry", "dentry", gt.GenericDentryType},
		{"file", "file", gt.GenericFileType},
		{"path", "path", gt.GenericPathType},
		{"string", "string", gt.GenericStringType},
		{"char_buf", "char_buf", gt.GenericCharBuffer},
		{"linux_binprm", "linux_binprm", gt.GenericLinuxBinprmType},
		{"data_loc", "data_loc", gt.GenericDataLoc},
		{"net_device", "net_device", gt.GenericNetDev},
		{"sockaddr_un", "sockaddr_un", gt.GenericSockaddrUnType},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sig := []v1alpha1.KProbeArg{
				{Index: 1, Type: tc.tyName, ReturnCopy: false},
			}

			arg := &v1alpha1.ArgSelector{Index: 1, Operator: "SubString", Values: []string{"test"}}
			k := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
			d := &k.data

			expected := []byte{
				0x00, 0x00, 0x00, 0x00, // Index == 0
				0x21, 0x00, 0x00, 0x00, // operator == SubString (33)
				0x0c, 0x00, 0x00, 0x00, // length == 12
				0x00, 0x00, 0x00, 0x00, // value type (placeholder)
				0x00, 0x00, 0x00, 0x00, // substring id == 0
			}
			binary.LittleEndian.PutUint32(expected[12:16], tc.tyVal)

			err := ParseMatchArg(k, arg, sig)
			require.NoError(t, err)
			require.Equal(t, expected, d.e)
			require.Equal(t, []string{"test"}, k.SubStrings())
		})
	}
}

func TestParseCapabilityMask(t *testing.T) {
	v, err := parseCapabilitiesMask("100")
	require.NoError(t, err)
	assert.Equal(t, uint64(100), v)

	v, err = parseCapabilitiesMask("CAP_SYS_ADMIN")
	require.NoError(t, err)
	assert.Equal(t, (uint64(1) << 21), v)

	v, err = parseCapabilitiesMask("CAP_SYS_ADMIN,CAP_BPF")
	require.NoError(t, err)
	assert.Equal(t, (uint64(1)<<21)|(uint64(1)<<39), v)

	// NB: spaces should be OK
	v, err = parseCapabilitiesMask("CAP_SYS_ADMIN, CAP_BPF")
	require.NoError(t, err)
	assert.Equal(t, (uint64(1)<<21)|(uint64(1)<<39), v)

	_, err = parseCapabilitiesMask("CAP_PIZZA")
	assert.Error(t, err)
}

func TestHasEnforcerAction(t *testing.T) {
	sel := func(a v1alpha1.ActionSelector) []v1alpha1.KProbeSelector {
		return []v1alpha1.KProbeSelector{{MatchActions: []v1alpha1.ActionSelector{a}}}
	}
	for _, action := range []string{"NotifyEnforcer", "notifyEnforcer", "CleanupEnforcerNotification"} {
		require.True(t, HasEnforcerAction(sel(v1alpha1.ActionSelector{Action: action})), action)
	}
	// matchReturnActions runs in the return program, which is outside the gate too
	require.True(t, HasEnforcerAction([]v1alpha1.KProbeSelector{{
		MatchReturnActions: []v1alpha1.ActionSelector{{Action: "NotifyEnforcer"}},
	}}))
	for _, action := range []string{"Sigkill", "Signal", "Post", "Override", "Set"} {
		require.False(t, HasEnforcerAction(sel(v1alpha1.ActionSelector{Action: action})), action)
	}
}

func TestHasSignalAction(t *testing.T) {
	sel := func(a v1alpha1.ActionSelector) []v1alpha1.KProbeSelector {
		return []v1alpha1.KProbeSelector{{MatchActions: []v1alpha1.ActionSelector{a}}}
	}
	for _, action := range []string{"Sigkill", "sigkill", "Signal", "signal"} {
		require.True(t, HasSignalAction(sel(v1alpha1.ActionSelector{Action: action})), action)
	}
	require.True(t, HasSignalAction([]v1alpha1.KProbeSelector{
		{MatchActions: []v1alpha1.ActionSelector{{Action: "Post"}}},
		{MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Sigkill"}}},
	}))
	for _, action := range []string{"Post", "NoPost", "Override", "NotifyEnforcer", "Set"} {
		require.False(t, HasSignalAction(sel(v1alpha1.ActionSelector{Action: action})), action)
	}
	require.False(t, HasSignalAction(nil))
}

func TestHasMatchCEL(t *testing.T) {
	require.True(t, HasMatchCEL([]v1alpha1.KProbeSelector{
		{},
		{MatchCEL: &v1alpha1.CELExprSelector{Expr: "arg0 == int32(0)"}},
	}))
	// the CelExpr operator is not a matchCEL filter
	require.False(t, HasMatchCEL([]v1alpha1.KProbeSelector{
		{MatchArgs: []v1alpha1.ArgSelector{{Operator: "CelExpr"}}},
	}))
	require.False(t, HasMatchCEL(nil))
}

func TestHasLargeProgsSelectors(t *testing.T) {
	arg := v1alpha1.ArgSelector{Index: 0, Operator: "Equal", Values: []string{"1"}}
	for _, test := range []struct {
		name string
		fn   func([]v1alpha1.KProbeSelector) bool
		yes  v1alpha1.KProbeSelector
		no   v1alpha1.KProbeSelector
	}{
		{"matchCmdArgs", HasMatchCmdArgs,
			v1alpha1.KProbeSelector{MatchCmdArgs: []v1alpha1.CmdArgSelector{{Operator: "Equal"}}}, v1alpha1.KProbeSelector{}},
		{"matchStates", HasMatchStates,
			v1alpha1.KProbeSelector{MatchStates: []v1alpha1.StateSelector{{Name: "s"}}}, v1alpha1.KProbeSelector{}},
		{"matchNamespaceChanges", HasMatchNamespaceChanges,
			v1alpha1.KProbeSelector{MatchNamespaceChanges: []v1alpha1.NamespaceChangesSelector{{Operator: "In"}}}, v1alpha1.KProbeSelector{}},
		{"matchUserCallers", HasMatchUserCallers,
			v1alpha1.KProbeSelector{MatchUserCallers: []v1alpha1.UserCallerSelector{{Symbol: "main"}}}, v1alpha1.KProbeSelector{}},
		{"matchArgs and matchData", HasMultipleArgFilters,
			v1alpha1.KProbeSelector{MatchArgs: []v1alpha1.ArgSelector{arg}, MatchData: []v1alpha1.ArgSelector{arg}},
			v1alpha1.KProbeSelector{MatchArgs: []v1alpha1.ArgSelector{arg}, MatchReturnArgs: []v1alpha1.ArgSelector{arg}}},
		{"matchArgs and matchCEL", HasMultipleArgFilters,
			v1alpha1.KProbeSelector{MatchArgs: []v1alpha1.ArgSelector{arg}, MatchCEL: &v1alpha1.CELExprSelector{}},
			v1alpha1.KProbeSelector{MatchCEL: &v1alpha1.CELExprSelector{}}},
		{"matchReturnArgs", HasMultipleArgFilters,
			v1alpha1.KProbeSelector{MatchReturnArgs: []v1alpha1.ArgSelector{arg, arg}}, v1alpha1.KProbeSelector{}},
		{"matchNamespaces", HasManyMatchNamespaces,
			v1alpha1.KProbeSelector{MatchNamespaces: make([]v1alpha1.NamespaceSelector, MaxNamespacesSmall+1)},
			v1alpha1.KProbeSelector{MatchNamespaces: make([]v1alpha1.NamespaceSelector, MaxNamespacesSmall)}},
		{"matchBinaries Prefix", func(sels []v1alpha1.KProbeSelector) bool { return HasBinariesOperator(sels, SelectorOpPrefix) },
			v1alpha1.KProbeSelector{MatchBinaries: []v1alpha1.BinarySelector{{Operator: "Prefix"}}},
			v1alpha1.KProbeSelector{MatchBinaries: []v1alpha1.BinarySelector{{Operator: "In"}}}},
		{"matchParentBinaries Prefix", func(sels []v1alpha1.KProbeSelector) bool { return HasBinariesOperator(sels, SelectorOpPrefix) },
			v1alpha1.KProbeSelector{MatchParentBinaries: []v1alpha1.BinarySelector{{Operator: "Prefix"}}},
			v1alpha1.KProbeSelector{MatchArgs: []v1alpha1.ArgSelector{{Operator: "Prefix"}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.True(t, test.fn([]v1alpha1.KProbeSelector{{}, test.yes}))
			require.False(t, test.fn([]v1alpha1.KProbeSelector{test.no}))
			require.False(t, test.fn(nil))
		})
	}
}

func TestHasReturnOverride(t *testing.T) {
	for _, action := range []string{"Override", "override"} {
		require.True(t, HasReturnOverride([]v1alpha1.KProbeSelector{
			{MatchReturnActions: []v1alpha1.ActionSelector{{Action: "Post"}}},
			{MatchReturnActions: []v1alpha1.ActionSelector{{Action: action}}},
		}), action)
	}
	// Override in matchActions is not a return override
	require.False(t, HasReturnOverride([]v1alpha1.KProbeSelector{
		{MatchActions: []v1alpha1.ActionSelector{{Action: "Override"}}},
	}))
	for _, action := range []string{"Post", "Sigkill", "Set"} {
		require.False(t, HasReturnOverride([]v1alpha1.KProbeSelector{
			{MatchReturnActions: []v1alpha1.ActionSelector{{Action: action}}},
		}), action)
	}
	require.False(t, HasReturnOverride(nil))
}

// The BPF side reverse-copies at most STRING_POSTFIX_MAX_MATCH_LENGTH-1 bytes
// of the argument before the LPM lookup (see __copy_reverse in
// bpf/process/types/basic.h), so a longer postfix value is loaded but can
// never match. Check that userspace rejects such values for both the
// large-program bound (128) and the small-program bound (88) defined in
// bpf/process/string_maps.h.
func TestWritePostfixMaxLength(t *testing.T) {
	origForceLargeProgs := option.Config.ForceLargeProgs
	origForceSmallProgs := option.Config.ForceSmallProgs
	t.Cleanup(func() {
		option.Config.ForceLargeProgs = origForceLargeProgs
		option.Config.ForceSmallProgs = origForceSmallProgs
	})

	tests := []struct {
		name       string
		largeProgs bool
		length     int
		wantErr    bool
	}{
		{name: "large progs, 127 bytes accepted", largeProgs: true, length: 127},
		{name: "large progs, 128 bytes refused", largeProgs: true, length: 128, wantErr: true},
		{name: "small progs, 87 bytes accepted", largeProgs: false, length: 87},
		{name: "small progs, 88 bytes refused", largeProgs: false, length: 88, wantErr: true},
		{name: "small progs, 90 bytes refused", largeProgs: false, length: 90, wantErr: true},
		{name: "small progs, 127 bytes refused", largeProgs: false, length: 127, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			option.Config.ForceLargeProgs = tc.largeProgs
			option.Config.ForceSmallProgs = !tc.largeProgs
			value := strings.Repeat("a", tc.length)

			for _, ty := range []uint32{gt.GenericStringType, gt.GenericCharBuffer} {
				ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
				err := writePostfixStrings(ks, []string{value}, ty)
				if tc.wantErr {
					require.Error(t, err, "matchArgs type %d", ty)
				} else {
					require.NoError(t, err, "matchArgs type %d", ty)
				}
			}

			// matchBinaries Postfix/NotPostfix is rejected by the policy
			// validation when large programs are unavailable, so
			// writePostfixBinaries is only reachable with large programs.
			if tc.largeProgs {
				ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
				_, err := writePostfixBinaries(ks, []string{value})
				if tc.wantErr {
					require.Error(t, err, "matchBinaries")
				} else {
					require.NoError(t, err, "matchBinaries")
				}
			}
		})
	}
}

func TestHasEnforcementActionReturn(t *testing.T) {
	for _, action := range []string{"Sigkill", "Signal", "NotifyEnforcer", "Override", "Set", "override", "Post", "NoPost"} {
		t.Run(action, func(t *testing.T) {
			want := action != "Post" && action != "NoPost"
			a := []v1alpha1.ActionSelector{{Action: action}}
			require.Equal(t, want, HasEnforcementAction([]v1alpha1.KProbeSelector{{MatchReturnActions: a}}))
			require.Equal(t, want, HasEnforcementAction([]v1alpha1.KProbeSelector{{MatchActions: a}}))
		})
	}
	require.False(t, HasEnforcementAction(nil))
}

func TestParseMatchBinaryEmptyValues(t *testing.T) {
	ks := NewKernelSelectorState(nil, nil, false, 0, nil, nil)
	err := ParseMatchBinary(ks, &v1alpha1.BinarySelector{Operator: "In", Values: []string{}}, 0, matchBinaries)
	require.ErrorContains(t, err, "values must not be empty")

	ks = NewKernelSelectorState(nil, nil, false, 0, nil, nil)
	err = ParseMatchBinary(ks, &v1alpha1.BinarySelector{Operator: "In", Values: []string{""}}, 0, matchBinaries)
	require.ErrorContains(t, err, "values must not contain empty strings")
}

// BPF can address the selector filters only within the first
// KernelFiltersSize bytes, so policies whose filters go past them must be
// rejected.
func TestInitKernelSelectorsFiltersOverflow(t *testing.T) {
	origForceLargeProgs := option.Config.ForceLargeProgs
	origForceSmallProgs := option.Config.ForceSmallProgs
	option.Config.ForceLargeProgs = true
	option.Config.ForceSmallProgs = false
	t.Cleanup(func() {
		option.Config.ForceLargeProgs = origForceLargeProgs
		option.Config.ForceSmallProgs = origForceSmallProgs
	})

	args := []v1alpha1.KProbeArg{{Index: 0, Type: "int"}, {Index: 1, Type: "int"}}
	selectors := func(pids []v1alpha1.PIDSelector) []v1alpha1.KProbeSelector {
		var sels []v1alpha1.KProbeSelector
		for range MaxSelectors {
			sels = append(sels, v1alpha1.KProbeSelector{
				MatchPIDs: pids,
				MatchArgs: []v1alpha1.ArgSelector{
					{Index: 0, Operator: "Equal", Values: []string{"1", "2", "3", "4"}},
					{Index: 1, Operator: "Equal", Values: []string{"1", "2", "3", "4"}},
				},
				MatchActions: []v1alpha1.ActionSelector{{Action: "Post"}},
			})
		}
		return sels
	}

	// The filters of the last selector end just before KernelFiltersSize.
	pids := []v1alpha1.PIDSelector{{Operator: "In", Values: []uint32{1, 2, 3}}}
	k, err := InitKernelSelectorState(&KernelSelectorArgs{Selectors: selectors(pids), Args: args})
	require.NoError(t, err)
	require.LessOrEqual(t, len(k.data.e), KernelFiltersSize)

	// One more PID filter per selector (5 * 28 bytes) moves the filters of
	// the last selector past it.
	pids = append(pids, v1alpha1.PIDSelector{Operator: "NotIn", Values: []uint32{4, 5, 6, 7}})
	_, err = InitKernelSelectorState(&KernelSelectorArgs{Selectors: selectors(pids), Args: args})
	require.ErrorContains(t, err, "selector filters encoding overflow")
}
