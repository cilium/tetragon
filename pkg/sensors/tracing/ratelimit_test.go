// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package tracing

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/cilium/tetragon/pkg/api/tracingapi"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/grpc/tracing"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/reader/notify"
	testsensor "github.com/cilium/tetragon/pkg/sensors/test"
	"github.com/cilium/tetragon/pkg/testutils"
	tuo "github.com/cilium/tetragon/pkg/testutils/observer"
	"github.com/cilium/tetragon/pkg/testutils/perfring"
	tus "github.com/cilium/tetragon/pkg/testutils/sensors"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// Mirrors of the constants in bpf/lib/hash.h.
const (
	tgSipHashV0      = 0x736f6d6570736575
	tgSipHashV1      = 0x646f72616e646f6d
	tgSipHashV2      = 0x6c7967656e657261
	tgSipHashV3      = 0x7465646279746573
	tgHash64TagBytes = 0xff
	tgHash64TagU64   = 0xfe
	tgHash64MaxLen   = 1024
	testHashKey0     = 0x0706050403020100
	testHashKey1     = 0x0f0e0d0c0b0a0908
	testHashKey0Alt  = 0x1716151413121110
	testHashKey1Alt  = 0x1f1e1d1c1b1a1918
)

type sipState struct {
	v0, v1, v2, v3 uint64
}

func newSipState(k0, k1 uint64) sipState {
	return sipState{
		v0: tgSipHashV0 ^ k0,
		v1: tgSipHashV1 ^ k1,
		v2: tgSipHashV2 ^ k0,
		v3: tgSipHashV3 ^ k1,
	}
}

func (s *sipState) round() {
	s.v0 += s.v1
	s.v1 = bits.RotateLeft64(s.v1, 13)
	s.v1 ^= s.v0
	s.v0 = bits.RotateLeft64(s.v0, 32)
	s.v2 += s.v3
	s.v3 = bits.RotateLeft64(s.v3, 16)
	s.v3 ^= s.v2
	s.v0 += s.v3
	s.v3 = bits.RotateLeft64(s.v3, 21)
	s.v3 ^= s.v0
	s.v2 += s.v1
	s.v1 = bits.RotateLeft64(s.v1, 17)
	s.v1 ^= s.v2
	s.v2 = bits.RotateLeft64(s.v2, 32)
}

func (s *sipState) absorb(m uint64) {
	s.v3 ^= m
	s.round()
	s.v0 ^= m
}

func (s *sipState) final(tag byte) uint64 {
	s.v2 ^= uint64(tag)
	s.round()
	s.round()
	s.round()
	return s.v0 ^ s.v1 ^ s.v2 ^ s.v3
}

func loadWord(b []byte) uint64 {
	var w [8]byte
	copy(w[:], b)
	return binary.NativeEndian.Uint64(w[:])
}

// tgHash64U64 is a reference implementation of tg_hash64_u64() in bpf/lib/hash.h.
func tgHash64U64(val, k0, k1 uint64) uint64 {
	s := newSipState(k0, k1)
	s.absorb(val)
	return s.final(tgHash64TagU64)
}

// tgHash64 is a reference implementation of tg_hash64() in bpf/lib/hash.h.
func tgHash64(b []byte, maxLen int, k0, k1 uint64) uint64 {
	n := len(b)
	if n == 0 {
		return 0
	}
	if n <= 8 {
		return loadWord(b)
	}
	s := newSipState(k0, k1)
	hb := b[:min(n, maxLen)]
	for i := 0; i < len(hb); i += 8 {
		s.absorb(loadWord(hb[i:min(i+8, len(hb))]))
	}
	s.absorb(uint64(uint32(n)))
	return s.final(tgHash64TagBytes)
}

// hashTestVal matches struct hash_test in bpf/test/raw_tp_test_hash.c.
type hashTestVal struct {
	Data    [tgHash64MaxLen + 8]byte
	Off     uint32
	Len     uint32
	K0      uint64
	K1      uint64
	Val     uint64
	Hash    uint64
	U64Hash uint64
}

type hashTester struct {
	prog *ebpf.Program
	m    *ebpf.Map
	rnd  *rand.Rand
}

func newHashTester(t *testing.T, obj string) *hashTester {
	require.NoError(t, rlimit.RemoveMemlock())
	option.Config.HubbleLib = tus.Conf().TetragonLib
	objPath, err := config.FindProgramFile(obj)
	require.NoError(t, err)

	spec, err := ebpf.LoadCollectionSpec(objPath)
	require.NoError(t, err)

	coll, err := ebpf.NewCollection(spec)
	require.NoError(t, err)
	t.Cleanup(coll.Close)

	return &hashTester{
		prog: coll.Programs["test_hash"],
		m:    coll.Maps["tg_hash_test_map"],
		rnd:  rand.New(rand.NewPCG(1, 2)),
	}
}

func (h *hashTester) run(t *testing.T, b []byte, off int, k0, k1, val uint64) (uint64, uint64) {
	var v hashTestVal
	for i := range v.Data {
		v.Data[i] = byte(h.rnd.Uint32())
	}
	copy(v.Data[off:], b[:min(len(b), tgHash64MaxLen)])
	v.Off = uint32(off)
	v.Len = uint32(len(b))
	v.K0 = k0
	v.K1 = k1
	v.Val = val
	require.NoError(t, h.m.Put(uint32(0), v))

	ret, err := h.prog.Run(&ebpf.RunOptions{})
	require.NoError(t, err)
	require.Zero(t, ret)

	require.NoError(t, h.m.Lookup(uint32(0), &v))
	return v.Hash, v.U64Hash
}

func (h *hashTester) hash(t *testing.T, b []byte, off int, k0, k1 uint64) uint64 {
	got, _ := h.run(t, b, off, k0, k1, 0)
	return got
}

func TestHashBPF(t *testing.T) {
	// Check SipHash-1-3 constants and rounds against the reference empty and
	// 15-byte vectors (key 00..0f).
	ref0 := newSipState(testHashKey0, testHashKey1)
	ref0.absorb(0)
	require.Equal(t, uint64(0xabac0158050fc4dc), ref0.final(tgHash64TagBytes))
	ref15 := newSipState(testHashKey0, testHashKey1)
	ref15.absorb(0x0706050403020100)
	ref15.absorb(0x0f0e0d0c0b0a0908)
	require.Equal(t, uint64(0xd320d86d2a519956), ref15.final(tgHash64TagBytes))

	if !config.EnableV61Progs() {
		t.Skip("v6.1 hash program requires kernel 6.1 and task storage")
	}
	const maxLen = tgHash64MaxLen
	h := newHashTester(t, "raw_tp_test_hash_v61.o")

	lens := make([]int, 0, 64)
	for n := range 50 {
		lens = append(lens, n)
	}
	lens = append(lens, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025, 1280, 4096)
	for _, n := range lens {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(h.rnd.Uint32())
		}
		want := tgHash64(b, maxLen, testHashKey0, testHashKey1)
		for _, off := range []int{0, 3} {
			require.Equal(t, want, h.hash(t, b, off, testHashKey0, testHashKey1), "len %d off %d", n, off)
		}
	}

	// Inputs of at most 8 bytes pass through unhashed, independent of len and key.
	require.Equal(t, uint64(0), h.hash(t, nil, 0, testHashKey0, testHashKey1))
	require.Equal(t, loadWord([]byte("12345678")), h.hash(t, []byte("12345678"), 0, testHashKey0, testHashKey1))
	require.Equal(t, loadWord([]byte("12345678")), h.hash(t, []byte("12345678"), 0, testHashKey0Alt, testHashKey1Alt))
	require.Equal(t, loadWord([]byte("1234")), h.hash(t, []byte("1234"), 3, testHashKey0, testHashKey1))
	require.Equal(t, h.hash(t, []byte("ab"), 0, testHashKey0, testHashKey1), h.hash(t, []byte("ab\x00\x00"), 0, testHashKey0, testHashKey1))

	// Flipping either half of the key changes hashes of inputs longer than 8 bytes.
	sample := []byte("/etc/shadow")
	baseHash := h.hash(t, sample, 0, testHashKey0, testHashKey1)
	require.NotEqual(t, baseHash, h.hash(t, sample, 0, testHashKey0Alt, testHashKey1))
	require.NotEqual(t, baseHash, h.hash(t, sample, 0, testHashKey0, testHashKey1Alt))
	require.NotEqual(t, baseHash, h.hash(t, sample, 0, 0, 0))

	// Flipping the top bit of consecutive words must not cancel out.
	d0 := make([]byte, 32)
	for i := range d0 {
		d0[i] = byte(i + 1)
	}
	d1 := slices.Clone(d0)
	d1[7] ^= 0x80
	d1[15] ^= 0x80
	require.NotEqual(t, h.hash(t, d0, 0, testHashKey0, testHashKey1), h.hash(t, d1, 0, testHashKey0, testHashKey1))

	// Inputs differing only past maxLen collide unless their lengths differ,
	// including lengths that match modulo 256.
	a := []byte(strings.Repeat("/a/long/shared/path/prefix", 4) + "/file-1")
	b := []byte(strings.Repeat("/a/long/shared/path/prefix", 4) + "/file-2")
	require.NotEqual(t, h.hash(t, a, 0, testHashKey0, testHashKey1), h.hash(t, b, 0, testHashKey0, testHashKey1))
	longA := bytes.Repeat([]byte("a"), maxLen+8)
	longB := slices.Clone(longA)
	longB[maxLen] = 'b'
	require.Equal(t, h.hash(t, longA, 0, testHashKey0, testHashKey1), h.hash(t, longB, 0, testHashKey0, testHashKey1))
	require.NotEqual(t, h.hash(t, bytes.Repeat([]byte("a"), maxLen), 0, testHashKey0, testHashKey1),
		h.hash(t, bytes.Repeat([]byte("a"), maxLen+256), 0, testHashKey0, testHashKey1))

	// Single-value helper matches Go reference and depends on the key.
	for _, val := range []uint64{0, 1, 42, ^uint64(0)} {
		_, got := h.run(t, nil, 0, testHashKey0, testHashKey1, val)
		require.Equal(t, tgHash64U64(val, testHashKey0, testHashKey1), got, "val %d", val)
		_, alt := h.run(t, nil, 0, testHashKey0Alt, testHashKey1Alt, val)
		require.NotEqual(t, got, alt, "val %d", val)
	}
}

// runRateLimitPolicy loads a rate limited policy, runs ops, and counts generic
// kprobe events by key, ignoring events for which key returns "".
func runRateLimitPolicy(t *testing.T, name, hook string, ops func(), key func(*tracing.MsgGenericKprobeUnix) string) map[string]int {
	testutils.CaptureLog(t, logger.GetLogger())
	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	require.NoError(t, observer.InitDataCache(1024))
	option.Config.HubbleLib = tus.Conf().TetragonLib
	tus.LoadInitialSensor(t)
	tus.LoadSensor(t, testsensor.GetTestSensor())
	sm := tuo.GetTestSensorManager(t)

	tp, err := tracingpolicy.FromYAML(hook)
	require.NoError(t, err)
	require.NoError(t, sm.Manager.AddTracingPolicy(ctx, tp))
	t.Cleanup(func() {
		_ = sm.Manager.DeleteTracingPolicy(ctx, name, "", tp.TpDomain())
	})

	counts := perfring.RunTestEventReduceCount(t, ctx, ops, perfring.FilterTestMessages,
		func(ev notify.Message) string {
			if kp, ok := ev.(*tracing.MsgGenericKprobeUnix); ok {
				return key(kp)
			}
			return ""
		})
	delete(counts, "")
	return counts
}

// TestKprobeRateLimitSmallArgs checks that 8-byte scalar args (stored in the
// key via the unhashed pass-through path) distinguish events when the varying
// arg is the fifth argument, past 40 bytes in the serialized argument buffer.
func TestKprobeRateLimitSmallArgs(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("rate limiting requires kernel 5.3")
	}
	const prctlOption = 0xffff0
	hook := fmt.Sprintf(`apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "ratelimit-small-args"
spec:
  kprobes:
  - call: "sys_prctl"
    syscall: true
    args:
    - index: 0
      type: "int"
    - index: 1
      type: "uint64"
    - index: 2
      type: "uint64"
    - index: 3
      type: "uint64"
    - index: 4
      type: "uint64"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "%d"
      matchActions:
      - action: Post
        rateLimit: "5s"
        rateLimitScope: "process"
`, prctlOption)

	ops := func() {
		for v := range 3 {
			for range 2 {
				_ = unix.Prctl(prctlOption, 7, 7, 7, uintptr(v))
			}
		}
	}
	counts := runRateLimitPolicy(t, "ratelimit-small-args", hook, ops, func(kp *tracing.MsgGenericKprobeUnix) string {
		if !strings.HasSuffix(kp.FuncName, "sys_prctl") || len(kp.Args) != 5 {
			return ""
		}
		a, ok := kp.Args[4].(tracingapi.MsgGenericKprobeArgSize)
		if !ok {
			return fmt.Sprintf("unexpected-type:%T", kp.Args[4])
		}
		return strconv.FormatUint(a.Value, 10)
	})
	require.Equal(t, map[string]int{"0": 1, "1": 1, "2": 1}, counts)
}

// TestKprobeRateLimitSharedPrefix checks that equal-length paths sharing a
// prefix longer than 40 bytes are rate limited as one on pre-v6.1 programs,
// and kept distinct on v6.1+ programs.
func TestKprobeRateLimitSharedPrefix(t *testing.T) {
	if !config.EnableLargeProgs() {
		t.Skip("rate limiting requires kernel 5.3")
	}
	dir := "/tmp/tetragon-ratelimit-shared-prefix-" + strings.Repeat("x", 40) + "/"
	hook := `apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "ratelimit-shared-prefix"
spec:
  kprobes:
  - call: "sys_openat"
    syscall: true
    args:
    - index: 1
      type: "string"
    selectors:
    - matchArgs:
      - index: 1
        operator: "Prefix"
        values:
        - "` + dir + `"
      matchActions:
      - action: Post
        rateLimit: "5s"
        rateLimitScope: "process"
`

	files := []string{dir + "file-0", dir + "file-1", dir + "file-2"}
	ops := func() {
		for _, f := range files {
			for range 2 {
				// The files do not exist, the kprobe fires on entry.
				_, _ = unix.Open(f, unix.O_RDONLY, 0)
			}
		}
	}
	counts := runRateLimitPolicy(t, "ratelimit-shared-prefix", hook, ops, func(kp *tracing.MsgGenericKprobeUnix) string {
		if !strings.HasSuffix(kp.FuncName, "sys_openat") || len(kp.Args) != 1 {
			return ""
		}
		if s, ok := kp.Args[0].(tracingapi.MsgGenericKprobeArgString); ok && strings.HasPrefix(s.Value, dir) {
			return s.Value
		}
		return ""
	})

	if config.EnableV61Progs() {
		require.Equal(t, map[string]int{files[0]: 1, files[1]: 1, files[2]: 1}, counts)
	} else {
		require.Equal(t, map[string]int{files[0]: 1}, counts)
	}
}
