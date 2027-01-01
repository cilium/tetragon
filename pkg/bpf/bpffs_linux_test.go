// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package bpf

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/cilium/tetragon/pkg/kernels"
)

// TestMemlockRemovedBeforeFeatureProbes checks that the memlock limit was
// raised during package initialization, before any BPF feature probe could
// run. Probes triggered from package-level variables of dependent packages
// (e.g. sensors/base selecting its BPF objects with config.ExecObj()) must
// not fail for lack of memlock headroom, or decisions taken at initialization
// time can disagree with decisions taken at load time. See the init() comment
// in bpffs_linux.go and https://github.com/cilium/tetragon/issues/6315.
//
// On kernels >= 5.11, BPF memory is accounted against the memory cgroup, so
// RemoveMemlock() is a no-op and there is nothing to check.
func TestMemlockRemovedBeforeFeatureProbes(t *testing.T) {
	if kernels.MinKernelVersion("5.11") {
		t.Skip("kernel >= 5.11 accounts BPF memory against the memory cgroup")
	}

	var limit unix.Rlimit
	if err := unix.Prlimit(0, unix.RLIMIT_MEMLOCK, nil, &limit); err != nil {
		t.Fatalf("getting RLIMIT_MEMLOCK: %v", err)
	}
	if limit.Cur == unix.RLIM_INFINITY {
		return
	}

	// The limit was not raised by the init() call. Distinguish a real
	// regression (init ran but didn't raise the limit) from an environment
	// that doesn't grant the CAP_SYS_RESOURCE privilege the raise requires:
	// ConfigureResourceLimits() ignores that failure, and the rest of the
	// BPF test suite needs the same privileges anyway.
	infinite := unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}
	if err := unix.Prlimit(0, unix.RLIMIT_MEMLOCK, &infinite, nil); err != nil {
		t.Skipf("skipping: raising RLIMIT_MEMLOCK failed (requires CAP_SYS_RESOURCE on kernels < 5.11): %v", err)
	}

	t.Fatalf("RLIMIT_MEMLOCK.Cur = %d, want RLIM_INFINITY: ConfigureResourceLimits() should have raised the limit at package init, before any feature probe ran", limit.Cur)
}
