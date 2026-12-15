// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package defaults

const (
	// DefaultMapRoot is the default directory for eBPF maps.
	DefaultMapRoot = `C:\Program Files\ebpf-for-windows`

	// DefaultMapRootFallback is the fallback directory for eBPF maps.
	DefaultMapRootFallback = `C:\Program Files\Tetragon\bpffs`

	// DefaultRunDir is the default directory for runtime files.
	DefaultRunDir = `C:\Program Files\Tetragon\`

	// Cgroup2Dir is empty on Windows.
	Cgroup2Dir = ""

	// DefaultTetragonLib is the default location for BPF programs and BTF files.
	DefaultTetragonLib = `C:\Program Files\Tetragon\BPF`

	// DefaultTpDir is the default directory for loading tracing policies.
	DefaultTpDir = DefaultRunDir + "tetragon.tp.d"
)
