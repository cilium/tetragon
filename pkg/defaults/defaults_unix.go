// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

//go:build !windows

package defaults

const (
	// DefaultMapRoot is the default path where BPFFS should be mounted.
	DefaultMapRoot = "/sys/fs/bpf"

	// DefaultMapRootFallback is used when /sys/fs/bpf has a mount with a
	// filesystem other than BPFFS.
	DefaultMapRootFallback = "/run/cilium/bpffs"

	// DefaultRunDir is the default directory for runtime files.
	DefaultRunDir = "/var/run/tetragon/"

	// Cgroup2Dir is the default path where cgroup2 is mounted.
	Cgroup2Dir = "/run/tetragon/cgroup2"

	// DefaultBTFFile is the path to the kernel's BTF file.
	DefaultBTFFile = "/sys/kernel/btf/vmlinux"

	// DefaultTetragonLib is the default location for BPF programs and BTF files.
	DefaultTetragonLib = "/var/lib/tetragon/"

	// DefaultTpDir is the default directory for loading tracing policies.
	DefaultTpDir = "/etc/tetragon/tetragon.tp.d"

	// DefaultNetnsDir is the default network namespace directory for runtime.
	DefaultNetnsDir = "/var/run/docker/netns/"

	// DefaultUnixSocket is the in-pod IPC socket the agent exposes when the
	// gRPC server is listening on TCP, so co-located tooling can connect
	// without TLS material.
	DefaultUnixSocket = DefaultRunDir + "tetragon.sock"
)

// NetnsDir is the network namespace directory for runtime.
var NetnsDir = DefaultNetnsDir
