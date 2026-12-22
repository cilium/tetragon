// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package defaults

import "time"

const (
	// DefaultMapPrefix is the default path prefix where Tetragon maps should be pinned
	DefaultMapPrefix = "tetragon"

	// DefaultEventMap is the default name of the Event map
	DefaultEventMap = "tcpmon"

	// DefaultDevTetragonLib is the relative path to locally built BPF objects.
	DefaultDevTetragonLib = "bpf/objs"

	// InitInfoFile is the file location for the info file.
	// After initialization, InitInfoFile will contain a json representation of InitInfo
	// Used by both client cli to guess unix socket address and by bugtool
	InitInfoFile = DefaultRunDir + "tetragon-info.json"

	// BugtoolExtraFiles is the file location for extra files to include in bugtool archives.
	// Written by the daemon at startup, read by the CLI at bugtool time.
	BugtoolExtraFiles = DefaultRunDir + "tetragon-bugtool-extra-files.json"

	// Default directory in which to persist tracing policies installed over gRPC.
	DefaultGRPCPolicyDir = DefaultRunDir + "grpc-policies"

	// Default secure export logs permissions
	DefaultLogsPermission = "600"

	// Pid file where to write tetragon main PID
	DefaultPidFile = DefaultRunDir + "tetragon.pid"

	// defaults for the event cache
	DefaultEventCacheNumRetries = 15
	DefaultEventCacheRetryDelay = 2

	// defaults for the process cache
	DefaultProcessCacheGCInterval = 30 * time.Second

	// defaults for the {k,u}retprobes lru cache
	DefaultRetprobesCacheSize = 4096

	// DefaultStateScopedMapSize is the default capacity of each policy's
	// process/thread-scoped state map.
	DefaultStateScopedMapSize = 32768

	// DefaultSleepablePreloadSize is the default maximum number of entries in the sleepable preload map.
	DefaultSleepablePreloadSize = 32768

	// DefaultSleepableOffloadSize is the default maximum number of entries in the sleepable offload map.
	DefaultSleepableOffloadSize = 32768

	// DefaultUprobeHeapSize is the default maximum number of entries in the
	// process call heap map used by uprobe/usdt sensors.
	DefaultUprobeHeapSize = 32768

	// DefaultFentryHeapSize is the default maximum number of entries in the
	// process call heap map used by fentry/fexit sensors.
	DefaultFentryHeapSize = 32768

	// DefaultLsmHeapSize is the default maximum number of entries in the
	// process call heap map used by lsm sensors.
	DefaultLsmHeapSize = 32768

	// DefaultMaxGRPCRecvMsgSize is the default maximum gRPC receive message
	// size for the tetra CLI (10MB).
	DefaultMaxGRPCRecvMsgSize = 10 * 1024 * 1024
)
