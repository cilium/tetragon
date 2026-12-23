// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package procevents

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/api"
	"github.com/cilium/tetragon/pkg/reader/proc"
	"github.com/cilium/tetragon/pkg/sensors/exec/execvemap"
)

func TestProcFromScanProcfsPidMismatch(t *testing.T) {
	pid := uint32(os.Getpid())
	stats, err := proc.GetProcStatStrings(filepath.Join("/proc", strconv.Itoa(int(pid))))
	require.NoError(t, err)
	ktime, err := proc.GetStatsKtime(stats)
	require.NoError(t, err)

	scan := func(procPath string, ktime uint64) procs {
		// The truncated cwd makes procFromScan() read the full one from procfs.
		e := &ProcScanEntry{Pid: pid, Ktime: ktime, Flags: ProcScanCwdPathComponents}
		e.CwdLen = uint32(copy(e.Cwd[:], "/scanned"))
		v := &execvemap.ExecveValue{}
		v.Process.Pid = pid
		v.Process.Ktime = ktime
		v.Binary.PathLength = int32(copy(v.Binary.Path[:], "/bin/scanned"))
		v.Args.Len = uint32(copy(v.Args.Buf[:], "arg\x00"))
		return procFromScan(procPath, nil, e, v)
	}

	// Same process: read the full values from procfs.
	exe, err := os.Readlink("/proc/self/exe")
	require.NoError(t, err)
	cmdline, err := os.ReadFile("/proc/self/cmdline")
	require.NoError(t, err)
	cwd, err := os.Readlink("/proc/self/cwd")
	require.NoError(t, err)
	p := scan("/proc", ktime)
	require.Equal(t, exe, string(p.exe))
	require.Equal(t, string(cmdline), string(p.cmdline))
	require.Equal(t, cwd, p.cwd)
	require.Zero(t, p.cwdFlags)

	// Same pid but another process, or no such pid: keep what the scan found.
	for _, p := range []procs{scan("/proc", ktime+1), scan(t.TempDir(), ktime)} {
		require.Equal(t, "/bin/scanned", string(p.exe))
		require.Equal(t, "\x00arg\x00", string(p.cmdline))
		require.Equal(t, "/scanned", p.cwd)
		require.Equal(t, uint32(api.EventErrorPathComponents), p.cwdFlags)
	}
}
