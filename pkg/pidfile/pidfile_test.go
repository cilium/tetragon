// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package pidfile

import (
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/defaults"
)

func TestCreatePidFile(t *testing.T) {
	err := os.MkdirAll(defaults.DefaultRunDir, os.ModeDir)
	require.NoError(t, err)

	pid, err := Create()
	require.NoError(t, err)
	require.NotZero(t, pid)

	pid1, err := readPidFile()
	require.NoError(t, err)
	require.NotZero(t, pid1)

	require.Equal(t, pid, pid1)
	err = Delete()
	require.NoError(t, err)

	pid1, err = readPidFile()
	require.ErrorIs(t, err, ErrPidFileAccess)
	require.Zero(t, pid1)
}

func TestIsPidRunning(t *testing.T) {
	pid := os.Getpid()
	strPid := strconv.Itoa(pid)
	isPidRunning := isPidAlive((strPid))
	require.True(t, isPidRunning)
}

// An empty or truncated pid file, or one holding a procfs entry name such as
// "self", used to pass the existence check and then fail to parse, so Create()
// returned a parse error instead of replacing the stale file.
func TestCreatePidFileReplacesUnparseableFile(t *testing.T) {
	err := os.MkdirAll(defaults.DefaultRunDir, os.ModeDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = Delete() })

	for name, content := range map[string]string{
		"empty":         "",
		"procfs alias":  "self",
		"procfs parent": "..",
		"not a pid":     "not-a-pid",
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(defaults.DefaultPidFile, []byte(content), 0o644))

			pid, err := Create()
			require.NoError(t, err)
			require.NotZero(t, pid)

			read, err := readPidFile()
			require.NoError(t, err)
			require.Equal(t, pid, read)
		})
	}
}
