// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package localrunner

import (
	"log/slog"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/cilium/tetragon/pkg/testutils/policytest"
)

func TestRunFwdUnsetsBlockedOutput(t *testing.T) {
	synctest.Test(t, func(*testing.T) {
		in := make(chan *tetragon.GetEventsResponse)
		ctl := make(chan fwdCtl)
		go runFwd(slog.New(slog.DiscardHandler), in, ctl)

		ctl <- fwdCtl{cmd: fwdCmdSetForward, fwd: make(chan *tetragon.GetEventsResponse)}
		in <- &tetragon.GetEventsResponse{}
		ctl <- fwdCtl{cmd: fwdCmdSetForward}
		ctl <- fwdCtl{cmd: fwdCmdExit}
	})
}

// Under --monitor-mode, a test whose kind has no monitor mode skips before its
// policy loads. Loading it would panic here: the kind has no Prepare or Load.
func TestMonitorModeSkipsBeforeLoad(t *testing.T) {
	RegisterPolicyKind("NoMonitorPolicy", &PolicyKind{})
	t.Cleanup(func() { delete(policyKinds, "NoMonitorPolicy") })

	cleanups := 0
	test := &policytest.T{
		Name: "no-monitor",
		Policy: func(*policytest.Conf) (policytest.Policy, policytest.PolicyCleanupFn, error) {
			return "kind: NoMonitorPolicy\n", func() { cleanups++ }, nil
		},
	}
	r := &Runner{conf: &policytest.Conf{}}
	l := slog.New(slog.DiscardHandler)

	res := r.RunTest(l, test, &policytest.TestConf{MonitorMode: true})
	require.Contains(t, res.Skipped, "NoMonitorPolicy")
	require.NoError(t, res.Err.Err)

	results := r.RunTests(l, []TestRun{{Test: test, Conf: &policytest.TestConf{MonitorMode: true}}})
	require.Contains(t, results[0].Skipped, "NoMonitorPolicy")
	require.NoError(t, results[0].Err.Err)
	require.Equal(t, 2, cleanups)
}
