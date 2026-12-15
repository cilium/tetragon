// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package localrunner

import (
	"log/slog"
	"testing"
	"testing/synctest"

	"github.com/cilium/tetragon/api/v1/tetragon"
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
