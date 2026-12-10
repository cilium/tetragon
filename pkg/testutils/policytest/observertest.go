// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package policytest

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/jsonchecker"
	"github.com/cilium/tetragon/pkg/observer/observertesthelper"
	"github.com/cilium/tetragon/pkg/testutils"
	tus "github.com/cilium/tetragon/pkg/testutils/sensors"
	"github.com/cilium/tetragon/pkg/tetragoninfo"
)

var getAgentInfo = sync.OnceValue(func() *tetragoninfo.Info {
	res := tetragoninfo.Gather()
	return tetragoninfo.Decode(res)
})

func (rpt *RegisteredPolicyTests) DoObserverTest(
	t *testing.T,
	testpolicyName string,
	params map[string]any,
) {
	t.Helper()
	pts := rpt.GetByName(testpolicyName)
	if len(pts) == 0 {
		t.Fatalf("no testpolicy with name %q found", testpolicyName)
	} else if len(pts) > 1 {
		t.Fatalf(">1 testpolicies with name %q found", testpolicyName)
	}
	pt := pts[0]

	binsDir := testutils.RepoRootPath("contrib/tester-progs")
	if pt.ShouldSkip != nil {
		skipInfo := SkipInfo{AgentInfo: getAgentInfo(), ParamValues: ParamVals(params), BinsDir: binsDir}
		if skipReason := pt.ShouldSkip(&skipInfo); skipReason != "" {
			t.Skip(skipReason)
		}
	}

	var doneWG, readyWG sync.WaitGroup
	defer doneWG.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), tus.Conf().CmdWaitTime)
	defer cancel()

	conf := &Conf{
		BinsDir: binsDir,
		TestConf: &TestConf{
			ParamValues: params,
		},
	}
	policyStr, cleanupFn, err := pt.Policy(conf)
	if err != nil {
		t.Fatalf("failed to generate policy: %s", err)
	}
	t.Cleanup(cleanupFn)

	policyFile, err := os.CreateTemp("", "tetragon-policy-"+t.Name()+"-*.txt")
	if err != nil {
		t.Fatalf("failed to create polcy file: %s", err)
	}
	policyFile.WriteString(string(policyStr))
	policyFile.Close()
	policyFname := policyFile.Name()

	obs, err := observertesthelper.GetDefaultObserverWithFile(t, ctx, policyFname, tus.Conf().TetragonLib, observertesthelper.WithMyPid())
	if err != nil {
		t.Fatalf("GetDefaultObserverWithFile error: %s", err)
	}

	// Read events once for all scenarios: concurrent readers of the same
	// event buffer would race for events, losing or duplicating them.
	observertesthelper.LoopEvents(ctx, t, &doneWG, &readyWG, obs)
	readyWG.Wait()

	for _, s := range pt.Scenarios {
		scenario := s(conf)
		err = scenario.Trigger.Trigger(ctx)
		if err != nil {
			t.Fatalf("failed to trigger scenario %s: %v", scenario.Name, err)
		}

		err = jsonchecker.JsonTestCheckExpect(t, scenario.EventChecker, scenario.ExpectCheckerFailure)
		require.NoError(t, err)
	}
}
