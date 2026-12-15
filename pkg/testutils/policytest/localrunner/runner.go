// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

// Package localrunner runs the policy tests in process against a local agent.
package localrunner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	grpc "google.golang.org/grpc"
	grpcCodes "google.golang.org/grpc/codes"
	grpcStatus "google.golang.org/grpc/status"

	"github.com/cilium/tetragon/api/v1/tetragon"
	ec "github.com/cilium/tetragon/api/v1/tetragon/codegen/eventchecker"
	cli "github.com/cilium/tetragon/cmd/tetra/common"
	"github.com/cilium/tetragon/pkg/bugtool"
	"github.com/cilium/tetragon/pkg/testutils/policytest"
	"github.com/cilium/tetragon/pkg/tetragoninfo"
	"github.com/cilium/tetragon/pkg/tracingpolicy"
)

// Runner runs the tests in process against a local agent.
type Runner struct {
	conf *policytest.Conf
	cli  *cli.ClientWithContext
	info *tetragoninfo.Info
	wg   sync.WaitGroup

	fwdCtlChan chan fwdCtl
}

var _ policytest.Runner = (*Runner)(nil)

// New creates a new local runner
//
// For event testing, the local runner uses three goroutines:
//   - receive (runRecv)
//   - forward (runFwd)
//   - check (runCheck)
//
// receive blocks on the event stream and passes all events to the forward goroutine.
// forward either drops receieved events, or forwards them to the check goroutine
// check runs the EventChecker that is part of the test.
//
// When a new scenario starts, a new check goroutine is created and the forwarder is configured to
// forward events to it.
func New(
	ctx context.Context,
	log *slog.Logger,
	cnf *policytest.Conf,
) (*Runner, error) {
	if cnf.GrpcAddr == "" {
		info, err := bugtool.LoadInitInfo()
		if err == nil {
			cnf.GrpcAddr = info.ServerAddr
		}
		if err != nil {
			// best guess for default
			cnf.GrpcAddr = "localhost:54321"
		}
	}

	// matchBinaries needs the path the kernel reports
	binsDir, err := filepath.Abs(cnf.BinsDir)
	if err == nil {
		binsDir, err = filepath.EvalSymlinks(binsDir)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to resolve binaries directory: %w", err)
	}
	if err := checkTrustedBinsDir(binsDir); err != nil {
		return nil, fmt.Errorf("untrusted binaries directory %s (must be owned by root or you, and not group/other writable): %w", binsDir, err)
	}
	cnf.BinsDir = binsDir

	cli, err := cli.NewClient(ctx, cnf.GrpcAddr, cnf.Timeout)
	if err != nil {
		return nil, fmt.Errorf("failed to create client: %w", err)
	}

	res, err := cli.Client.GetInfo(ctx, &tetragon.GetInfoRequest{})
	if err != nil {
		cli.Close()
		return nil, fmt.Errorf("failed to retrieve info from agent: %w", err)
	}
	info := tetragoninfo.Decode(res)
	ret := &Runner{
		conf: cnf,
		cli:  cli,
		info: info,
	}

	// start two goroutines to handle Tetragon events:
	//  - receiver: to receive tetragon events from the stream
	req := &tetragon.GetEventsRequest{}
	stream, err := cli.Client.GetEvents(cli.Ctx, req)
	if err != nil {
		ret.Close()
		return nil, fmt.Errorf("GetEvents failed: %w", err)
	}

	ret.fwdCtlChan = make(chan fwdCtl)
	fwdChan := make(chan *tetragon.GetEventsResponse, 128)
	ret.wg.Go(func() {
		runFwd(log, fwdChan, ret.fwdCtlChan)
	})
	ret.wg.Go(func() {
		runRecv(cli.Ctx, log, stream, fwdChan)
	})

	return ret, nil
}

// Close ends the event stream and the connection to the agent.
func (r *Runner) Close() error {
	if r.cli != nil {
		r.cli.Close()
	}

	if r.fwdCtlChan != nil {
		r.fwdCtlChan <- fwdCtl{cmd: fwdCmdExit}
	}
	r.wg.Wait()
	return nil
}

// Run runs the selection against the agent, one test at a time. It checks
// ctx between tests; a running test ends with its own scenario timeout.
func (r *Runner) Run(ctx context.Context, log *slog.Logger, sel *policytest.Selection) ([]*policytest.NamedResult, error) {
	var results []*policytest.NamedResult
	err := r.RunEach(ctx, log, sel, func(res *policytest.NamedResult) error {
		results = append(results, res)
		return nil
	})
	return results, err
}

// RunEach is Run that passes each result to fn as soon as the test completes.
// An error from fn ends the run.
func (r *Runner) RunEach(ctx context.Context, log *slog.Logger, sel *policytest.Selection, fn func(*policytest.NamedResult) error) error {
	tests, err := sel.Tests(policytest.AllPolicyTests)
	if err != nil {
		return err
	}
	for _, t := range tests {
		for vals := range sel.ParamValues(t) {
			if err := ctx.Err(); err != nil {
				return err
			}
			res := &policytest.NamedResult{Name: fmt.Sprintf("%s (%s)", t.Name, vals)}
			res.Result = r.RunTest(log, t, &policytest.TestConf{
				MonitorMode: sel.MonitorMode,
				ParamValues: vals,
			})
			if err := fn(res); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Runner) AddPolicy(l *slog.Logger, test *policytest.T) (*PolicyHandler, error) {
	// generate policy
	pol, cleanup, err := test.Policy(r.conf)
	if err != nil {
		err = fmt.Errorf("failed to create policy for test %q: %w", test.Name, err)
		return nil, err
	}

	// call cleanup if we're returning due to an error. Note that this won't
	// run if the test doesn't have a policy but there should be nothing to
	// clean up in this case
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	// allow for tests that do not have a policy
	if len(pol) == 0 {
		return nil, nil
	}

	tp, err := tracingpolicy.FromYAML(string(pol))
	if err != nil {
		err = fmt.Errorf("failed to parse policy for test %q: %w", test.Name, err)
		return nil, err
	}
	tpName := tp.TpName()

	if len(r.conf.PodSelector) > 0 {
		pol, err = injectPodSelector(tp, r.conf.PodSelector)
		if err != nil {
			err = fmt.Errorf("failed to inject podSelector for test %q: %w", test.Name, err)
			return nil, err
		}
	}

	if r.conf.DumpPolicyPath != "" {
		if err := dumpPolicy(r.conf.DumpPolicyPath, tpName, pol); err != nil {
			l.Warn("failed to dump policy", "err", err)
		}
	}

	_, err = r.cli.Client.AddTracingPolicy(r.cli.Ctx, &tetragon.AddTracingPolicyRequest{
		Yaml: string(pol),
	})
	ph := &PolicyHandler{
		tpName:      tpName,
		tpNamespace: "", // TODO: change this when we add support for namespaced policies
		cleanup:     cleanup,
	}
	if err != nil {
		err = fmt.Errorf("failed to load policy for test %q: %w", test.Name, err)
		// the agent keeps a policy that failed to load
		return nil, errors.Join(err, ph.Cleanup(l, r.conf, r.cli))
	}
	l.Debug("policy loaded", "name", tpName)

	return ph, nil
}

// dumpPolicy saves a policy in the directory dir, in a file named after the policy
func dumpPolicy(dir, name string, pol policytest.Policy) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, filepath.Base(name)+".yaml"), []byte(pol), 0644)
}

// RunTest runs a policy test
func (r *Runner) RunTest(l *slog.Logger, test *policytest.T, testConf *policytest.TestConf) *policytest.Result {
	if reason := policytest.CheckCLIFlags(r.info, test.CLIFlags); reason != "" {
		return &policytest.Result{Skipped: reason}
	}
	if test.ShouldSkip != nil {
		if reason := test.ShouldSkip(&policytest.SkipInfo{AgentInfo: r.info, ParamValues: testConf.ParamValues, BinsDir: r.conf.BinsDir}); reason != "" {
			return &policytest.Result{Skipped: reason}
		}
	}

	t0 := time.Now()

	// set and clear run configuration after we are done
	r.conf.TestConf = testConf
	defer func() {
		r.conf.TestConf = nil
	}()

	polHandler, err := r.AddPolicy(l, test)
	if err != nil {
		return &policytest.Result{Err: policytest.JSONError{Err: err}, TotalTime: time.Since(t0)}
	}

	if testConf.MonitorMode {
		err := polHandler.Configure(l, r.cli, nil, new(tetragon.TracingPolicyMode_TP_MODE_MONITOR))
		if err != nil {
			err = errors.Join(err, polHandler.Cleanup(l, r.conf, r.cli))
			return &policytest.Result{Err: policytest.JSONError{Err: err}, TotalTime: time.Since(t0)}
		}
	}

	var res policytest.Result
	res.ScenariosRes = r.runScenarios(l, test, polHandler, testConf)

	err = polHandler.Cleanup(l, r.conf, r.cli)
	if err != nil {
		res.Err.Err = errors.Join(res.Err.Err, fmt.Errorf("failed to cleanup policy: %w", err))
	}
	res.TotalTime = time.Since(t0)
	return &res
}

// runScenarios runs all the scenarios of a test, and returns their results
func (r *Runner) runScenarios(
	l *slog.Logger, test *policytest.T, polHandler *PolicyHandler, testConf *policytest.TestConf,
) []policytest.ScenarioRes {
	var ret []policytest.ScenarioRes
	for _, sc := range test.Scenarios {
		scenario := sc(r.conf)
		scRes := r.RunScenario(l, scenario, polHandler, testConf)
		if scenario.ExpectCheckerFailure {
			if scRes.CheckerErr.Err == nil {
				scRes.CheckerErr.Err = errors.New("expected failure did not occur")
			} else {
				scRes.CheckerErr.Err = nil
			}
		}
		ret = append(ret, scRes)
	}
	return ret
}

// TestRun is a test together with the configuration to run it with
type TestRun struct {
	Test *policytest.T
	// Conf is the configuration of the test. It should not be shared with other runs.
	Conf *policytest.TestConf
}

// RunTests runs multiple policy tests by first loading the policies of all the tests, executing all
// scenarios, and, finally, unloading the policies.
//
// The returned slice has one result for each element of runs, in the same order. A test whose
// policy fails to load gets an error result, and does not prevent the other tests from running.
func (r *Runner) RunTests(l *slog.Logger, runs []TestRun) []*policytest.Result {
	// clear the run configuration after we are done
	defer func() {
		r.conf.TestConf = nil
	}()

	// results and handlers indexed like runs
	results := make([]*policytest.Result, len(runs))
	handlers := make([]*PolicyHandler, len(runs))
	// indices of loaded policies
	var loaded []int

	// load policies
	for i, run := range runs {
		results[i] = &policytest.Result{}
		if reason := policytest.CheckCLIFlags(r.info, run.Test.CLIFlags); reason != "" {
			results[i].Skipped = reason
			continue
		}
		if run.Test.ShouldSkip != nil {
			if reason := run.Test.ShouldSkip(&policytest.SkipInfo{AgentInfo: r.info, ParamValues: run.Conf.ParamValues, BinsDir: r.conf.BinsDir}); reason != "" {
				results[i].Skipped = reason
				continue
			}
		}

		t0 := time.Now()
		r.conf.TestConf = run.Conf
		var err error
		handlers[i], err = r.AddPolicy(l, run.Test)
		if err == nil && run.Conf.MonitorMode {
			err = handlers[i].Configure(l, r.cli, nil, new(tetragon.TracingPolicyMode_TP_MODE_MONITOR))
			if err != nil {
				err = errors.Join(err, handlers[i].Cleanup(l, r.conf, r.cli))
			}
		}
		results[i].TotalTime += time.Since(t0)
		if err != nil {
			results[i].Err = policytest.JSONError{Err: err}
			continue
		}
		loaded = append(loaded, i)
	}

	// run scenarios on loaded policies
	for _, i := range loaded {
		t0 := time.Now()
		r.conf.TestConf = runs[i].Conf
		results[i].ScenariosRes = r.runScenarios(l, runs[i].Test, handlers[i], runs[i].Conf)
		results[i].TotalTime += time.Since(t0)
	}

	// unload (loaded) policies
	for _, i := range loaded {
		t0 := time.Now()
		if err := handlers[i].Cleanup(l, r.conf, r.cli); err != nil {
			results[i].Err.Err = errors.Join(results[i].Err.Err, fmt.Errorf("failed to cleanup policy: %w", err))
		}
		results[i].TotalTime += time.Since(t0)
	}

	return results
}

func processCacheDisabled(info *tetragoninfo.Info) bool {
	if info != nil {
		disabledPC, _ := info.Conf["disable-process-cache"].(bool)
		return disabledPC
	}
	return false
}

func (r *Runner) RunScenario(
	l *slog.Logger, scenario *policytest.Scenario, polHandler *PolicyHandler, testConf *policytest.TestConf,
) policytest.ScenarioRes {
	ctx, cancel := context.WithTimeout(r.cli.Ctx, r.conf.ScenarioTimeout)
	defer cancel()

	// the process cache is disabled, so Process/Parent fields won't be populated: skip those checks
	if processCacheDisabled(r.info) {
		ec.UnsetProcessChecks(scenario.EventChecker)
		ec.UnsetParentChecks(scenario.EventChecker)
	}

	// start the checker
	resChan := make(chan *tetragon.GetEventsResponse, 128)
	retChan := make(chan checkerRet)
	go runCheck(ctx, l, scenario.EventChecker, resChan, retChan)

	// notify the forwarder to forward events to the checker
	r.fwdCtlChan <- fwdCtl{cmd: fwdCmdSetForward, fwd: resChan}

	var actionCountsErr error
	var cntsBefore, cntsAfter *tetragon.TracingPolicyActionCounters
	if !scenario.ActCountChecker.Empty() {
		cntsBefore, actionCountsErr = polHandler.GetCounts(l, r.cli)
	}

	// run the trigger
	// NB: using the cli context for now
	triggerErr := scenario.Trigger.Trigger(ctx)
	if triggerErr != nil {
		cancel()
	}

	if cntsBefore != nil {
		cntsAfter, actionCountsErr = polHandler.GetCounts(l, r.cli)
		if actionCountsErr == nil {
			actionCountsErr = policytest.CheckActionCounts(testConf.MonitorMode,
				cntsBefore, cntsAfter, &scenario.ActCountChecker)
		}
	}

	// wait for the checker to return
	checkerRet := <-retChan
	// notify the forwarder to stop forwarding events to the checker
	r.fwdCtlChan <- fwdCtl{cmd: fwdCmdSetForward, fwd: nil}

	return policytest.ScenarioRes{
		Name:            scenario.Name,
		TriggerErr:      policytest.JSONError{Err: triggerErr},
		CheckerErr:      policytest.JSONError{Err: checkerRet.err},
		ActionCountsErr: policytest.JSONError{Err: actionCountsErr},
	}
}

type checkerRet struct {
	err error
}

func runCheck(
	ctx context.Context,
	log *slog.Logger,
	checker ec.MultiEventChecker,
	inChan <-chan *tetragon.GetEventsResponse,
	outChan chan<- checkerRet,
) {
	log = log.With("goroutine", "checker")
	log.Debug("goroutine started")
	count := 0
	matched := 0
	var res *tetragon.GetEventsResponse

	// event checker log is chatty, so only log INFO level if debug is enabled
	checkerLog := slog.New(&eventCheckerLogger{handler: log.Handler()})

loop:
	for {
		select {
		case <-ctx.Done():
			log.Debug("goroutine done (ctx done)", "err", ctx.Err(), "count", count, "matched", matched)
			break loop

		case res = <-inChan:
			count++
		}

		// check event
		done, err := ec.NextResponseCheck(checker, res, checkerLog)
		log.Debug("checker: NextResponseCheck", "err", err, "done", done)
		if err == nil {
			matched++
		}
		if done {
			log.Debug("goroutine done (check done)", "err", ctx.Err(), "count", count, "matched", matched)
			break loop
		}
	}

	outChan <- checkerRet{
		err: checker.FinalCheck(checkerLog),
	}

}

// runRecv: starts the receiver which blocks in the gRPC event stream and forwards them to a
// channel.
func runRecv(
	ctx context.Context,
	log *slog.Logger,
	stream grpc.ServerStreamingClient[tetragon.GetEventsResponse],
	outChan chan<- *tetragon.GetEventsResponse,
) {
	log = log.With("goroutine", "receive")
	log.Debug("goroutine started")

	cnt := 0
	for {
		msg, err := stream.Recv()
		if err != nil {
			log.Debug("runRecv: receive returned error", "err", err, "count", cnt)
			return
		}
		outChan <- msg
		cnt++
		if ctx.Err() != nil {
			log.Debug("runRecv: context returned error", "err", err, "count", cnt)
			return
		}
	}
}

type fwdCmd int

const (
	// exit main loop
	fwdCmdExit = iota
	// set forward
	fwdCmdSetForward
)

type fwdCtl struct {
	cmd fwdCmd
	// fwd is only set if cmd == fwdCmdSetForward
	fwd chan<- *tetragon.GetEventsResponse
}

// runFwd implements the forward goroutine
func runFwd(
	log *slog.Logger,
	inChan <-chan *tetragon.GetEventsResponse,
	ctlChan <-chan fwdCtl,
) {
	log = log.With("goroutine", "forward")
	log.Debug("goroutine started")

	cntDropped := 0
	cntForwaded := 0
	var outChan chan<- *tetragon.GetEventsResponse
	// handleCtl applies a control message and reports whether to exit.
	handleCtl := func(ctl fwdCtl) bool {
		switch ctl.cmd {
		case fwdCmdExit:
			log.Debug("exiting", "forwaded", cntForwaded, "droppped", cntDropped)
			return true
		case fwdCmdSetForward:
			log.Debug("setting output", "out", ctl.fwd)
			outChan = ctl.fwd
		}
		return false
	}
	for {
		select {
		case res := <-inChan:
			if outChan == nil {
				cntDropped++
				continue
			}
			// A checker that is done stops reading, so take control
			// messages while waiting, or unsetting outChan deadlocks.
			select {
			case outChan <- res:
				cntForwaded++
			case ctl := <-ctlChan:
				cntDropped++
				if handleCtl(ctl) {
					return
				}
			}

		case ctl := <-ctlChan:
			if handleCtl(ctl) {
				return
			}
		}
	}
}

type PolicyHandler struct {
	tpName      string
	tpNamespace string
	cleanup     policytest.PolicyCleanupFn
}

// Cleanup unloads the policy. It is a no-op if ph is nil (i.e., the test has no policy).
func (ph *PolicyHandler) Cleanup(l *slog.Logger, conf *policytest.Conf, client *cli.ClientWithContext) error {
	if ph == nil {
		return nil
	}

	// call policy cleanup after we are done
	if ph.cleanup != nil {
		defer ph.cleanup()
	}

	_, err := client.Client.DeleteTracingPolicy(client.Ctx, &tetragon.DeleteTracingPolicyRequest{
		Name:      ph.tpName,
		Namespace: ph.tpNamespace,
	})
	if err == nil {
		l.Debug("policy unloaded", "name", ph.tpName)
		return nil
	}
	if code := grpcStatus.Code(err); code != grpcCodes.DeadlineExceeded && code != grpcCodes.Canceled {
		return fmt.Errorf("failed to unload policy: %w", err)
	}

	// deadline exceeded or interrupted: let's try to reconnect to unload the policy
	client, err = cli.NewClient(context.Background(), conf.GrpcAddr, time.Second*20)
	if err != nil {
		return fmt.Errorf("failed to create a new client to unload policy: %w", err)
	}
	defer client.Close()

	_, err = client.Client.DeleteTracingPolicy(client.Ctx, &tetragon.DeleteTracingPolicyRequest{
		Name:      ph.tpName,
		Namespace: ph.tpNamespace,
	})
	if err != nil {
		return fmt.Errorf("failed to unload policy (after reconnecting): %w", err)
	}
	l.Debug("policy unloaded (after reconnecting)", "name", ph.tpName)
	return nil
}

// Configure configures the policy. It is a no-op if ph is nil (i.e., the test has no policy).
func (ph *PolicyHandler) Configure(
	l *slog.Logger, client *cli.ClientWithContext,
	enable *bool, mode *tetragon.TracingPolicyMode) error {
	if ph == nil {
		return nil
	}

	_, err := client.Client.ConfigureTracingPolicy(client.Ctx, &tetragon.ConfigureTracingPolicyRequest{
		Name:      ph.tpName,
		Namespace: ph.tpNamespace,
		Enable:    enable,
		Mode:      mode,
	})
	if err == nil {
		sMode := "nil"
		if mode != nil {
			sMode = mode.String()
		}
		l.Debug("policy configured", "enable", enable, "mode", sMode)
		return nil
	}

	return fmt.Errorf("failed to configure policy: %w", err)
}

func (ph *PolicyHandler) GetCounts(
	_ *slog.Logger, client *cli.ClientWithContext) (*tetragon.TracingPolicyActionCounters, error) {
	if ph == nil {
		return nil, errors.New("failed to get action counts: no policy loaded")
	}

	res, err := client.Client.ListTracingPolicies(client.Ctx, &tetragon.ListTracingPoliciesRequest{})
	if err != nil {
		return nil, fmt.Errorf("failed to get action counts: %w", err)
	}

	for _, pol := range res.GetPolicies() {
		if pol.Name == ph.tpName && pol.Namespace == ph.tpNamespace {
			counts := pol.GetStats().GetActionCounters()
			return counts, nil
		}
	}

	return nil, errors.New("failed to get action counts: policy not found")
}
