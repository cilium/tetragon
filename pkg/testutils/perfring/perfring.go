// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

// Package perfring provides utilities to do tests using the perf ringbuffer directly
package perfring

// NB(kkourt): Function(t *testing.T, ctx context.Context) is the reasonable
// thing to do here even if revive complains.
//revive:disable:context-as-argument

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/cilium/tetragon/pkg/bpf"
	cfg "github.com/cilium/tetragon/pkg/config"
	testapi "github.com/cilium/tetragon/pkg/grpc/test"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/reader/notify"
	"github.com/cilium/tetragon/pkg/sensors/base"
	testsensor "github.com/cilium/tetragon/pkg/sensors/test"
	"github.com/cilium/tetragon/pkg/testutils"
)

// EventFn is the type of function called by ProcessEvents for each event.
type EventFn func(ev notify.Message) error

func loopEvents(events []observer.Event, eventFn EventFn, complChecker *testsensor.CompletionChecker) error {
	for _, ev := range events {
		switch xev := ev.(type) {
		case *testapi.MsgTestEventUnix:
			cpu := xev.Msg.Arg0
			complChecker.Update(cpu)
		}

		if err := eventFn(ev); err != nil {
			return err
		}
	}

	return nil
}

// ProcessEvents will open the perf ringbuffer and process events.
//
// It will complete, whenever it sees a number of MsgTestEventUnix on _all_
// cpus or when the ctx is done.  Hence, callers need to load the test sensor
// before they call it or use the ctx to cancel its operation.
//
// Example code to load the test sensor:
//
//	import testsensor "github.com/cilium/tetragon/pkg/sensors/test"
//	import tus "github.com/cilium/tetragon/pkg/testutils/sensors"
//	tus.LoadSensor(t, testsensor.GetTestSensor())
//
// If the test sensor is loaded, users can use TestCheckerMarkEnd to generate
// the appropriate MsgTestEventUnix.
func ProcessEvents(t *testing.T, ctx context.Context, eventFn EventFn, wgStarted *sync.WaitGroup) {
	processEvents(t, ctx, eventFn, wgStarted.Done)
}

func processEvents(t *testing.T, ctx context.Context, eventFn EventFn, readersReady func()) {
	pinOpts := ebpf.LoadPinOptions{}
	config := bpf.DefaultPerfEventConfig()

	perfMap, err := ebpf.LoadPinnedMap(config.MapName, &pinOpts)
	if err != nil {
		t.Fatalf("opening pinned map '%s' failed: %v", config.MapName, err)
	}
	defer perfMap.Close()
	perfReader, err := perf.NewReader(perfMap, 65535)
	if err != nil {
		t.Fatalf("creating perf array reader failed: %v", err)
	}
	useBPFRingBuffer := cfg.EnableV511Progs() && !option.Config.UsePerfRingBuffer
	ringBufMapName := filepath.Join(bpf.MapPrefixPath(), base.RingBufMapName)
	var ringBufMap *ebpf.Map
	var ringBufReader *ringbuf.Reader
	var wg sync.WaitGroup
	readerCtx, cancelReaders := context.WithCancel(ctx)
	defer func() {
		cancelReaders()
		perfReader.Close()
		if ringBufReader != nil {
			ringBufReader.Close()
		}
		wg.Wait()
		if ringBufMap != nil {
			ringBufMap.Close()
		}
	}()

	if useBPFRingBuffer {
		ringBufMap, err = ebpf.LoadPinnedMap(ringBufMapName, &pinOpts)
		if err != nil {
			t.Fatalf("opening pinned map '%s' failed: %v", ringBufMapName, err)
		}
		ringBufReader, err = ringbuf.NewReader(ringBufMap)
		if err != nil {
			t.Fatalf("creating bpf ring buf reader failed: %v", err)
		}
	}

	errChan := make(chan error, 2)

	// Create an events queue that both the ring buffers can send to.
	// This means we can handle the events sequentially by reading from the
	// queue, avoiding issues of handling events concurrently.
	type testEvent struct {
		RawSample    []byte
		ComplChecker *testsensor.CompletionChecker
		Ctx          context.Context
		CancelFunc   context.CancelFunc
	}

	eventsQueue := make(chan *testEvent, 65536) // arbitrary size for tests

	startReader := func(name string, readSample func() ([]byte, error)) {
		streamCtx, cancelStream := context.WithCancel(readerCtx)
		wg.Go(func() {
			complChecker := testsensor.NewCompletionChecker()

			for streamCtx.Err() == nil {
				sample, err := readSample()
				if err != nil {
					if streamCtx.Err() == nil && !errors.Is(err, os.ErrClosed) {
						errChan <- fmt.Errorf("error reading %s data: %w", name, err)
					}
					return
				}
				if len(sample) == 0 {
					continue
				}
				select {
				case eventsQueue <- &testEvent{sample, complChecker, streamCtx, cancelStream}:
				case <-streamCtx.Done():
					return
				}
			}
		})
	}

	startReader("perfring", func() ([]byte, error) {
		record, err := perfReader.Read()
		return record.RawSample, err
	})
	if useBPFRingBuffer {
		startReader("ringbuf", func() ([]byte, error) {
			record, err := ringBufReader.Read()
			return record.RawSample, err
		})
	}

	readersReady()

	readersRemaining := 1
	if useBPFRingBuffer {
		readersRemaining++
	}
	for {
		select {
		case event := <-eventsQueue:
			if event.Ctx.Err() != nil {
				continue
			}
			_, events, handlerErr := observer.HandlePerfData(event.RawSample)
			if handlerErr != nil {
				t.Fatalf("error handling ringbuf data: %v", handlerErr)
			}
			err = loopEvents(events, eventFn, event.ComplChecker)
			if err != nil {
				t.Fatalf("error loop event function returned: %v", err)
			}
			if event.ComplChecker.Done() && event.Ctx.Err() == nil {
				event.CancelFunc()
				readersRemaining--
				if readersRemaining == 0 {
					return
				}
			}
		case err := <-errChan:
			t.Fatal(err)
		case <-ctx.Done():
			return
		}
	}
}

// RunTest is a convinience wrapper around ProcessEvents
// it will:
//   - run ProcessEvents on a different goroutinem using eventFn
//   - execute selfOperations provided by the user
//   - execute TestCheckerMarkEnd so that ProcessEvents returns
//   - wait for ProcessEvents to finish, and return
func RunTest(t *testing.T, ctx context.Context, selfOperations func(), eventFn EventFn) {
	var wgDone, wgStarted sync.WaitGroup
	wgDone.Add(1)
	wgStarted.Add(1)
	go func() {
		wgStarted.Wait()
		selfOperations()
		testsensor.TestCheckerMarkEnd(t)
		wgDone.Wait()
	}()
	defer wgDone.Done()
	ProcessEvents(t, ctx, eventFn, &wgStarted)
}

// RunTestSync runs operations and emits completion markers after starting the
// readers and before processing their queued events. Use it for bounded
// operations that produce only a small number of events.
func RunTestSync(t *testing.T, ctx context.Context, operations func(), eventFn EventFn) {
	t.Helper()

	processEvents(t, ctx, eventFn, func() {
		operations()
		testsensor.TestCheckerMarkEndContext(t, ctx)
	})
}

func FilterTestMessages(n notify.Message) bool {
	_, ok := n.(*testapi.MsgTestEventUnix)
	return !ok
}

// RunTestEvents: returns a list of events after running the test with selfOperations (see RunTest)
// MsgTestEventUnix events are filtered out.
func RunTestEvents(t *testing.T, ctx context.Context, selfOperations func()) []notify.Message {
	return RunTestEventReduce(t, ctx, selfOperations,
		FilterTestMessages,
		func(x notify.Message) notify.Message {
			return x
		},
		func(arr []notify.Message, m notify.Message) []notify.Message {
			return append(arr, m)
		},
	)
}

func RunTestEventReduce[K any, V any](
	t *testing.T,
	ctx context.Context,
	selfOperations func(),
	filterFn func(notify.Message) bool,
	mapFn func(notify.Message) K,
	reduceFn func(val V, key K) V,
) V {
	var ret V
	RunTest(t, ctx, selfOperations, func(ev notify.Message) error {
		if !filterFn(ev) {
			return nil
		}
		key := mapFn(ev)
		ret = reduceFn(ret, key)
		return nil
	})
	return ret
}

func RunTestEventReduceCount[K comparable](
	t *testing.T,
	ctx context.Context,
	selfOperations func(),
	filterFn func(notify.Message) bool,
	mapFn func(notify.Message) K,
) map[K]int {
	return RunTestEventReduce[K, map[K]int](
		t, ctx, selfOperations, filterFn, mapFn,
		func(v map[K]int, k K) map[K]int {
			if v == nil {
				v = make(map[K]int)
			}
			v[k]++
			return v
		},
	)
}

// similar to RunTest, but uses t.Run()
func RunSubTest(t *testing.T, ctx context.Context, name string, selfOperations func(t *testing.T), eventFn EventFn) bool {
	return t.Run(name, func(t *testing.T) {
		testutils.CaptureLog(t, logger.GetLogger())
		RunTest(t, ctx, func() { selfOperations(t) }, eventFn)
	})
}
