// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !nok8s

// go test -gcflags="" -c ./pkg/grpc/exec/ -o go-tests/grpc-exec.test
// sudo ./go-tests/grpc-exec.test  [ -test.run TestGrpcExec ]

package exec

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/api"
	tetragonAPI "github.com/cilium/tetragon/pkg/api/processapi"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/process"
	"github.com/cilium/tetragon/pkg/watcher"
)

func TestGrpcExecOutOfOrder(t *testing.T) {
	GrpcExecOutOfOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecInOrder(t *testing.T) {
	GrpcExecInOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecMisingParent(t *testing.T) {
	GrpcExecMisingParent[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcMissingExec(t *testing.T) {
	GrpcMissingExec[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecParentOutOfOrder(t *testing.T) {
	GrpcExecParentOutOfOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecCloneInOrder(t *testing.T) {
	GrpcExecCloneInOrder[*MsgExecveEventUnix, *MsgCloneEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecCloneOutOfOrder(t *testing.T) {
	GrpcExecCloneOutOfOrder[*MsgExecveEventUnix, *MsgCloneEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcParentInOrder(t *testing.T) {
	GrpcParentInOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecPodInfoInOrder(t *testing.T) {
	GrpcExecPodInfoInOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecPodInfoOutOfOrder(t *testing.T) {
	GrpcExecPodInfoOutOfOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecPodInfoInOrderAfter(t *testing.T) {
	GrpcExecPodInfoInOrderAfter[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecPodInfoOutOfOrderAfter(t *testing.T) {
	GrpcExecPodInfoOutOfOrderAfter[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecPodInfoDelayedOutOfOrder(t *testing.T) {
	GrpcExecPodInfoDelayedOutOfOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcExecPodInfoDelayedInOrder(t *testing.T) {
	GrpcExecPodInfoDelayedInOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

func TestGrpcDelayedExecK8sOutOfOrder(t *testing.T) {
	GrpcDelayedExecK8sOutOfOrder[*MsgExecveEventUnix, *MsgExitEventUnix](t)
}

// A procfs exec event is stamped with its process's procfs start time, so its
// time is the process start time whichever clock BPF stamps with. The two
// only drift apart on a host that has suspended since boot.
func TestGrpcProcfsExecTimeIsProcessStartTime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		docker string
	}{
		{name: "sent", docker: ""},
		// Missing pod info holds the event in the event cache.
		{name: "cached", docker: "fake_container_container_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			AllEvents = nil
			option.Config.EnableK8s = true
			fakeWatcher := watcher.NewFakeK8sWatcher(nil)
			dn := InitEnv[*MsgExecveEventUnix, *MsgExitEventUnix](t, fakeWatcher)

			if e := procfsInitExec(tc.docker).HandleMessage(); e != nil {
				AllEvents = append(AllEvents, e)
			}
			fakeWatcher.AddPod(dummyPod)
			dn.WaitNotifier(1)

			require.Len(t, AllEvents, 1)
			ev := AllEvents[0]
			assert.WithinDuration(t, ev.GetProcessExec().Process.StartTime.AsTime(), ev.Time.AsTime(), time.Second)
		})
	}
}

// procfsInitExec is the exec event the procfs walk emits for init, which
// needs no parent.
func procfsInitExec(docker string) *MsgExecveEventUnix {
	const startKtime = 4200000000
	return &MsgExecveEventUnix{Unix: tetragonAPI.MsgExecveEventUnix{
		Msg:  tetragonAPI.MsgExecveEvent{Common: tetragonAPI.MsgCommon{Ktime: startKtime}},
		Kube: tetragonAPI.MsgK8sUnix{Docker: docker},
		Process: tetragonAPI.MsgProcess{
			PID:      1,
			TID:      1,
			Flags:    api.EventProcFS,
			Ktime:    startKtime,
			Filename: "/sbin/init",
		},
	}}
}

// An exec that the event cache gives up on must still release the process it
// replaced, and leave the parent with the references it had before.
func TestGrpcExecExpiryReleasesReplacedProcess(t *testing.T) {
	const (
		parentKtime = uint64(75200000000)
		oldKtime    = uint64(21034975089403)
		newKtime    = oldKtime + 100
	)

	for _, tc := range []struct {
		name string
		// flags of the exec. With EventClone it is the first exec after a
		// fork and keeps the parent; without, its parent is the process it
		// replaces.
		flags         uint32
		docker        string
		missingParent bool
		ancestors     bool
	}{
		{name: "no pod info", flags: api.EventExecve | api.EventClone, docker: "fake_container_container_id"},
		{name: "no pod info, second exec", flags: api.EventExecve, docker: "fake_container_container_id"},
		{name: "no pod info, ancestors", flags: api.EventExecve | api.EventClone, docker: "fake_container_container_id", ancestors: true},
		{name: "no parent", flags: api.EventExecve | api.EventClone, missingParent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			AllEvents = nil
			enableK8s, enableAncestors := option.Config.EnableK8s, option.Config.EnableProcessAncestors
			t.Cleanup(func() {
				option.Config.EnableK8s, option.Config.EnableProcessAncestors = enableK8s, enableAncestors
			})
			option.Config.EnableK8s = true
			option.Config.EnableProcessAncestors = tc.ancestors
			dn := InitEnv[*MsgExecveEventUnix, *MsgExitEventUnix](t, watcher.NewFakeK8sWatcher(nil))

			parentPid := BasePid.Add(1)
			pid := BasePid.Add(1)

			rootMsg, parentMsg, _, _ := CreateEvents[*MsgExecveEventUnix, *MsgExitEventUnix](pid, oldKtime, parentPid, parentKtime, "")
			oldMsg, _ := CreateAncestorEvents[*MsgExecveEventUnix, *MsgExitEventUnix]("old", pid, oldKtime, parentPid, parentKtime, 0, "")
			newMsg, exitMsg := CreateAncestorEvents[*MsgExecveEventUnix, *MsgExitEventUnix]("new", pid, newKtime, parentPid, parentKtime, oldKtime, tc.docker)
			(*newMsg).Unix.Process.Flags = tc.flags

			require.NotNil(t, (*rootMsg).HandleMessage())
			require.NotNil(t, (*parentMsg).HandleMessage())
			require.NotNil(t, (*oldMsg).HandleMessage())
			rootRefs := GetProcessRefcntFromCache(t, 1, 0)
			require.Equal(t, uint32(2), GetProcessRefcntFromCache(t, parentPid, parentKtime))

			if tc.missingParent {
				(*newMsg).Unix.Msg.Parent = tetragonAPI.MsgExecveKey{Pid: BasePid.Add(1), Ktime: parentKtime}
			}

			require.Nil(t, (*newMsg).HandleMessage())
			dn.WaitNotifier(1)
			require.Len(t, AllEvents, 1)

			require.Nil(t, (*exitMsg).HandleMessage())
			dn.WaitNotifier(1)
			require.Len(t, AllEvents, 2)

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				for _, p := range []struct {
					name  string
					pid   uint32
					ktime uint64
					refs  uint32
				}{
					{"new process", pid, newKtime, 0},
					{"replaced process", pid, oldKtime, 0},
					{"parent", parentPid, parentKtime, 1},
				} {
					proc, err := process.Get(process.GetProcessID(p.pid, p.ktime))
					if assert.NoError(c, err, p.name) {
						assert.Equal(c, p.refs, proc.RefGet(), p.name)
					}
				}
			}, 5*time.Second, 10*time.Millisecond)
			if tc.ancestors {
				assert.Equal(t, rootRefs-1, GetProcessRefcntFromCache(t, 1, 0), "ancestor")
			}
		})
	}
}
