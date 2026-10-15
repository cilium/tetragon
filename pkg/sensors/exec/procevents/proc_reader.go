// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package procevents

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/cilium/tetragon/pkg/api"
	"github.com/cilium/tetragon/pkg/api/ops"
	"github.com/cilium/tetragon/pkg/api/processapi"
	"github.com/cilium/tetragon/pkg/cgroups"
	"github.com/cilium/tetragon/pkg/grpc/exec"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/observer"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/reader/proc"
	"github.com/cilium/tetragon/pkg/sensors/exec/userinfo"
	"github.com/cilium/tetragon/pkg/strutils"
)

const (
	kernelPid = uint32(0)
)

type procReader interface {
	scan(string) ([]procs, map[uint32]struct{}, error)
	enabled() bool
}

var procReaders = make(map[string]procReader)

type bpfProcs struct {
	cwd      string
	cwdFlags uint32
	dockerId string
	cgrpid   uint64
}

type procs struct {
	ppid              uint32
	pnspid            uint32
	pflags            uint32
	pktime            uint64
	uids              []uint32
	gids              []uint32
	pid               uint32
	tid               uint32
	nspid             uint32
	auid              uint32
	flags             uint32
	ktime             uint64
	cmdline           []byte
	exe               []byte
	effective         uint64
	inheritable       uint64
	permitted         uint64
	utsNs             uint32
	ipcNs             uint32
	mntNs             uint32
	pidNs             uint32
	pidForChildrenNs  uint32
	netNs             uint32
	timeNs            uint32
	timeForChildrenNs uint32
	cgroupNs          uint32
	userNs            uint32
	kernelThread      bool

	// bpf scan pre-filled data
	*bpfProcs
}

func procFilename(p *procs) string {
	filename := strutils.UTF8FromBPFBytes(p.exe)

	// If this is a kernel thread, we use its filename as process name
	// similarly to what ps reports.
	if p.kernelThread {
		return "[" + filename + "]"
	}

	return filename
}

func procArgs(p *procs) string {
	if p.kernelThread {
		return ""
	}

	// skip argv[0], it's already resolved as the filename
	_, data, _ := bytes.Cut(p.cmdline, []byte{'\x00'})
	if len(data) > 0 && data[len(data)-1] == '\x00' {
		data = data[:len(data)-1]
	}

	if len(data) == 0 {
		return ""
	}

	var args strings.Builder
	for arg := range bytes.SplitSeq(data, []byte{'\x00'}) {
		if args.Len() > 0 {
			args.WriteByte(' ')
		}

		if len(arg) == 0 {
			args.WriteString(`""`)
			continue
		}

		hasWhiteSpace := bytes.Contains(arg, []byte{' '})
		if hasWhiteSpace {
			args.WriteByte('"')
		}

		strutils.WriteUTF8FromBPFBytes(&args, arg)

		if hasWhiteSpace {
			args.WriteByte('"')
		}
	}

	return args.String()
}

func pushExecveEvents(procPath string, p procs, inInitTreeMap map[uint32]struct{}) {
	var err error
	var cwd string
	var flags uint32

	filename := procFilename(&p)
	args := procArgs(&p)

	if p.bpfProcs == nil {
		cwd, flags = getCWD(procPath, p.pid)
	} else {
		cwd, flags = p.cwd, p.cwdFlags
	}

	if p.kernelThread {
		m := exec.MsgKThreadInitUnix{}
		m.Unix = &processapi.MsgExecveEventUnix{}

		m.Unix.Msg.Common = processapi.MsgCommon{}
		m.Unix.Msg.Kube = processapi.MsgK8s{}
		m.Unix.Msg.CleanupProcess = processapi.MsgExecveKey{}

		m.Unix.Msg.Parent.Pid = p.ppid
		m.Unix.Msg.Parent.Ktime = p.pktime

		m.Unix.Msg.Creds.Cap = processapi.MsgCapabilities{}
		m.Unix.Msg.Namespaces = processapi.MsgNamespaces{}

		m.Unix.Process.PID = p.pid
		m.Unix.Process.TID = p.pid
		m.Unix.Process.NSPID = p.nspid
		m.Unix.Process.UID = 0
		m.Unix.Process.AUID = proc.InvalidUid

		m.Unix.Process.Flags = api.EventProcFS
		m.Unix.Process.Ktime = p.ktime
		m.Unix.Process.Filename = filename
		m.Unix.Process.Args = ""

		observer.AllListeners(&m)
	} else {
		m := exec.MsgExecveEventUnix{}
		m.Unix.Msg.Common.Op = ops.MSG_OP_EXECVE

		m.Unix.Msg.Kube.Cgrpid = 0
		if p.bpfProcs != nil {
			m.Unix.Kube.Docker = p.dockerId
			m.Unix.Msg.Kube.Cgrpid = p.cgrpid
			m.Unix.Kube.Cgrpid = p.cgrpid
		} else if p.pid > 0 {
			m.Unix.Kube.Docker, err = procsDockerId(p.pid)
			if err != nil {
				logger.GetLogger().Warn("Procfs execve event pods/ identifier error", logfields.Error, err)
			}
			if m.Unix.Kube.Docker != "" {
				if cgid, err := cgroups.CgroupIDFromPID(p.pid); err == nil {
					m.Unix.Msg.Kube.Cgrpid = cgid
					m.Unix.Kube.Cgrpid = cgid
				} else if option.Config.EnableCgIDmap {
					// only warn if cgidmap is enabled since this is where this
					// value is used
					logger.GetLogger().Warn("failed to find cgroup id for pid", "pid", p.pid, logfields.Error, err)
				}
			}
		}

		m.Unix.Msg.Parent.Pid = p.ppid
		m.Unix.Msg.Parent.Ktime = p.pktime

		caps := processapi.MsgCapabilities{
			Permitted:   p.permitted,
			Effective:   p.effective,
			Inheritable: p.inheritable,
		}

		m.Unix.Msg.Namespaces.UtsInum = p.utsNs
		m.Unix.Msg.Namespaces.IpcInum = p.ipcNs
		m.Unix.Msg.Namespaces.MntInum = p.mntNs
		m.Unix.Msg.Namespaces.PidInum = p.pidNs
		m.Unix.Msg.Namespaces.PidChildInum = p.pidForChildrenNs
		m.Unix.Msg.Namespaces.NetInum = p.netNs
		m.Unix.Msg.Namespaces.TimeInum = p.timeNs
		m.Unix.Msg.Namespaces.TimeChildInum = p.timeForChildrenNs
		m.Unix.Msg.Namespaces.CgroupInum = p.cgroupNs
		m.Unix.Msg.Namespaces.UserInum = p.userNs

		m.Unix.Process.PID = p.pid
		m.Unix.Process.TID = p.tid
		m.Unix.Process.NSPID = p.nspid
		// use euid to be compatible with ps
		m.Unix.Process.UID = p.uids[1]
		m.Unix.Process.AUID = p.auid
		m.Unix.Msg.Creds = processapi.MsgGenericCred{
			Uid: p.uids[0], Euid: p.uids[1], Suid: p.uids[2], FSuid: p.uids[3],
			Gid: p.gids[0], Egid: p.gids[1], Sgid: p.gids[2], FSgid: p.gids[3],
			Cap: caps,
		}
		m.Unix.Process.Flags = p.flags | flags
		m.Unix.Process.Ktime = p.ktime
		m.Unix.Msg.Common.Ktime = p.ktime
		m.Unix.Process.Filename = filename
		m.Unix.Process.Args = args
		m.Unix.Process.Cwd = cwd

		if _, ok := inInitTreeMap[m.Unix.Process.PID]; ok {
			m.Unix.Process.Flags |= api.EventInInitTree
		}

		err := userinfo.MsgToExecveAccountUnix(&m.Unix)
		if err != nil {
			logger.Trace(logger.GetLogger(), "Resolving process uid to username record failed",
				logfields.Error, err,
				"process.pid", p.pid,
				"process.binary", filename,
				"process.uid", m.Unix.Process.UID)
		}

		observer.AllListeners(&m)
	}
}

func pushEvents(procPath string, ps []procs, inInitTreeMap map[uint32]struct{}) {
	sort.Slice(ps, func(i, j int) bool {
		return ps[i].ppid < ps[j].ppid
	})
	ps = append([]procs{procKernel()}, ps...)
	for _, p := range ps {
		pushExecveEvents(procPath, p, inInitTreeMap)
	}
}

type procReaderError struct {
	errs map[string]error
}

func newProcReaderErr() *procReaderError {
	return &procReaderError{make(map[string]error)}
}

func (e *procReaderError) Error() string {
	var errorStr strings.Builder
	for readerName, err := range e.errs {
		fmt.Fprintf(&errorStr, "failed to list running processes via %s: %v", readerName, err)
	}
	return errorStr.String()
}

func GetRunningProcs() error {
	var processes []procs
	var inInitTreeMap map[uint32]struct{}
	var err error

	// Prefer the BPF scan, which also fills execve_map, fall back to
	// procfs if it is not available.
	sortedKeys := slices.Sorted(maps.Keys(procReaders))
	procReaderErr := newProcReaderErr()
	for _, key := range sortedKeys {
		reader := procReaders[key]
		if !reader.enabled() {
			continue
		}
		processes, inInitTreeMap, err = reader.scan(option.Config.ProcFS)
		if err == nil {
			break
		}
		procReaderErr.errs[key] = err
	}

	// error nil means last reader.scan was successful
	if err == nil {
		pushEvents(option.Config.ProcFS, processes, inInitTreeMap)
		if len(procReaderErr.errs) > 0 {
			// Only warn in this case since we were still able to load initial proc scan
			logger.GetLogger().Warn(procReaderErr.Error())
		}
	} else {
		// Error log this time since we weren't able to load initial proc scan
		logger.GetLogger().Error(procReaderErr.Error())
	}
	return err
}
