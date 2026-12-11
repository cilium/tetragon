// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package base

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"testing"
	"unsafe"

	"github.com/cilium/tetragon/pkg/bpf"
	"github.com/cilium/tetragon/pkg/cgroups"
	"github.com/cilium/tetragon/pkg/config"
	"github.com/cilium/tetragon/pkg/errmetrics"
	"github.com/cilium/tetragon/pkg/execvemapupdater"
	"github.com/cilium/tetragon/pkg/ksyms"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/mbset"
	"github.com/cilium/tetragon/pkg/option"
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/exec/execvemap"
	"github.com/cilium/tetragon/pkg/sensors/program"
	"github.com/cilium/tetragon/pkg/strutils"
)

const (
	execveMapMaxEntries = 32768
	RingBufMapName      = "tg_rb_events"
)

var (
	Execve = program.Builder(
		config.ExecObj(),
		"sched/sched_process_exec",
		"raw_tracepoint/sys_execve",
		"event_execve",
		"execve",
	).SetPolicy(sensors.BaseSensorName)

	ExecveMapUpdate = program.Builder(
		config.ExecUpdateObj(),
		"socket",
		"socket",
		"execve_map_update",
		"socket",
	).SetPolicy(sensors.BaseSensorName)

	// BpfProcScan is run once at startup to populate execve_map with the
	// processes already running, see RunProcScan. It's only loaded when
	// BPFProcScanEnabled() is true.
	BpfProcScan = program.Builder(
		"bpf_proc_scan_v61.o",
		"syscall",
		"syscall",
		"proc_scan",
		"socket",
	).SetPolicy(sensors.BaseSensorName)

	ExecveBprmCommit = program.Builder(
		config.ExecveBprmCommitObj(),
		"security_bprm_committing_creds",
		"kprobe/security_bprm_committing_creds",
		"tg_kp_bprm_committing_creds",
		"kprobe",
	).SetPolicy(sensors.BaseSensorName)

	Exit = program.Builder(
		config.ExitObj(),
		"acct_process",
		"kprobe/acct_process",
		"event_exit",
		"kprobe",
	).SetPolicy(sensors.BaseSensorName)

	Fork = program.Builder(
		config.ForkObj(),
		"wake_up_new_task",
		"kprobe/wake_up_new_task",
		"kprobe_pid_clear",
		"kprobe",
	).SetPolicy(sensors.BaseSensorName)

	// ProcTaskName records the cgroup id of a process whenever its
	// /proc/<pid>/{comm,stat,status} is read (via proc_task_name), so that
	// the procfs walk at startup can look up cgroup ids from a map rather
	// than parsing /proc/<pid>/cgroup. It's not loaded when BpfProcScan is
	// enabled, which fills the same map during the scan.
	ProcTaskName = procTaskNameProgram()

	/* Event Ring map */
	TCPMonMap     = program.MapBuilder("tcpmon_map", Execve)
	RingBufEvents = program.MapBuilder(RingBufMapName, Execve, Exit, Fork)
	/* Networking and Process Monitoring maps */
	ExecveMap           = program.MapBuilder("execve_map", Execve, Exit, Fork, ExecveBprmCommit, ExecveMapUpdate, BpfProcScan)
	ExecveTailCallsMap  = program.MapBuilderProgram("execve_calls", Execve)
	ExecveMapUpdateData = program.MapBuilder("execve_map_update_data", ExecveMapUpdate)
	BpfProcScanMap      = program.MapBuilder("tg_proc_scan_map", BpfProcScan)

	ExecveJoinMap = program.MapBuilder("tg_execve_joined_info_map", ExecveBprmCommit)

	ParentBinariesMap = program.MapBuilder("tg_parents_bin", Execve, Exit)

	/* Tetragon runtime configuration */
	TetragonConfMap = program.MapBuilder("tg_conf_map", Execve)

	/* Internal statistics for debugging */
	ExecveStats        = program.MapBuilder("execve_map_stats", Execve)
	ExecveJoinMapStats = program.MapBuilder("tg_execve_joined_info_map_stats", ExecveBprmCommit)
	StatsMap           = program.MapBuilder("tg_stats_map", Execve)

	MatchBinariesSetMap = program.MapBuilder(mbset.MapName, Execve)
	MatchBinariesGenMap = program.MapBuilder(mbset.GenName, Execve)

	ErrMetricsMap = program.MapBuilder(errmetrics.MapName, Execve)

	ProcScanPidCgroupIDMap = program.MapBuilder(cgroups.ProcScanPidCgroupIDMapName, ProcTaskName, BpfProcScan)
)

func procTaskNameProgram() *program.Program {
	p := program.Builder(
		"bpf_proc_task_name.o",
		"proc_task_name",
		"kprobe/proc_task_name",
		"tg_procfs_walk_proc_task_name",
		"kprobe",
	).SetPolicy(sensors.BaseSensorName)
	// This is an optimization only: cgroups.CgroupIDFromPID falls back
	// to procfs if the map has no entry, so do not fail if it can't load.
	p.ErrorFatal = false
	return p
}

func parseExecveMapSize(str string) (int, error) {
	// set entries based on size
	size, err := strutils.ParseSize(str)
	if err != nil {
		return 0, err
	}
	val := size / int(unsafe.Sizeof(execvemap.ExecveValue{}))
	return val, nil
}

func GetExecveEntries(configEntries int, configSize string) int {
	// Setup execve_map max entries
	if configEntries != 0 && len(configSize) != 0 {
		log.Fatal("Both ExecveMapEntries and ExecveMapSize set, confused..")
	}

	var (
		entries int
		err     error
	)

	if configEntries != 0 {
		entries = configEntries
	} else if len(configSize) != 0 {
		if entries, err = parseExecveMapSize(configSize); err != nil {
			log.Fatal("Failed to parse ExecveMapSize value")
		}
	} else {
		entries = execveMapMaxEntries
	}

	return entries
}

func setExitProbe(kallsyms string) error {
	// Prefer acct_process over disassociate_ctty.
	hasAcctProcess, err := ksyms.HasSymbol(kallsyms, "acct_process")
	if err != nil {
		return err
	}
	if hasAcctProcess {
		Exit.Attach = "acct_process"
		Exit.Label = "kprobe/acct_process"
		return nil
	}

	hasDisassociateCtty, err := ksyms.HasSymbol(kallsyms, "disassociate_ctty")
	if err != nil {
		return err
	}
	if !hasDisassociateCtty {
		return errors.New("neither acct_process nor disassociate_ctty found in " + kallsyms)
	}
	Exit.Attach = "disassociate_ctty"
	Exit.Label = "kprobe/disassociate_ctty"
	return nil
}

func setupSensor() {
	// exit program function
	initExitProbe()

	entries := GetExecveEntries(option.Config.ExecveMapEntries, option.Config.ExecveMapSize)
	ExecveMap.SetMaxEntries(entries)
	if option.Config.ExecveMapNoPrealloc {
		ExecveMap.SetFlag(bpf.BPF_F_NO_PREALLOC)
	}

	// The scan also records the processes that don't fit in execve_map, so
	// don't go below the default execve_map size. The map is not
	// preallocated, so it only uses memory for the running processes.
	BpfProcScanMap.SetMaxEntries(max(entries, execveMapMaxEntries))

	logger.GetLogger().Info(fmt.Sprintf("Set execve_map entries %d", entries),
		"size", strutils.SizeWithSuffix(entries*int(unsafe.Sizeof(execvemap.ExecveValue{}))),
		"no-prealloc", option.Config.ExecveMapNoPrealloc)

	if !config.EnableV511Progs() && option.Config.EnableProcessEnvironmentVariables {
		Execve.RewriteConstants["ENV_VARS_ENABLED"] = uint8(1)
	}

	if !config.EnableV511Progs() && option.Config.ParentsMapEnabled {
		Execve.RewriteConstants["PARENTS_MAP_ENABLED"] = uint8(1)
	}

	if !config.EnableV511Progs() && len(option.Config.BPFDebugAreas.Values) > 0 {
		Execve.RewriteConstants["BPF_DEBUG_ENABLED"] = option.Config.BPFDebugAreas.ToBPFConfig()
	}

	// v6.1 bpf objects use task storage for the parents map,
	// which has no max entries.
	if option.Config.ParentsMapEnabled && !config.EnableV61Progs() {
		entries = GetExecveEntries(option.Config.ParentsMapEntries, option.Config.ParentsMapSize)
		ParentBinariesMap.SetMaxEntries(entries)
		logger.GetLogger().Info(fmt.Sprintf("Set parents_map entries %d", entries),
			"size", strutils.SizeWithSuffix(entries*int(unsafe.Sizeof(execvemap.ExecveValue{}))))
	}
}

func GetExecveMap() *program.Map {
	return ExecveMap
}

func GetExecveMapStats() *program.Map {
	return ExecveStats
}

func GetTetragonConfMap() *program.Map {
	return TetragonConfMap
}

func initBaseSensor() *sensors.Sensor {
	sensor := sensors.Sensor{
		Name: sensors.BaseSensorName,
	}
	setupSensor()
	if config.EnableLargeProgs() {
		mbset.SetMBSetUpdater(&execvemapupdater.ExecveMapUpdater{
			Load: ExecveMapUpdate,
			Map:  ExecveMapUpdateData,
		})
	}
	sensor.Progs = GetDefaultPrograms()
	sensor.Maps = GetDefaultMaps()
	return ApplyExtensions(&sensor)
}

func initBaseSensorFn() func(tb testing.TB) *sensors.Sensor {
	var (
		s *sensors.Sensor
		m sync.Mutex
	)
	return func(tb testing.TB) *sensors.Sensor {
		m.Lock()
		defer m.Unlock()
		if s == nil {
			s = initBaseSensor()
			tb.Cleanup(func() {
				tb.Logf("cleanup: unloading base sensor")
				s.Unload(true)
				s = nil
			})
		}
		return s
	}
}

var (
	// GetInitialSensor returns the base sensor
	GetInitialSensor     = sync.OnceValue(initBaseSensor)
	GetInitialSensorTest = initBaseSensorFn()
)
