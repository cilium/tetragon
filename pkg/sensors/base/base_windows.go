// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package base

import (
	"github.com/cilium/tetragon/pkg/sensors"
	"github.com/cilium/tetragon/pkg/sensors/program"
)

var (
	CreateProcess = program.Builder(
		"process_monitor.sys",
		"process",
		"ProcessMonitor",
		"process__program",
		"windows",
	).SetPolicy(sensors.BaseSensorName)

	ProcessRingBufMap = program.MapBuilder("process_ringbuf", CreateProcess)
	ProcessPidMap     = program.MapBuilder("process_map", CreateProcess)
	ProcessCmdMap     = program.MapBuilder("command_map", CreateProcess)
)

// initExitProbe does nothing: Windows has no exit probe to select.
func initExitProbe() {}

func GetDefaultPrograms() []*program.Program {
	progs := []*program.Program{
		CreateProcess,
	}
	return progs
}

func GetDefaultMaps() []*program.Map {
	maps := []*program.Map{
		ProcessRingBufMap,
		ProcessCmdMap,
		ProcessPidMap,
	}
	return maps

}

// BPFProcScanEnabled returns false, the BPF process scan is only supported on
// Linux.
func BPFProcScanEnabled() bool {
	return false
}
