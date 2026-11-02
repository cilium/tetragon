// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package errmetrics

import "fmt"

// Keep in sync with bpf/errmetrics/fileids.h.
var Files = map[uint8]string{
	1:  "bpf_cgtracker.c",
	2:  "bpf_cgroup_mkdir.c",
	3:  "bpf_enforcer.h",
	4:  "bpf_alignchecker.c",
	5:  "retprobe_map.h",
	6:  "generic_path.h",
	7:  "bpf_generic_tracepoint.c",
	8:  "process.h",
	9:  "bpf_execve_event.c",
	10: "uprobe_offload.h",
	11: "user_preload.h",
	12: "bpf_cgroup_release.c",
	13: "bpf_cgroup_rmdir.c",
	14: "generic_calls.h",
	15: "bpf_process_event.h",
	16: "bpf_cgroup.h",
	17: "basic.h",
	18: "bpf_exit.c",
	19: "syscall64.h",
	20: "bpf_generic_lsm_output.c",
	21: "bpf_cgroup_events.h",
	22: "bpf_fork.c",
	23: "policy_filter.h",
	24: "policy_stats.h",
	25: "bpf_execve_event.h",
	26: "caller_filter.h",
	27: "generic_maps.h",
	28: "uprobe_dyn.h",
	29: "uprobe_dyn_x86.h",
	30: "process_storage_hash.h",
	31: "process_storage_task.h",
	32: "state.h",
}

func BPFFileName(id uint8) string {
	if name, ok := Files[id]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", id)
}
