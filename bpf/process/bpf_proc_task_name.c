// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "bpf_tracing.h"

#include "compiler.h"
#include "bpf_helpers.h"
#include "bpf_cgroup.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";
#ifdef VMLINUX_KERNEL_VERSION
int _version __attribute__((section(("version")), used)) =
	VMLINUX_KERNEL_VERSION;
#endif

#include "bpf_proc_scan_pid_cgroupid.h"

/*
 * proc_task_name() prints a task's name into /proc/<pid>/comm, and also
 * /proc/<pid>/stat and /proc/<pid>/status (and their task/<tid>/ variants).
 * The kernel holds a reference to the task while calling it.
 */
__attribute__((section("kprobe/proc_task_name"), used)) int
BPF_KPROBE(tg_procfs_walk_proc_task_name, struct seq_file *m, struct task_struct *task)
{
	return proc_scan_update_pid_cgroupid(task);
}
