// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __FMODRET_H__
#define __FMODRET_H__

#if defined(GENERIC_KPROBE) || defined(GENERIC_FMODRET)
/* Idle tasks share PID/TGID zero and cannot migrate between CPUs. Use the
 * high half for the CPU while keeping the low half zero to mark an idle key.
 */
FUNC_INLINE __u64 kprobe_override_task_id(void)
{
	__u64 id = get_current_pid_tgid();

	return id ? id : (__u64)get_smp_processor_id() << 32;
}
#endif

#endif /* __FMODRET_H__ */
