// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "compiler.h"
#include "vmlinux.h"
#include "bpf_helpers.h"
#include "errno.h"
#include "fmodret.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

/* This target ID selects the function's pending overrides in the shared maps. */
const volatile __u64 fmodret_target;

__attribute__((section("fmod_ret/security_task_prctl"), used)) long
shared_fmodret_override(void *ctx)
{
	__u64 id = get_current_pid_tgid(), target = fmodret_target;
	struct fmodret_action *pending = 0, action;
	struct fmodret_binding *binding;
	void *tasks;

	tasks = map_lookup_elem(&fmodret_tasks, &target);
	if (tasks)
		pending = map_lookup_elem(tasks, &id);

	if (pending) {
		action = *pending;
		map_delete_elem(tasks, &id);

		binding = map_lookup_elem(&fmodret_targets, &action.scope);
		if (binding && binding->target == target && binding->generation == action.generation)
			return (long)action.error;
	}

	/* The shared kprobe programs sets an overflow bit if it cannot queue the
	 * override value. With no valid queued decision, consume the bit and
	 * return -EPERM.
	 */
	return fmodret_clear_overflow(target, id) ? -EPERM : 0;
}

/* Another fmod_ret program can deny before our handler executes. fexit
 * still runs in that case and must clear any pending decision.
 */
__attribute__((section("fexit/security_task_prctl"), used)) int
shared_fmodret_cleanup(void *ctx)
{
	__u64 id = get_current_pid_tgid(), target = fmodret_target;
	void *tasks;

	tasks = map_lookup_elem(&fmodret_tasks, &target);
	if (tasks)
		map_delete_elem(tasks, &id);

	fmodret_clear_overflow(target, id);
	return 0;
}
