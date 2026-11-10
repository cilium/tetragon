// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "compiler.h"
#include "vmlinux.h"
#include "bpf_helpers.h"
#include "errno.h"
#include "fmodret.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

/* fmod_ret programs have a fixed BTF target. Load once for each function,
 * then reuse the same program and link for every policy on that function.
 */
const volatile __u64 fmodret_target;

__attribute__((section("fmod_ret/security_task_prctl"), used)) long
shared_fmodret_override(void *ctx)
{
	__u64 id = kprobe_override_task_id();
	__u64 target = fmodret_target;
	void *tasks = map_lookup_elem(&fmodret_tasks, &target);
	struct fmodret_action *pending, action;
	struct fmodret_binding *binding;

	if (tasks) {
		pending = map_lookup_elem(tasks, &id);
		if (pending) {
			action = *pending;
			map_delete_elem(tasks, &id);

			binding = map_lookup_elem(&fmodret_targets, &action.scope);
			if (binding && binding->target == target && binding->generation == action.generation)
				return (long)action.error;
		}
	}

	/* An overflow bit carries only the deny decision for this invocation. */
	return fmodret_clear_failure(target, id) ? -EPERM : 0;
}

/* Another fmod_ret program can deny before our handler executes. fexit
 * still runs in that case and must discard the unconsumed handoff, so it
 * cannot deny an unrelated invocation by the same thread later.
 */
__attribute__((section("fexit/security_task_prctl"), used)) int
shared_fmodret_cleanup(void *ctx)
{
	__u64 id = kprobe_override_task_id();
	__u64 target = fmodret_target;
	void *tasks = map_lookup_elem(&fmodret_tasks, &target);

	if (tasks)
		map_delete_elem(tasks, &id);
	fmodret_clear_failure(target, id);
	return 0;
}
