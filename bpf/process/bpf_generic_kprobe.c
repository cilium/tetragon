// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include "vmlinux.h"
#include "api.h"

#define GENERIC_KPROBE

#include "compiler.h"
#include "bpf_event.h"
#include "bpf_task.h"
#include "retprobe_map.h"
#include "types/operations.h"
#include "types/basic.h"
#include "policy_filter.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";

int generic_kprobe_setup_event(void *ctx);
int generic_kprobe_process_event(void *ctx);
int generic_kprobe_process_event_2(void *ctx);
int generic_kprobe_process_filter(void *ctx);
int generic_kprobe_process_filter_2(void *ctx);
int generic_kprobe_filter_arg(void *ctx);
int generic_kprobe_filter_arg_2(void *ctx);
int generic_kprobe_actions(void *ctx);
int generic_kprobe_output(void *ctx);
int generic_kprobe_path(void *ctx);

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 13);
	__type(key, __u32);
	__array(values, int(void *));
} kprobe_calls SEC(".maps") = {
	.values = {
		[TAIL_CALL_SETUP] = (void *)&generic_kprobe_setup_event,
		[TAIL_CALL_PROCESS] = (void *)&generic_kprobe_process_event,
		[TAIL_CALL_FILTER] = (void *)&generic_kprobe_process_filter,
		[TAIL_CALL_FILTER_2] = (void *)&generic_kprobe_process_filter_2,
		[TAIL_CALL_ARGS] = (void *)&generic_kprobe_filter_arg,
		[TAIL_CALL_ACTIONS] = (void *)&generic_kprobe_actions,
		[TAIL_CALL_SEND] = (void *)&generic_kprobe_output,
#ifndef __V61_BPF_PROG
		[TAIL_CALL_PATH] = (void *)&generic_kprobe_path,
#endif
#ifndef __LARGE_BPF_PROG
		[TAIL_CALL_PROCESS_2] = (void *)&generic_kprobe_process_event_2,
		[TAIL_CALL_ARGS_2] = (void *)&generic_kprobe_filter_arg_2,
#endif
	},
};

#include "generic_maps.h"
#include "generic_calls.h"

#ifdef __MULTI_KPROBE
#define MAIN	 "kprobe.multi/generic_kprobe"
#define OVERRIDE "kprobe.multi/generic_kprobe_override"
#define COMMON	 "kprobe.multi"

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u32);
} multi_cel SEC(".maps");
#else
#define MAIN	 "kprobe/generic_kprobe"
#define OVERRIDE "kprobe/generic_kprobe_override"
#define COMMON	 "kprobe"
#endif

/* Generic kprobe pseudocode is the following
 *
 *  filter_pids -> drop if no matches
 *  filter_namespaces -> drop if no matches
 *  filter_capabilities -> drop if no matches
 *  filter_namespace_changes -> drop if no matches
 *  filter_capability_changes -> drop if no matches
 *  copy arguments buffer
 *  filter selectors -> drop if no matches
 *  generate ring buffer event
 *
 * First we filter by pids this allows us to quickly drop events
 * that are not relevant. This is helpful if we end up copying
 * large string values.
 *
 * Then we copy arguments then run full selectors logic. We keep
 * track of pids that passed initial filter so we avoid running
 * pid filters twice.
 *
 * For 4.19 kernels we have to use the tail call infrastructure
 * to get below 4k insns. For 5.x+ kernels with 1m.insns its not
 * an issue.
 */
__attribute__((section((MAIN)), used)) int
generic_kprobe_event(struct pt_regs *ctx)
{
	return generic_start_process_filter(ctx, (struct bpf_map_def *)&kprobe_calls);
}

__attribute__((section(COMMON), used)) int
generic_kprobe_setup_event(void *ctx)
{
	return generic_process_event_and_setup(ctx, (struct bpf_map_def *)&kprobe_calls);
}

#ifdef __LARGE_BPF_PROG
__attribute__((section(COMMON), used)) int
generic_kprobe_process_event(void *ctx)
{
	return generic_process_event(ctx, (struct bpf_map_def *)&kprobe_calls, __READ_ARG_ALL);
}
#else
__attribute__((section(COMMON), used)) int
generic_kprobe_process_event(void *ctx)
{
	return generic_process_event(ctx, (struct bpf_map_def *)&kprobe_calls, __READ_ARG_1);
}

__attribute__((section(COMMON), used)) int
generic_kprobe_process_event_2(void *ctx)
{
	return generic_process_event(ctx, (struct bpf_map_def *)&kprobe_calls, __READ_ARG_2);
}
#endif

__attribute__((section(COMMON), used)) int
generic_kprobe_process_filter(void *ctx)
{
	return generic_process_filter_stage(ctx, GENERIC_FILTER_STAGE_ALL, TAIL_CALL_SETUP,
					    (struct bpf_map_def *)&kprobe_calls);
}

__attribute__((section(COMMON), used)) int
generic_kprobe_process_filter_2(void *ctx)
{
	/* reached only in split mode, see filter_run_stage_1/2() */
	return generic_process_filter_stage(ctx, GENERIC_FILTER_STAGE_2, TAIL_CALL_SETUP,
					    (struct bpf_map_def *)&kprobe_calls);
}

#ifdef __LARGE_BPF_PROG
__attribute__((section(COMMON), used)) int
generic_kprobe_filter_arg(void *ctx)
{
#ifdef SHARED_KPROBE
	/* Generated CEL code is the only policy-specific program. Most policies
	 * use the shared argument filter directly.
	 */
	tail_call(ctx, &multi_cel, multi_kprobe_scope());
#endif
	return generic_filter_arg(ctx, (struct bpf_map_def *)&kprobe_calls, true, __FILTER_ARG_ALL);
}

#ifdef SHARED_KPROBE
__attribute__((section("kprobe.multi/generic_kprobe_cel"), used)) int
generic_kprobe_cel(void *ctx)
{
	return generic_filter_arg_with_retry(ctx, (struct bpf_map_def *)&kprobe_calls,
					     true, __FILTER_ARG_ALL,
					     (struct bpf_map_def *)&multi_cel, multi_kprobe_scope());
}
#endif
#else
__attribute__((section(COMMON), used)) int
generic_kprobe_filter_arg(void *ctx)
{
	return generic_filter_arg(ctx, (struct bpf_map_def *)&kprobe_calls, true, __FILTER_ARG_1);
}

__attribute__((section(COMMON), used)) int
generic_kprobe_filter_arg_2(void *ctx)
{
	return generic_filter_arg(ctx, (struct bpf_map_def *)&kprobe_calls, true, __FILTER_ARG_2);
}
#endif

__attribute__((section(COMMON), used)) int
generic_kprobe_actions(void *ctx)
{
	generic_actions(ctx, (struct bpf_map_def *)&kprobe_calls);
	return 0;
}

__attribute__((section(COMMON), used)) int
generic_kprobe_output(void *ctx)
{
	return generic_output(ctx, MSG_OP_GENERIC_KPROBE);
}

#ifndef __V61_BPF_PROG
__attribute__((section(COMMON), used)) int
generic_kprobe_path(void *ctx)
{
	return generic_path(ctx, (struct bpf_map_def *)&kprobe_calls);
}
#endif

__attribute__((section(OVERRIDE), used)) int
generic_kprobe_override(void *ctx)
{
	__u64 id = get_current_pid_tgid();
	void *tasks = &override_tasks;
	__s32 *error;

#ifdef SHARED_KPROBE
	/* The override attachment gets its scope from its own cookie. */
	__u32 scope = get_attach_cookie(ctx) >> 32;

	tasks = map_lookup_elem(&override_tasks, &scope);
	if (!tasks)
		return 0;
#endif
	error = map_lookup_elem(tasks, &id);
	if (!error)
		return 0;

	override_return(ctx, *error);
	map_delete_elem(tasks, &id);
	return 0;
}

/* Putting security_task_prctl in here to pass contrib/verify/verify.sh test,
 * in normal run the function is set by tetragon dynamically.
 */
__attribute__((section("fmod_ret/security_task_prctl"), used)) long
generic_fmodret_override(void *ctx)
{
	__u64 id = get_current_pid_tgid();
	__s32 *error, ret;

	error = policy_lookup(&override_tasks, &id);
	if (!error)
		return 0;

	/* error points into the map entry, so read it before deleting it */
	ret = *error;
	policy_delete(&override_tasks, &id);
	return (long)ret;
}

#ifndef SHARED_KPROBE
/* Another fmod_ret handler can return first and skip the cleanup.
 * This is because the first fmod_ret program that returns a non-zero
 * value for a specific hook, skips the rest of fmod_ret programs
 * (i.e. https://github.com/torvalds/linux/blob/c912c0c963de8cfd561de2f7711a06eb3a623f6c/arch/x86/net/bpf_jit_comp.c#L4253-L4258).
 */
__attribute__((section("fexit/security_task_prctl"), used)) int
generic_fmodret_cleanup(void *ctx)
{
	__u64 id = get_current_pid_tgid();

	map_delete_elem(&override_tasks, &id);
	return 0;
}
#endif
