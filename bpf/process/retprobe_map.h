// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#ifndef __RETPROBE_MAP_H__
#define __RETPROBE_MAP_H__

#include "multi_kprobe.h"

#include "bpf_tracing.h"
#include "errmetrics.h"
#include "generic.h"

struct retprobe_key {
	u64 id;
	u64 tid;
	/* Tells apart nested calls of a function on the same thread, such as
	 * recursive calls, which would otherwise share the entry. See
	 * retprobe_frame().
	 */
	u64 frame;
};

struct retprobe_info {
	unsigned long ktime_enter;
	unsigned long ptr;
	unsigned long cnt;
	__u32 active_selectors;
#ifdef SHARED_KPROBE
	struct msg_execve_key current;
#endif
};

POLICY_MAP(retprobe_map,
	   __uint(type, BPF_MAP_TYPE_HASH);
	   __uint(max_entries, 1024);
	   POLICY_KEY(struct retprobe_key);
	   POLICY_VALUE(struct retprobe_info););

FUNC_INLINE bool
retprobe_map_get(__u64 id, __u64 tid, __u64 frame, struct retprobe_info *bufp)
{
	struct retprobe_info *info;
	struct retprobe_key key = {
		.id = id,
		.tid = tid,
		.frame = frame,
	};

	info = policy_lookup(&retprobe_map, &key);
	if (!info)
		return false;
	if (bufp)
		*bufp = *info;
	policy_delete(&retprobe_map, &key);
	return true;
}

FUNC_INLINE void retprobe_map_clear(__u64 id, __u64 tid, __u64 frame)
{
	struct retprobe_key key = {
		.id = id,
		.tid = tid,
		.frame = frame,
	};
	struct retprobe_info *info = policy_lookup(&retprobe_map, &key);

	if (info)
		policy_delete(&retprobe_map, &key);
}

FUNC_INLINE void
retprobe_map_set(__u64 id, __u64 tid, __u64 frame, __u64 ktime, unsigned long ptr)
{
	struct retprobe_info info = {
		.ktime_enter = ktime,
		.ptr = ptr,
	};
	struct retprobe_key key = {
		.id = id,
		.tid = tid,
		.frame = frame,
	};

	with_errmetrics_helper(policy_update, map_update_elem, &retprobe_map, &key, &info, BPF_ANY);
}

FUNC_INLINE void
retprobe_map_set_iovec(__u64 id, __u64 tid, __u64 frame, __u64 ktime,
		       unsigned long ptr, unsigned long cnt)
{
	struct retprobe_info info = {
		.ktime_enter = ktime,
		.ptr = ptr,
		.cnt = cnt,
	};
	struct retprobe_key key = {
		.id = id,
		.tid = tid,
		.frame = frame,
	};

	with_errmetrics_helper(policy_update, map_update_elem, &retprobe_map, &key, &info, BPF_ANY);
}

/* Save the selectors whose entry filters passed, so the return probe only
 * considers those. Only selectors below @evaluated were checked; if a tail
 * call failed, the rest were not and are left out. Returns the first saved
 * selector, or -1 if none passed.
 */
FUNC_INLINE int
retprobe_info_save_selectors(struct retprobe_info *info,
			     struct msg_selector_data *sel, int evaluated)
{
	__u32 active = 0;
	int first = -1;

#pragma unroll
	for (int i = 0; i < MAX_SELECTORS; i++) {
		if (sel->active[i] && i < evaluated) {
			if (first < 0)
				first = i;
			active |= 1U << i;
		}
	}
	if (active)
		info->active_selectors = active;
	return first;
}

/* Restore the selectors saved by retprobe_info_save_selectors(). Only
 * passing selectors are saved, so any saved selector means the return probe
 * has selectors to evaluate.
 */
FUNC_INLINE void
retprobe_info_restore_selectors(struct retprobe_info *info,
				struct msg_selector_data *sel)
{
#pragma unroll
	for (int i = 0; i < MAX_SELECTORS; i++)
		sel->active[i] = !!(info->active_selectors & (1U << i));
	sel->active[SELECTORS_ACTIVE] = !!info->active_selectors;
}

/**
 * Some FGS generic kprobes include an (entry) kprobe as well as a retprobe,
 * where we need a way to match data collected at the kprobe (at function entry)
 * with the corressponding retprobe (at function return). The typical example of
 * this is a read system call, where we want to copy the data read. The buffer
 * pointer is known at the entry, while the size of the data that were read is
 * known at exit.
 *
 * So for each of these generic kprobes, we maintain a retprobe_map. The entry
 * kprobe will first check filters. If the filters match, it will place the
 * required information to the map with a unique id, so that the retprobe map
 * can then check if a value exists (if not, it will just return) and use it to
 * collect its own information (in the case of the read call, it will use the
 * buffer pointer collected at entry to copy the data now that it knows the
 * size.)
 *
 * Originally, we used the threadID as the unique identifier. The problem,
 * however, is for kprobe hooks outside kernel context, such as much of the
 * network stack below tcp and xfrm, this would not work because
 * get_current_pid_tgid returns an error when current is nil -- nil is kernel
 * context. To overcome this, we used the fp which is reliable outside user ctx.
 * One caveat is that it is behind a kernel option CONFIG_FRAME_POINTER. In
 * theory a kernel omit frame-pointers, but we don't have not seen any examples
 * of this.
 *
 * Turns out that using the fp, is also problematic (at least for system calls).
 * Using ctx->bp resulted in many unwanted events from the retprobe. We address
 * this issue by checking first the thread id, and if there is none, we use
 * ctx->bp.
 */
FUNC_INLINE __u64 retprobe_map_get_key(struct pt_regs *ctx)
{
	__u64 ret = get_current_pid_tgid();
	if (ret == (__u64)-22) { // -EINVAL -- current == NULL
		ret = PT_REGS_FP_CORE(ctx);
	}
	return ret;
}

/* How far the stack pointer seen by a return probe is from the one at function
 * entry: on x86, ret pops the return address that call pushed, while arm64
 * keeps the return address in the link register.
 */
#if defined(__TARGET_ARCH_x86)
#define RETPROBE_RETURN_SP_OFFSET 8
#elif defined(__TARGET_ARCH_arm64)
#define RETPROBE_RETURN_SP_OFFSET 0
#else
#error "unsupported architecture for RETPROBE_RETURN_SP_OFFSET"
#endif

/* The frame of a call for the retprobe_map key: the same at function entry and
 * in the return probe, and different for nested calls on the same thread.
 *
 * It is the stack pointer at function entry, which the return probe gets from
 * its own stack pointer, except for kprobes on arm64. There, the return probe
 * of multi kprobes (fprobe on fgraph) doesn't get the stack pointer, so arm64
 * kprobes use the frame pointer: at entry it's the caller's, which the function
 * restores before returning, and arm64 kernels always have frame pointers, so a
 * nested call's frame pointer is its caller's frame record. Single kprobes use
 * it too, even though they get the stack pointer, so that all arm64 kprobes
 * build the key the same way whether or not they fall back from multi kprobes.
 *
 * Programs without the registers, such as fentry/fexit, use 0.
 */
FUNC_INLINE __u64 retprobe_frame(void *ctx)
{
#if defined(__TARGET_ARCH_arm64) && (defined(GENERIC_KPROBE) || defined(GENERIC_KRETPROBE))
	return PT_REGS_FP_CORE((struct pt_regs *)ctx);
#elif defined(GENERIC_KPROBE) || defined(GENERIC_UPROBE)
	return PT_REGS_SP_CORE((struct pt_regs *)ctx);
#elif defined(GENERIC_KRETPROBE) || defined(GENERIC_URETPROBE)
	return PT_REGS_SP_CORE((struct pt_regs *)ctx) - RETPROBE_RETURN_SP_OFFSET;
#else
	return 0;
#endif
}

#endif /* __RETPROBE_MAP_H__ */
