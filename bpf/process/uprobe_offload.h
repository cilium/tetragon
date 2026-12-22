// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#ifndef __UPROBE_OFFLOAD_H__
#define __UPROBE_OFFLOAD_H__

#include "regs.h"

struct reg_assignment {
	__u8 type;
	__u8 pad1;
	__u16 src;
	__u16 dst;
	__u8 src_size;
	__u8 dst_size;
	__u64 off;
};

/* The entry program applies the register assignments of Override and Set, and
 * the return program those of an Override in matchReturnActions.
 */
#if defined(GENERIC_UPROBE) || defined(GENERIC_URETPROBE)

#define REGS_MAX   18
#define SOPATH_MAX 128
#define SONAME_MAX 32

#define ASM_ASSIGNMENT_TYPE_NONE      0
#define ASM_ASSIGNMENT_TYPE_CONST     1
#define ASM_ASSIGNMENT_TYPE_REG	      2
#define ASM_ASSIGNMENT_TYPE_REG_OFF   3
#define ASM_ASSIGNMENT_TYPE_REG_DEREF 4
#define ASM_ASSIGNMENT_TYPE_CEL	      5

struct uprobe_regs {
	struct reg_assignment ass[REGS_MAX];
	__u32 cnt;

	// Below is for dynamic override feature via SO loading; see "uprobe_dyn.h"
	char sopath[SOPATH_MAX]; // e.g. "/opt/safeguards/libsafemalloc.so"
	__u32 sopath_len;
	char soname[SONAME_MAX]; // e.g. "libsafemalloc.so". Computed and filled by userspace to avoid verifier issues
	char libc_name[SONAME_MAX]; // e.g. "libc.so.6". File name of the libc mapped by the process, filled by userspace
	__u64 sym_addr; // symbol address without account for sopath base address
	__u64 mmap_addr; // mmap address without accounting for libc base address
	__u64 dlopen_addr; // dlopen address without accounting for libc base address
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32); // sym_id, based upon probeID and selector idx (see ProbeSelectorID())
	__type(value, struct uprobe_regs);
} regs_map SEC(".maps");

// uprobe_dyn uses `regs_map`; import it after the map has been declared.
// Only the entry program loads a dynamic SO.
#if defined(__V61_BPF_PROG) && defined(GENERIC_UPROBE)

volatile const __u8 DYNAMIC_SO_ENABLED;

// While this code only runs for 6.18+,
// it uses BPF_MAP_TYPE_TASK_STORAGE for tg_dyn_sm map
// that requires 5.11+. The code gets compiled and verified
// even if we won't run it.
// Only attach this for v61+ objects.
#include "uprobe_dyn.h"

#else /* __V61_BPF_PROG */

#define DYNAMIC_SO_ENABLED 0

FUNC_INLINE int
uprobe_dyn_state_machine(struct pt_regs *ctx, struct uprobe_regs *regs, __u32 sym_id)
{
	return 0;
}

FUNC_INLINE bool uprobe_dyn_pending(struct pt_regs *ctx, __u32 *sym_id)
{
	return false;
}

#endif /* __V61_BPF_PROG && GENERIC_UPROBE */

#define CEL_VALS_MAX  8
#define CEL_VALS_MASK (CEL_VALS_MAX - 1)

struct offload_data {
	__u32 idx;
	__u32 pad;
#ifdef __V61_BPF_PROG
	__u64 vals[CEL_VALS_MAX];
#endif
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1); // will be resized by agent when needed
	__type(key, __u64);
	__type(value, struct offload_data);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} sleepable_offload SEC(".maps");

FUNC_INLINE void do_uprobe_set(__u32 idx)
{
	__u64 id = get_current_pid_tgid();
	struct offload_data *cur_data;

	cur_data = with_errmetrics_ptr(map_lookup_elem, &sleepable_offload, &id);
	if (!cur_data) {
		struct offload_data d = { .idx = idx };
		/* Only add offload_data with the selector index if one does not
		 * already exist from a previously parsed Override action. Note that
		 * Override sets the same idx as this function would
		 */

		with_errmetrics(map_update_elem, &sleepable_offload, &id, &d, BPF_ANY);
	}
}

FUNC_INLINE void do_uprobe_override(void *ctx, struct offload_data *d)
{
	__u64 id = get_current_pid_tgid();
	struct offload_data *cur_data;

	/*
	 * This should not happen, it means that the override program was
	 * not executed for some reason.
	 */
	cur_data = with_errmetrics_ptr(map_lookup_elem, &sleepable_offload, &id);
	if (cur_data)
		*cur_data = *d;
	else
		with_errmetrics(map_update_elem, &sleepable_offload, &id, d, BPF_ANY);
}

FUNC_INLINE __u64
read_reg_ass(struct pt_regs *ctx, struct reg_assignment *ass)
{
	__u32 src = ass->src;
	__u8 shift = 64 - ass->src_size * 8;

	return read_reg(ctx, src, shift);
}

FUNC_INLINE int
uprobe_offload(struct pt_regs *ctx)
{
	__u64 val = 0, id = get_current_pid_tgid();
	struct offload_data *d = NULL;
	struct reg_assignment *ass;
	struct uprobe_regs *regs;
	__u32 idx = 0, i;
	bool dyn_pending;
	int ret = 0;
	int err;

	// The return from the mmap()/dlopen() detour of an sopath override
	// continues the resolution started by the selector that matched first.
	// The main program skips those hits, so nothing is queued for them; any
	// stale queued entry is dropped.
	dyn_pending = uprobe_dyn_pending(ctx, &idx);
	if (!dyn_pending) {
		// If this is not a detour of a sopath override,
		// let's check if we are expected to do anything for this pid_tgid.
		d = map_lookup_elem(&sleepable_offload, &id);
		if (!d)
			return 0;
		idx = d->idx;
	}

	regs = map_lookup_elem(&regs_map, &idx);
	if (!regs)
		goto out;

	// We expect to fully override the call to a dynamically loaded one
	if (DYNAMIC_SO_ENABLED && regs->sopath_len > 0) {
		ret = uprobe_dyn_state_machine(ctx, regs, idx);
		goto out;
	}

	for (i = 0; i < REGS_MAX && i < regs->cnt; i++) {
		ass = &regs->ass[i];

		switch (ass->type) {
		case ASM_ASSIGNMENT_TYPE_CONST:
			write_reg(ctx, ass->dst, ass->dst_size, ass->off);
			break;
		case ASM_ASSIGNMENT_TYPE_REG:
			val = read_reg_ass(ctx, ass);
			write_reg(ctx, ass->dst, ass->dst_size, val);
			break;
		case ASM_ASSIGNMENT_TYPE_REG_OFF:
			val = read_reg_ass(ctx, ass);
			val += ass->off;
			write_reg(ctx, ass->dst, ass->dst_size, val);
			break;
		case ASM_ASSIGNMENT_TYPE_REG_DEREF:
			val = read_reg_ass(ctx, ass);
			err = probe_read_user(&val, sizeof(val), (void *)val + ass->off);
			if (!err)
				write_reg(ctx, ass->dst, ass->dst_size, val);
			break;
#ifdef __V61_BPF_PROG
		case ASM_ASSIGNMENT_TYPE_CEL:
			// Should never get here with d being NULL, but verifier doesn't
			// know that
			if (!d)
				break;
			val = d->vals[ass->off & CEL_VALS_MASK];
			write_reg(ctx, ass->dst, ass->dst_size, val);
			break;
#endif /* __V61_BPF_PROG */
		case ASM_ASSIGNMENT_TYPE_NONE:
		default:
			break;
		}
	}

out:
	if (d)
		map_delete_elem(&sleepable_offload, &id);
	return ret;
}
#endif /* GENERIC_UPROBE || GENERIC_URETPROBE */
#endif /* __UPROBE_OFFLOAD_H__ */
