// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#ifndef __GENERIC_CALLS_H__
#define __GENERIC_CALLS_H__

#include "multi_kprobe.h"
#include "fmodret.h"

#include "bpf_tracing.h"
#include "pfilter.h"
#include "policy_filter.h"
#include "types/basic.h"
#include "vmlinux.h"
#include "policy_conf.h"
#include "policy_stats.h"
#include "generic_path.h"
#include "bpf_ktime.h"
#include "regs.h"
#include "config.h"
#include "user_preload.h"
#include "generic_arg.h"
#include "event_config.h"
#include "errmetrics.h"
#include "builtins.h"

#ifdef GENERIC_USDT
#include "usdt_arg.h"
#endif

#define MAX_TOTAL 9000

FUNC_INLINE void generic_init_cookie(void *ctx, struct msg_generic_kprobe *e)
{
#ifdef SHARED_KPROBE
	__u64 cookie = get_attach_cookie(ctx);

	e->idx = (__u32)cookie;
	e->scope = cookie >> 32;
#else
	e->idx = get_index(ctx);
#endif
}

FUNC_INLINE __u32
generic_selector_stats_id(struct msg_generic_kprobe *e)
{
	struct event_config *config;

	config = policy_lookup(&config_map, &e->idx);
	if (!config)
		return -1;

	return config->selector_stats_base + (e->tailcall_index_selector & MAX_SELECTORS_MASK);
}

FUNC_INLINE int
generic_start_process_filter(void *ctx, struct bpf_map_def *calls)
{
	struct msg_generic_kprobe *msg;
	struct event_config *config;
	heap_key_t key = heap_key();
	struct task_struct *task;
	int i;

	if (!heap_update(key))
		return 0;
	msg = map_lookup_elem(&process_call_heap, &key);
	if (!msg)
		return 0;

	/* setup index, check policy filter, and setup function id */
	generic_init_cookie(ctx, msg);
	config = policy_lookup(&config_map, &msg->idx);
	if (!config)
		return 0;
	if (!policy_filter_check(config->policy_id))
		return 0;
	msg->func_id = config->func_id;
	msg->retprobe_id = 0;

	/* Initialize selector index to 0 */
	msg->sel.curr = 0;
#pragma unroll
	for (i = 0; i < MAX_CONFIGURED_SELECTORS; i++)
		msg->sel.active[i] = 0;
	/* Initialize accept field to reject */
	msg->sel.pass = false;
	msg->tailcall_index_process = 0;
	msg->tailcall_index_selector = 0;
	msg->actions_offset = 0;
	generic_path_init(msg);
	task = (struct task_struct *)get_current_task();
	/* Initialize namespaces to apply filters on them */
	get_namespaces(&msg->ns, task);
	/* Initialize capabilities to apply filters on them */
	get_current_subj_caps(&msg->caps, task);
#ifdef __NS_CHANGES_FILTER
	msg->sel.match_ns = 0;
#endif
#ifdef __CAP_CHANGES_FILTER
	msg->sel.match_cap = 0;
#endif

	msg->lsm.post = false;
	msg->common.flags = 0;
	/* Marks the user stack as not fetched yet for this event; see
	 * generic_filter_caller().
	 */
	msg->user_stack_ret = 0;

	/* Tail call into filters. */
	tail_call(ctx, calls, TAIL_CALL_FILTER);
	return 0;
}

FUNC_INLINE long
__copy_char_buf(void *ctx, long off, unsigned long arg, unsigned long bytes,
		bool max_data, struct msg_generic_kprobe *e)
{
	int *s = (int *)args_off(e, off);
	size_t rd_bytes, extra = 8;
	int err;

#ifdef __LARGE_BPF_PROG
	if (max_data && data_heap_ptr) {
		/* The max_data flag is enabled, the first int value indicates
		 * if we use (1) data events or not (0).
		 */
		if (bytes >= 0x1000) {
			s[0] = 1;
			return data_event_bytes(ctx,
						(struct data_event_desc *)&s[1],
						arg, bytes, data_heap_ptr) +
			       4;
		}
		s[0] = 0;
		s = (int *)args_off(e, off + 4);
		extra += 4;
	}
#endif // __LARGE_BPF_PROG

	/* Bound bytes <4095 to ensure bytes does not read past end of buffer */
	rd_bytes = bytes < 0x1000 ? bytes : 0xfff;
	asm volatile("%[rd_bytes] &= 0xfff;\n"
		     : [rd_bytes] "+r"(rd_bytes));
	err = probe_read(&s[2], rd_bytes, (char *)arg);
	if (err < 0)
		return return_error(s, char_buf_pagefault);
	s[0] = (int)bytes;
	s[1] = (int)rd_bytes;
	return rd_bytes + extra;
}

FUNC_INLINE long
copy_char_buf(void *ctx, long off, unsigned long arg, int argm,
	      struct msg_generic_kprobe *e)
{
	int *s = (int *)args_off(e, off);

	if (has_return_copy(argm)) {
		/* Write the error before the calls below. Otherwise clang
		 * computes 's' only after them, which means keeping the offset
		 * on the stack across the calls.
		 */
		int ret = return_error(s, char_buf_saved_for_retprobe);
		__u64 retid = retprobe_map_get_key(ctx);

		retprobe_map_set(e->func_id, retid, e->common.ktime, arg);
		return ret;
	}
	return __copy_char_buf(ctx, off, arg, get_arg_meta(argm, e), has_max_data(argm), e);
}

#ifdef __LARGE_BPF_PROG
FUNC_INLINE long
copy_iov_iter(void *ctx, long off, unsigned long arg, int argm, struct msg_generic_kprobe *e)
{
	long iter_iovec = -1, iter_ubuf __maybe_unused = -1;
	struct iov_iter *iov_iter = (struct iov_iter *)arg;
	int *s = (int *)args_off(e, off);
	struct kvec *kvec;
	const char *buf;
	long ret = 0;
	size_t count;
	u8 iter_type;
	void *tmp;

	if (!bpf_core_field_exists(iov_iter->iter_type))
		goto nodata;

	tmp = _(&iov_iter->iter_type);
	ret = probe_read(&iter_type, sizeof(iter_type), tmp);
	if (ret < 0)
		return_error(s, char_buf_pagefault);

	if (bpf_core_enum_value_exists(enum iter_type, ITER_IOVEC))
		iter_iovec = bpf_core_enum_value(enum iter_type, ITER_IOVEC);

#ifdef __V61_BPF_PROG
	if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF))
		iter_ubuf = bpf_core_enum_value(enum iter_type, ITER_UBUF);
#endif

	if (iter_type == iter_iovec) {
		tmp = _(&iov_iter->kvec);
		ret = probe_read(&kvec, sizeof(kvec), tmp);
		if (ret < 0)
			return_error(s, char_buf_pagefault);

		tmp = _(&kvec->iov_base);
		ret = probe_read(&buf, sizeof(buf), tmp);
		if (ret < 0)
			return_error(s, char_buf_pagefault);

		tmp = _(&kvec->iov_len);
		ret = probe_read(&count, sizeof(count), tmp);
		if (ret < 0)
			return_error(s, char_buf_pagefault);

		return __copy_char_buf(ctx, off, (unsigned long)buf, count,
				       has_max_data(argm), e);
	}

#ifdef __V61_BPF_PROG
	if (iter_type == iter_ubuf) {
		tmp = _(&iov_iter->ubuf);
		ret = probe_read(&buf, sizeof(buf), tmp);
		if (ret < 0)
			return_error(s, char_buf_pagefault);

		tmp = _(&iov_iter->count);
		ret = probe_read(&count, sizeof(count), tmp);
		if (ret < 0)
			return_error(s, char_buf_pagefault);

		return __copy_char_buf(ctx, off, (unsigned long)buf, count,
				       has_max_data(argm), e);
	}
#endif

nodata:
	s[0] = 0;
	s[1] = 0;
	return 8;
}
#else
#define copy_iov_iter(ctx, orig_off, arg, argm, e) 0
#endif /* __LARGE_BPF_PROG */

FUNC_INLINE bool is_read_arg_1(long type)
{
	switch (type) {
	case iov_iter_type:
	case fd_ty:
	case filename_ty:
	case string_type:
	case net_dev_ty:
	case data_loc_type:
	case syscall64_type:
	case size_type:
	case s64_ty:
	case u64_ty:
	case int_type:
	case s32_ty:
	case u32_ty:
	case s16_ty:
	case u16_ty:
	case s8_ty:
	case u8_ty:
	case skb_type:
	case sock_type:
	case sockaddr_type:
#if defined(__V511_BPF_PROG)
	case sockaddr_un_type:
#endif
		return true;
	}
	return false;
}

FUNC_INLINE long write_arg_status(struct msg_generic_kprobe *e, unsigned long offset,
				  arg_status_t status)
{
	char *args = args_off(e, offset);
	*(arg_status_t *)args = status;
	return offset + sizeof(arg_status_t);
}

FUNC_INLINE long
__read_arg_1(void *ctx, int type, long orig_off, unsigned long arg, int argm, char *args)
{
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	long size = -1;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	switch (type) {
	case iov_iter_type:
		size = copy_iov_iter(ctx, orig_off, arg, argm, e);
		break;
	case filename_ty: {
		struct filename *file;

		file = (struct filename *)arg;
		probe_read(&arg, sizeof(arg), &file->name);
	}
		fallthrough;
	case string_type:
		size = copy_strings(args, (char *)arg, MAX_STRING);
		break;
	case net_dev_ty: {
		struct net_device *dev = (struct net_device *)arg;

		size = copy_strings(args, dev->name, IFNAMSIZ);
	} break;
	case data_loc_type: {
		// data_loc: lower 16 bits is offset from ctx; upper 16 bits is length
		long dl_len = (arg >> 16) & 0xfff; // masked to 4095 chars
		char *dl_loc = ctx + (arg & 0xffff);

		size = copy_strings(args, dl_loc, dl_len);
	} break;
	case syscall64_type:
	case size_type:
	case s64_ty:
	case u64_ty:
		*(__u64 *)args = (__u64)arg;
		size = sizeof(__u64);
		break;
	/* Consolidate all the types to save instructions */
	case int_type:
	case s32_ty:
	case u32_ty:
		*(__u32 *)args = (__u32)arg;
		size = sizeof(__u32);
		break;
	case s16_ty:
	case u16_ty:
		/* read 2 bytes, but send 4 to keep alignment */
		*(__u16 *)args = (__u16)arg;
		size = sizeof(__u32);
		break;
	case s8_ty:
	case u8_ty:
		/* read 1 byte, but send 4 to keep alignment */
		*(__u8 *)args = (__u8)arg;
		size = sizeof(__u32);
		break;
	case skb_type:
		size = copy_skb(args, arg);
		break;
	case sock_type:
		size = copy_sock(args, arg);
		// Look up socket in our sock->pid_tgid map
		update_pid_tid_from_sock(e, arg);
		break;
	case sockaddr_type:
		size = copy_sockaddr(args, arg);
		break;
#if defined(__V511_BPF_PROG)
	case sockaddr_un_type:
		size = copy_sockaddr_un(args, arg);
		break;
#endif
	default:
		size = 0;
		break;
	}
	return size;
}

FUNC_INLINE long
__read_arg_2(void *ctx, int type, long orig_off, unsigned long arg, int argm, char *args)
{
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	long size = -1;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	switch (type) {
	case socket_type:
		size = copy_socket(args, arg);
		// Look up socket in our sock->pid_tgid map
		update_pid_tid_from_sock(e, ((struct sk_type *)args)->sockaddr);
		break;
	case cred_type:
		size = copy_cred(args, arg);
		break;
	case char_buf:
		size = copy_char_buf(ctx, orig_off, arg, argm, e);
		break;
	case char_iovec:
		size = copy_char_iovec(ctx, orig_off, arg, argm, e);
		break;
	case const_buf_type: {
		// bound size to 1023 to help the verifier out
		size = argm & 0x03ff;
		probe_read(args, size, (char *)arg);
		break;
	}
	case bpf_attr_type: {
		size = copy_bpf_attr(args, arg);
		break;
	}
	case bpf_prog_type: {
		size = copy_bpf_prog(args, arg);
		break;
	}
	case perf_event_type: {
		size = copy_perf_event(args, arg);
		break;
	}
	case bpf_map_type: {
		size = copy_bpf_map(args, arg);
		break;
	}
	case user_namespace_type: {
		size = copy_user_ns(args, arg);
		break;
	}
	case capability_type: {
		size = copy_capability(args, arg);
		break;
	}
	case load_module_type: {
		size = copy_load_module(args, arg);
		break;
	}
	case kernel_module_type: {
		size = copy_kernel_module(args, arg);
		break;
	}
	case kernel_cap_ty:
	case cap_inh_ty:
	case cap_prm_ty:
	case cap_eff_ty:
		probe_read(args, sizeof(__u64), (char *)arg);
		size = sizeof(__u64);
		break;
	default:
		size = 0;
		break;
	}
	return size;
}

/**
 * Read a generic argument
 *
 * @args: destination buffer for the generic argument
 * @type: type of the argument
 * @off: offset of the argument within @args
 * @arg: argument location (generally, address of the argument)
 * @argm: argument metadata. The meaning of this depends on the @type. Some
 *        types use a -1 to designate saving @arg into the retprobe map
 * @filter_map:
 *
 * Returns the size of data appended to @args.
 */
FUNC_INLINE long
read_arg(void *ctx, int index, int type, long orig_off, unsigned long arg, int argm, int process)
{
	// min size of type plus the size of the header which indicates arg read status
	size_t min_size = type_to_min_size(type, argm) + sizeof(arg_status_t);

	struct msg_generic_kprobe *e;
	char *args;
	const struct path *path_arg = 0;
	heap_key_t key = heap_key();
	struct path path_buf;
	int ret;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	if (orig_off >= 16383 - min_size)
		return 0;

	orig_off = write_arg_status(e, orig_off, e->arg_status[index & MAX_POSSIBLE_ARGS_MASK]);
	/* Cache args offset for filter use later */
	e->argsoff[index & MAX_POSSIBLE_ARGS_MASK] = orig_off;
	if (!is_arg_ok(e, index))
		return sizeof(arg_status_t);

	args = args_off(e, orig_off);

	path_arg = get_path(type, arg, &path_buf);
	/*
	 * If not path_ag, separate argument processing based on the process
	 * const for 4.19 kernels..
	 */
	if (path_arg) {
		ret = copy_path(args, path_arg);
	} else if (process == __READ_ARG_1) {
		ret = __read_arg_1(ctx, type, orig_off, arg, argm, args);
	} else if (process == __READ_ARG_2) {
		ret = __read_arg_2(ctx, type, orig_off, arg, argm, args);
	} else {
		/* .. and the rest of the world */
		if (is_read_arg_1(type))
			ret = __read_arg_1(ctx, type, orig_off, arg, argm, args);
		else
			ret = __read_arg_2(ctx, type, orig_off, arg, argm, args);
	}

	if (ret < 0) {
		/* fd_ty returns -1 when the fd cannot be resolved, meaning the
		 * filter should not match (event should be dropped). This is a
		 * filter decision, not a fault.
		 */
		if (type == fd_ty)
			return -1;
		e->arg_status[index & MAX_POSSIBLE_ARGS_MASK] = -1;
		/* update the arg status to reflect the detected fault */
		write_arg_status(e, orig_off - sizeof(arg_status_t), e->arg_status[index & MAX_POSSIBLE_ARGS_MASK]);
		return sizeof(arg_status_t);
	}

	return ret + sizeof(arg_status_t);
}

FUNC_INLINE long get_pt_regs_arg_syscall(struct pt_regs *ctx, __u16 offset, __u8 shift)
{
	void *_ctx;
	long val;

	_ctx = PT_REGS_SYSCALL_REGS(ctx);
	if (!_ctx)
		return 0;

	with_errmetrics(probe_read, &val, sizeof(val), _ctx + offset);
	val <<= shift;
	val >>= shift;
	return val;
}

// TODO let's unite this with read_reg in bpf/process/uprobe_offload.h
#if defined(GENERIC_KPROBE) || defined(GENERIC_UPROBE)
FUNC_INLINE long get_pt_regs_arg(struct pt_regs *ctx, struct event_config *config, int index)
{
	struct config_reg_arg *reg;
	__u8 shift;

	asm volatile("%[index] &= %1 ;\n"
		     : [index] "+r"(index)
		     : "i"(EVENT_CONFIG_MAX_REG_ARG_MASK));
	reg = &config->reg_arg[index];
	shift = 64 - reg->size * 8;

	if (config->syscall)
		return get_pt_regs_arg_syscall(ctx, reg->offset, shift);

	return read_reg(ctx, reg->offset, shift);
}
#else
FUNC_INLINE long get_pt_regs_arg(struct pt_regs *ctx, struct event_config *config, int index)
{
	return 0;
}
#endif /* __TARGET_ARCH_x86 && (GENERIC_KPROBE || GENERIC_UPROBE) */

#if defined(GENERIC_UPROBE) || defined(GENERIC_USDT)
FUNC_INLINE unsigned long get_preload_arg(struct pt_regs *ctx, long ty, int index, arg_status_t *status)
{
	unsigned long arg = 0;
	struct preload_data *data;
	struct preload_key key = {
		.tgid = get_current_pid_tgid(),
		.index = index,
	};

	data = map_lookup_elem(&sleepable_preload, &key);
	if (data)
		*status = data->status;
	else
		return arg;

	if (ty == string_type) {
		arg = (unsigned long)data->data;

		// Make verifier to believe it's just an ordinary number and not
		// a pointer to the map. The rest of the argument code might do
		// some arithmetics on it which would fail for pointer, but it's
		// always using probe_read, so it's safe.
		with_errmetrics(probe_read, &arg, sizeof(arg), &arg);
	}

	return arg;
}
#else
FUNC_INLINE long get_preload_arg(struct pt_regs *ctx, long ty, int index, arg_status_t *status)
{
	return 0;
}
#endif

FUNC_INLINE long generic_read_arg(void *ctx, int index, long off, struct bpf_map_def *tailcals,
				  int process)
{
	int am, arg_index __maybe_unused;
	struct msg_generic_kprobe *e;
	struct event_config *config;
	heap_key_t key = heap_key();
	unsigned long a;
	long ty;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	config = policy_lookup(&config_map, &e->idx);
	if (!config)
		return 0;

	if (index >= MAX_POSSIBLE_ARGS)
		return 0;

	asm volatile("%[index] &= %1 ;\n"
		     : [index] "+r"(index)
		     : "i"(MAX_POSSIBLE_ARGS_MASK));

	ty = config->arg[index];
	am = config->arm[index];
	e->arg_status[index] = 0;

#ifndef __LARGE_BPF_PROG
#if defined(GENERIC_KPROBE) || defined(GENERIC_UPROBE) || defined(GENERIC_TRACEPOINT)
	if (!is_read_arg_1(ty) && process == __READ_ARG_1)
		tail_call(ctx, tailcals, TAIL_CALL_PROCESS_2);
#endif
#endif

#if defined(GENERIC_TRACEPOINT) || defined(GENERIC_USDT)
	asm volatile("%[index] &= %1 ;\n"
		     : [index] "+r"(index)
		     : "i"(MAX_ACCESSIBLE_ARGS_MASK));

	a = (&e->a0)[index];
	if (am & ARGM_PRELOAD)
		a = get_preload_arg(ctx, ty, index, &e->arg_status[index & MAX_POSSIBLE_ARGS_MASK]);
	else
		extract_arg(config, index, &a, false, &e->arg_status[index & MAX_POSSIBLE_ARGS_MASK]);
#else

	/* Getting argument data based on the source attribute, which is encoded
	 * in argument meta data, so far it's either:
	 *
	 *   - pt_regs preloaded register
	 *   - pt_regs register
	 *   - current task object
	 *   - real argument value
	 */
	if (am & ARGM_PRELOAD) {
		a = get_preload_arg(ctx, ty, index, &e->arg_status[index & MAX_POSSIBLE_ARGS_MASK]);
	} else {
		asm volatile("%[index] &= %1 ;\n"
			     : [index] "+r"(index)
			     : "i"(MAX_POSSIBLE_ARGS_MASK));
		if (am & ARGM_PT_REGS) {
			a = get_pt_regs_arg(ctx, config, index);
		} else if (am & ARGM_CURRENT_TASK) {
			a = get_current_task();
		} else {
			arg_index = config->idx[index & MAX_POSSIBLE_ARGS_MASK];
			a = (&e->a0)[arg_index & MAX_ACCESSIBLE_ARGS_MASK];
		}
		extract_arg(config, index, &a, false, &e->arg_status[index & MAX_POSSIBLE_ARGS_MASK]);
	}

	if (should_offload_path(ty))
		return generic_path_offload(ctx, ty, a, index, off, tailcals);
#endif

	return read_arg(ctx, index, ty, off, a, am, process);
}

FUNC_INLINE int
generic_process_event(void *ctx, struct bpf_map_def *tailcals, int process)
{
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	int index;
	long total;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	index = e->tailcall_index_process;
	total = e->common.size;

	/* Read out args1-5 */
	if (total < MAX_TOTAL) {
		long errv;

		errv = generic_read_arg(ctx, index, total, tailcals, process);
		if (errv > 0)
			total += errv;
		/* Follow filter lookup failed so lets abort the event.
		 * From high-level this is a filter and should be in the
		 * filter block, but its just easier to do here so lets
		 * do it where it makes most sense.
		 */
		else if (errv < 0)
			return filter_args_reject(e->func_id);
	}
	e->common.size = total;
	/* Continue to process other arguments. */
	if (index < 4 && arg_idx(index + 1) != -1) {
		e->tailcall_index_process = index + 1;
		tail_call(ctx, tailcals, TAIL_CALL_PROCESS);
	}

	/* Last argument, go send.. */
	e->tailcall_index_process = 0;
	tail_call(ctx, tailcals, TAIL_CALL_ARGS);
	return 0;
}

FUNC_INLINE void
generic_process_init(struct msg_generic_kprobe *e, u8 op)
{
	e->common.op = op;

	e->common.pad[0] = 0;
	e->common.pad[1] = 0;
	e->common.size = 0;
	e->common.ktime = tg_get_ktime();

	e->current.pad[0] = 0;
	e->current.pad[1] = 0;
	e->current.pad[2] = 0;
	e->current.pad[3] = 0;

	e->action = 0;

	/**
	 * Per thread tracking rules TID is the calling thread:
	 *  At kprobes, tracpoints etc we report the calling thread ID to user space.
	 */
	e->tid = (__u32)get_current_pid_tgid();
}

FUNC_INLINE int
generic_process_event_and_setup(struct pt_regs *ctx, struct bpf_map_def *tailcals)
{
	struct msg_generic_kprobe *e;
	struct event_config *config;
	heap_key_t key = heap_key();
	long ty __maybe_unused;

	/* Pid/Ktime Passed through per cpu map in process heap. */
	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	config = policy_lookup(&config_map, &e->idx);
	if (!config)
		return 0;

#ifdef GENERIC_KPROBE
	if (config->syscall) {
		struct pt_regs *_ctx;
		_ctx = PT_REGS_SYSCALL_REGS(ctx);
		if (!_ctx)
			return 0;
		e->a0 = PT_REGS_PARM1_CORE_SYSCALL(_ctx);
		e->a1 = PT_REGS_PARM2_CORE_SYSCALL(_ctx);
		e->a2 = PT_REGS_PARM3_CORE_SYSCALL(_ctx);
		e->a3 = PT_REGS_PARM4_CORE_SYSCALL(_ctx);
		e->a4 = PT_REGS_PARM5_CORE_SYSCALL(_ctx);
	} else {
		e->a0 = PT_REGS_PARM1_CORE(ctx);
		e->a1 = PT_REGS_PARM2_CORE(ctx);
		e->a2 = PT_REGS_PARM3_CORE(ctx);
		e->a3 = PT_REGS_PARM4_CORE(ctx);
		e->a4 = PT_REGS_PARM5_CORE(ctx);
	}

	generic_process_init(e, MSG_OP_GENERIC_KPROBE);

	e->retprobe_id = retprobe_map_get_key(ctx);

	/* If return arg is needed mark retprobe */
	ty = config->argreturn;
	if (ty > 0)
		retprobe_map_set(e->func_id, e->retprobe_id, e->common.ktime, 1);
#endif

#ifdef GENERIC_FENTRY
	struct bpf_raw_tracepoint_args *raw_args = (struct bpf_raw_tracepoint_args *)ctx;

	if (config->syscall) {
		struct pt_regs *_ctx = (struct pt_regs *)BPF_CORE_READ(raw_args, args[0]);

		if (!_ctx)
			return 0;
		e->a0 = PT_REGS_PARM1_CORE_SYSCALL(_ctx);
		e->a1 = PT_REGS_PARM2_CORE_SYSCALL(_ctx);
		e->a2 = PT_REGS_PARM3_CORE_SYSCALL(_ctx);
		e->a3 = PT_REGS_PARM4_CORE_SYSCALL(_ctx);
		e->a4 = PT_REGS_PARM5_CORE_SYSCALL(_ctx);
	} else {
		e->a0 = BPF_CORE_READ(raw_args, args[0]);
		e->a1 = BPF_CORE_READ(raw_args, args[1]);
		e->a2 = BPF_CORE_READ(raw_args, args[2]);
		e->a3 = BPF_CORE_READ(raw_args, args[3]);
		e->a4 = BPF_CORE_READ(raw_args, args[4]);
	}

	generic_process_init(e, MSG_OP_GENERIC_KPROBE);

	e->retprobe_id = retprobe_map_get_key(ctx);

	/* If return arg is needed mark retprobe */
	ty = config->argreturn;
	if (ty > 0)
		retprobe_map_set(e->func_id, e->retprobe_id, e->common.ktime, 1);
#endif

#ifdef GENERIC_LSM
	struct bpf_raw_tracepoint_args *raw_args = (struct bpf_raw_tracepoint_args *)ctx;

	e->a0 = BPF_CORE_READ(raw_args, args[0]);
	e->a1 = BPF_CORE_READ(raw_args, args[1]);
	e->a2 = BPF_CORE_READ(raw_args, args[2]);
	e->a3 = BPF_CORE_READ(raw_args, args[3]);
	e->a4 = BPF_CORE_READ(raw_args, args[4]);
	generic_process_init(e, MSG_OP_GENERIC_LSM);
#endif

#ifdef GENERIC_UPROBE
	e->a0 = PT_REGS_PARM1_CORE(ctx);
	e->a1 = PT_REGS_PARM2_CORE(ctx);
	e->a2 = PT_REGS_PARM3_CORE(ctx);
	e->a3 = PT_REGS_PARM4_CORE(ctx);
	e->a4 = PT_REGS_PARM5_CORE(ctx);
	generic_process_init(e, MSG_OP_GENERIC_UPROBE);

	e->retprobe_id = retprobe_map_get_key(ctx);

	/* If return arg is needed mark retprobe */
	ty = config->argreturn;
	if (ty > 0)
		retprobe_map_set(e->func_id, e->retprobe_id, e->common.ktime, 1);
#endif

#ifdef GENERIC_USDT
	generic_process_init(e, MSG_OP_GENERIC_USDT);
#endif

#ifdef GENERIC_RAWTP
	struct bpf_raw_tracepoint_args *raw_args = (struct bpf_raw_tracepoint_args *)ctx;

	e->a0 = BPF_CORE_READ(raw_args, args[0]);
	e->a1 = BPF_CORE_READ(raw_args, args[1]);
	e->a2 = BPF_CORE_READ(raw_args, args[2]);
	e->a3 = BPF_CORE_READ(raw_args, args[3]);
	e->a4 = BPF_CORE_READ(raw_args, args[4]);
	generic_process_init(e, MSG_OP_GENERIC_TRACEPOINT);
#endif

#ifdef GENERIC_USDT
	e->a0 = read_usdt_arg(ctx, config, 0, false);
	e->a1 = read_usdt_arg(ctx, config, 1, false);
	e->a2 = read_usdt_arg(ctx, config, 2, false);
	e->a3 = read_usdt_arg(ctx, config, 3, false);
	e->a4 = read_usdt_arg(ctx, config, 4, false);
#endif

	/* No arguments, go send.. */
	if (arg_idx(0) == -1)
		tail_call(ctx, tailcals, TAIL_CALL_ARGS);

	tail_call(ctx, tailcals, TAIL_CALL_PROCESS);
	return 0;
}

#if defined GENERIC_KPROBE || defined GENERIC_LSM
FUNC_INLINE void
do_override_action(__s32 error)
{
	__s32 *error_p;
	__u64 id;

#ifdef GENERIC_KPROBE
	id = kprobe_override_task_id();
#else
	id = get_current_pid_tgid();
#endif

#ifdef SHARED_KPROBE
	__u32 scope = multi_kprobe_scope();
	struct fmodret_binding *binding = map_lookup_elem(&fmodret_targets, &scope);

	if (binding) {
		/* A zero fmod_ret result means "continue", so it must not replace
		 * another policy's denial for the same invocation.
		 */
		if (!error)
			return;

		__u64 target = binding->target;
		void *tasks = map_lookup_elem(&fmodret_tasks, &target);
		struct fmodret_action action = {
			.scope = scope,
			.error = error,
			.generation = binding->generation,
		};

		/* Every matching deny replaces the previous deny for this invocation.
		 * A policy that does not match never clears another policy's action.
		 */
		if (!tasks || with_errmetrics(map_update_elem, tasks, &id, &action, BPF_ANY))
			fmodret_record_failure(target, id);
		return;
	}
#endif

	error_p = policy_lookup(&override_tasks, &id);
	if (error_p) {
		/* A stale entry means the override program did not
		 * execute and consume the previous entry.
		 */
		errmetrics(EEXIST);
		*error_p = error;
	} else {
		policy_update(&override_tasks, &id, &error, BPF_ANY);
	}
}
#else
#define do_override_action(error)
#endif

#if defined GENERIC_USDT
#ifdef __V61_BPF_PROG
FUNC_INLINE int
write_user_arg(void *ctx, void *addr, __u32 value)
{
	struct write_offload_data *data, tmp = {
		.addr = (unsigned long)addr,
		.value = value,

	};
	__u64 id = get_current_pid_tgid();

	data = map_lookup_elem(&write_offload, &id);
	if (data) {
		/* A stale entry means the offload program did not
		 * execute and consume the previous entry.
		 */
		errmetrics(EEXIST);
		*data = tmp;
	} else {
		map_update_elem(&write_offload, &id, &tmp, BPF_ANY);
	}

	return 0;
}
#else
FUNC_INLINE int
write_user_arg(void *ctx, void *addr, __u32 value)
{
	return probe_write_user(addr, &value, sizeof(value));
}
#endif

FUNC_INLINE void
do_set_action(void *ctx, struct msg_generic_kprobe *e, __u32 arg_idx, __u32 arg_value)
{
	struct config_usdt_arg *arg;
	struct event_config *config;
	unsigned long val;
	int err = -1;

	config = policy_lookup(&config_map, &e->idx);
	if (!config)
		return;

	arg_idx &= EVENT_CONFIG_MAX_USDT_ARG_MASK;
	arg = &config->usdt_arg[arg_idx];

	switch (arg->type) {
	case USDT_ARG_TYPE_NONE:
	case USDT_ARG_TYPE_CONST:
	case USDT_ARG_TYPE_REG:
	case USDT_ARG_TYPE_SIB:
		break;
	case USDT_ARG_TYPE_REG_DEREF:
		val = read_reg(ctx, arg->reg_off, 0);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
		arg_value <<= arg->shift;
#endif
		err = write_user_arg(ctx, (void *)val + arg->val_off, arg_value);
		break;
	}

	if (err)
		e->common.flags |= MSG_COMMON_FLAG_ACTION_FAILED;
}
#else
#define do_set_action(ctx, idx, arg_idx, arg_value)
#endif

#if defined(GENERIC_UPROBE) && defined(__V61_BPF_PROG)
FUNC_INLINE int
__cel_eval_idx(struct offload_data *d, struct uprobe_regs *regs, struct msg_generic_kprobe *e, __u32 j)
{
	if (j >= regs->cnt)
		return 1;
	if (regs->ass[j].type == ASM_ASSIGNMENT_TYPE_CEL) {
		/* We use the ->off to store the CEL expression index */
		size_t cel_idx = regs->ass[j].off & CEL_VALS_MASK;
		/* The result of the CEL expression is stored in ->vals, using the CEL
		 * expression index
		 */
		d->vals[cel_idx] = cel_expr(cel_idx, e->argsoff, e->args);
	}
	return 0;
}

FUNC_INLINE void
cel_eval_assignments(struct offload_data *d, struct msg_generic_kprobe *e, __u32 idx)
{
	struct uprobe_regs *regs;
	__u32 key = idx, j;

	regs = map_lookup_elem(&regs_map, &key);
	if (!regs)
		return;

	if (CONFIG(ITER_NUM)) {
		bpf_for(j, 0, REGS_MAX)
		{
			if (__cel_eval_idx(d, regs, e, j))
				break;
		}
	} else {
		for (j = 0; j < REGS_MAX; j++) {
			if (__cel_eval_idx(d, regs, e, j))
				break;
		}
	}
}
#endif /* GENERIC_UPROBE && __V61_BPF_PROG */

#ifdef GENERIC_URETPROBE
FUNC_INLINE void do_uprobe_return_override(__s32 value)
{
	__u64 id = get_current_pid_tgid();

	with_errmetrics(map_update_elem, &return_override, &id, &value, BPF_ANY);
}
#endif

/**
 * do_action - Execute the action at index i in the action array.
 *
 * @ctx: The BPF context.
 * @i: The current index in the action array.
 * @actions: The selector action structure containing the actions to perform.
 * @post: Pointer to a boolean indicating whether to post the event.
 * @enforce_mode: Boolean indicating if enforcement mode is active.
 *
 * Returns the index of the next action on success or a negative value when
 * do_action() couldn't access the heap. If it can access the heap but during
 * the execution of the action an error occurs, we record an errmetric and return
 * the index for the the next action so that the other actions are still
 * executed.
 */
FUNC_LOCAL __s64
do_action(void *ctx, __u32 i, struct selector_action *actions, bool *post, bool enforce_mode)
{
	struct state_value new_state_value __maybe_unused;
	__u32 index __maybe_unused, value __maybe_unused;
	int signal __maybe_unused = FGS_SIGKILL;
	__u64 state_data __maybe_unused;
	__u32 state_key __maybe_unused;
	int action = actions->act[i];
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	__s32 error __maybe_unused;
	__s64 err = 0;
	int socki;
	int argi __maybe_unused;
	u32 polacct;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return -ENOENT;

	polacct = POLICY_INVALID_ACT_;
	switch (action) {
	case ACTION_NOPOST:
		*post = false;
		polacct = POLICY_NOPOST;
		break;
	case ACTION_POST: {
		__u64 ratelimit_interval __maybe_unused = actions->act[++i];
		__u64 ratelimit_scope __maybe_unused = actions->act[++i];
#ifdef __LARGE_BPF_PROG
		if (rate_limit(ratelimit_interval, ratelimit_scope, e))
			*post = false;
#endif /* __LARGE_BPF_PROG */
		__u32 kernel_stack_trace = actions->act[++i];

		if (kernel_stack_trace) {
			// Stack id 0 is valid so we need a flag.
			e->common.flags |= MSG_COMMON_FLAG_KERNEL_STACKTRACE;
			// We could use BPF_F_REUSE_STACKID to override old with new stack if
			// same stack id. It means that if we have a collision and user space
			// reads the old one too late, we are reading the wrong stack (the new,
			// old one was overwritten).
			//
			// Here we just signal that there was a collision returning -EEXIST.
			e->kernel_stack_id = policy_stackid(ctx, &stack_trace_map, 0);
		}

		__u32 user_stack_trace = actions->act[++i];

		if (user_stack_trace) {
			e->common.flags |= MSG_COMMON_FLAG_USER_STACKTRACE;
			e->user_stack_id = policy_stackid(ctx, &stack_trace_map, BPF_F_USER_STACK);
		}
		__u32 ima_hash __maybe_unused = actions->act[++i];
#ifdef __V511_BPF_PROG
		if (ima_hash)
			e->common.flags |= MSG_COMMON_FLAG_IMA_HASH;
#endif
		break;
	}

	case ACTION_SIGNAL:
		signal = actions->act[++i];
		fallthrough;
	case ACTION_SIGKILL:
		if (enforce_mode) {
			do_action_signal(signal);
			polacct = POLICY_SIGNAL;
		} else {
			polacct = POLICY_MONITOR_SIGNAL;
		}
		break;
	case ACTION_OVERRIDE:
		error = actions->act[++i];
		if (enforce_mode) {
#if defined(GENERIC_UPROBE)
			struct offload_data d = { .idx = error };

			/* In pre6.1 kernels this function is inlined into do_actions and
			 * the loop here exceeds the verifier's complexity limit
			 */
#ifdef __V61_BPF_PROG
			cel_eval_assignments(&d, e, error);
#endif /* __V61_BPF_PROG */
			do_uprobe_override(ctx, &d);
#elif defined(GENERIC_URETPROBE)
			do_uprobe_return_override(error);
#else
			do_override_action(error);
#endif
			polacct = POLICY_OVERRIDE;
		} else {
			polacct = POLICY_MONITOR_OVERRIDE;
		}
		break;
	case ACTION_GETURL:
	case ACTION_DNSLOOKUP:
		/* Set the URL or DNS action */
		e->action_arg_id = actions->act[++i];
		break;
	case ACTION_TRACKSOCK:
	case ACTION_UNTRACKSOCK:
		socki = actions->act[++i];
		err = tracksock(e, socki, action == ACTION_TRACKSOCK);
		break;
	case ACTION_NOTIFY_ENFORCER:
		error = actions->act[++i];
		signal = actions->act[++i];
		argi = actions->act[++i];
		if (enforce_mode) {
			do_action_notify_enforcer(e, error, signal, argi);
			polacct = POLICY_NOTIFY_ENFORCER;
		} else {
			polacct = POLICY_MONITOR_NOTIFY_ENFORCER;
		}
		break;
	case ACTION_CLEANUP_ENFORCER_NOTIFICATION:
		do_enforcer_cleanup();
		break;
	case ACTION_SET:
		index = actions->act[++i];
		value = actions->act[++i];
		if (enforce_mode) {
#if defined(GENERIC_UPROBE)
			// value is discarded here
			do_uprobe_set(index);
#else
			do_set_action(ctx, e, index, value);
#endif
			polacct = POLICY_SET;
		} else {
			polacct = POLICY_MONITOR_SET;
		}
		break;
	case ACTION_UPDATE_STATE:
		// value contains the state operation
		value = actions->act[++i];

		state_key = actions->act[++i];
		state_data = (__u64)actions->act[++i];
		state_data |= (__u64)actions->act[++i] << 32;

		switch (value) {
		case STATE_OP_DELETE: {
			err = policy_delete(&tg_state_map, &state_key);
			if (err == -ENOENT)
				err = 0;
			break;
		}
		case STATE_OP_SET: {
			new_state_value.data = state_data;
			err = policy_update(&tg_state_map, &state_key, &new_state_value, BPF_ANY);
			break;
		}
		default:
			err = -EINVAL;
			break;
		}
		break;
	default:
		break;
	}

	if (err < 0) {
		errmetrics(-err);
		return ++i;
	}

	if (polacct != POLICY_INVALID_ACT_) {
		policy_selector_stats_update(polacct, generic_selector_stats_id(e));
	}

	e->action = action;
	return ++i;
}

FUNC_INLINE bool
has_action(struct selector_action *actions, __u32 idx)
{
	__u32 offset = idx * sizeof(__u32) + sizeof(*actions);

	return offset < actions->actionlen;
}

/* Currently supporting 2 actions for selector. */
FUNC_INLINE bool
do_actions(void *ctx, struct selector_action *actions)
{
	bool post = true;
	__u32 l, i = 0, zero = 0;
	struct policy_conf *pcnf;
	bool enforce_mode = true;
	__s64 next;

	/* check if policy is in monitor (non-enforcement) mode and, if it is, skip enforcement
	 * actions
	 */
	pcnf = policy_lookup(&policy_conf, &zero);
	if (pcnf && pcnf->mode != POLICY_MODE_ENFORCE)
		enforce_mode = false;

#ifndef __LARGE_BPF_PROG
#pragma unroll
#endif
	for (l = 0; l < MAX_ACTIONS; l++) {
		if (!has_action(actions, i))
			break;
		next = do_action(ctx, i, actions, &post, enforce_mode);
		if (next < 0) {
			errmetrics(-next);
			break;
		}
		i = next;
	}

	return post;
}

FUNC_INLINE long
generic_actions(void *ctx, struct bpf_map_def *calls)
{
	struct selector_action *actions;
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	bool postit;
	int actoff;
	__u8 *f;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	if (e->actions_offset <= 1)
		return 0;

	f = policy_lookup(&filter_map, &e->idx);
	if (!f)
		return 0;

	actoff = e->actions_offset;
	asm volatile("%[actoff] &= 0x7ff;\n"
		     : [actoff] "+r"(actoff)
		     :);
	actions = (struct selector_action *)&f[actoff];

	postit = do_actions(ctx, actions);
	if (postit)
		tail_call(ctx, calls, TAIL_CALL_SEND);
	return postit;
}

FUNC_INLINE long
generic_output(void *ctx, u8 op)
{
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	size_t total;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

/* We don't need this data in return kprobe event */
#if !defined(GENERIC_KRETPROBE) && !defined(GENERIC_URETPROBE) && !defined(GENERIC_FEXIT)
#ifdef __NS_CHANGES_FILTER
	/* update the namespaces if we matched a change on that */
	if (e->sel.match_ns) {
		__u32 pid = (get_current_pid_tgid() >> 32);
		struct task_struct *task =
			(struct task_struct *)get_current_task();
		struct execve_map_value *enter = execve_map_get_noinit(
			pid); // we don't want to init that if it does not exist
		if (enter)
			get_namespaces(&enter->ns, task);
	}
#endif
#ifdef __CAP_CHANGES_FILTER
	/* update the capabilities if we matched a change on that */
	if (e->sel.match_cap) {
		__u32 pid = (get_current_pid_tgid() >> 32);
		struct task_struct *task =
			(struct task_struct *)get_current_task();
		struct execve_map_value *enter = execve_map_get_noinit(
			pid); // we don't want to init that if it does not exist
		if (enter)
			get_current_subj_caps(&enter->caps, task);
	}
#endif
#endif // !GENERIC_KRETPROBE && !GENERIC_URETPROBE

	total = e->common.size + generic_kprobe_common_size();
	/* Code movement from clang forces us to inline bounds checks here */
	asm volatile("%[total] &= 0x7fff;\n"
		     "if %[total] < 9000 goto +1\n;"
		     "%[total] = 9000;\n"
		     : [total] "+r"(total));
#if defined(GENERIC_KRETPROBE) || defined(GENERIC_URETPROBE) || defined(GENERIC_FEXIT)
	/* Userspace merges the entry and return messages into one event,
	 * which the entry program already counted as posted.
	 */
	event_output_metric(ctx, op, e, total);
#else
	if (event_output_metric(ctx, op, e, total))
		policy_selector_stats_update(POLICY_POST, generic_selector_stats_id(e));
#endif
	return 0;
}

FUNC_INLINE int generic_retprobe(void *ctx, struct bpf_map_def *calls, unsigned long ret)
{
	struct execve_map_value *enter;
	struct msg_generic_kprobe *e;
	struct retprobe_info info;
	struct event_config *config;
	heap_key_t key = heap_key();
	bool walker = false;
	__u32 ppid;
	long size = 0;
	long ty_arg, do_copy;
	__u64 pid_tgid;

	if (!heap_update(key))
		return 0;
	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;

	generic_init_cookie(ctx, e);

	config = policy_lookup(&config_map, &e->idx);
	if (!config)
		return 0;

	e->func_id = config->func_id;
	e->retprobe_id = retprobe_map_get_key(ctx);
	pid_tgid = get_current_pid_tgid();
	e->tid = (__u32)pid_tgid;

	if (!retprobe_map_get(e->func_id, e->retprobe_id, &info))
		return 0;

	/* The return heap is fresh (or, for kprobes, may belong to another
	 * invocation). Restore the entry prefilter results from correlation data.
	 */
	memset(&e->sel, 0, sizeof(e->sel));
	retprobe_info_restore_selectors(&info, &e->sel);
	e->tailcall_index_selector = 0;
#ifdef SHARED_KPROBE
	/* Restore entry process state and clear stale action and argument data. */
	e->current = info.current;
	e->action = 0;
	e->actions_offset = 0;
#pragma unroll
	for (int i = 0; i < MAX_POSSIBLE_ARGS; i++) {
		e->arg_status[i] = 0;
		e->argsoff[i] = 0;
	}
#endif

	*(unsigned long *)e->args = info.ktime_enter;
	size += sizeof(info.ktime_enter);

	ty_arg = config->argreturn;
	do_copy = config->argreturncopy;
	if (ty_arg) {
		e->arg_status[0] = 0;
		size += read_arg(ctx, 0, ty_arg, size, ret, 0, __READ_ARG_ALL);
#if defined(__LARGE_BPF_PROG) && (defined(GENERIC_KRETPROBE) || defined(GENERIC_FEXIT))
		struct socket_owner owner;

		/* ReturnArgAction only has return-path handling for socket tracking.
		 * Userspace validation limits it to ACTION_TRACKSOCK and
		 * ACTION_UNTRACKSOCK.
		 */
		switch (config->argreturnaction) {
		case ACTION_TRACKSOCK:
			owner.pid = e->current.pid;
			owner.tid = e->tid;
			owner.ktime = e->current.ktime;
			policy_update(&socktrack_map, &ret, &owner, BPF_ANY);
			break;
		case ACTION_UNTRACKSOCK:
			policy_delete(&socktrack_map, &ret);
			break;
		}
#endif
	}

	/*
	 * 0x1000 should be maximum argument length, so masking
	 * with 0x1fff is safe and verifier will be happy.
	 */
	asm volatile("%[size] &= 0x1fff;\n"
		     : [size] "+r"(size));

	switch (do_copy) {
	case char_buf:
		size = write_arg_status(e, size, 0);
		size += __copy_char_buf(ctx, size, info.ptr, ret, false, e);
		break;
	case char_iovec:
		size = write_arg_status(e, size, 0);
		size += __copy_char_iovec(size, info.ptr, info.cnt, ret, e);
		break;
	default:
		break;
	}

	/* Complete message header and send */
	enter = event_find_curr(&ppid, &walker);
#if defined(GENERIC_KRETPROBE) || defined(GENERIC_FEXIT)
	e->common.op = MSG_OP_GENERIC_KPROBE;
#else
	e->common.op = MSG_OP_GENERIC_UPROBE;
#endif
	e->common.flags = MSG_COMMON_FLAG_RETURN;
	e->common.pad[0] = 0;
	e->common.pad[1] = 0;
	e->common.size = size;
	e->common.ktime = tg_get_ktime();

	if (enter) {
		e->current.pid = enter->key.pid;
		e->current.ktime = enter->key.ktime;
	}
	e->current.pad[0] = 0;
	e->current.pad[1] = 0;
	e->current.pad[2] = 0;
	e->current.pad[3] = 0;

	e->func_id = config->func_id;
	e->common.size = size;

	tail_call(ctx, calls, TAIL_CALL_ARGS);
	return 1;
}

// The TAIL_CALL_FILTER program asks for GENERIC_FILTER_STAGE_ALL and the
// TAIL_CALL_FILTER_2 program for GENERIC_FILTER_STAGE_2. What runs depends on
// the mode:
//  - single mode (ITER_NUM): all filters of a selector fit one program, so
//    TAIL_CALL_FILTER runs both stages and TAIL_CALL_FILTER_2 is never reached
//  - split mode: TAIL_CALL_FILTER runs only stage 1 and hands the selector
//    to TAIL_CALL_FILTER_2 for stage 2, to fit the verifier budget on kernels
//    without numeric iterators (< 6.9)
//
// Call these right where the result is tested. CONFIG() is then read next to
// the branch, so the verifier prunes the unused mode without tracking a stage
// value across the whole program (see bpf/lib/config.h).
FUNC_INLINE bool filter_run_stage_1(int stage)
{
	return stage & GENERIC_FILTER_STAGE_1;
}

FUNC_INLINE bool filter_run_stage_2(int stage)
{
	/* split mode runs stage 2 in the TAIL_CALL_FILTER_2 program */
	if (stage == GENERIC_FILTER_STAGE_ALL && !CONFIG(ITER_NUM))
		return false;
	return stage & GENERIC_FILTER_STAGE_2;
}

// generic_process_filter runs the process filter stages of the current
// selector, see filter_run_stage_1/2().
FUNC_INLINE int generic_process_filter(void *ctx, int stage)
{
	int selectors, pass;
	heap_key_t key = heap_key();
	struct execve_map_value *enter;
	struct msg_generic_kprobe *msg;
	struct msg_execve_key *current;
	struct msg_selector_data *sel;
	bool walker = 0;
	__u32 ppid, *f;

	msg = map_lookup_elem(&process_call_heap, &key);
	if (!msg)
		return 0;

	enter = event_find_curr(&ppid, &walker);
	if (!enter) {
		enter = event_find_curr_probe(msg);
		if (!enter)
			return PFILTER_CURR_NOT_FOUND;
		msg->common.flags |= MSG_COMMON_FLAG_PROCESS_NOT_FOUND;
	}

	f = policy_lookup(&filter_map, &msg->idx);
	if (!f)
		return PFILTER_ERROR;

	sel = &msg->sel;
	current = &msg->current;

	if (sel->curr > MAX_SELECTORS)
		return process_filter_done(sel, enter, current);

	selectors = f[0];
	/* If no selectors accept process */
	if (!selectors) {
		sel->pass = true;
		return process_filter_done(sel, enter, current);
	}

	/* If we get here with reference to uninitialized selector drop */
	if (selectors <= sel->curr)
		return process_filter_done(sel, enter, current);

	pass = PFILTER_ACCEPT;
	if (filter_run_stage_1(stage)) {
		pass = selector_process_filter_1(f, sel->curr, enter, msg->func_id);
		/* split mode: continue in the TAIL_CALL_FILTER_2 program */
		if (pass == PFILTER_ACCEPT && !filter_run_stage_2(stage))
			return PFILTER_STAGE_2;
	}
	if (pass == PFILTER_ACCEPT && filter_run_stage_2(stage))
		pass = selector_process_filter_2(ctx, f, sel->curr, enter, msg);
	if (pass == PFILTER_ACCEPT) {
		/* Verify lost that msg is not null here so recheck */
		int curr = sel->curr;

		asm volatile("%[curr] &= 0x1f;\n"
			     : [curr] "+r"(curr));
		sel->active[curr] = true;
		sel->active[SELECTORS_ACTIVE] = true;
		sel->pass |= true;
	}
	sel->curr++;
	if (sel->curr >= selectors)
		return process_filter_done(sel, enter, current);
	return PFILTER_CONTINUE; /* will iterate to the next selector */
}

// generic_process_filter_stage runs the process filter and tail calls:
//  - TAIL_CALL_FILTER to process the next selector,
//  - TAIL_CALL_FILTER_2 to run stage 2 for the current selector,
//  - @done when all selectors were processed and the event is accepted.
FUNC_INLINE int
generic_process_filter_stage(void *ctx, int stage, __u32 done,
			     struct bpf_map_def *calls)
{
	int ret;

	ret = generic_process_filter(ctx, stage);
	if (ret == PFILTER_CONTINUE)
		tail_call(ctx, calls, TAIL_CALL_FILTER);
	else if (ret == PFILTER_STAGE_2)
		tail_call(ctx, calls, TAIL_CALL_FILTER_2);
	else if (ret == PFILTER_ACCEPT)
		tail_call(ctx, calls, done);
	return PFILTER_REJECT;
}

/* filter_args returns
 * - 0 if the selector does not match,
 * - 1 if no filters or active selectors could be found, or
 * - the offset immediately after the argument filters.
 */
FUNC_INLINE int filter_args(void *ctx, struct bpf_map_def *tailcalls,
			    struct msg_generic_kprobe *e, int selidx, bool is_entry,
			    int arg)
{
	__u8 *f;

	/* No filters and no selectors so just accepts */
	f = policy_lookup(&filter_map, &e->idx);
	if (!f)
		return 1;

	/* No selectors, accept by default */
	if (!e->sel.active[SELECTORS_ACTIVE])
		return 1;

	/* We ran process filters early as a prefilter to drop unrelated
	 * events early. Now we need to ensure that active pid sselectors
	 * have their arg filters run.
	 */
	if (selidx > SELECTORS_ACTIVE)
		return filter_args_reject(e->func_id);

	if (e->sel.active[selidx]) {
		int pass = selector_arg_offset(ctx, tailcalls, f, e, selidx, is_entry, arg);

		if (pass)
			return pass;
	}
	e->sel.active[selidx] = false;
	return 0;
}

_Static_assert(5 == MAX_SELECTORS, "update selidx_next()");
FUNC_INLINE int next_selidx(struct msg_generic_kprobe *e, int selidx)
{
	int idx = selidx + 1;

	switch (idx) {
	case 0:
		if (e->sel.active[idx & MAX_SELECTORS_MASK])
			break;
		idx++;
		fallthrough;
	case 1:
		if (e->sel.active[idx & MAX_SELECTORS_MASK])
			break;
		idx++;
		fallthrough;
	case 2:
		if (e->sel.active[idx & MAX_SELECTORS_MASK])
			break;
		idx++;
		fallthrough;
	case 3:
		if (e->sel.active[idx & MAX_SELECTORS_MASK])
			break;
		idx++;
		fallthrough;
	case 4:
		if (e->sel.active[idx & MAX_SELECTORS_MASK])
			break;
		idx++;
		fallthrough;
	case 5:
		if (e->sel.active[idx & MAX_SELECTORS_MASK])
			break;
		idx++;
	}

	return idx;
}

/* Generated CEL programs retry selectors directly, without paying for the
 * shared dispatcher again. Actions and output still use the shared calls.
 */
FUNC_INLINE long generic_filter_arg_with_retry(void *ctx, struct bpf_map_def *tailcalls,
					       bool is_entry, int arg,
					       struct bpf_map_def *retry_calls, __u32 retry_index)
{
	struct retprobe_info *info = NULL;
	struct msg_generic_kprobe *e;
	heap_key_t key = heap_key();
	int selidx, pass;

	e = map_lookup_elem(&process_call_heap, &key);
	if (!e)
		return 0;
	selidx = e->tailcall_index_selector;
	pass = filter_args(ctx, tailcalls, e, selidx & MAX_SELECTORS_MASK,
			   is_entry, arg);

	/* An entry with a return probe hands its selector state to the return
	 * program through retprobe_map. The heap itself is released before the
	 * function returns and cannot carry this state.
	 */
	if (is_entry) {
		struct retprobe_key retkey = {
			.id = e->func_id,
			.tid = e->retprobe_id,
		};

		info = policy_lookup(&retprobe_map, &retkey);
#ifdef SHARED_KPROBE
		if (info)
			info->current = e->current;
#endif
	}

	/* Evaluate the next selector if:
	 * - the current one did not match, or
	 * - this is an entry probe with a return probe and active selectors. The
	 *   return program needs every selector whose entry filters match, so
	 *   the entry scans all of them instead of stopping at the first match.
	 */
	if (!pass || (info && e->sel.active[SELECTORS_ACTIVE])) {
		/* Entry actions come from the first matching selector. */
		if (pass && !e->actions_offset)
			e->actions_offset = pass;
		selidx = next_selidx(e, selidx);
		if (selidx <= MAX_SELECTORS) {
			e->tailcall_index_selector = selidx;
			tail_call(ctx, retry_calls, retry_index);
		}
		if (info) {
			/* Save before the actions run, even if an entry NoPost
			 * action suppresses the event. If the tail call failed,
			 * selectors from selidx on were not evaluated.
			 */
			int first = retprobe_info_save_selectors(info, &e->sel, selidx);

			if (first >= 0) {
				/* Account entry actions and the post to the first
				 * match in the selector stats.
				 */
				e->tailcall_index_selector = first;
				/* Entry actions may run with a return probe: a hook can have
				 * matchActions as long as none of its selectors has
				 * matchReturnArgs. If it does, validation rejects matchActions
				 * in all its selectors, so the actions list is empty and
				 * running it only posts the event. actions_offset > 1 does not
				 * mean that matchActions is set, only where the selector's
				 * actions start.
				 */
				if (e->actions_offset > 1)
					tail_call(ctx, tailcalls, TAIL_CALL_ACTIONS);
				tail_call(ctx, tailcalls, TAIL_CALL_SEND);
			}
		}
		// reject if we did not attempt to tailcall, or if tailcall failed.
		return filter_args_reject(e->func_id);
	}

	// If pass >1 then we need to consult the selector actions
	// otherwise pass==1 indicates using default action.
	if (pass > 1) {
		e->actions_offset = pass;
		tail_call(ctx, tailcalls, TAIL_CALL_ACTIONS);
	}

	tail_call(ctx, tailcalls, TAIL_CALL_SEND);
	return 0;
}

FUNC_INLINE long generic_filter_arg(void *ctx, struct bpf_map_def *tailcalls,
				    bool is_entry, int arg)
{
	return generic_filter_arg_with_retry(ctx, tailcalls, is_entry, arg,
					     tailcalls, TAIL_CALL_ARGS);
}
#endif /* __GENERIC_CALLS_H__ */
