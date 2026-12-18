// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include "vmlinux.h"
#include "api.h"

#define GENERIC_TRACEPOINT

#include "compiler.h"
#include "bpf_event.h"
#include "bpf_task.h"

#include "retprobe_map.h"
#include "types/operations.h"
#include "types/basic.h"
#include "policy_filter.h"
#include "syscall64.h"
#include "errmetrics.h"

int generic_tracepoint_process_event(void *ctx);
int generic_tracepoint_filter(void *ctx);
int generic_tracepoint_process_filter_2(void *ctx);
int generic_tracepoint_arg(void *ctx);
int generic_tracepoint_arg_2(void *ctx);
int generic_tracepoint_actions(void *ctx);
int generic_tracepoint_output(void *ctx);
int generic_tracepoint_process_event_2(void *ctx);

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 13);
	__type(key, __u32);
	__array(values, int(void *));
} tp_calls SEC(".maps") = {
	.values = {
		[TAIL_CALL_PROCESS] = (void *)&generic_tracepoint_process_event,
		[TAIL_CALL_FILTER] = (void *)&generic_tracepoint_filter,
		[TAIL_CALL_FILTER_2] = (void *)&generic_tracepoint_process_filter_2,
		[TAIL_CALL_ARGS] = (void *)&generic_tracepoint_arg,
		[TAIL_CALL_ACTIONS] = (void *)&generic_tracepoint_actions,
		[TAIL_CALL_SEND] = (void *)&generic_tracepoint_output,
#ifndef __LARGE_BPF_PROG
		[TAIL_CALL_PROCESS_2] = (void *)&generic_tracepoint_process_event_2,
		[TAIL_CALL_ARGS_2] = (void *)&generic_tracepoint_arg_2,
#endif
	},
};

#include "generic_maps.h"
#include "generic_calls.h"

struct generic_tracepoint_event_arg {
	/* common header */
	__u16 common_type;
	__u8 common_flags;
	__u8 common_preempt_count;
	__s32 common_pid;
	/* tracepoint specific fields ... */
};

FUNC_INLINE unsigned long get_ctx_ul(void *src, int type)
{
	switch (type) {
	case syscall64_type:
	case nop_s64_ty:
	case nop_u64_ty:
	case s64_ty:
	case u64_ty: {
		u64 ret;

		with_errmetrics(probe_read, &ret, sizeof(u64), src);
		if (type == syscall64_type)
			ret = syscall64_set_32bit(ret);
		return ret;
	}

	case size_type: {
		size_t ret;

		with_errmetrics(probe_read, &ret, sizeof(size_t), src);
		return (unsigned long)ret;
	}

	case nop_s32_ty:
	case int_type:
	case s32_ty: {
		s32 ret;

		with_errmetrics(probe_read, &ret, sizeof(u32), src);
		return ret;
	}

	case nop_u32_ty:
	case u32_ty:
	case fd_ty: {
		u32 ret;

		with_errmetrics(probe_read, &ret, sizeof(u32), src);
		return ret;
	}

	case u16_ty: {
		u16 ret;

		with_errmetrics(probe_read, &ret, sizeof(u16), src);
		return ret;
	}

	case s16_ty: {
		s16 ret;

		with_errmetrics(probe_read, &ret, sizeof(s16), src);
		return ret;
	}

	case u8_ty: {
		u8 ret;

		with_errmetrics(probe_read, &ret, sizeof(u8), src);
		return ret;
	}

	case s8_ty: {
		s8 ret;

		with_errmetrics(probe_read, &ret, sizeof(s8), src);
		return ret;
	}

	case char_buf:
	case string_type: {
		char *buff;
		with_errmetrics(probe_read, &buff, sizeof(char *), src);
		return (unsigned long)buff;
	}

	case data_loc_type: {
		u32 ret;

		with_errmetrics(probe_read, &ret, sizeof(ret), src);
		return ret;
	}

	case const_buf_type: {
		return (unsigned long)src;
	}

	case skb_type: {
		struct sk_buff *skb;

		with_errmetrics(probe_read, &skb, sizeof(struct sk_buff *), src);
		return (unsigned long)skb;
	}

	case sock_type: {
		struct sock *sk;

		with_errmetrics(probe_read, &sk, sizeof(struct sock *), src);
		return (unsigned long)sk;
	}

	case sockaddr_type:
	case sockaddr_un_type: {
		struct sockaddr *address;

		with_errmetrics(probe_read, &address, sizeof(struct sockaddr *), src);
		return (unsigned long)address;
	}

	case socket_type: {
		struct socket *sock;

		with_errmetrics(probe_read, &sock, sizeof(struct socket *), src);
		return (unsigned long)sock;
	}

	/* the path is then resolved from the pointer by read_arg() */
	case file_ty:
	case kiocb_type:
	case linux_binprm_type: {
		void *ptr;

		with_errmetrics(probe_read, &ptr, sizeof(void *), src);
		return (unsigned long)ptr;
	}

	default:
	case nop_ty:
		return 0;
	}
}

__attribute__((section("tracepoint/generic_tracepoint"), used)) int
generic_tracepoint_event(struct generic_tracepoint_event_arg *ctx)
{
	struct msg_generic_kprobe *msg;
	struct task_struct *task;
	struct event_config *config;
	int zero = 0, i;

	msg = map_lookup_elem(&process_call_heap, &zero);
	if (!msg)
		return 0;

	config = map_lookup_elem(&config_map, &zero);
	if (!config)
		return 0;

	/* check policy filter */
	if (!policy_filter_check(config->policy_id))
		return 0;

	/* Tail call into filters. */
	msg->idx = 0;
	msg->func_id = config->func_id;
	msg->retprobe_id = 0;

	msg->a0 = ({
		unsigned long ctx_off = config->off[0];
		int ty = config->arg[0];
		asm volatile("%[ctx_off] &= 0xffff;\n"
			     : [ctx_off] "+r"(ctx_off));
		get_ctx_ul((char *)ctx + ctx_off, ty);
	});

	msg->a1 = ({
		unsigned long ctx_off = config->off[1];
		int ty = config->arg[1];
		asm volatile("%[ctx_off] &= 0xffff;\n"
			     : [ctx_off] "+r"(ctx_off));
		get_ctx_ul((char *)ctx + ctx_off, ty);
	});

	msg->a2 = ({
		unsigned long ctx_off = config->off[2];
		int ty = config->arg[2];
		asm volatile("%[ctx_off] &= 0xffff;\n"
			     : [ctx_off] "+r"(ctx_off));
		get_ctx_ul((char *)ctx + ctx_off, ty);
	});

	msg->a3 = ({
		unsigned long ctx_off = config->off[3];
		int ty = config->arg[3];
		asm volatile("%[ctx_off] &= 0xffff;\n"
			     : [ctx_off] "+r"(ctx_off));
		get_ctx_ul((char *)ctx + ctx_off, ty);
	});

	msg->a4 = ({
		unsigned long ctx_off = config->off[4];
		int ty = config->arg[4];
		asm volatile("%[ctx_off] &= 0xffff;\n"
			     : [ctx_off] "+r"(ctx_off));
		get_ctx_ul((char *)ctx + ctx_off, ty);
	});

	generic_process_init(msg, MSG_OP_GENERIC_TRACEPOINT);

	msg->common.op = MSG_OP_GENERIC_TRACEPOINT;
	msg->sel.curr = 0;
	msg->tailcall_index_process = 0;
	msg->tailcall_index_selector = 0;
	msg->actions_offset = 0;
#pragma unroll
	for (i = 0; i < MAX_CONFIGURED_SELECTORS; i++)
		msg->sel.active[i] = 0;
	msg->sel.pass = false;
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
	msg->common.flags = 0;
	tail_call(ctx, &tp_calls, TAIL_CALL_FILTER);
	return 0;
}

#ifdef __LARGE_BPF_PROG
__attribute__((section("tracepoint"), used)) int
generic_tracepoint_process_event(void *ctx)
{
	return generic_process_event(ctx, (struct bpf_map_def *)&tp_calls, __READ_ARG_ALL);
}
#else
__attribute__((section("tracepoint"), used)) int
generic_tracepoint_process_event(void *ctx)
{
	return generic_process_event(ctx, (struct bpf_map_def *)&tp_calls, __READ_ARG_1);
}

__attribute__((section("tracepoint"), used)) int
generic_tracepoint_process_event_2(void *ctx)
{
	return generic_process_event(ctx, (struct bpf_map_def *)&tp_calls, __READ_ARG_2);
}
#endif

__attribute__((section("tracepoint"), used)) int
generic_tracepoint_filter(void *ctx)
{
	return generic_process_filter_stage(ctx, GENERIC_FILTER_STAGE_ALL, TAIL_CALL_PROCESS,
					    (struct bpf_map_def *)&tp_calls);
}

__attribute__((section("tracepoint"), used)) int
generic_tracepoint_process_filter_2(void *ctx)
{
	/* reached only in split mode, see filter_run_stage_1/2() */
	return generic_process_filter_stage(ctx, GENERIC_FILTER_STAGE_2, TAIL_CALL_PROCESS,
					    (struct bpf_map_def *)&tp_calls);
}

#ifdef __LARGE_BPF_PROG
__attribute__((section("tracepoint"), used)) int
generic_tracepoint_arg(void *ctx)
{
	return generic_filter_arg(ctx, (struct bpf_map_def *)&tp_calls, true,
				  __FILTER_ARG_ALL);
}
#else
__attribute__((section("tracepoint"), used)) int
generic_tracepoint_arg(void *ctx)
{
	return generic_filter_arg(ctx, (struct bpf_map_def *)&tp_calls, true,
				  __FILTER_ARG_1);
}

__attribute__((section("tracepoint"), used)) int
generic_tracepoint_arg_2(void *ctx)
{
	return generic_filter_arg(ctx, (struct bpf_map_def *)&tp_calls, true,
				  __FILTER_ARG_2);
}
#endif

__attribute__((section("tracepoint"), used)) int
generic_tracepoint_actions(void *ctx)
{
	generic_actions(ctx, (struct bpf_map_def *)&tp_calls);
	return 0;
}

__attribute__((section("tracepoint"), used)) int
generic_tracepoint_output(void *ctx)
{
	return generic_output(ctx, MSG_OP_GENERIC_TRACEPOINT);
}

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";
