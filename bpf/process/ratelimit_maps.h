// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#ifndef __RATELIMIT_MAPS_H__
#define __RATELIMIT_MAPS_H__

#include "heap.h"

/* Can't really include generic.h in here..
 */
#define MAX_POSSIBLE_ARGS 5

#ifndef __V61_BPF_PROG
/* The number of bytes per argument to include in the key
 * that we use to check for repeating data: the argument's
 * read status, followed by up to 40 bytes of its data.
 * 40 is good for IPv6 data, such as the addresses, ports,
 * protocol and family at the start of sock, socket and skb
 * arguments.
 */
#define KEY_BYTES_PER_ARG ((int)sizeof(arg_status_t) + 40)

/* rate_limit() masks each copy with 0x3f, and where it starts with 0xff. */
_Static_assert(KEY_BYTES_PER_ARG <= 0x3f, "KEY_BYTES_PER_ARG must fit the 0x3f copy mask");
_Static_assert((MAX_POSSIBLE_ARGS - 1) * KEY_BYTES_PER_ARG <= 0xff,
	       "the last argument's key offset must fit the 0xff mask");
#endif

/* Rate limit scope. */
#define ACTION_RATE_LIMIT_SCOPE_THREAD	0
#define ACTION_RATE_LIMIT_SCOPE_PROCESS 1
#define ACTION_RATE_LIMIT_SCOPE_GLOBAL	2

struct ratelimit_key {
	__u64 func_id;
	__u64 action;
	__u64 tid;
#ifdef __V61_BPF_PROG
	/*
	 * tg_hash64() of each argument's payload, or tg_hash64_u64() of
	 * arg_status on read failure. Zero for unused or missing slots, as
	 * well as an all-zero payload of at most 8 bytes.
	 */
	__u64 arg_hash[MAX_POSSIBLE_ARGS];
#else
	__u8 data[MAX_POSSIBLE_ARGS * KEY_BYTES_PER_ARG];
#endif
};

#ifdef __V61_BPF_PROG
_Static_assert(sizeof(struct ratelimit_key) == (3 + MAX_POSSIBLE_ARGS) * sizeof(__u64),
	       "ratelimit_key must have no padding");
_Static_assert(sizeof(struct ratelimit_key) <= HEAP_RO_SIZE,
	       "heap_ro_value's buffer must fit ratelimit_key");
#else
_Static_assert(sizeof(struct ratelimit_key) + 128 <= HEAP_RO_SIZE,
	       "heap_ro_value's buffer must fit ratelimit_key");
#endif

struct ratelimit_value {
	__u64 ktime;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1); // Agent is resizing this if the feature is needed during kprobe load
	__type(key, struct ratelimit_key);
	__type(value, struct ratelimit_value);
} ratelimit_map SEC(".maps");

// The ratelimit_heap value has extra headroom to allow copying argument data without
// upsetting the verifier. This is not hashed when the key is used in the ratelimit_map.

#ifdef USE_HASH_HEAP

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1); // will be resized by agent
	__type(key, __u64);
#ifdef __V61_BPF_PROG
	__type(value, struct ratelimit_key);
#else
	__type(value, __u8[sizeof(struct ratelimit_key) + 128]);
#endif
} ratelimit_heap SEC(".maps");

FUNC_INLINE void *ratelimit_heap_get(void)
{
	heap_key_t key = heap_key();
	void *val = map_lookup_elem(&ratelimit_heap, &key);
	struct heap_ro_value *ro;
	__u32 zidx = 0;

	if (val)
		return val;
	ro = map_lookup_elem(&heap_ro_zero, &zidx);
	if (!ro)
		return 0;
	if (map_update_elem(&ratelimit_heap, &key, ro, BPF_ANY))
		return 0;
	return map_lookup_elem(&ratelimit_heap, &key);
}

#else

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
#ifdef __V61_BPF_PROG
	__type(value, struct ratelimit_key);
#else
	__type(value, __u8[sizeof(struct ratelimit_key) + 128]);
#endif
} ratelimit_heap SEC(".maps");

FUNC_INLINE void *ratelimit_heap_get(void)
{
	__u32 zero = 0;

	return map_lookup_elem(&ratelimit_heap, &zero);
}

#endif /* USE_HASH_HEAP */

#endif /* __RATELIMIT_MAPS_H__ */
