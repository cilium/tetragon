// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __MULTI_KPROBE_MAPS_H__
#define __MULTI_KPROBE_MAPS_H__

#include "vmlinux.h"
#include "bpf_helpers.h"
#include "errno.h"

/* Generic kprobe.multi shares programs across policies. SHARED_KPROBE
 * selects the shared policy and selector map layouts. Multi-uprobes also
 * define __MULTI_KPROBE but use the same layout for these maps as single
 * kprobes.
 *
 * For shared programs, the agent assigns a scope ID to each entry or return
 * hook and encodes it in the upper 32 bits of the attach cookie. BPF uses
 * this ID to find the policy and selector maps for that hook.
 *
 * Policy maps are single-level maps in the single kprobe layout.
 * These maps are:
 *     config_map
 *     filter_map
 *     policy_conf
 *     selector_stats
 *     tg_state_map
 *     tg_scoped_state_map
 *     retprobe_map
 *     socktrack_map
 *     ratelimit_map
 *     stack_trace_map
 *     override_tasks
 *     tg_mb_sel_opts
 *     workloads_map
 *     substring_map
 *     enforcer_data
 *     enforcer_missed_notifications
 * In shared programs, the loader registers each map in a shared hash-of-maps indexed
 * by scope. policy_lookup() finds the policy map by scope and reads a value using the
 * map's original key.
 *
 * Selector maps are already two-level in the single kprobe layout and contain
 * references to inner filter maps.
 * These maps are:
 *     argfilter_maps
 *     addr4lpm_maps
 *     addr6lpm_maps
 *     string_maps_XX
 *     string_prefix_maps
 *     string_postfix_maps
 *     tg_mb_paths
 * BPF supports one level of map nesting, so the shared outer map uses
 * ((__u64)scope << 32) | key, where key is the local map ID. selector_map_lookup()
 * returns the inner map, and the caller uses its original key to look up a filter
 * value.
 */
#if defined(__MULTI_KPROBE) && (defined(GENERIC_KPROBE) || defined(GENERIC_KRETPROBE))
#define SHARED_KPROBE

FUNC_INLINE __u32 multi_kprobe_scope(void);

#define MULTI_OUTER_TYPE BPF_MAP_TYPE_HASH_OF_MAPS
#define MULTI_KEY_TYPE	 __u64

FUNC_INLINE void *selector_map_lookup(void *map, const __u32 *key)
{
	__u64 scoped_key = ((__u64)multi_kprobe_scope() << 32) | *key;

	return map_lookup_elem(map, &scoped_key);
}

#define POLICY_KEY(type)   __uint(key_size, sizeof(type))
#define POLICY_VALUE(type) __uint(value_size, sizeof(type))
#define POLICY_ARRAY_FLAGS BPF_F_INNER_MAP

#define POLICY_MAP(name, ...)                            \
	struct {                                         \
		__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS); \
		__uint(max_entries, 1024);               \
		__type(key, __u32);                      \
		__array(values, struct { __VA_ARGS__ }); \
	} name SEC(".maps")

FUNC_INLINE void *policy_map(void *map)
{
	__u32 scope = multi_kprobe_scope();

	return map_lookup_elem(map, &scope);
}

/* Return a value from the policy map using its original key. */
FUNC_INLINE void *policy_lookup(void *map, const void *key)
{
	void *inner = policy_map(map);

	return inner ? map_lookup_elem(inner, key) : 0;
}

FUNC_INLINE long policy_update(void *map, const void *key, const void *value, __u64 flags)
{
	void *inner = policy_map(map);

	return inner ? map_update_elem(inner, key, value, flags) : -ENOENT;
}

FUNC_INLINE long policy_delete(void *map, const void *key)
{
	void *inner = policy_map(map);

	return inner ? map_delete_elem(inner, key) : -ENOENT;
}

FUNC_INLINE long policy_stackid(void *ctx, void *map, __u64 flags)
{
	void *inner = policy_map(map);

	return inner ? get_stackid(ctx, inner, flags) : -ENOENT;
}

#else /* SHARED_KPROBE */

#define MULTI_OUTER_TYPE BPF_MAP_TYPE_ARRAY_OF_MAPS
#define MULTI_KEY_TYPE	 __u32

/* For unshared programs, both lookups use the supplied key directly. */
FUNC_INLINE void *selector_map_lookup(void *map, const __u32 *key)
{
	return map_lookup_elem(map, key);
}

FUNC_INLINE void *policy_lookup(void *map, const void *key)
{
	return map_lookup_elem(map, key);
}

FUNC_INLINE long policy_update(void *map, const void *key, const void *value, __u64 flags)
{
	return map_update_elem(map, key, value, flags);
}

FUNC_INLINE long policy_delete(void *map, const void *key)
{
	return map_delete_elem(map, key);
}

FUNC_INLINE long policy_stackid(void *ctx, void *map, __u64 flags)
{
	return get_stackid(ctx, map, flags);
}

#define POLICY_KEY(type)   __type(key, type)
#define POLICY_VALUE(type) __type(value, type)
#define POLICY_ARRAY_FLAGS 0
#define POLICY_MAP(name, ...) \
	struct {              \
		__VA_ARGS__   \
	} name SEC(".maps")

#endif /* SHARED_KPROBE */

#endif /* __MULTI_KPROBE_MAPS_H__ */
