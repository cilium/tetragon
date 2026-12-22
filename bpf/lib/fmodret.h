// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __FMODRET_H__
#define __FMODRET_H__

#if (defined(SHARED_KPROBE) && defined(GENERIC_KPROBE)) || defined(GENERIC_FMODRET)

/* This file contains the maps that are used for shared fmod_ret programs.
 * The main maps are:
 * 1. fmodret_targets that maps scope ID to target ID (+ generation) and is
 *    used to find the target map for each scope
 * 2. fmodret_tasks that keep all override decisions for all processes and
 *    for all hooks (and for all policies)
 * 3. fmodret_fail that is only used when we fail to add an override decision
 *    in fmodret_tasks
 *
 * More details on these maps are provided inline with the map definitions.
 */

struct fmodret_action {
	__u32 scope; /* scope ID */
	__s32 error; /* override value */
	__u64 generation; /* needed because scope can be freed and reused */
};

/* The agent adds one pending map per target ID. The shared kprobe writes
 * decisions keyed by caller <pid, tgid>. The target's fmod_ret program reads
 * and deletes the decision, and fexit clears any entry left at return.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024); /* number of distincs functions that we can override */
	__type(key, __u64); /* target ID */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_HASH);
		__uint(map_flags, BPF_F_NO_PREALLOC);
		__uint(max_entries, 1024); /* maximum pending caller decisions */
		__uint(key_size, sizeof(__u64)); /* get_current_pid_tgid() */
		__uint(value_size, sizeof(struct fmodret_action)); });
} fmodret_tasks SEC(".maps");

#define PID_MAX_LIMIT (4U * 1024 * 1024)
#define BITS_PER_BYTE 8
#define BITS_PER_U64  (sizeof(__u64) * BITS_PER_BYTE)

/* The agent adds one bitmap per targe ID. If the shared kprobe cannot
 * queue a decision in fmodret_tasks, it sets the caller's bit here. The
 * fmod_ret program consumes it as -EPERM when it has no valid decision.
 * The fexit program clears any leftover bit at return.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u64); /* target ID */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_ARRAY);
		__uint(max_entries, PID_MAX_LIMIT / BITS_PER_U64);
		__uint(key_size, sizeof(__u32)); /* bitmap word index */
		__uint(value_size, sizeof(__u64)); }); /* bitmap word value */
} fmodret_fail SEC(".maps");

FUNC_INLINE __u64 *get_overflow_word(__u64 target, __u64 id, __u64 *mask)
{
	__u32 tid = (__u32)id;
	__u32 word = tid / BITS_PER_U64;
	void *map = map_lookup_elem(&fmodret_fail, &target);

	*mask = 1ULL << (tid % BITS_PER_U64);
	return map ? map_lookup_elem(map, &word) : 0;
}

/* Set an override that could not be queued for a target ID and
 * caller <pid, tgid>.
 */
FUNC_INLINE void fmodret_set_overflow(__u64 target, __u64 id)
{
	__u64 mask, *word;

	word = get_overflow_word(target, id, &mask);
	if (word)
		__sync_fetch_and_or(word, mask);
}

/* Clear the overflow bit for a target ID and caller <pid, tgid>.
 * Return true if the bit was set, or false if it was clear.
 */
FUNC_INLINE bool fmodret_clear_overflow(__u64 target, __u64 id)
{
	__u64 mask, *word;

	word = get_overflow_word(target, id, &mask);
	if (!word || !(READ_ONCE(*word) & mask))
		return false;
	__sync_fetch_and_and(word, ~mask);
	return true;
}

struct fmodret_binding {
	__u64 target; /* shared between fmod_ret and fexit programs */
	__u64 generation; /* needed because scope can be freed and reused */
};

/* This map is populated by the agent and maps policy scope ID to
 * <target ID, generation>. It is used from the shared kprobe
 * programs to generate fmodret_tasks contents when do_override_action()
 * is called. It is also used in shared_fmodret_override program to verify
 * the target ID and generation in order to avoid applying a stale
 * override to a reused scope.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u32); /* scope */
	__type(value, struct fmodret_binding);
} fmodret_targets SEC(".maps");

#endif

#endif /* __FMODRET_H__ */
