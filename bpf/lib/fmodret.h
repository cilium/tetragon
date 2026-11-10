// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#ifndef __FMODRET_H__
#define __FMODRET_H__

#if defined(GENERIC_KPROBE) || defined(GENERIC_FMODRET)
/* Idle tasks share PID/TGID zero and cannot migrate between CPUs. Use the
 * high half for the CPU while keeping the low half zero to mark an idle key.
 */
FUNC_INLINE __u64 kprobe_override_task_id(void)
{
	__u64 id = get_current_pid_tgid();

	return id ? id : (__u64)get_smp_processor_id() << 32;
}
#endif

#if (defined(SHARED_KPROBE) && defined(GENERIC_KPROBE)) || defined(GENERIC_FMODRET)
/* Only the handoff from a matching kprobe to its fmod_ret program is shared.
 * Selector evaluation and policy state remain in the policy's maps.
 */
struct fmodret_action {
	__u32 scope;
	__s32 error;
	__u64 generation;
};

struct fmodret_binding {
	__u64 target;
	__u64 generation;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_HASH);
		__uint(map_flags, BPF_F_NO_PREALLOC);
		__uint(max_entries, 1024);
		__uint(key_size, sizeof(__u64));
		__uint(value_size, sizeof(struct fmodret_action)); });
} fmodret_tasks SEC(".maps");

/* Cover the kernel's full PID_MAX_LIMIT, including runtime pid_max changes.
 * The loader adds one bit per possible CPU for idle callers. The probe path
 * needs no allocation to record either kind of caller.
 */
#define FMODRET_PID_MAX_LIMIT (4U * 1024 * 1024)
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_ARRAY);
		__uint(max_entries, FMODRET_PID_MAX_LIMIT / 64);
		__uint(key_size, sizeof(__u32));
		__uint(value_size, sizeof(__u64)); });
} fmodret_fail SEC(".maps");

FUNC_INLINE __u32 fmodret_fail_index(__u64 id)
{
	__u32 tid = (__u32)id;

	return tid ? tid : FMODRET_PID_MAX_LIMIT + (__u32)(id >> 32);
}

FUNC_INLINE __u64 *fmodret_fail_word(__u64 target, __u32 index)
{
	__u32 word = index / 64;
	void *map = map_lookup_elem(&fmodret_fail, &target);

	return map ? map_lookup_elem(map, &word) : 0;
}

FUNC_INLINE void fmodret_record_failure(__u64 target, __u64 id)
{
	__u32 index = fmodret_fail_index(id);
	__u64 *word = fmodret_fail_word(target, index);

	if (word)
		__sync_fetch_and_or(word, 1ULL << (index % 64));
}

FUNC_INLINE bool fmodret_clear_failure(__u64 target, __u64 id)
{
	__u32 index = fmodret_fail_index(id);
	__u64 mask = 1ULL << (index % 64);
	__u64 *word = fmodret_fail_word(target, index);

	if (!word || !(READ_ONCE(*word) & mask))
		return false;
	__sync_fetch_and_and(word, ~mask);
	return true;
}

/* A generation prevents a revoked action from using a recycled scope. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct fmodret_binding);
} fmodret_targets SEC(".maps");

#endif

#endif /* __FMODRET_H__ */
