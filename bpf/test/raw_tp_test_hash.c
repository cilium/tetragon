// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include "vmlinux.h"
#include "bpf_helpers.h"
#ifdef __V61_BPF_PROG
#include "hash.h"
#endif

char _license[] __attribute__((section("license"), used)) = "GPL";

#ifdef __V61_BPF_PROG
struct hash_test {
	/* off < 8 shifts the input to exercise unaligned loads. */
	__u8 data[TG_HASH64_MAX_LEN + 8];
	__u32 off;
	__u32 len;
	__u64 k0;
	__u64 k1;
	__u64 val;
	__u64 hash;
	__u64 u64_hash;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct hash_test);
} tg_hash_test_map SEC(".maps");
#endif

__attribute__((section("raw_tracepoint/test"), used)) int test_hash(void *ctx)
{
#ifdef __V61_BPF_PROG
	struct hash_test *t;
	__u32 zero = 0;

	t = map_lookup_elem(&tg_hash_test_map, &zero);
	if (!t)
		return 0;
	t->hash = tg_hash64(&t->data[t->off & 7], t->len, t->k0, t->k1);
	t->u64_hash = tg_hash64_u64(t->val, t->k0, t->k1);
#endif
	return 0;
}
