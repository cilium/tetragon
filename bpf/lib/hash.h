// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#ifndef __HASH_H__
#define __HASH_H__

#include "api.h"
#include "compiler.h"

#ifdef __V61_BPF_PROG

/*
 * Keyed SipHash-1-3 round and initialization constants (Aumasson and
 * Bernstein, https://131002.net/siphash/, public domain / CC0).
 */
#define TG_SIPHASH_V0 0x736f6d6570736575ULL
#define TG_SIPHASH_V1 0x646f72616e646f6dULL
#define TG_SIPHASH_V2 0x6c7967656e657261ULL
#define TG_SIPHASH_V3 0x7465646279746573ULL

#define TG_HASH64_TAG_BYTES 0xff
#define TG_HASH64_TAG_U64   0xfe

/* Maximum bytes hashed via bpf_loop on v6.1+ programs. */
#define TG_HASH64_MAX_LEN 1024
#define TG_HASH64_WORDS	  (TG_HASH64_MAX_LEN / 8)

_Static_assert((TG_HASH64_MAX_LEN % 8) == 0,
	       "TG_HASH64_MAX_LEN must be a multiple of 8");
_Static_assert((TG_HASH64_WORDS & (TG_HASH64_WORDS - 1)) == 0,
	       "TG_HASH64_MAX_LEN / 8 must be a power of two");

struct tg_siphash_state {
	__u64 v0;
	__u64 v1;
	__u64 v2;
	__u64 v3;
};

FUNC_INLINE __u64 tg_hash64_rotl(__u64 x, int r)
{
	return (x << r) | (x >> (64 - r));
}

FUNC_INLINE struct tg_siphash_state tg_siphash_init(__u64 k0, __u64 k1)
{
	struct tg_siphash_state s = {
		.v0 = TG_SIPHASH_V0 ^ k0,
		.v1 = TG_SIPHASH_V1 ^ k1,
		.v2 = TG_SIPHASH_V2 ^ k0,
		.v3 = TG_SIPHASH_V3 ^ k1,
	};

	return s;
}

FUNC_INLINE void tg_siphash_round(struct tg_siphash_state *s)
{
	s->v0 += s->v1;
	s->v1 = tg_hash64_rotl(s->v1, 13);
	s->v1 ^= s->v0;
	s->v0 = tg_hash64_rotl(s->v0, 32);
	s->v2 += s->v3;
	s->v3 = tg_hash64_rotl(s->v3, 16);
	s->v3 ^= s->v2;
	s->v0 += s->v3;
	s->v3 = tg_hash64_rotl(s->v3, 21);
	s->v3 ^= s->v0;
	s->v2 += s->v1;
	s->v1 = tg_hash64_rotl(s->v1, 17);
	s->v1 ^= s->v2;
	s->v2 = tg_hash64_rotl(s->v2, 32);
}

FUNC_INLINE void tg_siphash_absorb(struct tg_siphash_state *s, __u64 m)
{
	s->v3 ^= m;
	tg_siphash_round(s);
	s->v0 ^= m;
}

FUNC_INLINE __u64 tg_siphash_final(struct tg_siphash_state *s, __u8 tag)
{
	s->v2 ^= tag;
	tg_siphash_round(s);
	tg_siphash_round(s);
	tg_siphash_round(s);
	return s->v0 ^ s->v1 ^ s->v2 ^ s->v3;
}

/*
 * Load the 8-byte word at src + off and clear bytes at or past len.
 * Requires off < len and 8 readable bytes at src + off. Relies on the
 * target permitting unaligned 8-byte loads (true for x86-64 and arm64
 * map values).
 */
FUNC_INLINE __u64 tg_hash64_load(const __u8 *src, __u32 off, __u32 len)
{
	__u64 word = *(const __u64 *)(src + off);
	__u32 rem = len - off;

	if (rem < 8) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
		word &= (1ULL << (rem * 8)) - 1;
#else
		word &= ~0ULL << ((8 - rem) * 8);
#endif
	}
	return word;
}

struct tg_hash64_ctx {
	const __u8 *src;
	struct tg_siphash_state state;
	__u32 hlen;
};

static __attribute__((__unused__)) long tg_hash64_cb(__u32 index, void *data)
{
	struct tg_hash64_ctx *c = data;
	__u32 off = (index & (TG_HASH64_WORDS - 1)) * 8;

	if (off >= c->hlen)
		return 1;
	tg_siphash_absorb(&c->state, tg_hash64_load(c->src, off, c->hlen));
	return 0;
}

/*
 * Hash a single 64-bit value with SipHash-1-3 under a distinct finalization
 * tag so outputs stay domain-separated from tg_hash64().
 */
FUNC_INLINE __u64 tg_hash64_u64(__u64 val, __u64 k0, __u64 k1)
{
	struct tg_siphash_state state = tg_siphash_init(k0, k1);

	tg_siphash_absorb(&state, val);
	return tg_siphash_final(&state, TG_HASH64_TAG_U64);
}

/*
 * Hash len bytes at src into a 64-bit value using keyed SipHash-1-3 over at
 * most TG_HASH64_MAX_LEN bytes. The full 32-bit len is absorbed as a final
 * block so inputs differing in length past 255 bytes or in trailing zeros stay
 * distinct.
 *
 * Whole 8-byte words are read, including when 1 <= len < 8, so src must be
 * readable up to min(len, TG_HASH64_MAX_LEN) rounded up to a multiple of 8
 * bytes whenever len > 0.
 *
 * Empty input returns 0. Inputs of 1 to 8 bytes are returned verbatim, zero
 * extended, without mixing len or the key, so trailing zero bytes in those
 * inputs produce the same result.
 */
FUNC_INLINE __u64 tg_hash64(const __u8 *src, __u32 len, __u64 k0, __u64 k1)
{
	struct tg_hash64_ctx c;
	__u32 hlen = len;

	if (len == 0)
		return 0;
	if (len <= 8)
		return tg_hash64_load(src, 0, len);

	if (hlen > TG_HASH64_MAX_LEN)
		hlen = TG_HASH64_MAX_LEN;
	c.src = src;
	c.state = tg_siphash_init(k0, k1);
	c.hlen = hlen;

	loop(TG_HASH64_WORDS, tg_hash64_cb, &c, 0);
	tg_siphash_absorb(&c.state, (__u64)len);
	return tg_siphash_final(&c.state, TG_HASH64_TAG_BYTES);
}

#endif /* __V61_BPF_PROG */

#endif /* __HASH_H__ */
