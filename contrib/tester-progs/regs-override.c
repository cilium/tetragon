#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __naked __attribute__((naked))
#define noinline __attribute__((noinline))
#if defined(__clang__)
#define notailcall __attribute__((disable_tail_calls))
#else
#define notailcall __attribute__((optimize("no-optimize-sibling-calls")))
#endif

#if defined(__x86_64__)
static __naked int test_1()
{
	asm(
		"push   %rbp\n"         /* +0  55             */
		"mov    %rsp,%rbp\n"    /* +1  48 89 e5       */
		"mov    $0x1,%eax\n"    /* +4  b8 01 00 00 00 */
		"mov    $0x3,%eax\n"    /* +9  b8 03 00 00 00 */
		"pop    %rbp\n"         /* +14 5d             */
		"ret\n"                 /* +15 c3             */
	);


}
#elif defined(__aarch64__)
int test_1();
__asm__ (
    ".global test_1\n"
    ".type test_1, %function\n"
    "test_1:\n"
  	"stp     x29, x30, [sp, #-16]!\n"
	"mov     x29, sp\n"
	"mov     w0, #0x1\n"
	"mov     w0, #0x3\n"
	"ldp     x29, x30, [sp], #16\n"
	"ret\n"
	".size test_1, .-test_1\n"
);
#endif

#if defined(__x86_64__)
static __naked unsigned long test_2()
{
	asm(
		"push   %rbp\n"                        /* +0  55                            */
		"mov    %rsp,%rbp\n"                   /* +1  48 89 e5                      */
		"mov    $0xdeadbeefdeadbeef,%rax\n"    /* +4  48 b8 00 00 00 00 ef be ad de */
		"pop    %rbp\n"                        /* +14 5d                            */
		"ret\n"                                /* +15 c3                            */
	);
}
#elif defined(__aarch64__)
unsigned long test_2();
__asm__ (
    ".global test_2\n"
    ".type test_2, %function\n"
    "test_2:\n"
  	"stp	x29, x30, [sp, #-16]!\n"
	"mov	x29, sp\n"
	"ldr	x0, =0xdeadbeefdeadbeef\n"
	"ldp	x29, x30, [sp], #16\n"
	"ret\n"
	".size test_2, .-test_2\n"
);
#endif

static const char *test_3_string __attribute__((used)) = "test_3_string_CASE";

#if defined(__x86_64__)
static __naked unsigned long test_3()
{
	asm volatile (
		"push   %%rbp\n"                       /* +0  55                            */
		"mov    %%rsp, %%rbp\n"                /* +1  48 89 e5                      */
		"mov    %[str], %%rdi\n"               /* +4  48 8b 3d 96 2e 00 00          */
		"pop    %%rbp\n"                       /* +11 5d                            */
		"mov    $0x0,%%rax\n"                  /* +12 48 c7 c0 00 00 00 00          */
		"mov    $0xff,%%rax\n"                 /* +19 48 c7 c0 ff 00 00 00          */
		"ret\n"                                /* +26 c3                            */
		:
		: [str] "m" (test_3_string)
	);
}
#elif defined(__aarch64__)
unsigned long test_3();
__asm__ (
    ".text\n"                                        /* asm follows a .data definition, force back to .text */
    ".global test_3\n"
    ".type test_3, %function\n"
    "test_3:\n"
	"adrp	x1, test_3_string\n"                 /* +0  load the string pointer into x1 */
	"ldr	x1, [x1, #:lo12:test_3_string]\n"    /* +4                                  */
	"mov	x0, #0x0\n"                          /* +8                                  */
	"mov	x0, #0xff\n"                         /* +12                                 */
	"ret\n"                                      /* +16                                 */
    ".size test_3, .-test_3\n"
);
#else
static unsigned long test_3()
{
	return 0;
}
#endif

static volatile int return_body_ran;

/* Returns depth after calling itself depth times, so each call returns its own
 * argument. notailcall keeps the compiler from turning the recursion into a
 * loop or tail calls, which would leave one frame and one return for all the
 * calls.
 */
static noinline notailcall int test_recurse(int depth)
{
	if (depth <= 0)
		return 0;
	return test_recurse(depth - 1) + 1;
}

static noinline const char *test_return_string(const char *value)
{
	return_body_ran = 1;
	return value;
}

int main(int argc, char **argv)
{
	unsigned long val;
	int num;

	if (argc < 2)
		return -1;

	num = atoi(argv[1]);
	switch (num) {
	case 1:
		return test_1();
	case 2:
		if (argc != 3)
			return -1;
		val = strtoul(argv[2], NULL, 0);
		return test_2() == val ? 0 : -1;
	case 3:
		return test_3();
	case 4: {
		const char *value;

		if (argc != 4)
			return -1;
		value = test_return_string(argv[2]);
		if (!return_body_ran)
			return -1;
		if (!strcmp(argv[3], "NULL"))
			return value == NULL ? 0 : -1;
		return value && !strcmp(value, argv[3]) ? 0 : -1;
	}
	case 5: {
		int depth;

		if (argc != 3)
			return -1;
		depth = atoi(argv[2]);
		return test_recurse(depth) == depth ? 0 : -1;
	}
	}

	return -1;
}
