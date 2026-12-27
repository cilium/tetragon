
GCC ?= gcc

PROGS = sigkill-tester \
	capabilities-tester \
	namespace-tester \
	fork-tester \
	dup-tester \
	trigger-test-events \
	sigkill-unprivileged-user-ns-tester \
	nop \
	exit-leader \
	exit-tester \
	exit-code \
	uprobe-test-1 \
	uprobe-test-2 \
	lseek-pipe \
	threads-tester \
	bench-reader \
	threads-exit \
	enforcer-tester \
	enforcer-tester-32 \
	drop-privileges \
	getcpu \
	direct-write-tester \
	change-capabilities \
	user-stacktrace \
	test-helper \
	pause \
	raisesigkill \
	forks \
	capabilities-gained \
	follow_children_1 \
	usdt \
	capabilities-ioperm \
	usdt-override \
	usdt-resolve \
	uretprobe \
	uprobe-resolve \
	regs-override \
	usdt-args \
	uprobe-null \
	uprobe-caller \
	uprobe-simple \
	uprobe-selector-targets-1 \
	uprobe-selector-targets-2 \
	uprobe-execve \
	uprobe-arg-targets \
	uprobe-static-chain \
	uprobe-big-struct \
	pclntab-unstripped \
	pclntab-stripped \
	pclntab-pie-unstripped \
	pclntab-pie-stripped \
	pclntab-cgo-unstripped \
	pclntab-cgo-stripped \
	null-mount \
	resolve-nested-anon-struct \
	cel-regs-override

LIBS =	libuprobe.so \
	libuprobe-static-chain.so \
	libuprobe-arg-target-1.so \
	libuprobe-arg-target-2.so \
	libtester.so

# musl variants of some programs, to test musl specific code paths (e.g. the
# uprobe sopath override resolving libc through the program interpreter).
# They are built only if a musl toolchain is available, e.g. musl-gcc from
# Debian's musl-tools; tests using them are expected to skip otherwise.
MUSL_GCC ?= musl-gcc
ifneq ($(shell command -v $(MUSL_GCC) 2>/dev/null),)
PROGS += uprobe-simple-musl
LIBS += libuprobe-musl.so
endif

all: $(PROGS)
	chmod -R go-w .

%: %.c
	$(GCC) -Wall $< -o $@

bench-reader: bench-reader.c
	$(GCC) -Wall $< -o $@ -lpthread

threads-tester: threads-tester.c
	$(GCC) -Wall -fno-inline $< -o $@ -lpthread

threads-exit: threads-exit.c
	$(GCC) -Wall -fno-inline $< -o $@ -lpthread

capabilities-tester: capabilities-tester.c
	$(GCC) -Wall $< -o $@ -l:libcap.a

change-capabilities: change-capabilities.c
	$(GCC) -Wall $< -o $@ -l:libcap.a

exit-tester: exit-tester.c
	$(GCC) -Wall $< -o $@ -lpthread

sigkill-unprivileged-user-ns-tester: sigkill-unprivileged-user-ns-tester.c
	$(GCC) -Wall $< -o $@ -l:libcap.a

nop: nop.c
	$(GCC) -Wall $< -o $@ -lpthread

drop-privileges: drop-privileges.c
	$(GCC) -Wall $< -o $@ -lpthread

exit-leader: exit-leader.c
	$(GCC) -Wall $< -o $@ -lpthread

exit-code: exit-code.c
	$(GCC) -Wall $< -o $@ -lpthread

libuprobe.so: uprobe-lib.c uprobe-big-struct.h
	$(GCC) -Wall -fPIC $< -o $@ -shared

uprobe-selector-targets-1 uprobe-selector-targets-2: uprobe-selector-targets.c libuprobe.so
	$(GCC) -Wall $< -o $@ -L . -luprobe -Wl,-rpath,'$$ORIGIN'

libuprobe-musl.so: uprobe-lib.c uprobe-big-struct.h
	$(MUSL_GCC) -Wall -fPIC $< -o $@ -shared

uprobe-simple-musl: uprobe-simple.c libuprobe-musl.so
	$(MUSL_GCC) -Wall $< -o $@

libuprobe-static-chain.so: uprobe-static-chain.c
	$(GCC) -Wall -fPIC -DSTATIC_CHAIN_REPLACEMENT $< -o $@ -shared

uprobe-static-chain: uprobe-static-chain.c libuprobe-static-chain.so
	$(GCC) -Wall $< -o $@

uprobe-big-struct: uprobe-big-struct.c uprobe-big-struct.h libuprobe.so
	$(GCC) -Wall $< -o $@

libuprobe-arg-target-1.so libuprobe-arg-target-2.so: uprobe-arg-target-lib.c
	$(GCC) -Wall -fPIC -DTARGET_VALUE=$(patsubst libuprobe-arg-target-%.so,%,$@) $< -o $@ -shared

uprobe-arg-targets: uprobe-arg-targets.c libuprobe-arg-target-1.so libuprobe-arg-target-2.so
	$(GCC) -Wall $< -o $@

libtester.so: tester-lib.c
	$(GCC) -Wall -fPIC $< -o $@ -shared

uprobe-test-1: uprobe-test.c tester-lib.h libuprobe.so libtester.so
	$(GCC) -Wall $< -o $@ -L . -luprobe -ltester -Wl,-rpath,'$$ORIGIN'

uprobe-test-2: uprobe-test-1
	cp uprobe-test-1 uprobe-test-2

capabilities-gained: capabilities-gained.c
	$(GCC) -Wall $< -o $@ -l:libcap.a

usdt: usdt.c
	$(GCC) -Wall $< -o $@

usdt-args: usdt-args.c tester-lib.h libtester.so
	$(GCC) -Wall $< -o $@ -L . -ltester -Wl,-rpath,'$$ORIGIN'

capabilities-ioperm: capabilities-ioperm.c
	$(GCC) -Wall $< -o $@

usdt-override: usdt-override.c
	$(GCC) -Wall $< -O2 -o $@
	strip $@

usdt-resolve: usdt-resolve.c
	$(GCC) -ggdb3 -O2 -Wall $< -o $@
	pahole -J $@
	llvm-objcopy --dump-section .BTF=$@.btf.tmp $@
	llvm-objcopy -I binary -O elf64-x86-64 --rename-section .data=.BTF $@.btf.tmp $@.btf
	rm $@.btf.tmp

uprobe-resolve: uprobe-resolve.c tester-lib.h libtester.so
	$(GCC) -ggdb3 -O2 -Wall $< -o $@ -L . -ltester -Wl,-rpath,'$$ORIGIN'
	pahole -J $@
	llvm-objcopy --dump-section .BTF=$@.btf.tmp $@
	llvm-objcopy -I binary -O elf64-x86-64 --rename-section .data=.BTF $@.btf.tmp $@.btf
	rm $@.btf.tmp

# Use a custom linker script (buildid-first.ld) to ensure that the first note section
# is the buildID section. Only kernels containing the following patch look further than
# the first note section for the buildID. This patch is available in upstream kernels >=5.9.
uprobe-caller: uprobe-caller.c libuprobe.so
	# https://github.com/torvalds/linux/commit/b33164f2bd1cedb094c32cb466287116164457ae
	$(GCC) -ggdb3 -O0 -Wall -fcf-protection=none -fno-omit-frame-pointer $< -o $@ -L . -luprobe -Wl,-rpath,'$$ORIGIN' -Wl,-T,buildid-first.ld
	pahole -J $@
	llvm-objcopy --dump-section .BTF=$@.btf.tmp $@
	llvm-objcopy -I binary -O elf64-x86-64 --rename-section .data=.BTF $@.btf.tmp $@.btf
	rm $@.btf.tmp

uprobe-null: uprobe-null.c
	$(GCC) -ggdb3 -O2 -Wall $< -o $@
	pahole -J $@
	llvm-objcopy --dump-section .BTF=$@.btf.tmp $@
	llvm-objcopy -I binary -O elf64-x86-64 --rename-section .data=.BTF $@.btf.tmp $@.btf
	rm $@.btf.tmp

resolve-nested-anon-struct: resolve-nested-anon-struct.c
	$(GCC) -ggdb3 -O2 -Wall $< -o $@
	pahole -J $@
	llvm-objcopy --dump-section .BTF=$@.btf.tmp $@
	llvm-objcopy -I binary -O elf64-x86-64 --rename-section .data=.BTF $@.btf.tmp $@.btf
	rm $@.btf.tmp

regs-override: regs-override.c
	$(GCC) -Wall -fcf-protection=none $< -o $@

uretprobe: uretprobe.c
	$(GCC) -Wall $< -O2 -o $@

# NB: compile the 32 bit version of enforcer-tester statically so that we don't
# need additional libraries in the VMs
enforcer-tester-32: enforcer-tester.c
ifeq ($(shell uname -m),x86_64)
	$(GCC) -Wall -m32 -static $< -o $@
else ifeq ($(shell uname -m),aarch64)
	arm-linux-gnueabihf-gcc -Wall -static $< -o $@
else
	$(error unsupported arch)
endif

lseek-pipe: FORCE
	go build -o lseek-pipe ./go/lseek-pipe

getcpu: FORCE
	go build -o $@ ./go/getcpu

getcpu-i386: FORCE
	GOARCH=386 go build -o $@ ./go/getcpu

user-stacktrace: FORCE
	go build -o user-stacktrace ./go/user-stacktrace

test-helper: FORCE
	go build -o test-helper ./go/test-helper

pclntab-unstripped: FORCE
	go build -o $@ ./go/pclntab-test

pclntab-stripped: FORCE
	go build -ldflags='-s -w' -o $@ ./go/pclntab-test

pclntab-pie-unstripped: FORCE
	CGO_ENABLED=0 go build -buildmode=pie -o $@ ./go/pclntab-test

pclntab-pie-stripped: FORCE
	CGO_ENABLED=0 go build -buildmode=pie -ldflags='-s -w' -o $@ ./go/pclntab-test

pclntab-cgo-unstripped: FORCE
	CGO_ENABLED=1 go build -o $@ ./go/pclntab-cgo-test

pclntab-cgo-stripped: FORCE
	CGO_ENABLED=1 go build -ldflags='-s -w' -o $@ ./go/pclntab-cgo-test

.PHONY: clean
clean:
	rm -f $(PROGS) $(LIBS) *.btf

OTHER_FILES = resolve-nested-anon-struct.btf uprobe-resolve.btf

# Used by top-level Makefile to create a tester-progs tarball
.PHONY: all-files
all-files:
	@echo $(PROGS) $(LIBS) $(OTHER_FILES)

FORCE:
