// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package bpf

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	ebtf "github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/cilium/tetragon/pkg/arch"
	"github.com/cilium/tetragon/pkg/btf"
	"github.com/cilium/tetragon/pkg/kernels"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
)

type Feature struct {
	init     sync.Once
	detected bool
}

type FeatureKfuncs struct {
	mu sync.Mutex
	md map[string]bool
}

var (
	kprobeMulti                       Feature
	uprobeMulti                       Feature
	buildid                           Feature
	modifyReturn                      Feature
	modifyReturnSyscall               Feature
	linkPin                           Feature
	lsm                               Feature
	missedStatsKprobe                 Feature
	missedStatsKprobeMulti            Feature
	batchUpdate                       Feature
	uprobeRefCtrOffset                Feature
	auditLoginuid                     Feature
	uprobeRegsChange                  Feature
	uprobeImmediateCallerAddressAMD64 Feature
	kfuncs                            FeatureKfuncs
	mixBpfAndTailCalls                Feature
	getFuncRetHelper                  Feature
	fentry                            Feature
	ktimeGetBootNs                    Feature
	globalFuncArgTrusted              Feature
)

func HasOverrideHelper() bool {
	return features.HaveProgramHelper(ebpf.Kprobe, asm.FnOverrideReturn) == nil
}

func HasSignalHelper() bool {
	return features.HaveProgramHelper(ebpf.Kprobe, asm.FnSendSignal) == nil
}

func HasProbeWriteUserHelper() bool {
	return features.HaveProgramHelper(ebpf.Kprobe, asm.FnProbeWriteUser) == nil
}

// detectKtimeGetBootNs makes the check tg_get_ktime() makes through CO-RE:
// whether the BTF the loader uses has the typedef BPF_CALL_0() emits for the
// helper. Reading that BTF, not probing the kernel, keeps userspace on the
// clock BPF picks even when the BTF and the running kernel disagree.
func detectKtimeGetBootNs() bool {
	spec, err := btf.NewBTF()
	if err != nil {
		return false
	}

	var typedef *ebtf.Typedef
	return spec.TypeByName("btf_bpf_ktime_get_boot_ns", &typedef) == nil
}

func HasKtimeGetBootNs() bool {
	ktimeGetBootNs.init.Do(func() {
		ktimeGetBootNs.detected = detectKtimeGetBootNs()
	})
	return ktimeGetBootNs.detected
}

func HasTaskStorageHelper() bool {
	return features.HaveProgramHelper(ebpf.Kprobe, asm.FnTaskStorageGet) == nil
}

func HasIterTaskVMANew() bool {
	return hasKfunc("bpf_iter_task_vma_new")
}

// detectFentry checks if the kernel supports BPF fentry programs.
// On amd64, the program type check is sufficient (trampolines landed with it in 5.5).
// On other archs (e.g. arm64), trampolines came later than the program type, so we
// must load and attach a probe to verify support.
func detectFentry() bool {
	if runtime.GOARCH == "amd64" {
		return features.HaveProgramType(ebpf.Tracing) == nil
	}

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "probe_fentry",
		Type: ebpf.Tracing,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		AttachType: ebpf.AttachTraceFEntry,
		AttachTo:   "security_task_prctl",
		License:    "MIT",
	})
	if err != nil {
		return false
	}
	defer prog.Close()

	l, err := link.AttachTracing(link.TracingOptions{
		Program: prog,
	})
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func HasFentryProgram() bool {
	fentry.init.Do(func() {
		fentry.detected = detectFentry()
	})
	return fentry.detected
}

func detectKprobeMulti() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "probe_bpf_kprobe_multi_link",
		Type: ebpf.Kprobe,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		AttachType: ebpf.AttachTraceKprobeMulti,
		License:    "MIT",
	})
	if err != nil {
		return false
	}
	defer prog.Close()

	syms := []string{"vprintk"}
	opts := link.KprobeMultiOptions{Symbols: syms}

	link, err := link.KprobeMulti(prog, opts)
	if err != nil {
		return false
	}
	link.Close()
	return true
}

func HasKprobeMulti() bool {
	kprobeMulti.init.Do(func() {
		kprobeMulti.detected = detectKprobeMulti()
	})
	return kprobeMulti.detected
}

// detectUprobeMulti uses the cilium/ebpf feature test, which checks for
// uprobe_multi links without attaching to an instruction. Attaching to an
// arbitrary address, as done before, fails on arm64, where uprobes must be
// at instruction-aligned addresses, so uprobe_multi was never detected there.
func detectUprobeMulti() bool {
	return features.HaveBPFLinkUprobeMulti() == nil
}

func HasUprobeMulti() bool {
	uprobeMulti.init.Do(func() {
		uprobeMulti.detected = detectUprobeMulti()
	})
	return uprobeMulti.detected
}

func detectBuildId() bool {
	attr := &unix.PerfEventAttr{
		Type:        unix.PERF_TYPE_SOFTWARE,
		Config:      unix.PERF_COUNT_SW_BPF_OUTPUT,
		Bits:        unix.PerfBitWatermark | unix.PerfBitMmap | unix.PerfBitMmap2 | PerfBitBuildId,
		Sample_type: unix.PERF_SAMPLE_RAW,
		Wakeup:      1,
	}

	attr.Size = uint32(unsafe.Sizeof(*attr))
	fd, err := unix.PerfEventOpen(attr, -1, 0, -1, unix.PERF_FLAG_FD_CLOEXEC)
	if err == nil {
		unix.Close(fd)
		return true
	}
	return false
}

func HasBuildId() bool {
	buildid.init.Do(func() {
		buildid.detected = detectBuildId()
	})
	return buildid.detected
}

func detectModifyReturn() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "probe_fmod_ret",
		Type: ebpf.Tracing,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		AttachType: ebpf.AttachModifyReturn,
		License:    "MIT",
		AttachTo:   "security_task_prctl",
	})
	if err != nil {
		return false
	}
	defer prog.Close()

	link, err := link.AttachTracing(link.TracingOptions{
		Program: prog,
	})
	if err != nil {
		return false
	}
	link.Close()
	return true
}

func detectModifyReturnSyscall() (bool, error) {
	sysGetcpu, err := arch.AddSyscallPrefix("sys_getcpu")
	if err != nil {
		return false, fmt.Errorf("failed to add arch specific syscall prefix: %w", err)
	}
	logger.GetLogger().Debug("probing detectModifyReturnSyscall using " + sysGetcpu)
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "probe_sys_fmod_ret",
		Type: ebpf.Tracing,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		AttachType: ebpf.AttachModifyReturn,
		AttachTo:   sysGetcpu,
		License:    "MIT",
	})
	if err != nil {
		return false, fmt.Errorf("failed to load: %w", err)
	}
	defer prog.Close()

	link, err := link.AttachTracing(link.TracingOptions{
		Program: prog,
	})
	if err != nil {
		return false, fmt.Errorf("failed to attach: %w", err)
	}
	link.Close()
	return true, nil
}

func HasModifyReturn() bool {
	modifyReturn.init.Do(func() {
		modifyReturn.detected = detectModifyReturn()
	})
	return modifyReturn.detected
}

func HasModifyReturnSyscall() bool {
	modifyReturnSyscall.init.Do(func() {
		var err error
		modifyReturnSyscall.detected, err = detectModifyReturnSyscall()
		if err != nil {
			logger.GetLogger().Error("detect modify return syscall", logfields.Error, err)
		}
	})
	return modifyReturnSyscall.detected
}

func HasProgramLargeSize() bool {
	return features.HaveLargeInstructions() == nil
}

// detectLSM must check for the presence of the 'bpf' flag in
// /sys/kernel/security/lsm in addition to trying to attach a BPF LSM program
// because if the BPF LSM is not loaded, the program can be loaded on the kernel
// but will never be triggered.
func detectLSM() bool {
	if features.HaveProgramType(ebpf.LSM) != nil {
		return false
	}
	files, err := os.ReadDir("/sys/kernel/security")
	if err != nil {
		logger.GetLogger().Error("unable to read /sys/kernel/security directory", logfields.Error, err)
		return false
	}
	if len(files) == 0 {
		// Empty /sys/kernel/security means that securityfs is not mounted
		err := syscall.Mount("securityfs", "/sys/kernel/security", "securityfs", syscall.MS_RDONLY, "")
		if err != nil {
			logger.GetLogger().Error("failed to mount securityfs to /sys/kernel/security", logfields.Error, err)
			return false
		}
		defer func() {
			err := syscall.Unmount("/sys/kernel/security", 0)
			if err != nil {
				logger.GetLogger().Error("failed to unmount /sys/kernel/security", logfields.Error, err)
			}
		}()
	}
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		logger.GetLogger().Error("failed to read /sys/kernel/security/lsm", logfields.Error, err)
		return false
	}
	if strings.Contains(string(b), "bpf") {
		prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Name: "probe_lsm_file_open",
			Type: ebpf.LSM,
			Instructions: asm.Instructions{
				asm.Mov.Imm(asm.R0, 0),
				asm.Return(),
			},
			AttachTo:   "file_open",
			AttachType: ebpf.AttachLSMMac,
			License:    "Dual BSD/GPL",
		})
		if err != nil {
			logger.GetLogger().Error("failed to load LSM probe", logfields.Error, err)
			return false
		}
		defer prog.Close()

		link, err := link.AttachLSM(link.LSMOptions{
			Program: prog,
		})
		if err != nil {
			msg := "failed to attach LSM probe"
			if runtime.GOARCH == "arm64" {
				msg += ", you might be missing linux patch efc9909fdce0 (\"bpf, arm64: Add bpf trampoline for arm64\"). BPF LSM is supported since 5.7 but BPF trampolines for arm64 are available only since 6.0 in upstream kernels."
			}
			logger.GetLogger().Error(msg, logfields.Error, err)
			return false
		}
		link.Close()
		return true
	}

	return false
}

func HasLSMPrograms() bool {
	lsm.init.Do(func() {
		lsm.detected = detectLSM()
	})
	return lsm.detected
}

func detectLinkPin() (bool, error) {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "probe_bpf_kprobe",
		Type: ebpf.Kprobe,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "MIT",
	})
	if err != nil {
		return false, err
	}
	defer prog.Close()

	lnk, err := link.Kprobe("vprintk", prog, nil)
	if err != nil {
		return false, err
	}
	defer lnk.Close()

	if err := lnk.Pin(filepath.Join(GetMapRoot(), "test-link")); err != nil {
		return false, err
	}
	lnk.Unpin()
	return true, nil
}

func HasLinkPin() bool {
	linkPin.init.Do(func() {
		var err error

		linkPin.detected, err = detectLinkPin()
		if err != nil {
			logger.GetLogger().Error("detect link pin", logfields.Error, err)
		}
	})
	return linkPin.detected
}

func detectMissedStats() (bool, bool) {
	spec, err := btf.NewBTF()
	if err != nil {
		return false, false
	}

	// bpf_link_info
	var linkInfo *ebtf.Struct
	if err := spec.TypeByName("bpf_link_info", &linkInfo); err != nil {
		return false, false
	}

	if len(linkInfo.Members) < 4 {
		return false, false
	}

	// bpf_link_info::union
	m := linkInfo.Members[3]
	union, ok := m.Type.(*ebtf.Union)
	if !ok {
		return false, false
	}

	kprobe := false
	kprobeMulti := false

	hasField := func(st *ebtf.Struct, name string) bool {
		for _, m := range st.Members {
			if m.Name == name {
				return true
			}
		}
		return false
	}

	detectKprobeMulti := func(m ebtf.Member) bool {
		// bpf_link_info::kprobe_multi
		st, ok := m.Type.(*ebtf.Struct)
		if !ok {
			return false
		}
		// bpf_link_info::kprobe_multi::missed
		return hasField(st, "missed")
	}

	detectKprobe := func(m ebtf.Member) bool {
		// bpf_link_info::perf_event
		st, ok := m.Type.(*ebtf.Struct)
		if !ok {
			return false
		}

		if len(st.Members) < 2 {
			return false
		}

		// bpf_link_info::perf_event::union
		tm := st.Members[1]
		un, ok := tm.Type.(*ebtf.Union)
		if !ok {
			return false
		}

		for _, mu := range un.Members {
			// bpf_link_info::perf_event::kprobe
			if mu.Name == "kprobe" {
				st2, ok := mu.Type.(*ebtf.Struct)
				if !ok {
					return false
				}
				// bpf_link_info::perf_event::kprobe::missed
				return hasField(st2, "missed")
			}
		}
		return false
	}

	for _, m := range union.Members {
		switch m.Name {
		case "kprobe_multi":
			kprobeMulti = detectKprobeMulti(m)
		case "perf_event":
			kprobe = detectKprobe(m)
		}
	}

	return kprobe, kprobeMulti
}

func detectMissedStatsOnce() {
	missedStatsKprobe.init.Do(func() {
		kprobe, kprobeMulti := detectMissedStats()
		missedStatsKprobe.detected = kprobe
		missedStatsKprobeMulti.detected = kprobeMulti
	})
}

func HasMissedStatsPerfEvent() bool {
	detectMissedStatsOnce()
	return missedStatsKprobe.detected
}

func HasMissedStatsKprobeMulti() bool {
	detectMissedStatsOnce()
	return missedStatsKprobeMulti.detected
}

func hasBTFStructField(st *ebtf.Struct, name string) bool {
	for _, member := range st.Members {
		if member.Name == name {
			return true
		}
	}
	return false
}

func detectUprobeImmediateCallerAddressAMD64() bool {
	uprobeTask, err := btf.FindBTFStruct("uprobe_task")
	if err != nil {
		return false
	}

	// cfa7f3d2c526 ("perf,x86: avoid missing caller address in stack traces
	// captured in uprobe") added uprobe_task::auprobe.
	return hasBTFStructField(uprobeTask, "auprobe")
}

func HasUprobeImmediateCallerAddressAMD64() bool {
	uprobeImmediateCallerAddressAMD64.init.Do(func() {
		uprobeImmediateCallerAddressAMD64.detected = detectUprobeImmediateCallerAddressAMD64()
	})
	return uprobeImmediateCallerAddressAMD64.detected
}

func detectBatchAPI() bool {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		return false
	}
	defer m.Close()

	key := make([]uint32, 1)
	val := make([]uint32, 1)

	n, err := m.BatchUpdate(key, val, nil)
	if err != nil || n != 1 {
		return false
	}
	return true
}

func detectBatchAPIOnce() {
	batchUpdate.init.Do(func() {
		batchUpdate.detected = detectBatchAPI()
	})
}

func HasBatchAPI() bool {
	detectBatchAPIOnce()
	return batchUpdate.detected
}

var uprobeRefCtrOffsetPMUPath = "/sys/bus/event_source/devices/uprobe/format/ref_ctr_offset"

func detectUprobeRefCtrOffset() bool {
	if _, err := os.Stat(uprobeRefCtrOffsetPMUPath); err == nil {
		return true
	}
	return false
}

func detectUprobeRefCtrOffsetOnce() {
	uprobeRefCtrOffset.init.Do(func() {
		uprobeRefCtrOffset.detected = detectUprobeRefCtrOffset()
	})
}

func HasUprobeRefCtrOffset() bool {
	detectUprobeRefCtrOffsetOnce()
	return uprobeRefCtrOffset.detected
}

func detectAuditLoginuidOnce() {
	auditLoginuid.init.Do(func() {
		cfg := kernels.CONFIG_AUDITSYSCALL
		if kernels.MinKernelVersion("5.1") {
			cfg = kernels.CONFIG_AUDIT
		}
		if ok, errConfig := kernels.DetectConfig(cfg); ok {
			auditLoginuid.detected = true
		} else if _, errStat := os.Stat("/proc/self/loginuid"); errStat == nil {
			auditLoginuid.detected = true
		} else {
			if errConfig != nil {
				logger.GetLogger().Info("failed to detect config and to stat loginuid", "config_error", errConfig, "config", string(cfg), "stat_error", errStat)
			} else {
				logger.GetLogger().Info("failed to stat loginuid", logfields.Error, errStat)
			}
		}
	})
}

func HasAuditLoginuid() bool {
	detectAuditLoginuidOnce()
	return auditLoginuid.detected
}

func detectUprobeRegsChange() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "uprobe_regs",
		Type: ebpf.Kprobe,
		Instructions: asm.Instructions{
			asm.StoreImm(asm.R1, 0x0 /* change first register in context */, 0xdead, 8),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "MIT",
	})
	if err != nil {
		return false
	}
	prog.Close()
	return true
}

func detectGetFuncRetHelper() bool {
	sysGetcpu, err := arch.AddSyscallPrefix("sys_getcpu")
	if err != nil {
		return false
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       "probe_get_func_ret",
		Type:       ebpf.Tracing,
		AttachType: ebpf.AttachTraceFExit,
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, -8),
			asm.FnGetFuncRet.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License:  "GPL",
		AttachTo: sysGetcpu,
	})
	if err != nil {
		return false
	}
	prog.Close()
	return true
}

func detectUprobeRegsChangeOnce() {
	uprobeRegsChange.init.Do(func() {
		uprobeRegsChange.detected = detectUprobeRegsChange()
	})
}

func HasUprobeRegsChange() bool {
	detectUprobeRegsChangeOnce()
	return uprobeRegsChange.detected
}

func detectKfunc(name string) bool {
	spec, err := btf.NewBTF()
	if err != nil {
		return false
	}

	var fn *ebtf.Func
	if err := spec.TypeByName(name, &fn); err != nil {
		return false
	}

	// We used to check for 'bpf_kfunc' declaration tag, which is nice to
	// have but was introduced after kfuncs, so not all kernels have it.
	// It's enough to check function presence in kernel's BTF.

	return true
}

// hasKfunc returns true if the kernel has the kfunc name. It is private so
// that the kfuncs are always checked through the Has* functions of the
// FeatureProbes, e.g. HasCopyFromUserStr, and not by name.
func hasKfunc(name string) bool {
	// If we are using an external BTF file, the loader might poison the kfunc calls,
	// even if the kernel supports them.
	// The kfunc fixup logic in the loader ignores the BTF file that tetragon passes
	// to it and only uses BTF files located at hard-coded paths.
	if btfFilePath := btf.GetCachedBTFFile(); btfFilePath != "/sys/kernel/btf/vmlinux" {
		return false
	}

	kfuncs.mu.Lock()
	defer kfuncs.mu.Unlock()

	if kfuncs.md == nil {
		kfuncs.md = make(map[string]bool)
	}

	detected, ok := kfuncs.md[name]
	if !ok {
		detected = detectKfunc(name)
		kfuncs.md[name] = detected
	}
	return detected
}

// HasIterNum returns true if tetragon can use numeric iterators
// (bpf_iter_num_* kfuncs) in its BPF programs.
//
// We can't use numeric iterator until we get following fix from 6.9 kernel:
//
//	4f81c16f50ba bpf: Recognize that two registers are safe when their ranges match
//
// otherwise our loop code crosses 1mil instructions verifier limit.
func HasIterNum() bool {
	return hasKfunc("bpf_iter_num_new") && kernels.MinKernelVersion("6.9")
}

// HasSubStringKfunc returns true if the kernel supports the bpf_strnstr kfunc
// which is required for the SubString operator.
func HasSubStringKfunc() bool {
	return HasProgramLargeSize() && hasKfunc("bpf_strnstr")
}

// HasSubStringCaseKfunc returns true if the kernel supports the bpf_strncasestr kfunc
// which is required for the SubString operator.
func HasSubStringCaseKfunc() bool {
	return HasProgramLargeSize() && hasKfunc("bpf_strncasestr")
}

// HasCopyFromUserStr returns true if the kernel supports the bpf_copy_from_user_str kfunc
// which is required for many uprobe register-related tests.
func HasCopyFromUserStr() bool {
	return hasKfunc("bpf_copy_from_user_str")
}

// detectGlobalFuncArgTrusted checks for the 'arg:trusted' BTF decl tag on
// global function arguments (v6.9), by passing a trusted task pointer to a
// global function. Without the tag support the argument is treated as plain
// memory, and the call is rejected.
func detectGlobalFuncArgTrusted() bool {
	mainFn := &ebtf.Func{
		Name:    "probe_main",
		Type:    &ebtf.FuncProto{Return: &ebtf.Int{Name: "int", Size: 4, Encoding: ebtf.Signed}},
		Linkage: ebtf.GlobalFunc,
	}
	subFn := &ebtf.Func{
		Name: "probe_arg_trusted",
		Type: &ebtf.FuncProto{
			Return: &ebtf.Int{Name: "int", Size: 4, Encoding: ebtf.Signed},
			Params: []ebtf.FuncParam{
				{Name: "task", Type: &ebtf.Pointer{Target: &ebtf.Struct{Name: "task_struct"}}},
			},
		},
		Linkage:   ebtf.GlobalFunc,
		ParamTags: [][]string{{"arg:trusted"}},
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "probe_main",
		Type: ebpf.Kprobe,
		Instructions: asm.Instructions{
			ebtf.WithFuncMetadata(asm.FnGetCurrentTaskBtf.Call(), mainFn),
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.Call.Label("probe_arg_trusted"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
			ebtf.WithFuncMetadata(asm.Mov.Imm(asm.R0, 0), subFn).WithSymbol("probe_arg_trusted"),
			asm.Return(),
		},
		License: "GPL",
	})
	if err != nil {
		return false
	}
	prog.Close()
	return true
}

func detectGlobalFuncArgTrustedOnce() {
	globalFuncArgTrusted.init.Do(func() {
		globalFuncArgTrusted.detected = detectGlobalFuncArgTrusted()
	})
}

// HasGlobalFuncArgTrusted returns true if the kernel supports the
// 'arg:trusted' tag (v6.9) on global function arguments. Kernels supporting it
// also support 'arg:nonnull' (v6.8).
func HasGlobalFuncArgTrusted() bool {
	detectGlobalFuncArgTrustedOnce()
	return globalFuncArgTrusted.detected
}

// HasTaskIterAllProcs returns true if the kernel supports walking all the
// processes in the system with the open-coded task iterator, i.e.
// bpf_iter_task_new() with BPF_TASK_ITER_ALL_PROCS. Unlike the task iterator
// program type, it is not bound to the caller's pid namespace. The other
// kfuncs are the ones the startup process scan uses along with it, and the
// scan passes the iterated tasks to a global function with an 'arg:trusted'
// argument.
func HasTaskIterAllProcs() bool {
	return hasKfunc("bpf_iter_task_new") && hasKfunc("bpf_iter_num_new") &&
		hasKfunc("bpf_rcu_read_lock") && hasKfunc("bpf_task_from_pid") &&
		HasGlobalFuncArgTrusted()
}

func detectMixBpfAndTailCalls() bool {
	// create a tail call map
	tcMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.ProgramArray,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		fmt.Printf("#0 err=%+v\n", err)
		return false
	}
	defer tcMap.Close()

	// create a program
	tcProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.RawTracepoint,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "Dual BSD/GPL",
	})
	if err != nil {
		return false
	}
	defer tcProg.Close()

	// insert the program into the map
	err = tcMap.Update(new(uint32(0)), new(int32(tcProg.FD())), 0)
	if err != nil {
		return false
	}

	// create a program that does both a bpf-to-bpf call and a tail call
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.Call.Label("myfn"),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.LoadMapPtr(asm.R2, tcMap.FD()),
			asm.Mov.Imm(asm.R3, 0),
			asm.FnTailCall.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("myfn"),
			asm.Return(),
		},
		Type:    ebpf.RawTracepoint,
		License: "Dual BSD/GPL",
	})
	if err != nil {
		return false
	}
	defer prog.Close()
	return true
}

func detectMixBpfAndTailCallsOnce() {
	mixBpfAndTailCalls.init.Do(func() {
		mixBpfAndTailCalls.detected = detectMixBpfAndTailCalls()
	})
}

func DetectMixBpfAndTailCalls() bool {
	detectMixBpfAndTailCallsOnce()
	return mixBpfAndTailCalls.detected
}

func detectGetFuncRetHelperOnce() {
	getFuncRetHelper.init.Do(func() {
		getFuncRetHelper.detected = detectGetFuncRetHelper()
	})
}

func HasGetFuncRetHelper() bool {
	detectGetFuncRetHelperOnce()
	return getFuncRetHelper.detected
}

func LogFeatures() string {
	probeStr := func(p *FeatureProbe) string {
		return p.Name + ": " + strconv.FormatBool(p.Fn())
	}

	switch len(FeatureProbes) {
	case 0:
		return ""
	case 1:
		return probeStr(&FeatureProbes[0])
	}

	var bld strings.Builder
	bld.WriteString(probeStr(&FeatureProbes[0]))
	for _, p := range FeatureProbes[1:] {
		bld.WriteString(", " + probeStr(&p))
	}
	return bld.String()
}

type FeatureProbe struct {
	Name string
	Fn   func() bool
}

// FeatureProbes for each bpf feature tetragon probes. Use them to refer to a
// feature, instead of building a FeatureProbe from its name and function.
var (
	OverrideReturnFeature                    = FeatureProbe{OverrideReturnProbe, HasOverrideHelper}
	BuildIDFeature                           = FeatureProbe{BuildIDProbe, HasBuildId}
	KprobeMultiFeature                       = FeatureProbe{KprobeMultiProbe, HasKprobeMulti}
	UprobeMultiFeature                       = FeatureProbe{UprobeMultiProbe, HasUprobeMulti}
	FmodRetFeature                           = FeatureProbe{FmodRetProbe, HasModifyReturn}
	FmodRetSyscallFeature                    = FeatureProbe{FmodRetSyscallProbe, HasModifyReturnSyscall}
	SignalHelperFeature                      = FeatureProbe{SignalHelperProbe, HasSignalHelper}
	LargeProgsFeature                        = FeatureProbe{LargeProgsProbe, HasProgramLargeSize}
	LinkPinFeature                           = FeatureProbe{LinkPinProbe, HasLinkPin}
	LsmFeature                               = FeatureProbe{LsmProbe, HasLSMPrograms}
	MissedStatsKprobeMultiFeature            = FeatureProbe{MissedStatsKprobeMultiProbe, HasMissedStatsKprobeMulti}
	MissedStatsKprobeFeature                 = FeatureProbe{MissedStatsKprobeProbe, HasMissedStatsPerfEvent}
	BatchUpdateFeature                       = FeatureProbe{BatchUpdateProbe, HasBatchAPI}
	UprobeRefCtrOffsetFeature                = FeatureProbe{UprobeRefCtrOffsetProbe, HasUprobeRefCtrOffset}
	AuditLoginUIDFeature                     = FeatureProbe{AuditLoginUIDProbe, HasAuditLoginuid}
	ProbeWriteUserFeature                    = FeatureProbe{ProbeWriteUserProbe, HasProbeWriteUserHelper}
	UprobeRegsChangeFeature                  = FeatureProbe{UprobeRegsChangeProbe, HasUprobeRegsChange}
	UprobeImmediateCallerAddressAMD64Feature = FeatureProbe{UprobeImmediateCallerAddressAMD64Probe, HasUprobeImmediateCallerAddressAMD64}
	MixBPFAndTailCallsFeature                = FeatureProbe{MixBPFAndTailCallsProbe, DetectMixBpfAndTailCalls}
	FentryFeature                            = FeatureProbe{Fentry, HasFentryProgram}
	GetFuncRetFeature                        = FeatureProbe{GetFuncRet, HasGetFuncRetHelper}
	SubStringKfuncFeature                    = FeatureProbe{SubStringKfuncProbe, HasSubStringKfunc}
	CopyFromUserStrFeature                   = FeatureProbe{CopyFromUserStr, HasCopyFromUserStr}
	KtimeGetBootNsFeature                    = FeatureProbe{KtimeGetBootNsProbe, HasKtimeGetBootNs}
	TaskStorageGetFeature                    = FeatureProbe{TaskStorageGet, HasTaskStorageHelper}
	TaskIterAllProcsFeature                  = FeatureProbe{TaskIterAllProcs, HasTaskIterAllProcs}
	IterTaskVMANewFeature                    = FeatureProbe{IterTaskVMANew, HasIterTaskVMANew}
	SubStringCaseKfuncFeature                = FeatureProbe{SubStringCaseKfuncProbe, HasSubStringCaseKfunc}
)

// FeatureProbes lists all the feature probes, in the order they are logged
// and reported by GetInfo.
var FeatureProbes = []FeatureProbe{
	OverrideReturnFeature,
	BuildIDFeature,
	KprobeMultiFeature,
	UprobeMultiFeature,
	FmodRetFeature,
	FmodRetSyscallFeature,
	SignalHelperFeature,
	LargeProgsFeature,
	LinkPinFeature,
	LsmFeature,
	MissedStatsKprobeMultiFeature,
	MissedStatsKprobeFeature,
	BatchUpdateFeature,
	UprobeRefCtrOffsetFeature,
	AuditLoginUIDFeature,
	ProbeWriteUserFeature,
	UprobeRegsChangeFeature,
	UprobeImmediateCallerAddressAMD64Feature,
	MixBPFAndTailCallsFeature,
	FentryFeature,
	GetFuncRetFeature,
	SubStringKfuncFeature,
	CopyFromUserStrFeature,
	KtimeGetBootNsFeature,
	TaskStorageGetFeature,
	TaskIterAllProcsFeature,
	IterTaskVMANewFeature,
	SubStringCaseKfuncFeature,
}
