// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package tests

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	ebtf "github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"

	ec "github.com/cilium/tetragon/api/v1/tetragon/codegen/eventchecker"
	"github.com/cilium/tetragon/pkg/bpf"
	bc "github.com/cilium/tetragon/pkg/matchers/bytesmatcher"
	lc "github.com/cilium/tetragon/pkg/matchers/listmatcher"
	sm "github.com/cilium/tetragon/pkg/matchers/stringmatcher"
	tpath "github.com/cilium/tetragon/pkg/reader/path"
	"github.com/cilium/tetragon/pkg/testutils/byteorder"
	"github.com/cilium/tetragon/pkg/testutils/policytest"
)

// This file contains tests on kernel functions.

var _ = policytest.NewBuilder("kprobe-lseek").WithLabels("kprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if si.ParamValues["Hook"] == "fentries" {
			if !si.AgentInfo.Probes[bpf.Fentry] {
				return "fentry hook depends on fentry support"
			}
			return ""
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "Hook",
	Default: "kprobes",
	Values:  []any{"kprobes", "fentries"},
	Help:    "type of hook to use in the policy",
}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lseek-test"
spec:
  {{ .Hook }}:
  - call: "sys_lseek"
    return: false
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "lseek-pipe" }}
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	lseek := c.TestBinary("lseek-pipe")
	lseekChecker := ec.NewProcessKprobeChecker("lseek-checker").WithFunctionName(sm.Suffix("sys_lseek"))
	return &policytest.Scenario{
		Name:         "execute lseek and check events",
		Trigger:      policytest.NewCmdTrigger(lseek, "-1", "0", "4444"),
		EventChecker: ec.NewUnorderedEventChecker(lseekChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("kprobe-null-string").WithLabels("kprobes").WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kprobe-null-string"
spec:
  kprobes:
  - call: "security_sb_mount"
    syscall: false
    return: true
    args:
      - index: 0 # dev_name
        type: "string"
    returnArg:
      index: 0
      type: "int"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	myBin := c.TestBinary("null-mount")
	argChecker := ec.NewProcessKprobeChecker("kprobe-null-string").
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(myBin))).WithArgs(ec.NewKprobeArgumentListMatcher().
		WithOperator(lc.Ordered).
		WithValues(
			ec.NewKprobeArgumentChecker().WithErrorArg(ec.NewKprobeErrorChecker().WithMessage(sm.Full("Bad address for basic type"))),
		)).WithReturn(ec.NewKprobeArgumentChecker().WithIntArg(0))

	return &policytest.Scenario{
		Name:         "check null pointer passed for string argument",
		Trigger:      policytest.NewCmdTrigger(myBin).ExpectExitCode(0),
		EventChecker: ec.NewUnorderedEventChecker(argChecker),
	}
}).RegisterAtInit()

type fdWriteTrigger struct {
	dir  string
	path string
}

func (t *fdWriteTrigger) Trigger(_ context.Context) error {
	defer os.RemoveAll(t.dir)

	file, err := os.OpenFile(t.path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("open fd target: %w", err)
	}
	defer file.Close()

	if _, err := file.WriteString("hello fd\n"); err != nil {
		return fmt.Errorf("write fd target: %w", err)
	}
	return nil
}

var _ = policytest.NewBuilder("kprobe-fd-arg").
	WithLabels("kprobes").
	WithParameter(policytest.Parameter{
		Name:    "Hook",
		Default: "kprobes",
		Help:    "type of hook to use in the policy",
	}).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kprobe-fd-arg"
spec:
  {{ .Hook }}:
  - call: "sys_write"
    syscall: true
    args:
    - index: 0
      type: "fd"
    - index: 1
      type: "char_buf"
      sizeFromArgIndex: 2
    - index: 2
      type: "size_t"
    selectors:
    - matchArgs:
      - operator: Postfix
        index: 0
        values:
        - "/target"
`).AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
	dir, err := os.MkdirTemp("", "kprobe-fd-arg")
	if err != nil {
		return &policytest.Scenario{
			Name:    "failed to create temp dir",
			Trigger: policytest.NewCmdTrigger("/usr/bin/false"),
		}
	}
	filePath := filepath.Join(dir, "target")
	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		os.RemoveAll(dir)
		return &policytest.Scenario{
			Name:    "failed to create temp file",
			Trigger: policytest.NewCmdTrigger("/usr/bin/false"),
		}
	}
	st, err := os.Stat(filePath)
	if err != nil {
		os.RemoveAll(dir)
		return &policytest.Scenario{
			Name:    "failed to stat temp file",
			Trigger: policytest.NewCmdTrigger("/usr/bin/false"),
		}
	}
	permission := tpath.FilePathModeToStr(uint16(st.Mode() | syscall.S_IFREG))

	checker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Suffix("sys_write")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().
					WithPath(sm.Full(filePath)).
					WithPermission(sm.Full(permission)),
				),
				ec.NewKprobeArgumentChecker().WithBytesArg(bc.Full([]byte("hello fd\n"))),
				ec.NewKprobeArgumentChecker().WithSizeArg(9),
			))

	return &policytest.Scenario{
		Name:         "file retrieval through fd type",
		Trigger:      &fdWriteTrigger{dir: dir, path: filePath},
		EventChecker: ec.NewUnorderedEventChecker(checker),
	}
}).RegisterAtInit()

const (
	afAlgModuleName = "af_alg"
	afAlgType       = "hash"
	afAlgName       = "sha1"
)

type afAlgBindTrigger struct{}

func (afAlgBindTrigger) Trigger(_ context.Context) error {
	return triggerAFAlgBind()
}

func triggerAFAlgBind() error {
	fd, err := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		return fmt.Errorf("socket(AF_ALG): %w", err)
	}
	defer unix.Close(fd)

	if err := unix.Bind(fd, &unix.SockaddrALG{
		Type: afAlgType,
		Name: afAlgName,
	}); err != nil {
		return fmt.Errorf("bind(AF_ALG, %s/%s): %w", afAlgType, afAlgName, err)
	}
	return nil
}

func skipAFAlgBTFTypeModule(_ *policytest.SkipInfo) string {
	if !bpf.HasProgramLargeSize() {
		return "BTF resolve requires large BPF programs"
	}
	if err := triggerAFAlgBind(); err != nil {
		return err.Error()
	}

	spec, err := ebtf.LoadKernelModuleSpec(afAlgModuleName)
	if err != nil {
		return fmt.Sprintf("kernel module BTF for %s is not available: %s", afAlgModuleName, err)
	}

	var st *ebtf.Struct
	if err := spec.TypeByName("sockaddr_alg_new", &st); err != nil {
		return fmt.Sprintf("kernel module BTF type sockaddr_alg_new is not available: %s", err)
	}
	return ""
}

var _ = policytest.NewBuilder("kprobe-btf-type-module-af-alg-bind").
	WithLabels("kprobes").
	WithSkip(skipAFAlgBTFTypeModule).
	WithPolicyTemplate(fmt.Sprintf(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "btf-type-module-af-alg"
spec:
  kprobes:
  - call: "security_socket_bind"
    syscall: false
    args:
    - index: 1
      type: "uint16"
      label: "sockaddr_alg.salg_family"
      btfType: "sockaddr_alg_new"
      btfTypeModule: "%s"
      resolve: "salg_family"
    - index: 1
      type: "string"
      label: "sockaddr_alg.salg_type"
      btfType: "sockaddr_alg_new"
      btfTypeModule: "%s"
      resolve: "salg_type"
    - index: 1
      type: "string"
      label: "sockaddr_alg.salg_name"
      btfType: "sockaddr_alg_new"
      btfTypeModule: "%s"
      resolve: "salg_name"
`, afAlgModuleName, afAlgModuleName, afAlgModuleName)).
	AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
		checker := ec.NewProcessKprobeChecker("").
			WithFunctionName(sm.Full("security_socket_bind")).
			WithProcess(ec.NewProcessChecker().
				WithBinary(sm.Suffix(filepath.Base(os.Args[0])))).
			WithArgs(ec.NewKprobeArgumentListMatcher().
				WithOperator(lc.Ordered).
				WithValues(
					ec.NewKprobeArgumentChecker().
						WithUintArg(unix.AF_ALG).
						WithLabel(sm.Full("sockaddr_alg.salg_family")),
					ec.NewKprobeArgumentChecker().
						WithStringArg(sm.Full(afAlgType)).
						WithLabel(sm.Full("sockaddr_alg.salg_type")),
					ec.NewKprobeArgumentChecker().
						WithStringArg(sm.Full(afAlgName)).
						WithLabel(sm.Full("sockaddr_alg.salg_name")),
				))

		return &policytest.Scenario{
			Name:         "bind AF_ALG socket and check sockaddr_alg BTF module fields",
			Trigger:      afAlgBindTrigger{},
			EventChecker: ec.NewUnorderedEventChecker(checker),
		}
	}).RegisterAtInit()

func skipSubStringKfunc(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.SubStringKfuncProbe] {
		return "SubString operator requires bpf_strnstr kfunc and large BPF programs"
	}
	return ""
}

var _ = policytest.NewBuilder("kprobe-substring-linux-binprm").
	WithLabels("kprobes").
	WithSkip(skipSubStringKfunc).
	WithParameter(policytest.Parameter{
		Name:    "Hook",
		Default: "kprobes",
		Help:    "type of hook to use in the policy",
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "substring-linux-binprm"
spec:
  {{ .Hook }}:
  - call: "security_bprm_check"
    syscall: false
    args:
    - index: 0
      type: "linux_binprm"
    selectors:
    - matchArgs:
      - operator: SubString
        index: 0
        values:
        - "/i"
`).AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
	checker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_bprm_check")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithLinuxBinprmArg(ec.NewKprobeLinuxBinprmChecker().WithPath(sm.Suffix("/id"))),
			))

	return &policytest.Scenario{
		Name:         "SubString filter on linux_binprm matches /usr/bin/id",
		Trigger:      policytest.NewCmdTrigger("/usr/bin/id"),
		EventChecker: ec.NewUnorderedEventChecker(checker),
	}
}).RegisterAtInit()

// The file tests hook security_mmap_file, because clang LTO kernels inline
// security_file_open into its only caller and a probe on it never fires.
var _ = policytest.NewBuilder("kprobe-substring-file").
	WithLabels("kprobes").
	WithSkip(skipSubStringKfunc).
	WithParameter(policytest.Parameter{
		Name:    "Hook",
		Default: "kprobes",
		Help:    "type of hook to use in the policy",
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "substring-file"
spec:
  {{ .Hook }}:
  - call: "security_mmap_file"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchArgs:
      - operator: SubString
        index: 0
        values:
        - "/i"
`).AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
	checker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_mmap_file")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Suffix("/id"))),
			))

	return &policytest.Scenario{
		Name:         "SubString filter on file type matches /usr/bin/id",
		Trigger:      policytest.NewCmdTrigger("/usr/bin/id"),
		EventChecker: ec.NewUnorderedEventChecker(checker),
	}
}).RegisterAtInit()

type triggerSubStringFileTwoFilters struct{}

func (t *triggerSubStringFileTwoFilters) Trigger(_ context.Context) error {
	file, err := os.CreateTemp("", "test0-test1-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	mem, err := unix.Mmap(int(file.Fd()), 0, 1, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	return unix.Munmap(mem)
}

var _ = policytest.NewBuilder("kprobe-substring-file-two-filters").
	WithLabels("kprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if reason := skipSubStringKfunc(si); reason != "" {
			return reason
		}
		if si.ParamValues["AttachMode"] == "multi" && !si.AgentInfo.Probes[bpf.KprobeMultiProbe] {
			return "test requires kprobe multi"
		}
		return ""
	}).
	WithParameter(policytest.Parameter{
		Name:    "AttachMode",
		Default: "multi",
		Values:  []any{"multi", "single"},
		Help:    "kprobe attachment mode",
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "test"
spec:
  {{- if eq .AttachMode "single" }}
  options:
  - name: "disable-kprobe-multi"
    value: "1"
  {{- end }}
  kprobes:
  - call: security_mmap_file
    syscall: false
    args:
    - index: 0
      type: file
      label: "path"
    selectors:
    - matchArgs:
      - index: 0
        operator: "SubString"
        values:
        - test0
      - index: 0
        operator: "SubString"
        values:
        - test1
`).AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
	checker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_mmap_file")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithFileArg(ec.NewKprobeFileChecker().WithPath(sm.Contains("test0-test1-"))),
			))

	return &policytest.Scenario{
		Name:         "SubString filters on one file argument both match",
		Trigger:      &triggerSubStringFileTwoFilters{},
		EventChecker: ec.NewUnorderedEventChecker(checker),
	}
}).RegisterAtInit()

type triggerSubStringPath struct{}

func (t *triggerSubStringPath) Trigger(context context.Context) error {
	tmpDir, err := os.MkdirTemp("", "substring-path-test")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)
	testDir := tmpDir + "/match_id_test/inner_dir"
	return policytest.NewCmdTrigger("/usr/bin/mkdir", "-p", testDir).Trigger(context)
}

var _ = policytest.NewBuilder("kprobe-substring-path").
	WithLabels("kprobes").
	WithSkip(skipSubStringKfunc).
	WithParameter(policytest.Parameter{
		Name:    "Hook",
		Default: "kprobes",
		Help:    "type of hook to use in the policy",
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "substring-path"
spec:
  {{ .Hook }}:
  - call: "security_path_mkdir"
    syscall: false
    args:
    - index: 0
      type: "path"
    selectors:
    - matchArgs:
      - operator: SubString
        index: 0
        values:
        - "_id_"
`).AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
	checker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_path_mkdir")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithPathArg(ec.NewKprobePathChecker().WithPath(sm.Suffix("match_id_test"))),
			))

	return &policytest.Scenario{
		Name:         "SubString filter on path type matches directory with _id_ in name",
		Trigger:      &triggerSubStringPath{},
		EventChecker: ec.NewUnorderedEventChecker(checker),
	}
}).RegisterAtInit()

type triggerSubStringSharedMap struct{}

func (t *triggerSubStringSharedMap) Trigger(ctx context.Context) error {
	if err := policytest.NewCmdTrigger("/usr/bin/id").Trigger(ctx); err != nil {
		return err
	}
	return (&triggerSubStringPath{}).Trigger(ctx)
}

var _ = policytest.NewBuilder("kprobe-substring-shared-map").
	WithLabels("kprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if reason := skipSubStringKfunc(si); reason != "" {
			return reason
		}
		if si.ParamValues["AttachMode"] == "multi" && !si.AgentInfo.Probes[bpf.KprobeMultiProbe] {
			return "test requires kprobe multi"
		}
		return ""
	}).WithParameter(policytest.Parameter{
	Name:    "AttachMode",
	Default: "multi",
	Values:  []any{"multi", "single"},
	Help:    "kprobe attachment mode",
}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "substring-shared-map"
spec:
  {{- if eq .AttachMode "single" }}
  options:
  - name: "disable-kprobe-multi"
    value: "true"
  {{- end }}
  kprobes:
  - call: "security_bprm_check"
    syscall: false
    args:
    - index: 0
      type: "linux_binprm"
    selectors:
    - matchArgs:
      - operator: SubString
        index: 0
        values:
        - "/i"
  - call: "security_path_mkdir"
    syscall: false
    args:
    - index: 0
      type: "path"
    selectors:
    - matchArgs:
      - operator: SubString
        index: 0
        values:
        - "_id_"
`).AddScenario(func(_ *policytest.Conf) *policytest.Scenario {
	bprmChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_bprm_check")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithLinuxBinprmArg(ec.NewKprobeLinuxBinprmChecker().WithPath(sm.Suffix("/id"))),
			))

	pathChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Full("security_path_mkdir")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithPathArg(ec.NewKprobePathChecker().WithPath(sm.Suffix("match_id_test"))),
			))

	return &policytest.Scenario{
		Name:         "different substring selectors share a multi-kprobe map",
		Trigger:      &triggerSubStringSharedMap{},
		EventChecker: ec.NewUnorderedEventChecker(bprmChecker, pathChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("cel-mix-args-and-data").
	WithLabels("kprobes", "cel").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.MixBPFAndTailCallsProbe] {
			return "need kernel where we can mix bpf and tail calls"
		}
		return ""
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "lseek-42"
spec:
  kprobes:
  - call: "sys_lseek"
    syscall: true
    data:
    - source: current_task
      index: 0
      type: int
      resolve: cred.uid.val
    args:
    - index: 0
      type: "int"
    - index: 2
      type: "int"
    selectors:
    - matchActions:
      - action: Post
      matchCEL:
        expr: "arg0 == int32(-1) && data0 == arg1 + int32(42)"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	helper := c.TestBinary("test-helper")
	lseekChecker := ec.NewProcessKprobeChecker("lseek-checker").WithFunctionName(sm.Suffix("sys_lseek"))
	return &policytest.Scenario{
		Name:         "Trigger lseek policy mixing CEL expression with data and args",
		Trigger:      policytest.NewCmdTrigger(helper, "lseek_42"),
		EventChecker: ec.NewUnorderedEventChecker(lseekChecker),
	}
}).RegisterAtInit()

var _ = policytest.NewBuilder("kprobe-state").
	WithLabels("kprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
			return "matchStates requires large BPF program support"
		}
		return ""
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kprobe-state"
spec:
  state:
  - name: "test_state"
  kprobes:
  - call: "sys_lseek"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "test-helper" }}
      matchArgs: # ignore lseeks not triggered by us
      - index: 0
        operator: Equal
        values:
        - "-1"
      matchActions:
      - action: UpdateState
        state:
          name: "test_state"
          operator: Set
          value: "1"
      - action: NoPost
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "test-helper" }}
      matchStates:
      - name: "test_state"
        operator: Equal
        value: "1"
      matchActions:
      - action: UpdateState
        state:
          name: "test_state"
          operator: Delete
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	helper := c.TestBinary("test-helper")
	getcpuChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Suffix("sys_getcpu")).
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(helper)))
	postCnt := uint64(1)
	return &policytest.Scenario{
		Name: "share state between probes",
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			// The state does not exist until it is explicitly set.
			{Bin: helper, Args: []string{"getcpu"}},
			// The lseek probe creates the state with value 1, but doesn't post.
			{Bin: helper, Args: []string{"lseek", "-1", "0", "4444"}},
			// The getcpu probe matches state 1, posts an event, and deletes the state.
			{Bin: helper, Args: []string{"getcpu"}},
			// The deleted state no longer matches, so no event is posted.
			{Bin: helper, Args: []string{"getcpu"}},
		}).ExpectExitCodes([]int{0, 0, 0, 0}),
		EventChecker: ec.NewUnorderedEventChecker(getcpuChecker),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
		},
	}
}).RegisterAtInit()

// In multi-kprobe mode all the hooks of a policy share the match binaries maps, and every
// hook used to index them with its own selector index (0 here). As a result, the matchBinaries
// of one hook overrode the ones of the other, so that both hooks matched the same binary.
//
// Each hook matches a different binary, and the scenario expects one event per hook, coming
// from that hook's binary. Whichever way the override happens, one of the hooks ends up
// matching the other hook's binary, so its expected event is missing and the checker fails.
var _ = policytest.NewBuilder("kprobe-multi-match-binaries").
	WithLabels("kprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if si.ParamValues["AttachMode"] == "multi" && !si.AgentInfo.Probes[bpf.KprobeMultiProbe] {
			return "test requires kprobe multi"
		}
		return ""
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kprobe-multi-match-binaries"
spec:
  kprobes:
  - call: "sys_lseek"
    syscall: true
    args:
    - index: 2
      type: "int"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "test-helper" }}
      matchArgs:
      - index: 2
        operator: Equal
        values:
        - "4444"
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "getcpu" }}
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	helper := c.TestBinary("test-helper")
	getcpu := c.TestBinary("getcpu")
	lseekChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Suffix("sys_lseek")).
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(helper)))
	getcpuChecker := ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Suffix("sys_getcpu")).
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(getcpu)))
	postCnt := uint64(2)
	return &policytest.Scenario{
		Name: "matchBinaries of different kprobes do not override each other",
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			// matches only the sys_lseek selector (test-helper)
			*policytest.NewCmdTrigger(helper, "lseek", "-1", "0", "4444"),
			// matches only the sys_getcpu selector (getcpu)
			*policytest.NewCmdTrigger(getcpu),
		}).ExpectExitCodes([]int{0, 0}),
		EventChecker: ec.NewUnorderedEventChecker(lseekChecker, getcpuChecker),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
		},
	}
}).RegisterAtInit()

// scopedStatePolicy returns a policy in which lseek(-1, ...) sets a state with
// the given scope and getcpu posts an event if the state is set.
func scopedStatePolicy(name, scope string) string {
	return `
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "` + name + `"
spec:
  state:
  - name: "test_state"
    scope: ` + scope + `
  kprobes:
  - call: "sys_lseek"
    syscall: true
    args:
    - index: 0
      type: "int"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "test-helper" }}
      matchArgs: # ignore lseeks not triggered by us
      - index: 0
        operator: Equal
        values:
        - "-1"
      matchActions:
      - action: UpdateState
        state:
          name: "test_state"
          operator: Set
          value: "1"
      - action: NoPost
  - call: "sys_getcpu"
    syscall: true
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "test-helper" }}
      matchStates:
      - name: "test_state"
        operator: Equal
        value: "1"
`
}

func skipWithoutLargeProgs(si *policytest.SkipInfo) string {
	if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
		return "matchStates requires large BPF program support"
	}
	return ""
}

func getcpuEventChecker(helper string) *ec.ProcessKprobeChecker {
	return ec.NewProcessKprobeChecker("").
		WithFunctionName(sm.Suffix("sys_getcpu")).
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(helper)))
}

// In the scenarios below, test-helper runs all commands of one invocation on
// the same thread, except for commands with the "thread " prefix, which run
// on another thread of the same process.

var _ = policytest.NewBuilder("kprobe-state-process").
	WithLabels("kprobes").
	WithSkip(skipWithoutLargeProgs).
	WithPolicyTemplate(scopedStatePolicy("kprobe-state-process", "Process")).
	AddScenario(func(c *policytest.Conf) *policytest.Scenario {
		helper := c.TestBinary("test-helper")
		postCnt := uint64(1)
		return &policytest.Scenario{
			Name: "process state is shared by the threads of a process only",
			// The process sets the state. A child process, which runs while
			// the parent is alive, does not see it. Another thread of the
			// parent does: one event.
			Trigger:      policytest.NewCmdTrigger(helper, "lseek -1 0 0\nexec "+helper+" getcpu\nthread getcpu").ExpectExitCode(0),
			EventChecker: ec.NewUnorderedEventChecker(getcpuEventChecker(helper)),
			ActCountChecker: policytest.ActionCounts{
				Post: &postCnt,
			},
		}
	}).RegisterAtInit()

var _ = policytest.NewBuilder("kprobe-state-thread").
	WithLabels("kprobes").
	WithSkip(skipWithoutLargeProgs).
	WithPolicyTemplate(scopedStatePolicy("kprobe-state-thread", "Thread")).
	AddScenario(func(c *policytest.Conf) *policytest.Scenario {
		helper := c.TestBinary("test-helper")
		postCnt := uint64(1)
		return &policytest.Scenario{
			Name: "thread state is not shared between threads",
			// One thread sets the state. Another thread of the same process
			// does not see it, the thread that set it does: one event.
			Trigger:      policytest.NewCmdTrigger(helper, "lseek -1 0 0\nthread getcpu\ngetcpu").ExpectExitCode(0),
			EventChecker: ec.NewUnorderedEventChecker(getcpuEventChecker(helper)),
			ActCountChecker: policytest.ActionCounts{
				Post: &postCnt,
			},
		}
	}).RegisterAtInit()

var _ = policytest.NewBuilder("cel-byte-order").
	WithLabels("kprobes", "cel").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.MixBPFAndTailCallsProbe] {
			return "need kernel where we can mix bpf and tail calls"
		}
		return ""
	}).
	WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "connect-port-1234"
spec:
  kprobes:
  - call: "security_socket_connect"
    syscall: false
    args:
    - index: 1
      type: "uint16"
      btfType: "sockaddr_in"
      resolve: "sin_port"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "test-helper" }}
      matchActions:
      - action: Post
      matchCEL:
        expr: "ntohs(arg0) == uint16(1234u)"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	helper := c.TestBinary("test-helper")

	// sin_port holds the port in network byte order, so arg0 is not 1234: on a little-endian
	// host it reads as 53764. The policy only posts an event if ntohs() converted it back.
	connectChecker := ec.NewProcessKprobeChecker("connect-checker").
		WithFunctionName(sm.Full("security_socket_connect")).
		WithProcess(ec.NewProcessChecker().
			WithBinary(sm.Full(helper))).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(
				ec.NewKprobeArgumentChecker().WithUintArg(uint32(byteorder.HostToNetwork16(1234))),
			))

	// Connecting to a second port exercises the negative case: only the connect to port 1234
	// is expected to post an event, which the Post action count below checks.
	postCnt := uint64(1)
	return &policytest.Scenario{
		Name: "CEL byte order conversion matches a port in network byte order",
		Trigger: policytest.NewMultiCmdTrigger([]policytest.CmdTrigger{
			*policytest.NewCmdTrigger(helper, "connect", "127.0.0.1:1234"),
			*policytest.NewCmdTrigger(helper, "connect", "127.0.0.1:4321"),
		}),
		EventChecker: ec.NewUnorderedEventChecker(connectChecker),
		ActCountChecker: policytest.ActionCounts{
			Post: &postCnt,
		},
	}
}).RegisterAtInit()

// lseekPipeTrigger runs lseek-pipe once for each lseek(fd, off, SEEK_SET).
// The trigger doesn't set stdin, so os/exec gives it /dev/null. Seeking
// /dev/null always succeeds and leaves the position at 0, whatever the offset,
// so lseek on fd 0 returns 0, and on fd -1 it returns -EBADF. The offset only
// identifies the call for matchArgs.
func lseekPipeTrigger(bin string, calls ...[2]int) *policytest.MultiCmdTrigger {
	var triggers []policytest.CmdTrigger
	for _, call := range calls {
		triggers = append(triggers, *policytest.NewCmdTrigger(bin, strconv.Itoa(call[0]), strconv.Itoa(call[1]), "0"))
	}
	return policytest.NewMultiCmdTrigger(triggers)
}

func lseekReturnChecker(name, bin string, off, ret int64) *ec.ProcessKprobeChecker {
	return ec.NewProcessKprobeChecker(name).
		WithProcess(ec.NewProcessChecker().WithBinary(sm.Full(bin))).
		WithFunctionName(sm.Suffix("sys_lseek")).
		WithArgs(ec.NewKprobeArgumentListMatcher().
			WithOperator(lc.Ordered).
			WithValues(ec.NewKprobeArgumentChecker().WithLongArg(off))).
		WithReturn(ec.NewKprobeArgumentChecker().WithLongArg(ret))
}

func returnHookSkip(si *policytest.SkipInfo) string {
	if si.ParamValues["Hook"] == "fentries" {
		if !si.AgentInfo.Probes[bpf.Fentry] {
			return "fentry hook depends on fentry support"
		}
		if !si.AgentInfo.Probes[bpf.GetFuncRet] {
			return "fexit return values need the bpf_get_func_ret helper"
		}
	}
	return ""
}

var returnHookParam = policytest.Parameter{
	Name:    "Hook",
	Default: "kprobes",
	Values:  []any{"kprobes", "fentries"},
	Help:    "type of hook to use in the policy",
}

// A rateLimit in matchReturnActions keys on the arguments and the return
// value, so only calls where both repeat are rate limited.
var _ = policytest.NewBuilder("kprobe-return-rate-limit").WithLabels("kprobes").
	WithSkip(func(si *policytest.SkipInfo) string {
		if !si.AgentInfo.Probes[bpf.LargeProgsProbe] {
			return "rateLimit requires large programs"
		}
		return returnHookSkip(si)
	}).WithParameter(returnHookParam).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kprobe-return-rate-limit"
spec:
  {{ .Hook }}:
  - call: "sys_lseek"
    syscall: true
    return: true
    args:
    - index: 1
      type: "int64"
    returnArg:
      index: 0
      type: "int64"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "lseek-pipe" }}
      matchArgs:
      - index: 1
        operator: "Equal"
        values: ["4242", "4243"]
      matchReturnActions:
      - action: Post
        rateLimit: "1m"
        rateLimitScope: "global"
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("lseek-pipe")
	ebadf := -int64(unix.EBADF)
	posts := uint64(3)
	return &policytest.Scenario{
		Name: "repeat a call, then change only its return value, then only its arguments",
		Trigger: lseekPipeTrigger(bin,
			[2]int{-1, 4242}, [2]int{-1, 4242}, [2]int{-1, 4242},
			[2]int{0, 4242},
			[2]int{-1, 4243}),
		EventChecker: ec.NewUnorderedEventChecker(
			lseekReturnChecker("repeated", bin, 4242, ebadf),
			lseekReturnChecker("return value changed", bin, 4242, 0),
			lseekReturnChecker("arguments changed", bin, 4243, ebadf),
		),
		ActCountChecker: policytest.ActionCounts{Post: &posts},
	}
}).RegisterAtInit()

// With a return probe, a post is counted for the selector that matched on
// return, and not at all if no return selector matched.
var _ = policytest.NewBuilder("kprobe-return-post-stats").WithLabels("kprobes").
	WithSkip(returnHookSkip).WithParameter(returnHookParam).WithPolicyTemplate(`
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "kprobe-return-post-stats"
spec:
  {{ .Hook }}:
  - call: "sys_lseek"
    syscall: true
    return: true
    args:
    - index: 1
      type: "int64"
    returnArg:
      index: 0
      type: "int64"
    selectors:
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "lseek-pipe" }}
      matchArgs:
      - index: 1
        operator: "Equal"
        values: ["4242"]
      matchReturnArgs:
      - index: 0
        operator: "Equal"
        values: ["0"]
    - matchBinaries:
      - operator: In
        values:
        - {{ testBinary "lseek-pipe" }}
      matchArgs:
      - index: 1
        operator: "Equal"
        values: ["4242", "4243"]
      matchReturnArgs:
      - index: 0
        operator: "Equal"
        values: ["-9"]
`).AddScenario(func(c *policytest.Conf) *policytest.Scenario {
	bin := c.TestBinary("lseek-pipe")
	posts := uint64(2)
	return &policytest.Scenario{
		// The second call matches both selectors on entry, but only selector 1
		// on return. The third call matches selector 1 on entry, but no
		// selector on return.
		Name:    "count posts for the selector that matched on return",
		Trigger: lseekPipeTrigger(bin, [2]int{0, 4242}, [2]int{-1, 4242}, [2]int{0, 4243}),
		EventChecker: ec.NewUnorderedEventChecker(
			lseekReturnChecker("selector 0", bin, 4242, 0),
			lseekReturnChecker("selector 1", bin, 4242, -int64(unix.EBADF)),
		),
		ActCountChecker: policytest.ActionCounts{
			Post: &posts,
			SelectorPost: map[policytest.SelectorIndex]uint64{
				{Selector: 0}: 1,
				{Selector: 1}: 1,
			},
		},
	}
}).RegisterAtInit()
