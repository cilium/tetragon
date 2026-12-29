// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package program

import (
	"bufio"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/cilium/tetragon/pkg/kernels"
	"github.com/cilium/tetragon/pkg/option"
)

// Cache the decision so the shared, frozen rodata map and every
// subsequently loaded program use the same value.
var ksymsMissing = sync.OnceValue(func() bool {
	// Keep the conservative fallback when data symbols are omitted.
	all, err := kernels.DetectConfig(kernels.CONFIG_KALLSYMS_ALL)
	if err == nil && !all {
		return true
	}

	// arm64 reads the task's preempt count and s390 uses a weak kfunc.
	// Neither architecture requires an x86 preempt-count variable.
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "386" {
		return false
	}

	// Don't burden callers with errors here; a failure indicates a larger problem.
	file, err := os.Open(option.Config.ProcFS + "/kallsyms")
	if err != nil {
		return true
	}
	defer file.Close()

	// x86 kernels use either __preempt_count or pcpu_hot. Optional layout
	// markers are allowed to be absent, as in interrupt_context_level().
	s := bufio.NewScanner(file)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 3 && (fields[2] == "__preempt_count" || fields[2] == "pcpu_hot") {
			return false
		}
	}
	// An absent symbol or a failed scan both select the fallback.
	return true
})

// KsymsMissing reports whether context-helper symbols are missing from the
// running kernel's kallsyms. Inconclusive probes are treated as missing symbols.
func KsymsMissing() bool {
	return ksymsMissing()
}

// handleKsyms strips ksym references from spec when the symbols are missing.
// KSYMS_MISSING in the shared rodata config makes the bpf code skip them.
func handleKsyms(spec *ebpf.CollectionSpec) {
	if KsymsMissing() {
		stripKsymRefs(spec)
	}
}

// Replaces all loads of ksym variables (ld_imm64 instructions referencing
// .ksyms BTF Var) with plain 'rX = 0' loads. The new instruction carries
// no ksym metadata, so the library does not try to resolve the symbol in
// kallsyms. Kfuncs (.ksyms BTF Func) are not touched.
func stripKsymRefs(spec *ebpf.CollectionSpec) {
	var ds *btf.Datasec

	if spec.Types == nil || spec.Types.TypeByName(".ksyms", &ds) != nil {
		return
	}

	names := map[string]struct{}{}
	for _, vsi := range ds.Vars {
		if v, ok := vsi.Type.(*btf.Var); ok {
			names[v.Name] = struct{}{}
		}
	}

	for _, prog := range spec.Programs {
		for i, ins := range prog.Instructions {
			if !ins.OpCode.IsDWordLoad() {
				continue
			}
			if _, ok := names[ins.Reference()]; !ok {
				continue
			}
			// Replace all ksym loads with zero value, all ksym vars are used
			// only when KSYMS_MISSING is not set, so the zero value is
			// never used.
			prog.Instructions[i] = asm.LoadImm(ins.Dst, 0, asm.DWord).
				WithSymbol(ins.Symbol()).
				WithSource(ins.Source())
		}
	}
}
