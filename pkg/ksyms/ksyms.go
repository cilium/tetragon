// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package ksyms

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/option"

	lru "github.com/hashicorp/golang-lru/v2"
)

// https://docs.kernel.org/admin-guide/sysctl/kernel.html#kptr-restrict
const (
	kptrRestrictUnknown   = -1
	kptrRestrictNone      = 0
	kptrRestrictCapSyslog = 1
	kptrRestrictStrict    = 2
)

func KernelSymbols() (*Ksyms, error) {
	return NewKsyms(option.Config.ProcFS)
}

type ksym struct {
	addr uint64 // Can be 0 on systems with kptr_restrict set to 2
	name string
	ty   string
	kmod string
}

// Ksyms is a structure for kernel symbols
type Ksyms struct {
	table        []ksym
	fnCache      *lru.Cache[uint64, fnOffsetVal]
	fnAddrDenied bool
}

// FnOffset is a function location (function name + offset)
type FnOffset struct {
	SymName string
	Offset  uint64
}

// fnOffsetVal is used as a value in the FnOffset cache.
type fnOffsetVal struct {
	fnOffset *FnOffset
	err      error
}

// ToString returns a string representation of FnOffset
func (fo *FnOffset) ToString() string {
	return fmt.Sprintf("%s()+0x%x", fo.SymName, fo.Offset)
}

func (ksym *ksym) isFunction() bool {
	tyLow := strings.ToLower(ksym.ty)
	return tyLow == "w" || tyLow == "t"
}

// isUndefWeakModSym reports whether ksym is a zero-address weak symbol emitted
// for a loadable kernel module. Per kernel/module/kallsyms.c:elf_type(),
// undefined weak symbols (SHN_UNDEF) appear with type 'w' at address 0 even
// when kernel pointers are visible (e.g. Canonical Livepatch lkp_Ubuntu_*).
func (ksym *ksym) isUndefWeakModSym() bool {
	return ksym.addr == 0 && ksym.ty == "w" && ksym.kmod != ""
}

func getKptrRestrict(procfs string) int {
	p := procfs + "/sys/kernel/kptr_restrict"
	b, err := os.ReadFile(p)
	if err == nil {
		b = bytes.Trim(b, "\n")
		if val, err := strconv.Atoi(string(b)); err == nil {
			return val
		}
	}
	return kptrRestrictUnknown
}

// KptrRestricted returns true if kallsyms addresses are always hidden
// (kptr_restrict set to 2).
func KptrRestricted(procfs string) bool {
	return getKptrRestrict(procfs) == kptrRestrictStrict
}

// NewKsyms creates a new Ksyms structure (by reading procfs/kallsyms)
func NewKsyms(procfs string) (*Ksyms, error) {
	kallsymsFname := procfs + "/kallsyms"
	file, err := os.Open(kallsymsFname)
	if err != nil {
		return nil, fmt.Errorf("failed to open %q file: %w", kallsymsFname, err)
	}
	defer file.Close()

	err = nil
	var ksyms Ksyms
	s := bufio.NewScanner(file)
	needsSort := false
	fnAddr0Warned := false
	hasNonZeroFn := false
	hasUndefWeakModSym := false
	firstUndefWeakModSym := ""
	kptrRestrict := getKptrRestrict(procfs)

	for s.Scan() {
		txt := s.Text()
		fields := strings.Fields(txt)
		var sym ksym

		if len(fields) < 3 {
			logger.GetLogger().Warn("failed to parse kallsyms line", "line", txt)
			continue
		}

		if sym.addr, err = strconv.ParseUint(fields[0], 16, 64); err != nil {
			err = fmt.Errorf("failed to parse address %q: %w", fields[0], err)
			break
		}
		sym.ty = fields[1]
		sym.name = fields[2]

		// check if this symbol is part of a kmod
		if sym.isFunction() && len(fields) >= 4 {
			sym.kmod = strings.Trim(fields[3], "[]")
		}

		if sym.isFunction() {
			if sym.addr != 0 {
				hasNonZeroFn = true
			} else if sym.isUndefWeakModSym() {
				hasUndefWeakModSym = true
				if firstUndefWeakModSym == "" {
					firstUndefWeakModSym = sym.name
				}
			} else if !fnAddr0Warned {
				fnAddr0Warned = true
				// If we either failed to read kptr_restrict value,
				// or we read 2, try to proceed anyway.
				if kptrRestrict == kptrRestrictUnknown || kptrRestrict == kptrRestrictStrict {
					ksyms.fnAddrDenied = true
					logger.GetLogger().Warn(fmt.Sprintf("function %s reported at address 0", sym.name), "kptr_restrict", kptrRestrict)
				} else {
					// If address is 0 and kptr_restrict is either 0 or 1, error out.
					err = fmt.Errorf("function %s reported at address 0, insufficient permissions? kptr_restrict: %d", sym.name, kptrRestrict)
					break
				}
			}
		}

		if !needsSort && len(ksyms.table) > 0 {
			lastSym := ksyms.table[len(ksyms.table)-1]
			if lastSym.addr > sym.addr {
				needsSort = true
			}
		}

		ksyms.table = append(ksyms.table, sym)
	}

	if err == nil {
		err = s.Err()
	}

	if err == nil && hasUndefWeakModSym {
		if !hasNonZeroFn && !fnAddr0Warned {
			if kptrRestrict == kptrRestrictUnknown || kptrRestrict == kptrRestrictStrict {
				ksyms.fnAddrDenied = true
				logger.GetLogger().Warn(fmt.Sprintf("function %s reported at address 0", firstUndefWeakModSym), "kptr_restrict", kptrRestrict)
			} else {
				err = fmt.Errorf("function %s reported at address 0, insufficient permissions? kptr_restrict: %d", firstUndefWeakModSym, kptrRestrict)
			}
		} else if hasNonZeroFn {
			// Real kernel addresses are visible, so zero-address weak module
			// symbols are undefined weak references; drop them so they do not
			// pollute GetFnOffset or IsAvailable.
			filtered := ksyms.table[:0]
			needsSort = false
			for _, sym := range ksyms.table {
				if sym.isUndefWeakModSym() {
					continue
				}
				if !needsSort && len(filtered) > 0 && filtered[len(filtered)-1].addr > sym.addr {
					needsSort = true
				}
				filtered = append(filtered, sym)
			}
			ksyms.table = filtered
		}
	}

	if err != nil {
		if len(ksyms.table) == 0 {
			return nil, fmt.Errorf("no kernel symbols found: %w", err)
		}
		return nil, fmt.Errorf("error while parsing kallsyms: %w", err)
	}

	if needsSort {
		sort.Slice(ksyms.table[:], func(i1, i2 int) bool { return ksyms.table[i1].addr < ksyms.table[i2].addr })
	}

	fc, err := lru.New[uint64, fnOffsetVal](1024)
	if err == nil {
		ksyms.fnCache = fc
	} else {
		logger.GetLogger().Warn("failed to initialize kallsyms cache", logfields.Error, err)
	}

	return &ksyms, nil
}

// GetFnOffset -- returns the FnOffset for a given address
func (k *Ksyms) GetFnOffset(addr uint64) (*FnOffset, error) {
	if k == nil {
		return nil, errors.New("kernel symbols uninitialized")
	}

	// no cache
	if k.fnCache == nil {
		return k.getFnOffset(addr)
	}

	// cache hit
	if ret, ok := k.fnCache.Get(addr); ok {
		return ret.fnOffset, ret.err
	}

	// cache miss
	fnOffset, err := k.getFnOffset(addr)
	k.fnCache.Add(addr, fnOffsetVal{fnOffset: fnOffset, err: err})
	return fnOffset, err

}

// GetFnOffset -- retruns the FnOffset for a given address
func (k *Ksyms) getFnOffset(addr uint64) (*FnOffset, error) {
	if k.fnAddrDenied {
		return nil, errors.New("kernel symbols addresses are not available")
	}

	// address is before first symbol
	if k.table[0].addr > addr {
		return nil, fmt.Errorf("address %d is before first symbol %s@%d", addr, k.table[0].name, k.table[0].addr)
	}

	// binary search
	l, r := 0, len(k.table)-1

	for l < r {
		// prevents overflow
		m := l + ((r - l + 1) >> 1)
		if k.table[m].addr < addr {
			l = m
		} else {
			r = m - 1
		}
	}

	sym := k.table[l]
	if !sym.isFunction() {
		return nil, fmt.Errorf("unable to find function for addr 0x%x", addr)
	}

	return &FnOffset{
		SymName: sym.name,
		Offset:  addr - sym.addr,
	}, nil
}

// HasSymbol is a lighter alternative to KernelSymbols().IsAvailable(name). It
// scans the kallsyms file at path line by line and stops at the first symbol
// called name, without keeping the symbol table in memory.
func HasSymbol(path, name string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	want := []byte(name)
	s := bufio.NewScanner(f)
	for s.Scan() {
		// Each line is "<address> <type> <name>" with an optional "[<module>]".
		fields := bytes.Fields(s.Bytes())
		if len(fields) >= 3 && bytes.Equal(fields[2], want) {
			return true, nil
		}
	}
	return false, s.Err()
}

func (k *Ksyms) IsAvailable(name string) bool {
	for _, sym := range k.table {
		if sym.name == name {
			return true
		}
	}
	return false
}

func (k *Ksyms) GetKmod(name string) (string, error) {
	// This linear search is slow. But this only happens during the validation
	// of kprobe-based tracing polies. TODO: optimise if needed
	for _, s := range k.table {
		if s.name == name && s.kmod != "" {
			return s.kmod, nil
		}
	}
	return "", fmt.Errorf("symbol %s not found in kallsyms or is not part of a module", name)
}
