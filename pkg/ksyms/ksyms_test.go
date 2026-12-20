// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package ksyms

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetFnOffset(t *testing.T) {
	ksyms := &Ksyms{
		table: []ksym{
			{addr: 0x100, name: "addr1", ty: "t"},
			{addr: 0x200, name: "addr2", ty: "t"},
			{addr: 0x300, name: "addr3", ty: "w"},
			{addr: 0x400, name: "addr4", ty: "t"},
			{addr: 0x500, name: "addr5", ty: "t"},
			{addr: 0x600, name: "addr6", ty: "t"},
			{addr: 0x700, name: "addr7", ty: "t"},
			{addr: 0x800, name: "addr8", ty: "t"},
			{addr: 0x900, name: "addr9", ty: "t"},
			{addr: 0xa00, name: "addr10", ty: "t"},
		},
	}

	tests := []struct {
		name    string
		addr    uint64
		wantErr bool
		want    FnOffset
	}{
		{
			name: "valid first address",
			addr: 0x100,
			want: FnOffset{SymName: "addr1", Offset: 0},
		},
		{
			name: "addr 0x110",
			addr: 0x110,
			want: FnOffset{SymName: "addr1", Offset: 0x10},
		},
		{
			name: "addr 0x410",
			addr: 0x410,
			want: FnOffset{SymName: "addr4", Offset: 0x10},
		},
		{
			name: "addr 0x50f",
			addr: 0x50f,
			want: FnOffset{SymName: "addr5", Offset: 0xf},
		},
		{
			name: "addr 0x550",
			addr: 0x550,
			want: FnOffset{SymName: "addr5", Offset: 0x050},
		},
		{
			name: "addr 0x900",
			addr: 0x900,
			want: FnOffset{SymName: "addr8", Offset: 0x100},
		},
		{
			name:    "address is before first symbol",
			addr:    0x090,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ksyms.getFnOffset(tt.addr)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Unexpected error: %v", err)
			}
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error: %v", err)
				}
				return
			}
			if got.SymName != tt.want.SymName {
				t.Fatalf("Symbol name (%v) did not match expected value (%v) for %v", got.SymName, tt.want.SymName, tt.name)
			}
			if got.Offset != tt.want.Offset {
				t.Fatalf("Symbol offset (%x) did not match expected value (%x) for %v", got.Offset, tt.want.Offset, tt.name)
			}
		})
	}
}

func TestHasSymbol(t *testing.T) {
	const kallsyms = `ffffffff81000000 T _stext
ffffffff81001000 t do_one_initcall
ffffffff81234560 T acct_process
ffffffff81234570 T disassociate_ctty_x
ffffffffc0a01000 t mod_helper	[some_module]
ffffffffc0a02000 T acct_process_mod	[some_module]
`
	path := filepath.Join(t.TempDir(), "kallsyms")
	if err := os.WriteFile(path, []byte(kallsyms), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		symbol string
		want   bool
	}{
		{"present", "acct_process", true},
		{"present, first line", "_stext", true},
		{"present in a module", "mod_helper", true},
		{"absent", "disassociate_ctty", false},
		{"shorter name is not a match", "acct", false},
		{"longer name is not a match", "acct_process_mod2", false},
		{"address is not a symbol", "ffffffff81234560", false},
		{"type is not a symbol", "T", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := HasSymbol(path, tc.symbol)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("HasSymbol(%q) = %v, want %v", tc.symbol, got, tc.want)
			}
		})
	}
}

func TestHasSymbolIgnoresMalformedLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kallsyms")
	content := "garbage\n\nffffffff81000000 T\nffffffff81234560 T acct_process\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := HasSymbol(path, "acct_process")
	if err != nil {
		t.Fatal(err)
	}
	if !got {
		t.Fatal("HasSymbol(acct_process) = false, want true")
	}
}

func TestHasSymbolMissingFile(t *testing.T) {
	if _, err := HasSymbol(filepath.Join(t.TempDir(), "does-not-exist"), "acct_process"); err == nil {
		t.Fatal("HasSymbol on a missing file returned no error")
	}
}

func TestNewKsymsLivepatchWeakModuleSymbols(t *testing.T) {
	writeProcFS := func(t *testing.T, kptrRestrict, kallsyms string) string {
		t.Helper()
		dir := t.TempDir()
		kptrDir := filepath.Join(dir, "sys", "kernel")
		if err := os.MkdirAll(kptrDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(kptrDir, "kptr_restrict"), []byte(kptrRestrict+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "kallsyms"), []byte(kallsyms), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("kptr_restrict=1 ignores undefined weak module symbols after real functions", func(t *testing.T) {
		const kallsyms = `ffffffff81000000 T _stext
ffffffff81200000 T security_bprm_check
ffffffffc0a01000 w defined_weak_fn	[lkp_Ubuntu_7_0_0_31_31_generic_123]
0000000000000000 w mgmt_powering_down	[lkp_Ubuntu_7_0_0_31_31_generic_123]
0000000000000000 v some_weak_obj	[lkp_Ubuntu_7_0_0_31_31_generic_123]
0000000000000000 a some_abs	[lkp_Ubuntu_7_0_0_31_31_generic_123]
`
		ks, err := NewKsyms(writeProcFS(t, "1", kallsyms))
		if err != nil {
			t.Fatalf("NewKsyms failed: %v", err)
		}
		if ks.fnAddrDenied {
			t.Fatal("expected fnAddrDenied to be false")
		}
		if !ks.IsAvailable("security_bprm_check") {
			t.Fatal("expected security_bprm_check to be available")
		}
		if !ks.IsAvailable("defined_weak_fn") {
			t.Fatal("expected defined_weak_fn to be available")
		}
		if ks.IsAvailable("mgmt_powering_down") {
			t.Fatal("expected undefined weak module symbol mgmt_powering_down to be filtered out")
		}
		fo, err := ks.GetFnOffset(0xffffffff81200010)
		if err != nil {
			t.Fatalf("GetFnOffset failed: %v", err)
		}
		if fo.SymName != "security_bprm_check" || fo.Offset != 0x10 {
			t.Fatalf("GetFnOffset = %+v, want security_bprm_check+0x10", fo)
		}
		if _, err := ks.GetFnOffset(0x10); err == nil {
			t.Fatal("expected GetFnOffset(0x10) to fail rather than resolving to undefined weak symbol")
		}
	})

	t.Run("kptr_restrict=1 ignores undefined weak module symbol appearing first", func(t *testing.T) {
		const kallsyms = `0000000000000000 w mgmt_powering_down	[lkp_Ubuntu_7_0_0_31_31_generic_123]
ffffffff81000000 T _stext
ffffffff81200000 T security_bprm_check
`
		ks, err := NewKsyms(writeProcFS(t, "1", kallsyms))
		if err != nil {
			t.Fatalf("NewKsyms failed: %v", err)
		}
		if ks.fnAddrDenied {
			t.Fatal("expected fnAddrDenied to be false")
		}
		if ks.IsAvailable("mgmt_powering_down") {
			t.Fatal("expected undefined weak module symbol mgmt_powering_down to be filtered out")
		}
		if !ks.IsAvailable("security_bprm_check") {
			t.Fatal("expected security_bprm_check to be available")
		}
		fo, err := ks.GetFnOffset(0xffffffff81200010)
		if err != nil {
			t.Fatalf("GetFnOffset failed: %v", err)
		}
		if fo.SymName != "security_bprm_check" || fo.Offset != 0x10 {
			t.Fatalf("GetFnOffset = %+v, want security_bprm_check+0x10", fo)
		}
	})

	t.Run("kptr_restrict=1 unprivileged still fails", func(t *testing.T) {
		const kallsyms = `0000000000000000 w mgmt_powering_down	[lkp_Ubuntu_7_0_0_31_31_generic_123]
0000000000000000 T _stext
0000000000000000 T security_bprm_check
`
		_, err := NewKsyms(writeProcFS(t, "1", kallsyms))
		if err == nil {
			t.Fatal("expected NewKsyms to fail when all addresses are 0 under kptr_restrict=1")
		}
		if !strings.Contains(err.Error(), "insufficient permissions? kptr_restrict: 1") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("kptr_restrict=2 keeps symbols and sets fnAddrDenied", func(t *testing.T) {
		const kallsyms = `0000000000000000 w mgmt_powering_down	[lkp_Ubuntu_7_0_0_31_31_generic_123]
0000000000000000 T _stext
0000000000000000 T security_bprm_check
`
		ks, err := NewKsyms(writeProcFS(t, "2", kallsyms))
		if err != nil {
			t.Fatalf("NewKsyms failed: %v", err)
		}
		if !ks.fnAddrDenied {
			t.Fatal("expected fnAddrDenied to be true under kptr_restrict=2")
		}
		if !ks.IsAvailable("security_bprm_check") {
			t.Fatal("expected security_bprm_check to remain available under kptr_restrict=2")
		}
	})
}
