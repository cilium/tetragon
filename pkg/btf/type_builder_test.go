// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package btf

import (
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/stretchr/testify/require"
)

func TestParseBTFTypeSyntaxErrors(t *testing.T) {
	tests := []struct {
		name        string
		expr        string
		errContains string
	}{
		{
			name:        "Empty type string",
			expr:        "",
			errContains: "empty type expression",
		},
		{
			name:        "Pure whitespace string",
			expr:        "   ",
			errContains: "empty type expression",
		},
		{
			name:        "Pointer with no following type",
			expr:        "*",
			errContains: "expected type name",
		},
		{
			name:        "Unexpected token after valid type",
			expr:        "int32)x",
			errContains: "unexpected token",
		},
		{
			name:        "Trailing garbage after valid type",
			expr:        "char* garbage",
			errContains: "unexpected token \"garbage\"",
		},
		{
			name:        "Empty array declaration",
			expr:        "int32[]",
			errContains: "missing array size",
		},
		{
			name:        "Non-numeric array size",
			expr:        "int32[sixteen]",
			errContains: "invalid array size",
		},
		{
			name:        "Negative array size",
			expr:        "int32[-1]",
			errContains: "invalid array size",
		},
		{
			name:        "Unclosed array bracket",
			expr:        "int32[64",
			errContains: "missing closing array bracket",
		},
		{
			name:        "Named type",
			expr:        "struct task_struct *",
			errContains: "unsupported primitive type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseBTFType(tt.expr)
			require.Error(t, err)
			require.ErrorContains(t, err, tt.errContains)
		})
	}
}

func TestParseBTFTypePointerArrayCombinations(t *testing.T) {
	tests := []struct {
		name     string
		expr     string
		wantType btf.Type
	}{
		{
			name:     "Suffix pointer",
			expr:     "char*",
			wantType: wantPtr(wantChar()),
		},
		{
			name:     "Suffix pointer to char array",
			expr:     "char[64]*",
			wantType: wantPtr(wantArray(wantChar(), 64)),
		},
		{
			name:     "Double prefix pointer to char array",
			expr:     "char**[64]",
			wantType: wantArray(wantPtr(wantPtr(wantChar())), 64),
		},
		{
			name:     "Double suffix pointer to char array",
			expr:     "char[64]**",
			wantType: wantPtr(wantPtr(wantArray(wantChar(), 64))),
		},
		{
			name:     "Array of char pointers",
			expr:     "char*[64]",
			wantType: wantArray(wantPtr(wantChar()), 64),
		},
		{
			// As in C, the first size is the outermost dimension.
			name:     "Two-dimensional char array",
			expr:     "char[2][3]",
			wantType: wantArray(wantArray(wantChar(), 3), 2),
		},
		{
			name:     "Two-dimensional array of char pointers",
			expr:     "char*[2][3]",
			wantType: wantArray(wantArray(wantPtr(wantChar()), 3), 2),
		},
		{
			// A pointer between the sizes separates two runs of
			// dimensions.
			name:     "Array of pointers to char arrays",
			expr:     "char[4]*[2]",
			wantType: wantArray(wantPtr(wantArray(wantChar(), 4)), 2),
		},
		{
			name: "Primitive pointers",
			expr: "uint64 ***",
			wantType: wantPtr(wantPtr(wantPtr(&btf.Int{
				Name: "uint64",
				Size: 8,
			}))),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ty, err := ParseBTFType(tt.expr)
			require.NoError(t, err)
			require.Equal(t, tt.wantType, ty)
		})
	}
}

func FuzzParseBTFType(f *testing.F) {
	for _, expr := range []string{
		"",
		"bool",
		"char*[2][3]",
		"\u00a0uint64 [ 4 ] * [ 2 ]\t",
		"int32[4294967295]",
		"int32[4294967296]",
		"int32[0]",
		"int32[64",
		"int32)x",
		"\xff",
		"int[1]***********",
		"char*[1]0",
		"\u00a0int[1 ]  [A ] ",
		"\xc2(",
	} {
		f.Add(expr)
	}

	f.Fuzz(func(t *testing.T, expr string) {
		ty, err := ParseBTFType(expr)
		if err != nil {
			require.Nil(t, ty)
			return
		}
		require.NotNil(t, ty)

		// A complete type followed by an unmatched delimiter must be rejected.
		ty, err = ParseBTFType(expr + ")")
		require.Error(t, err)
		require.Nil(t, ty)
	})
}

func wantPtr(target btf.Type) btf.Type {
	return &btf.Pointer{Target: target}
}

func wantArray(ty btf.Type, nelems uint32) btf.Type {
	return &btf.Array{
		Type:   ty,
		Index:  wantUnsignedInt(),
		Nelems: nelems,
	}
}

func wantChar() btf.Type {
	return &btf.Int{
		Name:     "char",
		Size:     1,
		Encoding: btf.Char,
	}
}

func wantUnsignedInt() btf.Type {
	return &btf.Int{
		Name:     "unsigned int",
		Size:     4,
		Encoding: btf.Unsigned,
	}
}
