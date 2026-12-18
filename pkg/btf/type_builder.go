// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build !windows

package btf

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/cilium/tetragon/pkg/cursorparser"
)

type btfTypeParser struct {
	*cursorparser.Parser
}

// ParseBTFType parses a type expression string into a BTF type.
//
// Type names are primitives: "bool", "char" and the integer names of the
// policy "type:" field, see primitiveBTFType.
//
// ParseBTFType supports two modifiers, `*` for pointers and `[N]` for
// fixed-size arrays. Modifiers follow the type name and apply left to right,
// except that consecutive array sizes apply as in C, outermost first.
// For example, "char*[4]" is an array of 4 char pointers, "char[4]*" is a
// pointer to an array of 4 chars and "char[2][4]" is an array of 2 char[4].
//
// Examples:
//
//   - "char*"
//   - "uint64[4]"
//   - "uint64 ***"
func ParseBTFType(typeExpr string) (btf.Type, error) {
	parser := btfTypeParser{Parser: cursorparser.New(typeExpr)}
	ty, err := parser.parseType()
	if err != nil {
		return nil, err
	}
	if !parser.Done() {
		return nil, parser.errorf("unexpected token %q", parser.ReadRest())
	}
	return ty, nil
}

func (p *btfTypeParser) parseType() (btf.Type, error) {
	if p.Done() {
		return nil, p.errorf("empty type expression")
	}

	ty, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}

	for {
		switch {
		case p.Consume('*'):
			ty = &btf.Pointer{Target: ty}
		case p.Consume('['):
			var dims []uint32
			for ok := true; ok; ok = p.Consume('[') {
				nelems, err := p.parseArraySize()
				if err != nil {
					return nil, err
				}
				dims = append(dims, nelems)
			}
			// As in C, the first array size is the outermost
			// dimension, so wrap the innermost one first.
			for _, nelems := range slices.Backward(dims) {
				ty = &btf.Array{
					Type:   ty,
					Index:  arrayIndexType(),
					Nelems: nelems,
				}
			}
		default:
			return ty, nil
		}
	}
}

func (p *btfTypeParser) parsePrimary() (btf.Type, error) {
	name := p.parseScalarName()
	if name == "" {
		return nil, p.errorf("expected type name")
	}

	return p.primitiveBTFType(name)
}

func (p *btfTypeParser) primitiveBTFType(name string) (btf.Type, error) {
	switch name {
	case "bool":
		return btfBool(), nil
	case "char":
		return btfChar(), nil

	// We support the same set of integer types as the policy "type:" field.

	// 1 byte
	case "int8", "sint8":
		return btfSignedInt(name, 1), nil
	case "uint8":
		return btfUnsignedInt(name, 1), nil

	// 2 bytes
	case "int16", "sint16":
		return btfSignedInt(name, 2), nil
	case "uint16":
		return btfUnsignedInt(name, 2), nil

	// 4 bytes
	case "int", "int32", "sint32":
		return btfSignedInt(name, 4), nil
	case "uint32":
		return btfUnsignedInt(name, 4), nil

	// 8 bytes
	case "long", "int64", "sint64":
		return btfSignedInt(name, 8), nil
	case "ulong", "uint64", "size_t":
		return btfUnsignedInt(name, 8), nil

	default:
		return nil, p.errorf("unsupported primitive type %q", name)
	}
}

func btfBool() btf.Type {
	return &btf.Int{
		Name:     "bool",
		Size:     1,
		Encoding: btf.Bool,
	}
}

func btfChar() btf.Type {
	return &btf.Int{
		Name:     "char",
		Size:     1,
		Encoding: btf.Char,
	}
}

func btfSignedInt(name string, size uint32) btf.Type {
	return &btf.Int{
		Name:     name,
		Size:     size,
		Encoding: btf.Signed,
	}
}

func btfUnsignedInt(name string, size uint32) btf.Type {
	return &btf.Int{
		Name:     name,
		Size:     size,
		Encoding: btf.Unsigned,
	}
}

func (p *btfTypeParser) parseScalarName() string {
	raw := p.ReadUntilAny("*[]()")
	return strings.Join(strings.Fields(raw), " ")
}

func (p *btfTypeParser) parseArraySize() (uint32, error) {
	sizeLiteral, ok := p.ReadUntil(']')
	if !ok {
		return 0, p.errorf("missing closing array bracket")
	}
	sizeLiteral = strings.TrimSpace(sizeLiteral)
	if sizeLiteral == "" {
		return 0, p.errorf("missing array size")
	}
	p.Consume(']') // advance past ']', always succeeds since ReadUntil found it
	n, err := strconv.ParseUint(sizeLiteral, 10, 32)
	if err != nil {
		return 0, p.errorf("invalid array size %q", sizeLiteral)
	}
	if n == 0 {
		return 0, p.errorf("array size must be greater than 0")
	}
	return uint32(n), nil
}

func (p *btfTypeParser) errorf(format string, args ...any) error {
	return fmt.Errorf("parse BTF type %q at byte %d: %s", p.Input(), p.Pos(),
		fmt.Sprintf(format, args...))
}

func arrayIndexType() btf.Type {
	return &btf.Int{
		Name:     "unsigned int",
		Size:     4,
		Encoding: btf.Unsigned,
	}
}
