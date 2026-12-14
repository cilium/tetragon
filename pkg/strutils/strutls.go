// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package strutils

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

const replacementChar = "�"

// UTF8FromBPFBytes transforms bpf (C) strings to valid utf-8 strings
//
// NB(kkourt): strings we get from BPF/kernel are C strings: null-terminated sequence of bytes. They
// may or may not be valid utf-8 strings. This is true for pathnames (cwd, binary) as well as
// program arguments. Many of these fields, however, are represented as the protobuf string type,
// which always has to be utf-8 encoded.
//
// This function ensures that by replacing all invalid runes with '�'.
//
// Note that this approach means that we loose information.
// Alternatively, we could use strconf.Quote() or similar to quote the strings but this would add
// overhead and it will also break the way we 've been representing strings up until now. A better
// solution would be to update the fields in the proto description to be bytes, and let the proto
// clients (e.g., tetra CLI and JSON writer) choose their preffered approach.
func UTF8FromBPFBytes(b []byte) string {
	// fast path
	if utf8.Valid(b) {
		return string(b)
	}

	return strings.ToValidUTF8(string(b), replacementChar)
}

// ToValidUTF8 is UTF8FromBPFBytes for strings.
func ToValidUTF8(s string) string {
	// fast path
	if utf8.ValidString(s) {
		return s
	}

	return strings.ToValidUTF8(s, replacementChar)
}

func WriteUTF8FromBPFBytes(b *strings.Builder, data []byte) {
	if utf8.Valid(data) {
		// fast path, does not materialise a temp string
		b.Write(data)
	} else {
		b.WriteString(strings.ToValidUTF8(string(data), replacementChar))
	}
}

func ParseSize(str string) (int, error) {
	if str == "" {
		return 0, nil
	}

	unit := 1
	switch str[len(str)-1:] {
	case "K":
		unit = 1 << 10
	case "M":
		unit = 1 << 20
	case "G":
		unit = 1 << 30
	}

	if unit != 1 {
		// remove suffix
		str = str[0 : len(str)-1]
	}
	val, err := strconv.Atoi(str)
	if err != nil {
		return 0, fmt.Errorf("parsing int: %w", err)
	}
	if val < 0 {
		return 0, fmt.Errorf("negative size: %d", val)
	}
	if val > math.MaxInt/unit {
		return 0, fmt.Errorf("size overflows int: %d x %d", val, unit)
	}

	return val * unit, nil
}

func SizeWithSuffix(size int) string {
	suffix := [4]string{"", "K", "M", "G"}

	i := 0
	for size > 1024 && i < 3 {
		size = size / 1024
		i++
	}

	return fmt.Sprintf("%d%s", size, suffix[i])
}
