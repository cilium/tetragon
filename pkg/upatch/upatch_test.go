// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package upatch

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validHeaderFixture() [360]byte {
	return [360]byte{
		0: 'P', 'A', 'N', 'U', 'D', 'R', 'H', 'S', // Magic.
		8:  1,                                      // Version.
		16: 'm', 'y', 'u', 'p', 'a', 't', 'c', 'h', // Name.
		// Payload SHA-256.
		272: 0xe6, 0x78, 0x66, 0xcf, 0xc9, 0x96, 0xb2, 0x68,
		280: 0x1e, 0xbe, 0x44, 0x12, 0x62, 0x71, 0xef, 0xbd,
		288: 0xd6, 0x86, 0xaa, 0x9d, 0x3c, 0xcc, 0x9f, 0x2b,
		296: 0x4e, 0x29, 0xb3, 0x46, 0xac, 0x10, 0xb1, 0x91,
		304: 0x68, 0x01, 0x00, 0x00, // Loader offset.
		308: 0x80, 0x06, 0x00, 0x00, // Loader length.
		312: 0xe8, 0x07, 0x00, 0x00, // Signature offset.
		316: 0xf5, 0x12, 0x00, 0x00, // Signature length.
		328: 0xdd, 0x1a, 0x00, 0x00, // Data offset.
		332: 0x18, 0x0d, 0x00, 0x00, // Data length.
		336: 0x00, 0x00, 0x10, 0x00, // Log buffer size.
		340: 0x02, 0x00, 0x00, 0x00, // Map count.
		344: 0x01, 0x00, 0x00, 0x00, // Program count.
		348: 0x68, 0x09, 0x00, 0x00, // Rodata offset.
		352: 0x01, 0x00, 0x00, 0x00, // Payload type.
	}
}

func TestParseHeader(t *testing.T) {
	header := validHeaderFixture()
	h, err := parseHeader(bytes.NewReader(header[:]))
	require.NoError(t, err)
	assert.Equal(t, "myupatch", h.NameString())
}

func FuzzParseHeader(f *testing.F) {
	header := validHeaderFixture()
	f.Add(header[:])
	f.Add(header[:len(header)-1])
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := parseHeader(bytes.NewReader(data))
		if len(data) < len(header) && err == nil {
			t.Fatalf("accepted a truncated header of %d bytes", len(data))
		}
	})
}
