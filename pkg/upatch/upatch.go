// SPDX-License-Identifier: Apache-2.0

// Package upatch reads Shirudo .upatch files.
package upatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

type PayloadType uint32

const (
	PayloadTypeUnknown PayloadType = iota
	PayloadTypeSignedBPF
	PayloadTypeJava
	PayloadTypeBPF
)

func (pt PayloadType) String() string {
	switch pt {
	case 1:
		return "SignedBPF"
	case 2:
		return "Java"
	case 3:
		return "BPF"
	}
	return fmt.Sprintf("Unknown payload type (%d)", pt)
}

// FileRegion stores a file-relative byte offset followed by a byte length.
type FileRegion struct {
	Offset uint32
	Len    uint32
}

func (r FileRegion) String() string {
	return fmt.Sprintf("%d bytes at offset %d", r.Len, r.Offset)
}

// Header holds the fields of the version 1 upatch header in file order.
type Header struct {
	// 0x53485244554e4150. The file starts with the bytes PANUDRHS.
	Magic   [8]byte
	Version uint32
	// Bit 0, DIRECTIVE_UNLOAD: 0 for a load artifact, 1 for an unload
	// directive.
	Flags uint32
	// The upatch name, NUL-padded.
	Name [256]byte
	// SHA-256 of loader_insns || data, the bytes the signature covers.
	PayloadSHA256 [sha256.Size]byte
	// At least 360 and a multiple of 8. Non-zero multiple of 8.
	LoaderInsns FileRegion
	// File offset of the signature. Non-zero.
	Signature FileRegion
	Reserved2 uint32
	Reserved3 uint32
	// File offset of data. Length of data, signed sections included.
	Data FileRegion
	// Writers set 1048576. The target ignores the field and sizes its
	// verifier log at 16 MiB.
	LogBufSize uint32
	// Number of maps in the BPF object, the count of map descriptors the
	// loader writes behind its context.
	NumMaps uint32
	// Number of programs in the BPF object, the count of program
	// descriptors behind the map descriptors.
	NumPrograms uint32
	// Offset in data of the initial .rodata value, or 0 when the object has
	// no .rodata. At most data_len.
	RodataOffset uint32
	// 1 (UPATCH_TYPE_BPF) or 2 (UPATCH_TYPE_JAVA), see Java payloads.
	Type      PayloadType
	Reserved1 uint32
}

type Upatch struct {
	file   *os.File
	header Header
}

func (h Header) NameString() string {
	name, _, _ := bytes.Cut(h.Name[:], []byte{0})
	return string(name)
}

func (h Header) validate() error {
	if string(h.Magic[:]) != "PANUDRHS" {
		return fmt.Errorf("invalid upatch magic")
	}
	if h.Version != 1 {
		return fmt.Errorf("unsupported upatch version %d", h.Version)
	}
	if bytes.IndexByte(h.Name[:], 0) < 0 {
		return fmt.Errorf("unterminated upatch name")
	}
	if h.Reserved1 != 0 || h.Reserved2 != 0 || h.Reserved3 != 0 {
		return fmt.Errorf("nonzero reserved upatch header field")
	}
	return nil
}

func parseHeader(r io.Reader) (Header, error) {
	var h Header
	if err := binary.Read(r, binary.LittleEndian, &h); err != nil {
		return Header{}, fmt.Errorf("read upatch header: %w", err)
	}
	err := h.validate()
	if err != nil {
		return Header{}, fmt.Errorf("validation: %w", err)
	}

	return h, nil
}

// Open reads the upatch header. The caller must close the returned upatch.
func Open(path string) (*Upatch, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	h, err := parseHeader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("parsing header: %w", err)
	}

	return &Upatch{file: f, header: h}, nil
}

// Header returns a copy of the parsed header.
func (u *Upatch) Header() Header {
	return u.header
}

// Close closes the file.
func (u *Upatch) Close() error {
	return u.file.Close()
}

// ReadELF reads the BPF ELF payload described by the header.
func (u *Upatch) ReadELF() ([]byte, error) {
	if u.header.Type != PayloadTypeBPF {
		return nil, fmt.Errorf("expected a BPF ELF payload, got %s", u.header.Type)
	}
	offset := int64(u.header.Data.Offset)
	length := int64(u.header.Data.Len)
	if offset < int64(binary.Size(u.header)) || length == 0 {
		return nil, fmt.Errorf("invalid BPF data region")
	}
	info, err := u.file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat upatch: %w", err)
	}
	if offset+length > info.Size() {
		return nil, fmt.Errorf("read BPF data region: %w", io.ErrUnexpectedEOF)
	}
	data, err := io.ReadAll(io.NewSectionReader(u.file, offset, length))
	if err != nil {
		return nil, fmt.Errorf("read BPF data region: %w", err)
	}
	if int64(len(data)) != length {
		return nil, fmt.Errorf("read BPF data region: %w", io.ErrUnexpectedEOF)
	}
	return data, nil
}
