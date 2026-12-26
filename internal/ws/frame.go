package ws

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Opcodes from RFC 6455 section 5.2.
const (
	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA
)

// frame is one parsed WebSocket frame (payload already unmasked).
type frame struct {
	fin     bool
	opcode  byte
	payload []byte
}

// readFrame reads a single frame from r. It enforces the client-facing rules:
// frames from a server must not be masked, reserved bits must be zero, control
// frames must not be fragmented and must carry at most 125 bytes. maxPayload
// bounds a single frame's payload (already-buffered message reassembly is
// bounded separately by the caller).
func readFrame(r io.Reader, maxPayload int64) (*frame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	f := &frame{
		fin:    hdr[0]&0x80 != 0,
		opcode: hdr[0] & 0x0F,
	}
	if hdr[0]&0x70 != 0 {
		return nil, errors.New("protocol error: non-zero reserved bits")
	}
	if hdr[1]&0x80 != 0 {
		return nil, errors.New("protocol error: masked frame from server")
	}
	switch {
	case hdr[0]&0x0F >= 0x3 && hdr[0]&0x0F <= 0x7:
		return nil, fmt.Errorf("protocol error: unhandled data opcode 0x%X", hdr[0]&0x0F)
	case hdr[0]&0x0F >= 0xB:
		return nil, fmt.Errorf("protocol error: unhandled control opcode 0x%X", hdr[0]&0x0F)
	}
	isControl := f.opcode >= 0x8
	if isControl && !f.fin {
		return nil, errors.New("protocol error: fragmented control frame")
	}
	n := int64(hdr[1] & 0x7F)
	switch {
	case n <= 125:
	case n == 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
		if n <= 125 {
			return nil, errors.New("protocol error: 16-bit length not minimally encoded")
		}
	default:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
		if n < 0 {
			return nil, errors.New("protocol error: 64-bit length overflows")
		}
		if n <= 65535 {
			return nil, errors.New("protocol error: 64-bit length not minimally encoded")
		}
	}
	if isControl && n > 125 {
		return nil, errors.New("protocol error: control frame over 125 bytes")
	}
	if n > maxPayload {
		return nil, errFrameTooLarge
	}
	if n == 0 {
		return f, nil
	}
	f.payload = make([]byte, n)
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return nil, err
	}
	return f, nil
}

// errFrameTooLarge signals the frame exceeds the configured per-frame cap; the
// stream is intentionally left at its frame boundary so the caller can treat
// this as a truncation rather than a corrupt-protocol error.
var errFrameTooLarge = errors.New("frame exceeds size limit")

// writeFrame writes one masked client frame (RFC 6455 requires every
// client-to-server frame to be masked; we mask even empty payloads).
func writeFrame(w io.Writer, opcode byte, fin bool, payload []byte) error {
	var hdr [14]byte
	hdr[0] = opcode
	if fin {
		hdr[0] |= 0x80
	}
	hdr[1] = 0x80 // mask bit
	var key [4]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	n := len(payload)
	hlen := 2 // header length before the mask key (extended lengths grow it)
	switch {
	case n <= 125:
		hdr[1] |= byte(n)
	case n <= 65535:
		hdr[1] |= 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hlen = 4
	default:
		hdr[1] |= 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hlen = 10
	}
	copy(hdr[hlen:hlen+4], key[:])
	out := make([]byte, 0, hlen+4+n)
	out = append(out, hdr[:hlen+4]...)
	out = append(out, maskBytes(payload, key, 0)...)
	_, err := w.Write(out)
	return err
}

// maskBytes XORs p into a fresh buffer with the standard cycling key,
// starting at key offset off (so continuation chunks of one message mask
// consistently).
func maskBytes(p []byte, key [4]byte, off int) []byte {
	out := make([]byte, len(p))
	for i := range p {
		out[i] = p[i] ^ key[(off+i)&3]
	}
	return out
}
