package ws

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

// serverFrame builds an unmasked server->client frame.
func serverFrame(opcode byte, fin bool, payload []byte) []byte {
	var b bytes.Buffer
	h := opcode
	if fin {
		h |= 0x80
	}
	b.WriteByte(h)
	n := len(payload)
	switch {
	case n <= 125:
		b.WriteByte(byte(n))
	case n <= 65535:
		b.WriteByte(126)
		var e [2]byte
		binary.BigEndian.PutUint16(e[:], uint16(n))
		b.Write(e[:])
	default:
		b.WriteByte(127)
		var e [8]byte
		binary.BigEndian.PutUint64(e[:], uint64(n))
		b.Write(e[:])
	}
	b.Write(payload)
	return b.Bytes()
}

func TestReadFrameText(t *testing.T) {
	in := serverFrame(OpText, true, []byte("hello"))
	f, err := readFrame(bytes.NewReader(in), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if f.opcode != OpText || !f.fin || string(f.payload) != "hello" {
		t.Fatalf("got %+v", f)
	}
}

func TestReadFrameEmpty(t *testing.T) {
	in := serverFrame(OpText, true, nil)
	f, err := readFrame(bytes.NewReader(in), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.payload) != 0 {
		t.Fatalf("payload %q", f.payload)
	}
}

func TestReadFrameMediumLen(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 300)
	in := serverFrame(OpBinary, true, payload)
	f, err := readFrame(bytes.NewReader(in), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.payload, payload) {
		t.Fatal("payload mismatch")
	}
}

func TestReadFrameLargeLen(t *testing.T) {
	payload := bytes.Repeat([]byte("y"), 70000)
	in := serverFrame(OpBinary, true, payload)
	f, err := readFrame(bytes.NewReader(in), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.payload) != 70000 {
		t.Fatalf("len %d", len(f.payload))
	}
}

func TestReadFrameErrors(t *testing.T) {
	cases := map[string]struct {
		raw   []byte
		subst string
	}{
		"masked":             {append([]byte{0x81, 0x81}, bytes.Repeat([]byte{0}, 6)...), "masked frame from server"},
		"reserved bits":      {[]byte{0xF1, 0x00}, "reserved bits"},
		"bad data opcode":    {[]byte{0x83, 0x00}, "unhandled data opcode"},
		"bad control opcode": {[]byte{0x8B, 0x00}, "unhandled control opcode"},
		"fragmented control": {[]byte{0x09, 0x00}, "fragmented control"},
		"short payload":      {[]byte{0x81}, io.ErrUnexpectedEOF.Error()},
		"non-minimal 16bit":  {[]byte{0x81, 126, 0x00, 0x40}, "not minimally encoded"},
		"non-minimal 64bit":  {[]byte{0x81, 127, 0, 0, 0, 0, 0, 0, 0, 0x40}, "not minimally encoded"},
		"overflow 64bit":     {[]byte{0x81, 127, 0xFF, 0, 0, 0, 0, 0, 0, 0}, "overflows"},
		"control over 125":   {[]byte{0x88, 126, 0x01, 0x00}, "over 125 bytes"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := readFrame(bytes.NewReader(tc.raw), 1<<20)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.subst) {
				t.Fatalf("got %v want substring %q", err, tc.subst)
			}
		})
	}
}

func TestReadFrameTooLarge(t *testing.T) {
	in := serverFrame(OpText, true, []byte("0123456789"))
	_, err := readFrame(bytes.NewReader(in), 5)
	if !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestWriteFrameRoundTrip(t *testing.T) {
	for _, size := range []int{0, 5, 300, 70000} {
		payload := bytes.Repeat([]byte("z"), size)
		var buf bytes.Buffer
		if err := writeFrame(&buf, OpText, true, payload); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		if raw[0] != 0x81 {
			t.Fatalf("fin/opcode byte %#x", raw[0])
		}
		if raw[1]&0x80 == 0 {
			t.Fatal("client frame must be masked")
		}
		// unmask manually and compare
		var off int
		var n int
		switch l := raw[1] & 0x7F; l {
		case 126:
			n = int(binary.BigEndian.Uint16(raw[2:4]))
			off = 4
		case 127:
			n = int(binary.BigEndian.Uint64(raw[2:10]))
			off = 10
		default:
			n = int(l)
			off = 2
		}
		key := [4]byte{raw[off], raw[off+1], raw[off+2], raw[off+3]}
		got := maskBytes(raw[off+4:off+4+n], key, 0)
		if !bytes.Equal(got, payload) {
			t.Fatalf("size %d: payload mismatch (%d vs %d)", size, len(got), len(payload))
		}
	}
}

func TestWriteFrameZeroLenStillMasks(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, OpClose, true, nil); err != nil {
		t.Fatal(err)
	}
	if len(buf.Bytes()) != 6 { // 2 header + 4 mask key
		t.Fatalf("len %d", len(buf.Bytes()))
	}
}
