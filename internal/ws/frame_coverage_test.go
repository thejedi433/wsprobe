package ws

import (
	"bytes"
	"strings"
	"testing"
)

// readFrame truncated-path coverage: the extended-length headers and the
// payload body can each be cut short by the peer.

func TestReadFrameTruncatedPaths(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		// 126-length announced, extended 2 bytes missing.
		{"medium-header-short", []byte{0x81, 126, 0x01}},
		// 127-length announced, extended 8 bytes missing.
		{"large-header-short", []byte{0x81, 127, 0x00, 0x00, 0x00, 0x01}},
		// 127-length announced with a 2 MiB frame, payload missing.
		{"payload-short", []byte{0x81, 127, 0, 0, 0, 0, 0, 0x20, 0, 0, 'a', 'b'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readFrame(bytes.NewReader(tc.in), 8<<20)
			if err == nil || !(strings.Contains(err.Error(), "unexpected EOF") || strings.Contains(err.Error(), "EOF")) {
				t.Fatalf("want EOF-class error, got %v", err)
			}
		})
	}
}

func TestReadFrameExtendedLengthPayload(t *testing.T) {
	// Full 16-bit length frame through readFrame (medium path round trip).
	payload := bytes.Repeat([]byte("m"), 300)
	f, err := readFrame(bytes.NewReader(serverFrame(OpBinary, true, payload)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if f.opcode != OpBinary || len(f.payload) != 300 {
		t.Fatalf("medium frame %+v", f)
	}
	// Full 64-bit length frame.
	big := bytes.Repeat([]byte("x"), 70000)
	f2, err := readFrame(bytes.NewReader(serverFrame(OpText, true, big)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(f2.payload) != 70000 {
		t.Fatalf("large frame len %d", len(f2.payload))
	}
}
