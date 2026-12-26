package ws

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeServerFrame writes an unmasked frame (server-to-client direction).
func writeServerFrame(w io.Writer, opcode byte, payload []byte) error {
	var b bytes.Buffer
	b.WriteByte(0x80 | opcode)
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
	_, err := w.Write(b.Bytes())
	return err
}

// writeServerFrameFragmented writes one message split across fin/continuation
// frames.
func writeServerFrameFragmented(w io.Writer, opcode byte, payload []byte, parts int) error {
	if parts < 2 {
		return writeServerFrame(w, opcode, payload)
	}
	chunk := (len(payload) + parts - 1) / parts
	for i := 0; i < parts; i++ {
		lo, hi := i*chunk, (i+1)*chunk
		if lo >= len(payload) {
			break
		}
		if hi > len(payload) {
			hi = len(payload)
		}
		var b bytes.Buffer
		op := opcode
		if i > 0 {
			op = OpContinuation
		}
		fin := byte(0x00)
		if hi == len(payload) {
			fin = 0x80
		}
		b.WriteByte(fin | op)
		b.WriteByte(byte(hi - lo))
		b.Write(payload[lo:hi])
		if _, err := w.Write(b.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

// readClientFrame reads one masked client frame (test servers only).
func readClientFrame(r io.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	opcode = hdr[0] & 0x0F
	n := int64(hdr[1] & 0x7F)
	if hdr[1]&0x80 == 0 {
		return 0, nil, fmt.Errorf("client frame not masked")
	}
	switch {
	case n <= 125:
	case n == 126:
		var e [2]byte
		if _, err = io.ReadFull(r, e[:]); err != nil {
			return
		}
		n = int64(binary.BigEndian.Uint16(e[:]))
	default:
		var e [8]byte
		if _, err = io.ReadFull(r, e[:]); err != nil {
			return
		}
		n = int64(binary.BigEndian.Uint64(e[:]))
	}
	var key [4]byte
	if _, err = io.ReadFull(r, key[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= key[i&3]
	}
	return
}

// testHandshake reads the client upgrade request and replies. 101 responses
// echo the RFC key acceptance. Returns the parsed request for assertions.
func testHandshake(br *bufio.Reader, conn net.Conn, status int, extra string) (*http.Request, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, err
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	var resp strings.Builder
	fmt.Fprintf(&resp, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if status == http.StatusSwitchingProtocols {
		resp.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
		h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(&resp, "Sec-WebSocket-Accept: %s\r\n", base64.StdEncoding.EncodeToString(h[:]))
	}
	if extra != "" {
		resp.WriteString(extra)
	}
	resp.WriteString("\r\n")
	_, err = conn.Write([]byte(resp.String()))
	return req, err
}

type wsTestServer struct {
	ln       net.Listener
	mu       sync.Mutex
	requests []*http.Request
	wg       sync.WaitGroup
}

func newWSTestServer(t *testing.T, handler func(br *bufio.Reader, conn net.Conn, s *wsTestServer)) *wsTestServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback: %v", err)
	}
	s := &wsTestServer{ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handler(bufio.NewReader(conn), conn, s)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *wsTestServer) url() string { return "ws://" + s.ln.Addr().String() + "/stream" }

func (s *wsTestServer) record(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r)
}

func (s *wsTestServer) lastRequest() *http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		return nil
	}
	return s.requests[len(s.requests)-1]
}

// ---- tests ----

func TestProbeFlowWindowExpiry(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := testHandshake(br, conn, http.StatusSwitchingProtocols, "Server: testws/1\r\n")
		if err != nil {
			return
		}
		s.record(req)
		for _, m := range []string{"tick", "tock", "done"} {
			if err := writeServerFrame(conn, OpText, []byte(m)); err != nil {
				return
			}
		}
		// drain client frames until disconnect (probe sends Close at window end)
		for {
			if _, _, err := readClientFrame(br); err != nil {
				return
			}
		}
	})
	p, err := New(Options{Timeout: 5 * time.Second, Window: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.StatusCode != 101 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if len(res.Messages) != 3 {
		t.Fatalf("messages %d", len(res.Messages))
	}
	if res.Messages[0].Text != "tick" || res.Messages[2].Text != "done" {
		t.Fatalf("payloads %+v", res.Messages)
	}
	if res.Server != "testws/1" {
		t.Fatalf("server header %q", res.Server)
	}
	if !res.WindowExpired {
		t.Fatal("window should expire (server never closed)")
	}
	req := srv.lastRequest()
	if req == nil {
		t.Fatal("no request recorded")
	}
	if req.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Fatal("missing WS version header")
	}
	if !strings.HasPrefix(req.Header.Get("User-Agent"), "wsprobe") {
		t.Fatalf("UA %q", req.Header.Get("User-Agent"))
	}
	if req.URL.Path != "/stream" {
		t.Fatalf("path %q", req.URL.Path)
	}
}

func TestProbeSendAndClose(t *testing.T) {
	echoed := make(chan string, 1)
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := testHandshake(br, conn, http.StatusSwitchingProtocols, "")
		if err != nil {
			return
		}
		s.record(req)
		op, payload, err := readClientFrame(br)
		if err != nil || op != OpText {
			return
		}
		echoed <- string(payload)
		_ = writeServerFrame(conn, OpText, payload)
		_ = writeServerFrame(conn, OpClose, []byte{0x03, 0xE8})
	})
	p, err := New(Options{
		Timeout: 5 * time.Second, Window: 3 * time.Second,
		UserAgent: "probe-test/9",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Probe(context.Background(), srv.url(), "hello")
	if err != nil {
		t.Fatal(err)
	}
	if got := <-echoed; got != "hello" {
		t.Fatalf("server saw %q", got)
	}
	if len(res.Messages) != 1 || res.Messages[0].Text != "hello" {
		t.Fatalf("echo not received: %+v", res.Messages)
	}
	if res.CloseCode != 1000 {
		t.Fatalf("close code %d", res.CloseCode)
	}
	if srv.lastRequest().Header.Get("User-Agent") != "probe-test/9" {
		t.Fatal("custom UA not sent")
	}
}

func TestProbeRejectedHandshake(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := testHandshake(br, conn, http.StatusForbidden, "")
		if err == nil {
			s.record(req)
		}
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 1 * time.Second})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatalf("rejection must not be transport error: %v", err)
	}
	if res.StatusCode != 403 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestProbeBadAccept(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bogus\r\n\r\n"))
	})
	p, _ := New(Options{Timeout: 5 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "Sec-WebSocket-Accept") {
		t.Fatalf("want accept validation error, got %v", err)
	}
}

func TestProbeConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip()
	}
	addr := ln.Addr().String()
	ln.Close()
	p, _ := New(Options{Timeout: 2 * time.Second})
	_, err = p.Probe(context.Background(), "ws://"+addr+"/", "")
	if err == nil {
		t.Fatal("want error for refused port")
	}
}

func TestProbeBadScheme(t *testing.T) {
	p, _ := New(Options{})
	_, err := p.Probe(context.Background(), "ftp://example.com/", "")
	if err == nil || !strings.Contains(err.Error(), "unsupported scheme") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeFollowRedirect(t *testing.T) {
	var hop *sync.Map
	hop = &sync.Map{}
	final := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := testHandshake(br, conn, http.StatusSwitchingProtocols, "")
		if err != nil {
			return
		}
		hop.Store("final", req)
		_ = writeServerFrame(conn, OpText, []byte("final"))
		time.Sleep(50 * time.Millisecond)
	})
	redirect := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		hop.Store("redirect", req)
		fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n", final.url())
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 300 * time.Millisecond, FollowRedirect: true})
	res, err := p.Probe(context.Background(), redirect.url(), "")
	if err != nil {
		t.Fatalf("follow redirect: %v", err)
	}
	if res.StatusCode != 101 {
		t.Fatalf("final status %d", res.StatusCode)
	}
	if len(res.Messages) != 1 || res.Messages[0].Text != "final" {
		t.Fatalf("messages %+v", res.Messages)
	}
	if _, ok := hop.Load("redirect"); !ok {
		t.Fatal("redirect hop never hit")
	}
	// not-following surfaces the redirect response as a judgeable result:
	p2, _ := New(Options{Timeout: 5 * time.Second, FollowRedirect: false})
	res2, err := p2.Probe(context.Background(), redirect.url(), "")
	if err != nil {
		t.Fatalf("without follow want result, got error %v", err)
	}
	if res2.StatusCode != 302 {
		t.Fatalf("status %d (check layer turns non-101 into a failure)", res2.StatusCode)
	}
}

func TestProbeOriginSubprotocolHeaders(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := testHandshake(br, conn, http.StatusSwitchingProtocols, "Sec-WebSocket-Protocol: chat\r\n")
		if err != nil {
			return
		}
		s.record(req)
		time.Sleep(50 * time.Millisecond)
	})
	hdr := http.Header{"Authorization": []string{"Bearer x"}}
	p, _ := New(Options{
		Timeout: 3 * time.Second, Window: 200 * time.Millisecond,
		Origin: "https://probe.example", Subprotocol: "chat, superchat",
		Header: hdr,
	})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.AcceptedProto != "chat" {
		t.Fatalf("proto %q", res.AcceptedProto)
	}
	req := srv.lastRequest()
	if req.Header.Get("Origin") != "https://probe.example" {
		t.Fatal("origin missing")
	}
	if req.Header.Get("Authorization") != "Bearer x" {
		t.Fatal("custom header missing")
	}
	if req.Header.Get("Connection") != "Upgrade" {
		t.Fatalf("hop-by-hop override leak: %q", req.Header.Get("Connection"))
	}
}

func TestProbeUnofferedSubprotocolAccepted(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		_, _ = testHandshake(br, conn, http.StatusSwitchingProtocols, "Sec-WebSocket-Protocol: evil\r\n")
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Subprotocol: "chat"})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "un-offered subprotocol") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeMaxMessagesCap(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		for i := 0; i < 100; i++ {
			if err := writeServerFrame(conn, OpText, []byte(fmt.Sprintf("m%d", i))); err != nil {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 2 * time.Second, MaxMessages: 3})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Messages) != 3 || !res.Truncated {
		t.Fatalf("msgs %d truncated %v", len(res.Messages), res.Truncated)
	}
}

func TestProbeMaxBytesCap(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpText, []byte(strings.Repeat("a", 500)))
		time.Sleep(100 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 2 * time.Second, MaxBytes: 100, MaxMessage: 100})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("want truncated")
	}
}

func TestProbeFragmentedMessage(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrameFragmented(conn, OpText, []byte("fragmented"), 3)
		time.Sleep(100 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 500 * time.Millisecond})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Messages) != 1 || res.Messages[0].Text != "fragmented" {
		t.Fatalf("messages %+v", res.Messages)
	}
}

func TestProbePingAnswered(t *testing.T) {
	pongSeen := make(chan struct{})
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpPing, []byte("hi"))
		op, _, err := readClientFrame(br)
		if err == nil && op == OpPong {
			close(pongSeen)
		}
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 300 * time.Millisecond})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Pings != 1 {
		t.Fatalf("pings %d", res.Pings)
	}
	select {
	case <-pongSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("client never answered ping with pong")
	}
}

func TestNormalizeScheme(t *testing.T) {
	cases := map[string]string{
		"example.com":      "wss://example.com",
		"example.com/ws":   "wss://example.com/ws",
		"ws://host:8080":   "ws://host:8080",
		"http://host/path": "http://host/path",
		"wss://host":       "wss://host",
		"ftp://host":       "", // error
		":::bad":           "", // error
	}
	for in, want := range cases {
		got, err := normalizeScheme(in)
		if want == "" {
			if err == nil {
				t.Errorf("normalizeScheme(%q) want error", in)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeScheme(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("normalizeScheme(%q) = %q want %q", in, got, want)
		}
	}
}

func TestComputeAccept(t *testing.T) {
	// RFC 6455 section 1.3 example.
	if got := computeAccept("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("accept = %q", got)
	}
}

func TestProtoOffered(t *testing.T) {
	if !protoOffered("chat, superchat", "Chat") {
		t.Fatal("case-insensitive match expected")
	}
	if protoOffered("chat", "evil") {
		t.Fatal("unrelated match")
	}
}
