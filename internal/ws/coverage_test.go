package ws

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// ---- redirect edge cases ----

func TestProbeRedirectNoLocation(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		// 3xx with no Location header at all.
		fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n")
	})
	p, _ := New(Options{Timeout: 5 * time.Second, FollowRedirect: true})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "without Location") {
		t.Fatalf("want missing-Location error, got %v", err)
	}
}

func TestProbeRedirectUnparseableLocation(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: :\r\nContent-Length: 0\r\n\r\n")
	})
	p, _ := New(Options{Timeout: 5 * time.Second, FollowRedirect: true})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "resolve redirect") {
		t.Fatalf("want resolve-redirect error, got %v", err)
	}
}

func TestProbeRedirectUnsupportedScheme(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: ftp://example.com/x\r\nContent-Length: 0\r\n\r\n")
	})
	p, _ := New(Options{Timeout: 5 * time.Second, FollowRedirect: true})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "unsupported scheme") {
		t.Fatalf("want unsupported-scheme error, got %v", err)
	}
}

func TestProbeRedirectLoop(t *testing.T) {
	// Server redirects to itself forever; hop budget must stop it.
	// Channel handoff gives a happens-before edge for the handler goroutine;
	// 16 values cover the 10-hop budget.
	urlCh := make(chan string, 16)
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n", <-urlCh)
	})
	for i := 0; i < 16; i++ {
		urlCh <- srv.url()
	}
	p, _ := New(Options{Timeout: 10 * time.Second, FollowRedirect: true})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("want too-many-redirects error, got %v", err)
	}
}

// ---- handshake validation ----

func TestProbeBadUpgradeHeader(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		// Valid Accept but wrong Upgrade header value.
		h := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2g2\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			base64.StdEncoding.EncodeToString(h[:]))
	})
	p, _ := New(Options{Timeout: 5 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "bad Upgrade header") {
		t.Fatalf("want bad-Upgrade error, got %v", err)
	}
}

func TestProbeHandshakeReadError(t *testing.T) {
	// Server accepts and closes without ever writing a response.
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		conn.Close()
	})
	p, _ := New(Options{Timeout: 5 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "read handshake response") {
		t.Fatalf("want handshake read error, got %v", err)
	}
}

// ---- frame accounting ----

func TestProbePongCounted(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpPong, []byte("unsolicited"))
		_ = writeServerFrame(conn, OpText, []byte("after-pong"))
		time.Sleep(50 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 300 * time.Millisecond})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Pongs != 1 {
		t.Fatalf("pongs %d want 1", res.Pongs)
	}
	if len(res.Messages) != 1 {
		t.Fatalf("messages %d", len(res.Messages))
	}
}

func TestProbeMaxBytesPreCheckTruncates(t *testing.T) {
	// Bytes exactly reach MaxBytes after the first message; the pre-frame
	// cap check must stop collection with Truncated, not an error.
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		for i := 0; i < 3; i++ {
			_ = writeServerFrame(conn, OpText, []byte("abc"))
		}
		time.Sleep(50 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 300 * time.Millisecond, MaxBytes: 3})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("want truncated at MaxBytes")
	}
	if len(res.Messages) != 1 {
		t.Fatalf("messages %d want 1", len(res.Messages))
	}
}

func TestProbeFragmentedOverMaxMessage(t *testing.T) {
	// Continuation frames push reassembly past MaxMessage -> Truncated stop.
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		// first fragment
		conn.Write([]byte{0x01, byte(len("aaaa"))})
		conn.Write([]byte("aaaa"))
		// second fragment pushes past the 6-byte cap
		conn.Write([]byte{0x80, byte(len("bbbb"))})
		conn.Write([]byte("bbbb"))
		time.Sleep(50 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 300 * time.Millisecond, MaxMessage: 6})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("want truncated when continuation exceeds MaxMessage")
	}
	if len(res.Messages) != 0 {
		t.Fatalf("messages %+v want none", res.Messages)
	}
}

func TestProbeFragmentedMessageCap(t *testing.T) {
	// MaxMessages=1 reached by a FINISHED fragmented message -> Truncated.
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrameFragmented(conn, OpText, []byte("hello-world"), 2)
		_ = writeServerFrame(conn, OpText, []byte("second"))
		time.Sleep(50 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 300 * time.Millisecond, MaxMessages: 1})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("want truncated after message cap on fragmented path")
	}
	if len(res.Messages) != 1 || res.Messages[0].Text != "hello-world" {
		t.Fatalf("messages %+v", res.Messages)
	}
}

// ---- dial port defaults ----

func TestProbeExpiredAtHandshake(t *testing.T) {
	// The server delays its 101 past the window, so time.Until(windowEnd)
	// is already <= 0 the moment the handshake completes: judgeable result,
	// zero messages, no error.
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		time.Sleep(150 * time.Millisecond)
		_, _ = testHandshake(br, conn, http.StatusSwitchingProtocols, "")
		time.Sleep(50 * time.Millisecond)
	})
	p, _ := New(Options{Timeout: 5 * time.Second, Window: 5 * time.Millisecond})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatalf("want result, got error %v", err)
	}
	if res.StatusCode != 101 || len(res.Messages) != 0 {
		t.Fatalf("res %+v", res)
	}
}

func TestProbeSendWriteTimeout(t *testing.T) {
	// Server 101s then never reads again: the 16 MiB send fills the TCP
	// buffers and blocks until the window deadline, so writeFrame fails
	// deterministically on every OS (the peer-close trick is unreliable on
	// Windows, which discards the first send after an RST).
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		time.Sleep(5 * time.Second) // hold the socket, read nothing
	})
	p, _ := New(Options{Timeout: 30 * time.Second, Window: 300 * time.Millisecond})
	_, err := p.Probe(context.Background(), srv.url(), strings.Repeat("x", 16<<20))
	if err == nil || !strings.Contains(err.Error(), "send probe message") {
		t.Fatalf("want send error, got %v", err)
	}
}

func TestProbeContextCancelMidRead(t *testing.T) {
	// SIGINT/overall-budget cancellation during a silent stream: the
	// watchdog closes the conn, and opCtx.Err() surfaces as the error even
	// though the read itself ended "cleanly" on ErrClosed.
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		time.Sleep(2 * time.Second)
	})
	p, _ := New(Options{Timeout: 10 * time.Second, Window: 5 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := p.Probe(ctx, srv.url(), "")
	if err != context.DeadlineExceeded {
		t.Fatalf("want context deadline error, got %v", err)
	}
}

func TestProbeDialDefaultPorts(t *testing.T) {
	// Bare hosts get :443 (wss) and :80 (ws) before dialing; nothing listens
	// there on the test host, so assert the dial attempt fails with a
	// transport error naming the defaulted port (not usage/parse).
	p, _ := New(Options{Timeout: 2 * time.Second})
	_, err := p.Probe(context.Background(), "wss://127.0.0.1", "")
	if err == nil || strings.Contains(err.Error(), "unsupported scheme") || strings.Contains(err.Error(), "parse url") {
		t.Fatalf("wss bare host: want transport error, got %v", err)
	}
	if !strings.Contains(err.Error(), "443") {
		t.Fatalf("wss bare host should dial port 443: %v", err)
	}
	_, err = p.Probe(context.Background(), "ws://127.0.0.1", "")
	if err == nil || !strings.Contains(err.Error(), ":80") {
		t.Fatalf("ws bare host should dial port 80: %v", err)
	}
}
