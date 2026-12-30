package ws

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// makeSelfSignedTLS issues a cert valid for 127.0.0.1 and returns a tls
// certificate plus the PEM of the issuing CA.
func makeSelfSignedTLS(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wsprobe-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(certPEM)
}

// startTLSServer listens TLS on loopback and serves one WS endpoint.
func startTLSServer(t *testing.T, cert tls.Certificate, messages int) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skipf("tls listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
					return
				}
				for i := 0; i < messages; i++ {
					if err := writeServerFrame(conn, OpText, []byte(fmt.Sprintf("secure-%d", i))); err != nil {
						return
					}
				}
				_ = writeServerFrame(conn, OpClose, []byte{0x03, 0xE8})
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return "wss://" + ln.Addr().String() + "/ws"
}

func TestProbeTLSInsecureAndCA(t *testing.T) {
	cert, caPEM := makeSelfSignedTLS(t)
	url := startTLSServer(t, cert, 2)

	// verified against bundled CA file
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, []byte(caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New(Options{Timeout: 5 * time.Second, Window: 1 * time.Second, CAFile: caFile})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Probe(context.Background(), url, "")
	if err != nil {
		t.Fatalf("wss with CA file: %v", err)
	}
	if len(res.Messages) != 2 || res.CloseCode != 1000 {
		t.Fatalf("res %+v", res)
	}

	// insecure skips verification entirely
	p2, _ := New(Options{Timeout: 5 * time.Second, Window: 1 * time.Second, Insecure: true})
	if _, err := p2.Probe(context.Background(), url, ""); err != nil {
		t.Fatalf("insecure wss: %v", err)
	}

	// default trust bundle rejects the self-signed cert
	p3, _ := New(Options{Timeout: 5 * time.Second, Window: 1 * time.Second})
	if _, err := p3.Probe(context.Background(), url, ""); err == nil ||
		!strings.Contains(strings.ToLower(err.Error()), "certificate") {
		t.Fatalf("want cert verification failure, got %v", err)
	}
}

func TestNewCAErrors(t *testing.T) {
	if _, err := New(Options{CAFile: filepath.Join(t.TempDir(), "missing.pem")}); err == nil {
		t.Fatal("want read error")
	}
	junk := filepath.Join(t.TempDir(), "junk.pem")
	os.WriteFile(junk, []byte("not a pem"), 0o600)
	if _, err := New(Options{CAFile: junk}); err == nil || !strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("want 'no certificates' error, got %v", err)
	}
}

func TestDefaultsApplied(t *testing.T) {
	p, err := New(Options{Timeout: -1, Window: -1, MaxMessages: 0, MaxMessage: 0, MaxBytes: 0, UserAgent: ""})
	if err != nil {
		t.Fatal(err)
	}
	if p.opts.Timeout != 15*time.Second || p.opts.Window != 15*time.Second {
		t.Fatalf("budget %+v", p.opts)
	}
	if p.opts.MaxMessages != 256 || p.opts.MaxMessage != 1<<20 || p.opts.MaxBytes != 8<<20 {
		t.Fatalf("caps %+v", p.opts)
	}
	if p.opts.UserAgent != "wsprobe/1.0" {
		t.Fatalf("ua %q", p.opts.UserAgent)
	}
}

func TestWindowNonPositiveClampsToTimeout(t *testing.T) {
	p, err := New(Options{Timeout: 2 * time.Second, Window: 10 * time.Second}) // window > timeout
	if err != nil {
		t.Fatal(err)
	}
	if p.opts.Window != p.opts.Timeout {
		t.Fatalf("window %v not clamped to timeout %v", p.opts.Window, p.opts.Timeout)
	}
}

func TestProbeProtocolErrorMidStream(t *testing.T) {
	// server sends a masked frame -> client must report protocol error
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		// masked text frame: 0x81, 0x81|len... with bogus mask
		conn.Write([]byte{0x81, 0x81, 0, 0, 0, 0, 'x'})
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "masked") {
		t.Fatalf("want masked-frame error, got %v", err)
	}
}

func TestProbeFragmentedControlError(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		conn.Write([]byte{0x09, 0x00}) // ping, fin=0 => fragmented control
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "fragmented control") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeContinuationWithoutStart(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpContinuation, []byte("x"))
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "continuation without start") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeTextStartsBeforePreviousDone(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		var b []byte
		b = append(b, 0x01, 0x01, 'a') // text, fin=0, starts message
		b = append(b, 0x81, 0x01, 'b') // text, fin=1 while previous open
		conn.Write(b)
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "before previous completed") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeShortClosePayload(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpClose, []byte{0x03})
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	_, err := p.Probe(context.Background(), srv.url(), "")
	if err == nil || !strings.Contains(err.Error(), "short close") {
		t.Fatalf("got %v", err)
	}
}

func TestProbeEmptyCloseNoCode(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpClose, nil)
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatal(err)
	}
	// RFC 6455 §7.4: empty close body = no code provided -> 1005, not 0,
	// so the close frame stays visible to close=1/close=1005 expectations.
	if res.CloseCode != 1005 {
		t.Fatalf("close code %d", res.CloseCode)
	}
}

func TestProbeSocketEOF(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		if _, err := testHandshake(br, conn, http.StatusSwitchingProtocols, ""); err != nil {
			return
		}
		_ = writeServerFrame(conn, OpText, []byte("bye"))
		// close without Close frame
	})
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 1 * time.Second})
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatalf("EOF should end cleanly: %v", err)
	}
	if len(res.Messages) != 1 || res.WindowExpired {
		t.Fatalf("res %+v", res)
	}
}

func TestProbeBadURLParse(t *testing.T) {
	p, _ := New(Options{})
	// "://" with invalid host character sequence forces url.Parse error
	if _, err := p.Probe(context.Background(), "http://[::1", ""); err == nil {
		t.Fatal("want parse error")
	}
}

func TestProbeAlreadyExpiredWindow(t *testing.T) {
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		_, _ = testHandshake(br, conn, http.StatusSwitchingProtocols, "")
		time.Sleep(100 * time.Millisecond)
	})
	// window smaller than handshake latency would be flaky; instead use
	// window so tiny it expires right at handshake: use 1ms and busy-wait.
	p, _ := New(Options{Timeout: 3 * time.Second, Window: time.Millisecond})
	time.Sleep(10 * time.Millisecond) // ensure start.Add(window) is behind by probe time
	res, err := p.Probe(context.Background(), srv.url(), "")
	if err != nil {
		t.Fatalf("expired-window returns result: %v", err)
	}
	if res.StatusCode != 101 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if len(res.Messages) != 0 {
		t.Fatalf("window expired at handshake, messages: %+v", res.Messages)
	}
}

func TestHopByHopFilter(t *testing.T) {
	h := http.Header{}
	h.Add("Connection", "keep-alive")
	h.Add("X-Probe", "keep-me")
	p, _ := New(Options{Timeout: 3 * time.Second, Window: 200 * time.Millisecond, Header: h})
	srv := newWSTestServer(t, func(br *bufio.Reader, conn net.Conn, s *wsTestServer) {
		req, err := testHandshake(br, conn, http.StatusSwitchingProtocols, "")
		if err == nil {
			s.record(req)
		}
		time.Sleep(50 * time.Millisecond)
	})
	if _, err := p.Probe(context.Background(), srv.url(), ""); err != nil {
		t.Fatal(err)
	}
	got := srv.lastRequest()
	if got == nil {
		t.Fatal("no request")
	}
	if got.Header.Get("X-Probe") != "keep-me" {
		t.Fatal("custom header dropped")
	}
	if !strings.EqualFold(got.Header.Get("Connection"), "Upgrade") {
		t.Fatalf("Connection header wrong: %q", got.Header.Get("Connection"))
	}
}
