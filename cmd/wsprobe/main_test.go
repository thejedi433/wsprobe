package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thejedi433/wsprobe/internal/check"
	"github.com/thejedi433/wsprobe/internal/report"
	"github.com/thejedi433/wsprobe/internal/ws"
)

// testServer accepts one connection, does a minimal handshake honoring opts,
// then streams a few text frames. opts: reject (status instead of 101),
// proto (accept this subprotocol), close (send close frame before idling).
type testOpts struct {
	reject    int
	proto     string
	closeAt   int
	closeCode uint16 // used with closeAt (0 -> 1000)
}

func startServer(t *testing.T, o testOpts) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback: %v", err)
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
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				status := o.reject
				if status == 0 {
					status = http.StatusSwitchingProtocols
				}
				var resp strings.Builder
				fmt.Fprintf(&resp, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
				if status == http.StatusSwitchingProtocols {
					resp.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
					h := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
					fmt.Fprintf(&resp, "Sec-WebSocket-Accept: %s\r\n", base64.StdEncoding.EncodeToString(h[:]))
					if o.proto != "" {
						fmt.Fprintf(&resp, "Sec-WebSocket-Protocol: %s\r\n", o.proto)
					}
				}
				resp.WriteString("\r\n")
				conn.Write([]byte(resp.String()))
				if status != http.StatusSwitchingProtocols {
					return
				}
				for i := 0; i < 3; i++ {
					payload := []byte(fmt.Sprintf("tick-%d", i))
					conn.Write(append([]byte{0x81, byte(len(payload))}, payload...))
				}
				if o.closeAt >= 0 {
					time.Sleep(time.Duration(o.closeAt) * time.Millisecond)
					code := o.closeCode
					if code == 0 {
						code = 1000
					}
					conn.Write([]byte{0x88, 0x02, byte(code >> 8), byte(code)})
				}
				// keep open until client goes away
				buf := make([]byte, 64)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return "ws://127.0.0.1:" + fmt.Sprint(ln.Addr().(*net.TCPAddr).Port) + "/ws"
}

func runJSON(t *testing.T, args ...string) (int, report.Summary, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	var s report.Summary
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &s); err != nil {
			t.Fatalf("stdout not JSON (%d): %q", code, out.String())
		}
	}
	return code, s, errb.String()
}

func TestCLIHappyPath(t *testing.T) {
	url := startServer(t, testOpts{})
	code, sum, errb := runJSON(t, "-json", "-window", "300ms", "-timeout", "3s", "-expect", "min_messages=2", url)
	if code != 0 {
		t.Fatalf("exit %d stderr=%s summary=%+v", code, errb, sum)
	}
	if sum.Total != 1 || sum.Passed != 1 || len(sum.Results) != 1 {
		t.Fatalf("summary %+v", sum)
	}
	if sum.Results[0].Messages != 3 {
		t.Fatalf("messages %+v", sum.Results[0])
	}
}

func TestCLIExpectationFail(t *testing.T) {
	url := startServer(t, testOpts{})
	code, sum, _ := runJSON(t, "-json", "-window", "300ms", "-timeout", "3s", "-expect", "min_messages=9", url)
	if code != 1 {
		t.Fatalf("exit %d want 1 (%+v)", code, sum)
	}
}

func TestCLIConnectionError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	code, sum, _ := runJSON(t, "-json", "-timeout", "2s", "ws://"+addr+"/")
	if code != 2 {
		t.Fatalf("exit %d want 2 (%+v)", code, sum)
	}
	if sum.Errors != 1 || sum.Results[0].FetchErr == "" {
		t.Fatalf("errors %+v", sum)
	}
}

func TestCLIRejectedHandshakeFails(t *testing.T) {
	url := startServer(t, testOpts{reject: http.StatusServiceUnavailable})
	code, sum, _ := runJSON(t, "-json", "-timeout", "3s", "-window", "200ms", url)
	if code != 1 {
		t.Fatalf("503 handshake must fail: exit %d %+v", code, sum)
	}
	if len(sum.Results[0].Failures) == 0 || !strings.Contains(sum.Results[0].Failures[0].Detail, "rejected with status 503") {
		t.Fatalf("failures %+v", sum.Results[0].Failures)
	}
}

func TestCLIAssertGateStatus(t *testing.T) {
	url := startServer(t, testOpts{reject: http.StatusUnauthorized})
	code, sum, _ := runJSON(t, "-json", "-timeout", "3s", "-expect", "status=401", url)
	if code != 0 {
		t.Fatalf("asserted 401 gate should pass: exit %d %+v", code, sum)
	}
}

func TestCLIQuietAndTable(t *testing.T) {
	url := startServer(t, testOpts{})
	var out, errb bytes.Buffer
	if code := run([]string{"-quiet", "-window", "200ms", "-timeout", "3s", url}, &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "1 passed, 0 failed, 0 errors") {
		t.Fatalf("quiet line %q", out.String())
	}
	out.Reset()
	if code := run([]string{"-window", "200ms", "-timeout", "3s", url}, &out, &errb); code != 0 {
		t.Fatalf("table exit %d", code)
	}
	if !strings.Contains(out.String(), "PASS") {
		t.Fatalf("table %q", out.String())
	}
}

func TestCLIUsageErrors(t *testing.T) {
	cases := [][]string{
		{"-h"},
		{"-help"},
		{},                                             // no URLs -> usage
		{"-parallel", "0", "ws://x"},                   // bad parallel
		{"-parallel", "99", "ws://x"},                  // bad parallel
		{"-max-messages", "0", "ws://x"},               // bad max
		{"-window", "0s", "ws://x"},                    // nonpositive window
		{"-timeout", "-1s", "ws://x"},                  // nonpositive timeout
		{"-max-message-bytes", "0", "ws://x"},          // nonpositive cap
		{"-max-bytes", "-5", "ws://x"},                 // nonpositive cap
		{"-expect", "bogus=1", "ws://x"},               // bad expectation
		{"-header", "novalue", "ws://x"},               // bad header
		{"-config", "/nonexistent/cfg.json", "ws://x"}, // mutually exclusive
		{"-config", "/nonexistent/cfg.json"},           // unreadable file
		{"-ca", filepath.Join(os.TempDir(), "nope-missing.pem"), "ws://x"}, // CA read error
		{"-badflag", "ws://x"}, // unknown flag
	}
	for _, args := range cases {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 3 {
			t.Errorf("run(%v) exit %d want 3 (stderr=%q)", args, code, errb.String())
		}
	}
}

func TestCLICloseCodeExpectation(t *testing.T) {
	url := startServer(t, testOpts{closeAt: 10, closeCode: 1002})
	// exact code hit -> exit 0, and the code flows through to JSON
	code, sum, errb := runJSON(t, "-json", "-window", "300ms", "-timeout", "3s",
		"-expect", "close=1002", url)
	if code != 0 {
		t.Fatalf("exit %d want 0 stderr=%s summary=%+v", code, errb, sum)
	}
	if sum.Results[0].CloseCode != 1002 {
		t.Fatalf("json close_code %d", sum.Results[0].CloseCode)
	}
	// wrong exact code -> exit 1 with a readable detail
	code, sum, _ = runJSON(t, "-json", "-window", "300ms", "-timeout", "3s",
		"-expect", "close=1000", url)
	if code != 1 {
		t.Fatalf("exit %d want 1 summary=%+v", code, sum)
	}
	if len(sum.Results[0].Failures) != 1 ||
		!strings.Contains(sum.Results[0].Failures[0].Detail, "1002 != expected 1000") {
		t.Fatalf("failures: %+v", sum.Results[0].Failures)
	}
	// reserved code is a usage error -> exit 3
	if c := run([]string{"-expect", "close=1006", "ws://x"}, &bytes.Buffer{}, &bytes.Buffer{}); c != 3 {
		t.Fatalf("close=1006 exit %d want 3", c)
	}
}

func TestCLIConfigFile(t *testing.T) {
	url := startServer(t, testOpts{})
	dir := t.TempDir()
	cfg := filepath.Join(dir, "c.json")
	body := fmt.Sprintf(`{"checks":[{"name":"one","url":%q,"expect":["min_messages=1","close=1"]},{"name":"down","url":"ws://127.0.0.1:1/"}]}`, url)
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, sum, _ := runJSON(t, "-json", "-config", cfg, "-timeout", "3s", "-window", "200ms")
	if code != 2 {
		t.Fatalf("exit %d want 2 (down socket) %+v", code, sum)
	}
	if sum.Results[0].Name != "one" || !sum.Results[0].Pass {
		t.Fatalf("check one: %+v", sum.Results[0])
	}
	// malformed config
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"checks":[{"url":"x","expect":["nope=1"]}]}`), 0o600)
	if code := run([]string{"-config", bad}, &bytes.Buffer{}, &bytes.Buffer{}); code != 3 {
		t.Fatalf("bad config exit %d", code)
	}
}

func TestCLISendAndEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip()
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		h := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h[:]))
		// read masked client frame, echo payload unmasked
		var hdr [2]byte
		if _, err := readFull(br, hdr[:]); err != nil {
			return
		}
		n := int(hdr[1] & 0x7F)
		var key [4]byte
		if _, err := readFull(br, key[:]); err != nil {
			return
		}
		p := make([]byte, n)
		if _, err := readFull(br, p); err != nil {
			return
		}
		for i := range p {
			p[i] ^= key[i&3]
		}
		conn.Write(append([]byte{0x81, byte(n)}, p...))
	}()
	t.Cleanup(func() { ln.Close() })
	url := "ws://" + ln.Addr().String() + "/"
	code, sum, errb := runJSON(t, "-json", "-timeout", "3s", "-window", "500ms",
		"-send", "ping?", "-expect", "echo=ping?", url)
	if code != 0 {
		t.Fatalf("exit %d errb=%s %+v", code, errb, sum)
	}
}

func readFull(r *bufio.Reader, p []byte) (int, error) {
	got := 0
	for got < len(p) {
		n, err := r.Read(p[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

func TestRunChecksContextCancel(t *testing.T) {
	// pre-cancelled context: every check short-circuits before probing
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, _ := ws.New(ws.Options{Timeout: time.Second})
	cs := []check.Check{
		{Name: "a", URL: "https://invalid.invalid." + strings.Repeat("x", 50) + "/"},
		{Name: "b", URL: "ftp://never/"},
	}
	outcomes := runChecks(ctx, p, cs, 2, false, &bytes.Buffer{})
	if len(outcomes) != 2 {
		t.Fatalf("outcomes %d", len(outcomes))
	}
	for _, o := range outcomes {
		if o.FetchErr != "cancelled" {
			t.Fatalf("want cancelled, got %+v", o)
		}
	}
}
