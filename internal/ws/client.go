// Package ws implements a minimal, dependency-free WebSocket (RFC 6455)
// client focused on probing: handshake, bounded message collection, ping/pong
// and close handling. It is written for correctness of the check surface, not
// as a general protocol library (no extensions; server frames are never
// masked, per spec).
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Options configure a Prober.
type Options struct {
	Timeout        time.Duration // overall budget per connection
	Window         time.Duration // max time to hold the socket open
	Insecure       bool          // skip TLS verification (wss)
	CAFile         string        // extra trusted CA bundle (PEM)
	UserAgent      string        // User-Agent header value
	Header         http.Header   // extra handshake headers
	MaxMessage     int64         // cap per reassembled message (bytes)
	MaxMessages    int           // stop collecting after this many messages
	MaxBytes       int64         // cap total payload bytes read
	Origin         string        // optional Origin header
	Subprotocol    string        // optional comma-separated Sec-WebSocket-Protocol
	FollowRedirect bool          // follow 3xx upgrade chains
}

// Message is one application message received after the handshake.
type Message struct {
	Binary bool   `json:"binary,omitempty"`
	Text   string `json:"text,omitempty"`
	AtMS   int64  `json:"at_ms"` // ms from connect start to reassembly end
	Size   int    `json:"size"`
}

// Result is the outcome of one probe.
type Result struct {
	URL           string
	HandshakeMS   int64
	StatusCode    int // handshake HTTP status (101 on success)
	AcceptedProto string
	Server        string
	Messages      []Message
	Pings         int
	Pongs         int
	CloseCode     int // peer close code (0 if none seen)
	BytesRead     int64
	Truncated     bool // hit MaxMessages or MaxBytes
	WindowExpired bool // window ended normally
	Duration      time.Duration
}

// Prober performs WebSocket handshakes and reads.
type Prober struct {
	opts   Options
	dialer *net.Dialer
	tlsCfg *tls.Config
}

// New builds a Prober from options, applying fleet defaults.
func New(opts Options) (*Prober, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.Window <= 0 || opts.Window > opts.Timeout {
		opts.Window = opts.Timeout
	}
	if opts.MaxMessages <= 0 {
		opts.MaxMessages = 256
	}
	if opts.MaxMessage <= 0 {
		opts.MaxMessage = 1 << 20 // 1 MiB per message
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 8 << 20 // 8 MiB total
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "wsprobe/1.0"
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: opts.Insecure} // #nosec G402 -- explicit operator opt-in flag
	if opts.CAFile != "" {
		pem, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", opts.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	return &Prober{opts: opts, dialer: &net.Dialer{}, tlsCfg: tlsCfg}, nil
}

// normalizeScheme accepts bare hosts (assumed wss) and maps http(s) to ws(s).
func normalizeScheme(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "wss://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse url: %w", err)
	}
	switch u.Scheme {
	case "ws", "wss", "http", "https":
	default:
		return "", fmt.Errorf("unsupported scheme %q (want ws, wss, http or https)", u.Scheme)
	}
	return u.String(), nil
}

// Probe performs the full lifecycle for one URL: connect, handshake, optional
// send (sendText, empty for none), bounded read window, best-effort orderly
// close. Transport or handshake errors return (nil, err); an HTTP-rejected
// handshake (status != 101) returns a Result whose StatusCode the
// expectations judge.
func (p *Prober) Probe(ctx context.Context, rawURL string, sendText string) (*Result, error) {
	target, err := normalizeScheme(rawURL)
	if err != nil {
		return nil, err
	}
	start := time.Now()

	opCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if dl, ok := ctx.Deadline(); !ok || start.Add(p.opts.Timeout).Before(dl) {
		tctx, tc := context.WithTimeout(opCtx, p.opts.Timeout)
		defer tc()
		opCtx = tctx
	}

	res := &Result{URL: target}
	conn, br, hs, err := p.connectChain(opCtx, target, start)
	if err != nil {
		return nil, err
	}
	if conn != nil {
		defer conn.Close()
	}
	// Watchdog: a canceled context (overall timeout or SIGINT) must
	// interrupt blocking reads; closing the conn is the only way.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-opCtx.Done():
			conn.Close()
		case <-done:
		}
	}()
	res.StatusCode = hs.StatusCode
	res.HandshakeMS = time.Since(start).Milliseconds()
	res.Server = hs.Header.Get("Server")
	res.AcceptedProto = hs.Header.Get("Sec-WebSocket-Protocol")
	if hs.StatusCode != http.StatusSwitchingProtocols {
		res.Duration = time.Since(start)
		return res, nil // rejection is a judgeable outcome, not a transport error
	}

	// Arm the window: it cancels the connection deadline path at window end.
	windowEnd := start.Add(p.opts.Window)
	if d := time.Until(windowEnd); d <= 0 {
		res.Duration = time.Since(start)
		return res, nil // window already expired at handshake completion
	} else {
		_ = conn.SetDeadline(windowEnd)
	}

	if sendText != "" {
		if err := writeFrame(conn, OpText, true, []byte(sendText)); err != nil {
			res.Duration = time.Since(start)
			return res, fmt.Errorf("send probe message: %w", err)
		}
	}

	readErr := p.readMessages(conn, br, start, res)
	res.Duration = time.Since(start)
	// A canceled/interrupted context (SIGINT or the overall budget via the
	// watchdog close) is an error unless the window ended the read first.
	if opCtx.Err() != nil && !res.WindowExpired {
		return res, opCtx.Err()
	}
	if readErr != nil {
		var ne net.Error
		windowDone := errors.As(readErr, &ne) && ne.Timeout()
		if res.WindowExpired || windowDone {
			return res, nil
		}
		return res, readErr
	}
	sendClose(conn)
	return res, nil
}

// connectChain dials and handshakes, following redirects when configured.
// On a judgeable non-101, non-3xx response it returns (conn, br, hs, nil);
// the connection stays live (open to read) only for the final 101 or for a
// final rejection response whose body we keep. Returned conn is owned by the
// caller. Redirect hops close their own connections.
func (p *Prober) connectChain(ctx context.Context, target string, start time.Time) (net.Conn, *bufio.Reader, *http.Response, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, nil, nil, err
	}
	hops := 0
	for {
		conn, err := p.dial(ctx, u)
		if err != nil {
			return nil, nil, nil, err
		}
		br, hs, err := p.handshakeOnce(conn, u)
		if err != nil {
			conn.Close()
			return nil, nil, nil, err
		}
		if hs.StatusCode == http.StatusSwitchingProtocols {
			return conn, br, hs, nil
		}
		if hs.StatusCode >= 300 && hs.StatusCode < 400 && p.opts.FollowRedirect {
			loc := hs.Header.Get("Location")
			io.Copy(io.Discard, io.LimitReader(hs.Body, 64<<10))
			hs.Body.Close()
			conn.Close()
			if loc == "" {
				return nil, nil, nil, fmt.Errorf("redirect %d without Location header", hs.StatusCode)
			}
			next, err := u.Parse(loc)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("resolve redirect: %w", err)
			}
			if next.Scheme != "ws" && next.Scheme != "wss" && next.Scheme != "http" && next.Scheme != "https" {
				return nil, nil, nil, fmt.Errorf("redirect to unsupported scheme %q", next.Scheme)
			}
			hops++
			if hops >= 10 {
				return nil, nil, nil, errors.New("too many redirects")
			}
			u = next
			continue
		}
		// Rejection (or redirect with follow off): hand back for judging.
		return conn, br, hs, nil
	}
}

// dial opens TCP+optional TLS honouring the context deadline.
func (p *Prober) dial(ctx context.Context, u *url.URL) (net.Conn, error) {
	useTLS := u.Scheme == "wss" || u.Scheme == "https"
	port := u.Port()
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	conn, err := p.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if useTLS {
		cfg := p.tlsCfg.Clone()
		host := u.Hostname()
		// ServerName also drives certificate hostname verification. An IP
		// literal is never sent as SNI (net/http TLS omits it) but does
		// match IP SANs during verification, so set it for hosts too.
		cfg.ServerName = host
		tconn := tls.Client(conn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		return tconn, nil
	}
	return conn, nil
}

// handshakeOnce writes the upgrade request on conn and validates the 101
// response. For non-101 statuses the response is returned unvalidated so the
// caller can judge the status code.
func (p *Prober) handshakeOnce(conn net.Conn, u *url.URL) (*bufio.Reader, *http.Response, error) {
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\nHost: %s\r\n", requestURI(u), u.Host)
	sb.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: %s\r\n", key, p.opts.UserAgent)
	if p.opts.Origin != "" {
		fmt.Fprintf(&sb, "Origin: %s\r\n", p.opts.Origin)
	}
	if p.opts.Subprotocol != "" {
		fmt.Fprintf(&sb, "Sec-WebSocket-Protocol: %s\r\n", p.opts.Subprotocol)
	}
	for k, vs := range p.opts.Header {
		if isHopByHop(k) || strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")

	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return nil, nil, fmt.Errorf("write handshake: %w", err)
	}
	br := bufio.NewReader(conn)
	hs, err := http.ReadResponse(br, &http.Request{Method: "GET", URL: u})
	if err != nil {
		return nil, nil, fmt.Errorf("read handshake response: %w", err)
	}
	if hs.StatusCode == http.StatusSwitchingProtocols {
		if !strings.EqualFold(strings.TrimSpace(hs.Header.Get("Sec-WebSocket-Accept")), computeAccept(key)) {
			return nil, nil, errors.New("invalid Sec-WebSocket-Accept (server did not honour the handshake)")
		}
		if !strings.EqualFold(hs.Header.Get("Upgrade"), "websocket") {
			return nil, nil, fmt.Errorf("bad Upgrade header %q", hs.Header.Get("Upgrade"))
		}
		if p.opts.Subprotocol != "" {
			accepted := hs.Header.Get("Sec-WebSocket-Protocol")
			if accepted != "" && !protoOffered(p.opts.Subprotocol, accepted) {
				return nil, nil, fmt.Errorf("server accepted un-offered subprotocol %q", accepted)
			}
		}
	}
	return br, hs, nil
}

// requestURI builds the path?query, defaulting an empty path to "/".
// url.URL.RequestURI panics on non-opaque without host; ours always has one.
func requestURI(u *url.URL) string {
	uri := u.RequestURI()
	if uri == "" {
		return "/"
	}
	return uri
}

// readMessages collects frames until the window/caps/EOF. It ends cleanly on
// peer Close, window expiry (deadline), or caps (Truncated); protocol errors
// and read failures surface as errors.
func (p *Prober) readMessages(conn net.Conn, br *bufio.Reader, start time.Time, res *Result) error {
	var (
		msgOp  byte
		msgBuf []byte
		inMsg  bool
	)
	for {
		if res.BytesRead >= p.opts.MaxBytes {
			res.Truncated = true
			return nil
		}
		remaining := p.opts.MaxBytes - res.BytesRead
		if remaining > p.opts.MaxMessage {
			remaining = p.opts.MaxMessage
		}
		f, err := readFrame(br, remaining)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				res.WindowExpired = true
				return nil
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
				// server closed without a Close frame
				return nil
			}
			if errors.Is(err, errFrameTooLarge) {
				res.Truncated = true
				return nil
			}
			return err
		}
		res.BytesRead += int64(len(f.payload))
		switch f.opcode {
		case OpPing:
			res.Pings++
			// best-effort pong; ignore write errors (window may have ended)
			_ = writeFrame(conn, OpPong, true, f.payload)
		case OpPong:
			res.Pongs++
		case OpClose:
			if len(f.payload) == 1 {
				return errors.New("protocol error: short close payload")
			}
			if len(f.payload) >= 2 {
				res.CloseCode = int(beUint16(f.payload))
			} else {
				// RFC 6455 §7.4: a status-less Close body means no code was
				// provided — record 1005 (No Status Received) so a bare close
				// frame is visible to close=1 / close=1005, not masked as none.
				res.CloseCode = 1005
			}
			return nil
		case OpText, OpBinary:
			if inMsg {
				return errors.New("protocol error: new message before previous completed")
			}
			msgOp, msgBuf = f.opcode, f.payload
			inMsg = true
			if f.fin {
				if !p.appendMessage(res, start, msgOp, msgBuf) {
					res.Truncated = true
					return nil
				}
				inMsg = false
			}
		case OpContinuation:
			if !inMsg {
				return errors.New("protocol error: continuation without start")
			}
			if int64(len(msgBuf))+int64(len(f.payload)) > p.opts.MaxMessage {
				res.Truncated = true
				return nil
			}
			msgBuf = append(msgBuf, f.payload...)
			if f.fin {
				if !p.appendMessage(res, start, msgOp, msgBuf) {
					res.Truncated = true
					return nil
				}
				inMsg = false
			}
		}
	}
}

// appendMessage stores one reassembled message; returns false when the
// message cap ends collection.
func (p *Prober) appendMessage(res *Result, start time.Time, op byte, payload []byte) bool {
	m := Message{
		Binary: op == OpBinary,
		AtMS:   time.Since(start).Milliseconds(),
		Size:   len(payload),
	}
	if op == OpText {
		m.Text = string(payload)
	}
	res.Messages = append(res.Messages, m)
	return len(res.Messages) < p.opts.MaxMessages
}

func sendClose(conn net.Conn) {
	buf := make([]byte, 2)
	bePutUint16(buf, 1000) // normal closure
	_ = writeFrame(conn, OpClose, true, buf)
}

func beUint16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
func bePutUint16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

func computeAccept(key string) string {
	// SHA-1 is mandated by RFC 6455 section 1.3, not a security choice.
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func protoOffered(offered, accepted string) bool {
	for _, o := range strings.Split(offered, ",") {
		if strings.EqualFold(strings.TrimSpace(o), strings.TrimSpace(accepted)) {
			return true
		}
	}
	return false
}

// isHopByHop lists headers that must not be relayed on the upgrade request.
func isHopByHop(h string) bool {
	switch strings.ToLower(h) {
	case "upgrade", "connection", "proxy-connection", "keep-alive", "te", "trailer",
		"transfer-encoding", "sec-websocket-key", "sec-websocket-version",
		"sec-websocket-extensions", "sec-websocket-accept", "sec-websocket-protocol":
		return true
	}
	return false
}
