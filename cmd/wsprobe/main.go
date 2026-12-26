// Command wsprobe verifies WebSocket endpoints: it performs the RFC 6455
// handshake, optionally sends one text frame, reads messages for a bounded
// window, and checks declarative expectations (handshake status, message
// flow, payload content, timing, echo, orderly close) with Nagios-style exit
// codes for cron/CI alerting.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thejedi433/wsprobe/internal/check"
	"github.com/thejedi433/wsprobe/internal/report"
	"github.com/thejedi433/wsprobe/internal/ws"
)

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wsprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		expect  stringList
		header  stringList
		cfg     = fs.String("config", "", "JSON config file with checks (mutually exclusive with URL args)")
		timeout = fs.Duration("timeout", 15*time.Second, "overall budget per connection")
		window  = fs.Duration("window", 10*time.Second, "max time to hold each socket open")
		send    = fs.String("send", "", "text frame to send after handshake (applies to URL-arg checks)")
		maxMsgs = fs.Int("max-messages", 256, "stop reading after this many messages (1-10000)")
		maxMsg  = fs.Int64("max-message-bytes", 1<<20, "cap per reassembled message")
		maxByte = fs.Int64("max-bytes", 8<<20, "max payload bytes per connection")
		par     = fs.Int("parallel", 8, "concurrent sockets (1-32)")
		insec   = fs.Bool("insecure", false, "skip TLS certificate verification")
		caFile  = fs.String("ca", "", "PEM file with extra trusted CA certificates")
		follow  = fs.Bool("follow", false, "follow redirects on the handshake")
		jsonOut = fs.Bool("json", false, "emit JSON report")
		quiet   = fs.Bool("quiet", false, "only print the summary line")
		ua      = fs.String("user-agent", "wsprobe/1.0", "User-Agent header")
		origin  = fs.String("origin", "", "Origin header")
		subprot = fs.String("subprotocol", "", "Sec-WebSocket-Protocol offer (comma-separated)")
	)
	fs.Var(&expect, "expect", "expectation type=value (repeatable): status, min_messages, contains, regex, max_handshake_ms, max_first_ms, echo, close")
	fs.Var(&header, "header", "extra handshake header Name:value (repeatable)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: wsprobe [-expect spec]... [-config file] url...\n\nChecks WebSocket endpoints against expectations; exit codes: 0 ok, 1 expectation failures, 2 connection errors, 3 usage error.\n\n")
		fs.PrintDefaults()
	}

	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		fs.Usage()
		return 3 // usage shown; nothing to probe
	}
	if err := fs.Parse(args); err != nil {
		return 3
	}
	urls := fs.Args()
	if *cfg != "" && len(urls) > 0 {
		fmt.Fprintln(stderr, "error: -config and URL arguments are mutually exclusive")
		return 3
	}
	if *par < 1 || *par > 32 {
		fmt.Fprintln(stderr, "error: -parallel must be 1-32")
		return 3
	}
	if *maxMsgs < 1 || *maxMsgs > 10000 {
		fmt.Fprintln(stderr, "error: -max-messages must be 1-10000")
		return 3
	}
	if *window <= 0 {
		fmt.Fprintln(stderr, "error: -window must be positive")
		return 3
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "error: -timeout must be positive")
		return 3
	}
	if *maxMsg <= 0 || *maxByte <= 0 {
		fmt.Fprintln(stderr, "error: -max-message-bytes and -max-bytes must be positive")
		return 3
	}

	var checks []check.Check
	if *cfg != "" {
		data, err := os.ReadFile(*cfg)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 3
		}
		checks, err = check.LoadConfig(data)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 3
		}
	} else {
		if len(urls) == 0 {
			fs.Usage()
			return 3
		}
		var exp []check.Expectation
		for _, spec := range expect {
			e, err := check.ParseExpectation(spec)
			if err != nil {
				fmt.Fprintf(stderr, "error: -expect: %v\n", err)
				return 3
			}
			exp = append(exp, e)
		}
		for _, u := range urls {
			checks = append(checks, check.Check{Name: u, URL: u, Send: *send, Expect: exp})
		}
	}

	opts := ws.Options{
		Timeout:        *timeout,
		Window:         *window,
		MaxMessages:    *maxMsgs,
		MaxMessage:     *maxMsg,
		MaxBytes:       *maxByte,
		FollowRedirect: *follow,
		Insecure:       *insec,
		CAFile:         *caFile,
		UserAgent:      *ua,
		Origin:         *origin,
		Subprotocol:    *subprot,
	}
	if len(header) > 0 {
		opts.Header = parseHeaderList(header)
		if opts.Header == nil {
			fmt.Fprintln(stderr, `error: -header expects "Name: value"`)
			return 3
		}
	}
	p, err := ws.New(opts)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 3
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	started := time.Now()
	outcomes := runChecks(ctx, p, checks, *par, !*quiet, stderr)

	sum := report.Build(outcomes, started)
	switch {
	case *jsonOut:
		if err := report.JSON(stdout, sum); err != nil {
			fmt.Fprintf(stderr, "error: write json: %v\n", err)
			return 3
		}
	case *quiet:
		fmt.Fprintf(stdout, "%d passed, %d failed, %d errors\n", sum.Passed, sum.Failed, sum.Errors)
	default:
		report.Table(stdout, sum)
	}
	return sum.ExitCode
}

func parseHeaderList(list []string) http.Header {
	h := http.Header{}
	for _, spec := range list {
		name, val, ok := strings.Cut(spec, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return nil
		}
		h.Add(strings.TrimSpace(name), strings.TrimSpace(val))
	}
	return h
}

// runChecks probes all checks with bounded parallelism, preserving order.
// Progress writes are serialized: os.Stderr is safe on its own, but keeping
// the writer race-free lets callers (and tests) pass any io.Writer.
func runChecks(ctx context.Context, p *ws.Prober, checks []check.Check, parallel int, progress bool, stderr io.Writer) []check.Outcome {
	outcomes := make([]check.Outcome, len(checks))
	var wg sync.WaitGroup
	var pw sync.Mutex
	sem := make(chan struct{}, parallel)
	for i, c := range checks {
		wg.Add(1)
		go func(i int, c check.Check) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				outcomes[i] = check.Outcome{Check: c, FetchErr: "cancelled"}
				return
			}
			if progress {
				pw.Lock()
				fmt.Fprintf(stderr, "probing %s ...\n", c.URL)
				pw.Unlock()
			}
			res, err := p.Probe(ctx, c.URL, c.Send)
			if err != nil {
				outcomes[i] = check.Outcome{Check: c, Probe: res, FetchErr: err.Error()}
				return
			}
			outcomes[i] = check.Run(c, res)
		}(i, c)
	}
	wg.Wait()
	return outcomes
}
