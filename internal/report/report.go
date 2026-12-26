// Package report renders probe outcomes as a table or JSON.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/thejedi433/wsprobe/internal/check"
)

// Summary aggregates all outcomes and the Nagios exit code.
type Summary struct {
	RunAt      time.Time    `json:"run_at"`
	DurationMS int64        `json:"duration_ms"`
	Total      int          `json:"total"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	Errors     int          `json:"errors"`
	ExitCode   int          `json:"exit_code"`
	Results    []ResultJSON `json:"results"`
}

// ResultJSON is one check's serialized outcome.
type ResultJSON struct {
	Name           string          `json:"name"`
	URL            string          `json:"url"`
	StatusCode     int             `json:"status_code,omitempty"`
	HandshakeMS    int64           `json:"handshake_ms"`
	Messages       int             `json:"messages"`
	FirstMessageMS int64           `json:"first_message_ms,omitempty"`
	Pings          int             `json:"pings,omitempty"`
	Pongs          int             `json:"pongs,omitempty"`
	CloseCode      int             `json:"close_code,omitempty"`
	DurationMS     int64           `json:"duration_ms"`
	Pass           bool            `json:"pass"`
	FetchErr       string          `json:"fetch_error,omitempty"`
	Failures       []check.Failure `json:"failures,omitempty"`
	Truncated      bool            `json:"truncated,omitempty"`
}

// Build converts outcomes into a Summary. Exit code: 0 all pass, 1
// expectation failures, 2 any transport error (Nagios convention across the
// probe fleet: unreachable is critical).
func Build(outcomes []check.Outcome, started time.Time) Summary {
	s := Summary{RunAt: started.UTC(), Total: len(outcomes)}
	for _, o := range outcomes {
		r := ResultJSON{Name: o.Check.Name, URL: o.Check.URL, Pass: o.Pass()}
		if o.Probe != nil {
			r.StatusCode = o.Probe.StatusCode
			r.HandshakeMS = o.Probe.HandshakeMS
			r.Messages = len(o.Probe.Messages)
			if len(o.Probe.Messages) > 0 {
				r.FirstMessageMS = o.Probe.Messages[0].AtMS
			}
			r.Pings = o.Probe.Pings
			r.Pongs = o.Probe.Pongs
			r.CloseCode = o.Probe.CloseCode
			r.DurationMS = o.Probe.Duration.Milliseconds()
			r.Truncated = o.Probe.Truncated
		}
		if o.FetchErr != "" {
			r.FetchErr = o.FetchErr
			s.Errors++
		} else if len(o.Failures) > 0 {
			r.Failures = o.Failures
			s.Failed++
		} else {
			s.Passed++
		}
		s.Results = append(s.Results, r)
	}
	s.DurationMS = time.Since(started).Milliseconds()
	switch {
	case s.Errors > 0:
		s.ExitCode = 2
	case s.Failed > 0:
		s.ExitCode = 1
	}
	return s
}

// Table writes a human-readable summary.
func Table(w io.Writer, s Summary) {
	bw := bufio.NewWriter(w)
	fmt.Fprintf(bw, "%-28s %-6s %10s %8s %6s %5s  %s\n",
		"TARGET", "STATUS", "HANDSHAKE", "MSGS", "CLOSE", "TIME", "RESULT")
	for _, r := range s.Results {
		status := "-"
		if r.StatusCode > 0 {
			status = fmt.Sprintf("%d", r.StatusCode)
		}
		first := "-"
		if r.FirstMessageMS > 0 {
			first = fmt.Sprintf("%dms", r.FirstMessageMS)
		}
		res := "PASS"
		switch {
		case r.FetchErr != "":
			res = "ERROR: " + truncate(r.FetchErr, 55)
		case len(r.Failures) > 0:
			res = "FAIL: " + truncate(r.Failures[0].Detail, 50)
		}
		fmt.Fprintf(bw, "%-28s %-6s %10d %8d %6s %5dms  %s (%s)\n",
			truncate(r.Name, 28), status, r.HandshakeMS, r.Messages,
			closeLabel(r.CloseCode), r.DurationMS, res, first)
	}
	fmt.Fprintf(bw, "\n%d passed, %d failed, %d errors (exit %d)\n",
		s.Passed, s.Failed, s.Errors, s.ExitCode)
	_ = bw.Flush()
}

func closeLabel(code int) string {
	if code == 0 {
		return "-"
	}
	return fmt.Sprintf("%d", code)
}

// JSON writes the summary as indented JSON with a trailing newline.
func JSON(w io.Writer, s Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

func truncate(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return v[:n-1] + "…"
}
