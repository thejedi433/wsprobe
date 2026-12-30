// Package check defines WebSocket probe expectations and evaluates results.
package check

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/thejedi433/wsprobe/internal/ws"
)

// Failure records one unmet expectation.
type Failure struct {
	Expect string `json:"expect"`
	Detail string `json:"detail"`
}

// Check is one named socket target with its expectations.
type Check struct {
	Name string
	URL  string
	// Send is the text frame to send after handshake ("" = none).
	Send string
	// Expect is the parsed expectation list for this check.
	Expect []Expectation
}

// Expectation is a parsed "type=value" spec.
type Expectation struct {
	Type  string
	Value string
	spec  string
}

// Spec returns the original "type=value" text.
func (e Expectation) Spec() string { return e.spec }

// kinds recognized in -expect specs.
const (
	KindStatus       = "status"
	KindMinMessages  = "min_messages"
	KindContains     = "contains"
	KindRegex        = "regex"
	KindMaxHandshake = "max_handshake_ms"
	KindMaxFirst     = "max_first_ms"
	KindEcho         = "echo"
	KindClose        = "close"
)

// ParseExpectation parses "type=value" specs. status accepts an exact code or
// an inclusive range; min_messages and *_ms take non-negative integers;
// regex values are compiled at parse time; close takes 0 (expect none), 1
// (expect any Close frame) or a specific code like 1002 (expect that exact
// peer close code — RFC 6455 range 1000-4999, reserved values rejected).
func ParseExpectation(spec string) (Expectation, error) {
	typ, val, ok := strings.Cut(spec, "=")
	if !ok {
		return Expectation{}, fmt.Errorf("expected type=value, got %q", spec)
	}
	typ = strings.TrimSpace(typ)
	val = strings.TrimSpace(val)
	switch typ {
	case KindStatus:
		if err := validateStatus(val); err != nil {
			return Expectation{}, err
		}
	case KindMinMessages:
		if n, err := strconv.Atoi(val); err != nil || n < 0 {
			return Expectation{}, fmt.Errorf("min_messages: want non-negative integer, got %q", val)
		}
	case KindMaxHandshake, KindMaxFirst:
		if _, err := strconv.ParseFloat(val, 64); err != nil {
			return Expectation{}, fmt.Errorf("%s: %w", typ, err)
		}
	case KindContains, KindRegex, KindEcho:
		if val == "" {
			return Expectation{}, fmt.Errorf("%s: empty value", typ)
		}
		if typ == KindRegex {
			if _, err := regexp.Compile(val); err != nil {
				return Expectation{}, fmt.Errorf("regex: %w", err)
			}
		}
	case KindClose:
		if val != "0" && val != "1" {
			if err := validateCloseCode(val); err != nil {
				return Expectation{}, err
			}
		}
	default:
		return Expectation{}, fmt.Errorf("unknown expectation type %q", typ)
	}
	return Expectation{Type: typ, Value: val, spec: spec}, nil
}

// closeModes are presence flags; anything else must be a wire-valid close code.
func validateCloseCode(val string) error {
	n, err := strconv.Atoi(val)
	if err != nil || n < 1000 || n > 4999 {
		return fmt.Errorf("close: want 0, 1 or a close code 1000-4999, got %q", val)
	}
	// RFC 6457 §7.4 / RFC 5430: 1006 is protocol-internal (connection died
	// with no Close frame — indistinguishable from none in our result model),
	// 1015 was never ratified, 1016-1999 are reserved — asserting them is a
	// typo. 1005 IS assertable: we normalize a status-less Close frame to it
	// (its RFC-defined meaning: no code provided).
	switch {
	case n == 1004 || n == 1006 || n == 1015:
		return fmt.Errorf("close: code %d is reserved/protocol-internal, never on the wire", n)
	case n >= 1016 && n <= 1999:
		return fmt.Errorf("close: code %d is in the reserved range 1016-1999", n)
	}
	return nil
}

func validateStatus(val string) error {
	lo, hi, ok := strings.Cut(val, "-")
	if !ok {
		n, err := strconv.Atoi(val)
		if err != nil || n < 100 || n > 599 {
			return fmt.Errorf("status: %q is not a valid code", val)
		}
		return nil
	}
	a, err1 := strconv.Atoi(strings.TrimSpace(lo))
	b, err2 := strconv.Atoi(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || a < 100 || b > 599 || a > b {
		return fmt.Errorf("status: %q is not a valid range", val)
	}
	return nil
}

func statusMatches(val string, code int) bool {
	lo, hi, ok := strings.Cut(val, "-")
	if !ok {
		n, _ := strconv.Atoi(val)
		return n == code
	}
	a, _ := strconv.Atoi(strings.TrimSpace(lo))
	b, _ := strconv.Atoi(strings.TrimSpace(hi))
	return a <= b && code >= a && code <= b
}

// Outcome pairs a check with its probe result and evaluation failures.
type Outcome struct {
	Check    Check
	Probe    *ws.Result
	FetchErr string
	Failures []Failure
}

// Pass reports whether the check fully succeeded.
func (o Outcome) Pass() bool { return o.FetchErr == "" && len(o.Failures) == 0 }

// Run evaluates expectations for one check against one probe result.
// A rejected handshake (status != 101) always fails unless the check carries
// an explicit status expectation for it (asserting a 401 gate is a valid
// probe target); otherwise a 503 could otherwise exit 0.
func Run(c Check, res *ws.Result) Outcome {
	o := Outcome{Check: c, Probe: res}
	wantsStatus := false
	for _, e := range c.Expect {
		if e.Type == KindStatus {
			wantsStatus = true
			break
		}
	}
	if !wantsStatus && res.StatusCode != http.StatusSwitchingProtocols {
		o.Failures = append(o.Failures, Failure{
			Expect: "handshake",
			Detail: fmt.Sprintf("handshake rejected with status %d", res.StatusCode),
		})
	}
	for _, e := range c.Expect {
		if f := eval(e, c.Send, res); f != nil {
			o.Failures = append(o.Failures, *f)
		}
	}
	return o
}

func eval(e Expectation, send string, res *ws.Result) *Failure {
	fail := func(detail string) *Failure {
		return &Failure{Expect: e.spec, Detail: detail}
	}
	switch e.Type {
	case KindStatus:
		if !statusMatches(e.Value, res.StatusCode) {
			return fail(fmt.Sprintf("handshake status %d not in %s", res.StatusCode, e.Value))
		}
	case KindMinMessages:
		want, _ := strconv.Atoi(e.Value)
		if len(res.Messages) < want {
			return fail(fmt.Sprintf("%d messages < required %d", len(res.Messages), want))
		}
	case KindContains:
		for _, m := range res.Messages {
			if strings.Contains(m.Text, e.Value) {
				return nil
			}
		}
		return fail(fmt.Sprintf("no message contains %q", e.Value))
	case KindRegex:
		re := regexp.MustCompile(e.Value)
		for _, m := range res.Messages {
			if re.MatchString(m.Text) {
				return nil
			}
		}
		return fail(fmt.Sprintf("no message matches /%s/", e.Value))
	case KindMaxHandshake:
		maxMS, _ := strconv.ParseFloat(e.Value, 64)
		if float64(res.HandshakeMS) > maxMS {
			return fail(fmt.Sprintf("handshake %dms > %.0fms", res.HandshakeMS, maxMS))
		}
	case KindMaxFirst:
		maxMS, _ := strconv.ParseFloat(e.Value, 64)
		if len(res.Messages) == 0 {
			return fail("no message received")
		}
		if float64(res.Messages[0].AtMS) > maxMS {
			return fail(fmt.Sprintf("first message at %dms > %.0fms", res.Messages[0].AtMS, maxMS))
		}
	case KindEcho:
		for _, m := range res.Messages {
			if m.Text == e.Value {
				return nil
			}
		}
		if send == "" {
			return fail(fmt.Sprintf("echo %q not seen (no -send configured)", e.Value))
		}
		return fail(fmt.Sprintf("echo of %q not received", e.Value))
	case KindClose:
		switch e.Value {
		case "0", "1":
			want := e.Value == "1"
			got := res.CloseCode != 0
			if want != got {
				if want {
					return fail("server did not send a close frame")
				}
				return fail(fmt.Sprintf("server closed with code %d", res.CloseCode))
			}
		default:
			want, _ := strconv.Atoi(e.Value)
			if res.CloseCode != want {
				if res.CloseCode == 0 {
					return fail(fmt.Sprintf("no close frame (wanted code %d)", want))
				}
				return fail(fmt.Sprintf("close code %d != expected %d", res.CloseCode, want))
			}
		}
	}
	return nil
}

// Config is the JSON shape of a config file.
type Config struct {
	Checks []struct {
		Name   string   `json:"name"`
		URL    string   `json:"url"`
		Send   string   `json:"send,omitempty"`
		Expect []string `json:"expect"`
	} `json:"checks"`
}

// LoadConfig parses the JSON config into checks.
func LoadConfig(data []byte) ([]Check, error) {
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(cfg.Checks) == 0 {
		return nil, fmt.Errorf("config has no checks")
	}
	var out []Check
	for i, c := range cfg.Checks {
		if c.URL == "" {
			return nil, fmt.Errorf("check %d: empty url", i)
		}
		name := c.Name
		if name == "" {
			name = c.URL
		}
		ch := Check{Name: name, URL: c.URL, Send: c.Send}
		for _, spec := range c.Expect {
			e, err := ParseExpectation(spec)
			if err != nil {
				return nil, fmt.Errorf("check %q: -expect: %w", name, err)
			}
			ch.Expect = append(ch.Expect, e)
		}
		out = append(out, ch)
	}
	return out, nil
}
