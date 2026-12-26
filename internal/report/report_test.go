package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thejedi433/wsprobe/internal/check"
	"github.com/thejedi433/wsprobe/internal/ws"
)

func outcomes() []check.Outcome {
	pass := check.Outcome{
		Check: check.Check{Name: "live", URL: "wss://a"},
		Probe: &ws.Result{StatusCode: 101, HandshakeMS: 12,
			Messages: []ws.Message{{Text: "x", AtMS: 40}}, CloseCode: 1000,
			Duration: 300 * time.Millisecond},
	}
	fail := check.Outcome{
		Check:    check.Check{Name: "gate", URL: "wss://b"},
		Probe:    &ws.Result{StatusCode: 101, HandshakeMS: 9},
		Failures: []check.Failure{{Expect: "min_messages=1", Detail: "0 messages < required 1"}},
	}
	err := check.Outcome{
		Check:    check.Check{Name: "down", URL: "wss://c"},
		FetchErr: "dial refused",
	}
	return []check.Outcome{pass, fail, err}
}

func TestBuildExitCode(t *testing.T) {
	s := Build(outcomes(), time.Now())
	if s.Total != 3 || s.Passed != 1 || s.Failed != 1 || s.Errors != 1 {
		t.Fatalf("counts %+v", s)
	}
	if s.ExitCode != 2 {
		t.Fatalf("exit %d want 2 (errors dominate)", s.ExitCode)
	}
	s2 := Build(outcomes()[:2], time.Now())
	if s2.ExitCode != 1 {
		t.Fatalf("exit %d want 1", s2.ExitCode)
	}
	s3 := Build(outcomes()[:1], time.Now())
	if s3.ExitCode != 0 {
		t.Fatalf("exit %d want 0", s3.ExitCode)
	}
}

func TestBuildFields(t *testing.T) {
	s := Build(outcomes(), time.Now())
	r := s.Results[0]
	if r.HandshakeMS != 12 || r.Messages != 1 || r.FirstMessageMS != 40 || r.CloseCode != 1000 {
		t.Fatalf("pass row %+v", r)
	}
	if !r.Pass {
		t.Fatal("pass row not pass")
	}
	if s.Results[2].FetchErr == "" || s.Results[2].Pass {
		t.Fatalf("err row %+v", s.Results[2])
	}
}

func TestTable(t *testing.T) {
	var buf bytes.Buffer
	Table(&buf, Build(outcomes(), time.Now()))
	out := buf.String()
	for _, want := range []string{"live", "101", "PASS", "FAIL", "ERROR", "dial refused", "exit 2", "40ms"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, Build(outcomes(), time.Now())); err != nil {
		t.Fatal(err)
	}
	var s Summary
	if err := json.Unmarshal(buf.Bytes(), &s); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if s.Total != 3 || len(s.Results) != 3 || s.ExitCode != 2 {
		t.Fatalf("roundtrip %+v", s)
	}
}

func TestJSONWriteError(t *testing.T) {
	err := JSON(&errWriter{}, Build(nil, time.Now()))
	if err == nil {
		t.Fatal("want write error")
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Fatalf("no-op failed: %q", got)
	}
	long := strings.Repeat("x", 20)
	if got := truncate(long, 5); len([]rune(got)) != 5 || !strings.HasSuffix(got, "…") {
		t.Fatalf("truncate = %q", got)
	}
}

func TestEmptyResultsNoNilCrash(t *testing.T) {
	var buf bytes.Buffer
	Table(&buf, Build(nil, time.Now()))
	if !strings.Contains(buf.String(), "0 passed") {
		t.Fatalf("empty table:\n%s", buf.String())
	}
}

type errWriter struct{}

func (errWriter) Write(p []byte) (int, error) { return 0, errors.New("boom") }
