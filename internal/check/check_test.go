package check

import (
	"strings"
	"testing"

	"github.com/thejedi433/wsprobe/internal/ws"
)

func TestParseExpectationValid(t *testing.T) {
	valid := []string{
		"status=101", "status= 200-299 ", "min_messages=2",
		"contains=hello", "regex=^ab.*c$", "max_handshake_ms=250",
		"max_first_ms=100.5", "echo=ping", "close=0", "close=1",
		"close=1002", "close=1005", "close=4000",
	}
	for _, spec := range valid {
		if _, err := ParseExpectation(spec); err != nil {
			t.Errorf("ParseExpectation(%q): %v", spec, err)
		}
	}
}

func TestParseExpectationInvalid(t *testing.T) {
	invalid := []string{
		"status", "status=99", "status=600", "status=300-200",
		"status=abc", "min_messages=-1", "min_messages=x",
		"max_first_ms=fast", "contains=", "regex=(", "echo=",
		"close=2", "close=999", "close=1004", "close=1006", "close=1016",
		"close=1500", "close=1015", "close=5000", "close=abc", "bogus=1",
	}
	for _, spec := range invalid {
		if _, err := ParseExpectation(spec); err == nil {
			t.Errorf("ParseExpectation(%q): want error", spec)
		}
	}
}

func res(status int, msgs ...string) *ws.Result {
	r := &ws.Result{StatusCode: status, HandshakeMS: 10}
	for i, m := range msgs {
		r.Messages = append(r.Messages, ws.Message{Text: m, AtMS: int64(20 + i)})
	}
	return r
}

func evalOne(t *testing.T, spec string, send string, r *ws.Result) string {
	t.Helper()
	e, err := ParseExpectation(spec)
	if err != nil {
		t.Fatal(err)
	}
	f := eval(e, send, r)
	if f == nil {
		return ""
	}
	return f.Detail
}

func TestEvalPasses(t *testing.T) {
	r := res(101, "tick", "tock")
	for _, spec := range []string{"status=101", "status=100-200", "min_messages=2",
		"contains=tick", "regex=^to", "max_handshake_ms=100", "max_first_ms=25", "close=0"} {
		if d := evalOne(t, spec, "", r); d != "" {
			t.Errorf("%s unexpectedly failed: %s", spec, d)
		}
	}
	rc := &ws.Result{StatusCode: 101, CloseCode: 1000}
	if d := evalOne(t, "close=1", "", rc); d != "" {
		t.Errorf("close=1 failed: %s", d)
	}
	if d := evalOne(t, "close=1000", "", rc); d != "" {
		t.Errorf("close=1000 failed: %s", d)
	}
}

func TestEvalFails(t *testing.T) {
	cases := []struct {
		spec  string
		send  string
		r     *ws.Result
		wants string
	}{
		{"status=200", "", res(101), "101 not in 200"},
		{"min_messages=3", "", res(101, "a"), "1 messages < required 3"},
		{"contains=nope", "", res(101, "a"), "no message contains"},
		{"regex=^z", "", res(101, "abc"), "no message matches"},
		{"max_handshake_ms=5", "", res(101), "handshake 10ms"},
		{"max_first_ms=1", "", res(101, "abc"), "first message at 20ms"},
		{"max_first_ms=1", "", res(101), "no message received"},
		{"echo=x", "", res(101), "no -send"},
		{"echo=x", "y", res(101, "z"), "echo of"},
		{"close=1", "", res(101), "did not send a close"},
		{"close=0", "", &ws.Result{StatusCode: 101, CloseCode: 1006}, "closed with code"},
		{"close=1002", "", &ws.Result{StatusCode: 101, CloseCode: 1006}, "close code 1006 != expected 1002"},
		{"close=1000", "", res(101), "no close frame (wanted code 1000)"},
	}
	for _, tc := range cases {
		d := evalOne(t, tc.spec, tc.send, tc.r)
		if d == "" {
			t.Errorf("%s: want failure", tc.spec)
			continue
		}
		if !strings.Contains(d, tc.wants) {
			t.Errorf("%s: detail %q lacks %q", tc.spec, d, tc.wants)
		}
	}
}

func TestRunImplicitHandshakeCheck(t *testing.T) {
	c := Check{Name: "n", URL: "u"}
	o := Run(c, &ws.Result{StatusCode: 503})
	if o.Pass() {
		t.Fatal("503 with no expectations must fail")
	}
	if !strings.Contains(o.Failures[0].Detail, "rejected with status 503") {
		t.Fatalf("detail %q", o.Failures[0].Detail)
	}
	// explicit status expectation suppresses the implicit failure:
	c2 := Check{Name: "n", URL: "u", Expect: []Expectation{{Type: KindStatus, Value: "401-403", spec: "status=401-403"}}}
	o2 := Run(c2, &ws.Result{StatusCode: 401})
	if !o2.Pass() {
		t.Fatalf("asserted gate should pass: %+v", o2.Failures)
	}
	// 101 with no expectations passes:
	if !Run(c, res(101)).Pass() {
		t.Fatal("clean handshake should pass")
	}
}

func TestStatusMatches(t *testing.T) {
	if !statusMatches("101", 101) || statusMatches("101", 100) {
		t.Fatal("exact")
	}
	if !statusMatches("200-299", 204) || statusMatches("200-299", 301) {
		t.Fatal("range")
	}
}

func TestLoadConfig(t *testing.T) {
	good := []byte(`{"checks":[{"name":"a","url":"ws://x/y","send":"hi","expect":["status=101","min_messages=1"]},{"url":"ws://z"}]}`)
	cs, err := LoadConfig(good)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].Name != "a" || cs[0].Send != "hi" || len(cs[0].Expect) != 2 {
		t.Fatalf("%+v", cs)
	}
	if cs[1].Name != "ws://z" {
		t.Fatalf("default name %q", cs[1].Name)
	}
	bad := []string{
		`{}`,                      // no checks
		`{"checks":[]}`,           // no checks
		`{"checks":[{"url":""}]}`, // empty url
		`{"checks":[{"url":"a","expect":["bogus=1"]}]}`, // bad expect
		`not json`,
	}
	for _, b := range bad {
		if _, err := LoadConfig([]byte(b)); err == nil {
			t.Errorf("want error for %s", b)
		}
	}
}
