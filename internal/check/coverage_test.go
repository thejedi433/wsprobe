package check

import (
	"testing"

	"github.com/thejedi433/wsprobe/internal/ws"
)

// Spec must round-trip the original "type=value" text used in failure reports.
func TestSpecRoundTrip(t *testing.T) {
	e, err := ParseExpectation("min_messages=3")
	if err != nil {
		t.Fatal(err)
	}
	if e.Spec() != "min_messages=3" {
		t.Fatalf("Spec() = %q", e.Spec())
	}
}

// Run must record BOTH the implicit handshake failure and the expectation
// failures in one outcome when a rejected handshake meets non-status specs.
func TestRunCombinesHandshakeAndExpectFailures(t *testing.T) {
	e, err := ParseExpectation("min_messages=5")
	if err != nil {
		t.Fatal(err)
	}
	c := Check{URL: "ws://x", Expect: []Expectation{e}}
	o := Run(c, &ws.Result{StatusCode: 503})
	if len(o.Failures) != 2 {
		t.Fatalf("want 2 failures (handshake + min_messages), got %+v", o.Failures)
	}
	if o.Failures[0].Expect != "handshake" {
		t.Fatalf("first failure %q", o.Failures[0].Expect)
	}
	if o.Failures[1].Expect != e.Spec() {
		t.Fatalf("second failure reports spec %q want %q", o.Failures[1].Expect, e.Spec())
	}
	if o.Pass() {
		t.Fatal("failed check must not pass")
	}
}

// Echo success: a message equal to the expectation clears the check, and the
// failure Detail distinguishes send configured vs not.
func TestEvalEchoSuccess(t *testing.T) {
	r := &ws.Result{StatusCode: 101, Messages: []ws.Message{{Text: "ping"}}}
	if d := evalOne(t, "echo=ping", "ping", r); d != "" {
		t.Fatalf("echo match should pass: %s", d)
	}
}
