package main

import (
	"bytes"
	"errors"
	"testing"
)

// errWriter fails every Write — used to hit report.JSON write-error paths.
type errWriterJSON struct{}

func (errWriterJSON) Write(p []byte) (int, error) { return 0, errors.New("disk full") }

// parseHeaderList: blank or missing name -> nil (caller turns it into exit 3);
// values keep internal colons (URLs, timestamps).
func TestParseHeaderListBranches(t *testing.T) {
	if h := parseHeaderList([]string{"X-A: 1", ": bad"}); h != nil {
		t.Fatalf("empty name should nil the list: %+v", h)
	}
	if h := parseHeaderList([]string{"X-A: 1", "   : bad"}); h != nil {
		t.Fatalf("whitespace name should nil the list: %+v", h)
	}
	h := parseHeaderList([]string{"X-A:1", "X-B: https://host:8443/p"})
	if h == nil {
		t.Fatal("valid list nil")
	}
	if h.Get("X-A") != "1" {
		t.Fatalf("X-A %q", h.Get("X-A"))
	}
	// Cut splits on the FIRST colon; the rest of the value survives.
	if h.Get("X-B") != "https://host:8443/p" {
		t.Fatalf("X-B %q", h.Get("X-B"))
	}
}

// CLI -header with an empty name exercises the nil branch through run().
func TestCLIHeaderEmptyName(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-header", ":novalue", "ws://x"}, &out, &errb); code != 3 {
		t.Fatalf("exit %d want 3 (stderr=%q)", code, errb.String())
	}
}

// -json into a failing writer must exit 3 with the write error on stderr
// (report.JSON surfaces the io error at Encode/Flush).
func TestCLIJSONWriteError(t *testing.T) {
	srvURL := startServer(t, testOpts{})
	var errb bytes.Buffer
	code := run([]string{"-json", srvURL, "-expect", "status=101", "-window", "200ms"}, errWriterJSON{}, &errb)
	if code != 3 {
		t.Fatalf("exit %d want 3 (stderr=%q)", code, errb.String())
	}
	if !bytes.Contains(errb.Bytes(), []byte("write json")) {
		t.Fatalf("stderr %q", errb.String())
	}
}
