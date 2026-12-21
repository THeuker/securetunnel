package tunnel

import (
	"bytes"
	"strings"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	in := StreamHeader{Proto: ProtoTCP, Route: "grafana", Target: "127.0.0.1:3000"}
	var buf bytes.Buffer
	if err := WriteHeader(&buf, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadHeader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestHeaderRejectsUnknownVersion(t *testing.T) {
	_, err := ReadHeader(bytes.NewReader([]byte{9, 1, 0, 0, 0, 0}))
	if err != ErrBadVersion {
		t.Fatalf("got %v, want ErrBadVersion", err)
	}
}

func TestHeaderRejectsLongField(t *testing.T) {
	err := WriteHeader(&bytes.Buffer{}, StreamHeader{Target: strings.Repeat("a", maxField+1)})
	if err == nil {
		t.Fatal("expected error for oversized field")
	}
	// A crafted length prefix above the limit must not allocate or succeed.
	_, err = ReadHeader(bytes.NewReader([]byte{Version, 1, 0xff, 0xff}))
	if err == nil {
		t.Fatal("expected error for oversized length prefix")
	}
}

func TestReplyRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteReply(&buf, StatusDenied, "not on allowlist"); err != nil {
		t.Fatal(err)
	}
	st, msg, err := ReadReply(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if st != StatusDenied || msg != "not on allowlist" {
		t.Fatalf("got %v %q", st, msg)
	}
}
