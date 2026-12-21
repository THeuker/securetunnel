// Package tunnel implements the wire protocol between the edge and connectors.
//
// A connector dials out to the edge over QUIC (UDP) or, as a fallback, TLS over
// TCP with smux multiplexing. Both directions of a proxied connection travel in
// one bidirectional stream. The edge opens a stream per proxied connection and
// starts it with a StreamHeader; the connector answers with a reply frame and,
// if the target was allowed and reachable, pipes bytes both ways.
package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ALPN is the TLS application protocol that marks a tunnel connection. The edge
// uses it to tell connectors apart from browsers on the shared TCP 443 port.
const ALPN = "st-tunnel/1"

// Version is the stream header version this build speaks.
const Version = 1

// maxField bounds every length-prefixed string in a frame.
const maxField = 1024

// Proto is the kind of traffic carried in a stream.
type Proto uint8

// ProtoTCP is a plain byte stream to a TCP target. HTTP is carried as TCP:
// the edge speaks HTTP to the target through the stream.
const ProtoTCP Proto = 1

// StreamHeader is the first frame the edge sends on a new stream.
type StreamHeader struct {
	Proto  Proto
	Route  string // route name, for the connector's logs
	Target string // host:port the connector must dial
}

// Status is the connector's answer to a StreamHeader.
type Status uint8

const (
	StatusOK         Status = 0
	StatusDenied     Status = 1 // target is not on the connector's allowlist
	StatusDialFailed Status = 2 // target refused or timed out
	StatusBadRequest Status = 3 // malformed or unsupported header
)

func (s Status) String() string {
	switch s {
	case StatusOK:
		return "ok"
	case StatusDenied:
		return "denied"
	case StatusDialFailed:
		return "dial failed"
	case StatusBadRequest:
		return "bad request"
	default:
		return fmt.Sprintf("status(%d)", uint8(s))
	}
}

// ErrBadVersion is returned for a header with an unknown version.
var ErrBadVersion = errors.New("tunnel: unsupported stream header version")

// WriteHeader encodes h as: version u8, proto u8, route (u16 len + bytes),
// target (u16 len + bytes).
func WriteHeader(w io.Writer, h StreamHeader) error {
	if len(h.Route) > maxField || len(h.Target) > maxField {
		return errors.New("tunnel: header field too long")
	}
	buf := make([]byte, 0, 6+len(h.Route)+len(h.Target))
	buf = append(buf, Version, byte(h.Proto))
	buf = appendString(buf, h.Route)
	buf = appendString(buf, h.Target)
	_, err := w.Write(buf)
	return err
}

// ReadHeader decodes a header written by WriteHeader.
func ReadHeader(r io.Reader) (StreamHeader, error) {
	var fixed [2]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return StreamHeader{}, err
	}
	if fixed[0] != Version {
		return StreamHeader{}, ErrBadVersion
	}
	route, err := readString(r)
	if err != nil {
		return StreamHeader{}, err
	}
	target, err := readString(r)
	if err != nil {
		return StreamHeader{}, err
	}
	return StreamHeader{Proto: Proto(fixed[1]), Route: route, Target: target}, nil
}

// WriteReply encodes the connector's answer: status u8, message (u16 len + bytes).
func WriteReply(w io.Writer, s Status, msg string) error {
	if len(msg) > maxField {
		msg = msg[:maxField]
	}
	buf := appendString([]byte{byte(s)}, msg)
	_, err := w.Write(buf)
	return err
}

// ReadReply decodes a reply written by WriteReply.
func ReadReply(r io.Reader) (Status, string, error) {
	var s [1]byte
	if _, err := io.ReadFull(r, s[:]); err != nil {
		return 0, "", err
	}
	msg, err := readString(r)
	if err != nil {
		return 0, "", err
	}
	return Status(s[0]), msg, nil
}

func appendString(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(s)))
	return append(buf, s...)
}

func readString(r io.Reader) (string, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return "", err
	}
	n := binary.BigEndian.Uint16(l[:])
	if n > maxField {
		return "", errors.New("tunnel: frame field too long")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}
