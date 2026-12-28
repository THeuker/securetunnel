package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// ProtoUDP carries the packets between one client and a UDP target. After
// the usual header and reply, each packet travels as a QUIC datagram (the
// stream's ID as a varint, then the payload), so that a lost one holds up
// nothing. A packet too large for that, or any over the TCP fallback, goes
// in the stream itself: its length as a u16, then the payload. The packets
// end with the stream.
const ProtoUDP Proto = 2

// UDPTarget is how a UDP target is written on a connector's allowlist, so
// that allowing it does not allow TCP to the same address, or the reverse.
func UDPTarget(hostport string) string { return "udp/" + hostport }

// MaxPacket is the largest payload of a UDP packet.
const MaxPacket = 65535

// packetQueue is how many packets wait for a slow reader before new ones
// are dropped, as a socket's buffer would.
const packetQueue = 256

// Packets exchanges packets over a ProtoUDP stream.
type Packets struct {
	st    net.Conn
	in    chan []byte
	done  chan struct{}
	once  sync.Once
	wmu   sync.Mutex
	grams *datagrams // nil without QUIC datagrams
	id    quic.StreamID
}

// NewPackets takes over a stream. The connector calls it before it accepts
// the stream and the edge before it sends the first packet, so that no
// datagram arrives for a stream nobody knows.
func NewPackets(st net.Conn) *Packets {
	p := &Packets{st: st, in: make(chan []byte, packetQueue), done: make(chan struct{})}
	if qs, ok := st.(*quicStream); ok && qs.grams != nil {
		p.grams, p.id = qs.grams, qs.StreamID()
		p.grams.add(p)
	}
	return p
}

// Start reads the packets that come in the stream, and notices its end. It
// must be called once, when the stream has nothing else to read.
func (p *Packets) Start() {
	go func() {
		defer p.Close()
		for {
			var l [2]byte
			if _, err := io.ReadFull(p.st, l[:]); err != nil {
				return
			}
			b := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(p.st, b); err != nil {
				return
			}
			p.deliver(b)
		}
	}()
}

func (p *Packets) deliver(b []byte) {
	select {
	case p.in <- b:
	default:
	}
}

// In has the packets from the other side.
func (p *Packets) In() <-chan []byte { return p.in }

// Done is closed when the stream ends for any reason.
func (p *Packets) Done() <-chan struct{} { return p.done }

// Send sends one packet. An error means that the stream is over.
func (p *Packets) Send(b []byte) error {
	if p.grams != nil {
		err := p.grams.conn.SendDatagram(append(quicvarint.Append(make([]byte, 0, 8+len(b)), uint64(p.id)), b...))
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			return err
		}
	}
	if len(b) > MaxPacket {
		return nil // no such packet exists
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err := p.st.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(b)), uint16(len(b))), b...))
	return err
}

// Close ends the stream.
func (p *Packets) Close() {
	p.once.Do(func() {
		if p.grams != nil {
			p.grams.remove(p)
		}
		close(p.done)
		p.st.Close()
	})
}

// datagrams hands a QUIC connection's datagrams to the streams they are for.
type datagrams struct {
	conn *quic.Conn
	mu   sync.Mutex
	to   map[quic.StreamID]*Packets
}

// newDatagrams returns nil when either side does not do datagrams.
func newDatagrams(conn *quic.Conn) *datagrams {
	if s := conn.ConnectionState().SupportsDatagrams; !s.Local || !s.Remote {
		return nil
	}
	d := &datagrams{conn: conn, to: map[quic.StreamID]*Packets{}}
	go func() {
		for {
			b, err := conn.ReceiveDatagram(conn.Context())
			if err != nil {
				return
			}
			id, n, err := quicvarint.Parse(b)
			if err != nil {
				continue
			}
			d.mu.Lock()
			p := d.to[quic.StreamID(id)]
			d.mu.Unlock()
			if p != nil {
				p.deliver(b[n:])
			}
		}
	}()
	return d
}

func (d *datagrams) add(p *Packets) {
	d.mu.Lock()
	d.to[p.id] = p
	d.mu.Unlock()
}

func (d *datagrams) remove(p *Packets) {
	d.mu.Lock()
	delete(d.to, p.id)
	d.mu.Unlock()
}
