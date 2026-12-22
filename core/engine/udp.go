package engine

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxUDPDatagram = 60000

type udpCounters struct {
	flows, active, sent, received, tx, rx, failures, timeouts atomic.Int64
}

func (s *udpCounters) stats(out map[string]int64) {
	out["udpFlows"] = s.flows.Load()
	out["udpActive"] = s.active.Load()
	out["udpSent"] = s.sent.Load()
	out["udpReceived"] = s.received.Load()
	out["udpTX"] = s.tx.Load()
	out["udpRX"] = s.rx.Load()
	out["udpFail"] = s.failures.Load()
	out["udpTimeout"] = s.timeouts.Load()
}

type udpAssociation struct {
	tunnel *Tunnel
	relay  *net.UDPConn
	slots  chan struct{}
	stats  *udpCounters
	mu     sync.Mutex
	flows  map[string]*udpFlow
	closed bool
}
type udpFlow struct {
	association *udpAssociation
	conn        net.Conn
	key         string
	wire        []byte
	peer        net.UDPAddr
	once        sync.Once
	closed      atomic.Bool
}

func (a *udpAssociation) close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	all := make([]*udpFlow, 0, len(a.flows))
	for _, f := range a.flows {
		all = append(all, f)
	}
	a.mu.Unlock()
	a.relay.Close()
	for _, f := range all {
		f.close()
	}
}
func (a *udpAssociation) send(host string, port int, wire, payload []byte, peer net.UDPAddr) error {
	if port < 1 || port > 65535 || len(payload) > maxUDPDatagram {
		return errors.New("UDP destination or size")
	}
	key := string(wire)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return net.ErrClosed
	}
	flow := a.flows[key]
	full := len(a.flows) >= 32
	a.mu.Unlock()
	if flow == nil {
		if full {
			return errors.New("UDP association limit")
		}
		select {
		case a.slots <- struct{}{}:
		default:
			return errors.New("UDP global limit")
		}
		conn, e := a.tunnel.Open(host, port, 2)
		if e != nil {
			<-a.slots
			return e
		}
		flow = &udpFlow{association: a, conn: conn, key: key, wire: append([]byte(nil), wire...), peer: peer}
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			conn.Close()
			<-a.slots
			return net.ErrClosed
		}
		a.flows[key] = flow
		a.stats.active.Add(1)
		a.stats.flows.Add(1)
		a.mu.Unlock()
		conn.SetDeadline(time.Now().Add(60 * time.Second))
		go flow.receive()
	}
	flow.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	flow.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	frame := append([]byte{byte(len(payload) >> 8), byte(len(payload))}, payload...)
	n, e := flow.conn.Write(frame)
	if e == nil && n != len(frame) {
		e = io.ErrShortWrite
	}
	if e != nil {
		flow.close()
		return e
	}
	a.stats.sent.Add(1)
	a.stats.tx.Add(int64(len(payload)))
	return nil
}
func (f *udpFlow) close() {
	f.once.Do(func() {
		f.closed.Store(true)
		f.conn.Close()
		a := f.association
		a.mu.Lock()
		if a.flows[f.key] == f {
			delete(a.flows, f.key)
		}
		a.mu.Unlock()
		a.stats.active.Add(-1)
		<-a.slots
	})
}
func (f *udpFlow) receive() {
	defer f.close()
	a := f.association
	for {
		var h [2]byte
		_, e := io.ReadFull(f.conn, h[:])
		if e != nil {
			if !f.closed.Load() {
				var timeout net.Error
				if errors.As(e, &timeout) && timeout.Timeout() {
					a.stats.timeouts.Add(1)
				} else {
					a.stats.failures.Add(1)
				}
			}
			return
		}
		n := int(h[0])<<8 | int(h[1])
		if n > maxUDPDatagram {
			a.stats.failures.Add(1)
			return
		}
		payload := make([]byte, n)
		if _, e = io.ReadFull(f.conn, payload); e != nil {
			if !f.closed.Load() {
				a.stats.failures.Add(1)
			}
			return
		}
		packet := append([]byte{0, 0, 0}, f.wire...)
		packet = append(packet, payload...)
		if _, e = a.relay.WriteToUDP(packet, &f.peer); e != nil {
			return
		}
		a.stats.received.Add(1)
		a.stats.rx.Add(int64(n))
		f.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	}
}
