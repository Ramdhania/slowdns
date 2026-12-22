package server

import (
	"context"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	hcRelayPendingSize = 8192
	hcRelayPendingMask = hcRelayPendingSize - 1
	hcRelayQueueSize   = 4096
	hcRelayPendingTTL  = 4 * time.Second
)

type hcRelayPending struct {
	relayID    uint16
	origID     uint16
	clientAddr net.Addr
	replySock  *net.UDPConn
	expires    int64
	active     bool
}

// hcRelay asynchronously forwards DNS queries for <hcSubdomain>.<domain> to a
// local loopback HTTP Custom SlowDNS backend without blocking or sharing worker
// queues / QPS limits with MaxDNS, DeemXray, or 1FTunnel.
type hcRelay struct {
	zone    dns.Name
	target  *net.UDPAddr
	sock    *net.UDPConn
	txCh    chan dnsJob
	maxQPS  int64
	rate    atomic.Int64
	nextID  atomic.Uint32
	queries atomic.Int64
	answers atomic.Int64
	drops   atomic.Int64
	limited atomic.Int64

	mu    sync.Mutex
	slots [hcRelayPendingSize]hcRelayPending
}

func newHCRelay(zone dns.Name, targetAddr string, maxQPS int) (*hcRelay, error) {
	target, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return nil, err
	}
	var bindAddr *net.UDPAddr
	if target.IP.IsLoopback() {
		bindAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
	}
	sock, err := net.ListenUDP("udp4", bindAddr)
	if err != nil {
		return nil, err
	}
	_ = sock.SetReadBuffer(4 * 1024 * 1024)
	_ = sock.SetWriteBuffer(4 * 1024 * 1024)
	if maxQPS <= 0 {
		maxQPS = 20000
	}
	return &hcRelay{
		zone:   zone,
		target: target,
		sock:   sock,
		txCh:   make(chan dnsJob, hcRelayQueueSize),
		maxQPS: int64(maxQPS),
	}, nil
}

func (r *hcRelay) Close() {
	if r != nil && r.sock != nil {
		_ = r.sock.Close()
	}
}

func (r *hcRelay) ResetRate() {
	if r != nil {
		r.rate.Store(0)
	}
}

func asciiEqualFold(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// MatchesQuery performs a zero-allocation check on a raw DNS wire query to test
// whether QNAME equals or is a subdomain of the configured HC relay zone.
func (r *hcRelay) MatchesQuery(pkt []byte) bool {
	if r == nil || len(pkt) < 17 {
		return false
	}
	// Must be a standard query (QR=0) with exactly 1 question.
	if (pkt[2]&0x80) != 0 || pkt[4] != 0 || pkt[5] != 1 {
		return false
	}
	var labels [128][]byte
	count := 0
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if l >= 64 || off+l > len(pkt) || count >= len(labels) {
			return false
		}
		labels[count] = pkt[off : off+l]
		count++
		off += l
	}
	if off+4 > len(pkt) || count < len(r.zone) {
		return false
	}
	base := count - len(r.zone)
	for i := range r.zone {
		if !asciiEqualFold(labels[base+i], r.zone[i]) {
			return false
		}
	}
	return true
}

// Enqueue schedules a DNS query for non-blocking forwarding to the HC backend.
func (r *hcRelay) Enqueue(pkt []byte, clientAddr net.Addr, replySock *net.UDPConn) {
	r.queries.Add(1)
	if r.rate.Add(1) > r.maxQPS {
		r.limited.Add(1)
		return
	}
	select {
	case r.txCh <- dnsJob{data: pkt, addr: clientAddr, sock: replySock}:
	default:
		r.drops.Add(1)
	}
}

func (r *hcRelay) Start(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.sendLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		r.recvLoop(ctx)
	}()
}

func (r *hcRelay) sendLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-r.txCh:
			if len(job.data) < 12 || job.sock == nil || job.addr == nil {
				continue
			}
			origID := binary.BigEndian.Uint16(job.data[:2])
			relayID := uint16(r.nextID.Add(1))
			slot := int(relayID & hcRelayPendingMask)
			r.mu.Lock()
			r.slots[slot] = hcRelayPending{
				relayID:    relayID,
				origID:     origID,
				clientAddr: job.addr,
				replySock:  job.sock,
				expires:    time.Now().Add(hcRelayPendingTTL).UnixNano(),
				active:     true,
			}
			r.mu.Unlock()
			binary.BigEndian.PutUint16(job.data[:2], relayID)
			if _, err := r.sock.WriteToUDP(job.data, r.target); err != nil {
				r.drops.Add(1)
			}
		}
	}
}

func (r *hcRelay) recvLoop(ctx context.Context) {
	buf := make([]byte, 4097)
	for {
		n, _, err := r.sock.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if n < 12 || n > 4096 {
			continue
		}
		relayID := binary.BigEndian.Uint16(buf[:2])
		slot := int(relayID & hcRelayPendingMask)
		now := time.Now().UnixNano()
		r.mu.Lock()
		p := r.slots[slot]
		if p.active && p.relayID == relayID {
			r.slots[slot] = hcRelayPending{}
		} else {
			p.active = false
		}
		r.mu.Unlock()
		if !p.active || now > p.expires || p.replySock == nil || p.clientAddr == nil {
			continue
		}
		binary.BigEndian.PutUint16(buf[:2], p.origID)
		if _, err := p.replySock.WriteTo(buf[:n], p.clientAddr); err == nil {
			r.answers.Add(1)
		}
	}
}

// ExchangeTCP forwards a single DNS-over-TCP query to the HC UDP backend with a
// bounded timeout so TCP fallback queries to <hcSubdomain>.<domain> also work.
func (r *hcRelay) ExchangeTCP(ctx context.Context, query []byte) []byte {
	if r == nil || len(query) < 12 {
		return nil
	}
	r.queries.Add(1)
	if r.rate.Add(1) > r.maxQPS {
		r.limited.Add(1)
		return nil
	}
	var d net.Dialer
	d.Timeout = 2 * time.Second
	conn, err := d.DialContext(ctx, "udp4", r.target.String())
	if err != nil {
		r.drops.Add(1)
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		r.drops.Add(1)
		return nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		r.drops.Add(1)
		return nil
	}
	r.answers.Add(1)
	return buf[:n]
}

// acceptLocalVLESS accepts loopback TCP streams forwarded by the HTTP Custom
// SlowDNS backend and runs them through the shared VLESS/WS/TLS engine using an
// isolated concurrency slot pool so HC traffic never starves primary tunnels.
func (s *Server) acceptLocalVLESS(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case s.hcStreamSlots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		s.connectionsMu.Lock()
		if s.ctx.Err() != nil {
			s.connectionsMu.Unlock()
			_ = conn.Close()
			<-s.hcStreamSlots
			return
		}
		s.connections[conn] = true
		s.connectionsMu.Unlock()

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				<-s.hcStreamSlots
				s.connectionsMu.Lock()
				delete(s.connections, c)
				s.connectionsMu.Unlock()
			}()
			s.handleVLESSConn(c, nil, turbotunnel.ClientID{}, nil, nil)
		}(conn)
	}
}
