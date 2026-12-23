package server

import (
	"context"
	"dnsvlesslite/turbotunnel"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
)

var denied = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
}

func publicIPv4(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if !a.Is4() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range denied {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func (s *Server) dialPublicDNS(ctx context.Context, network, port string) (net.Conn, error) {
	s.stats.dnsRedirected.Add(1)
	var last error
	for _, host := range []string{"1.1.1.1", "8.8.8.8"} {
		conn, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, net.JoinHostPort(host, port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, fmt.Errorf("public dns redirect failed: %w", last)
}

func (s *Server) dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, errors.New("target format")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !publicIPv4(ip) || (s.self != nil && s.self.Equal(ip)) {
			// Android VPN apps (e.g. App MaxDNS) send DNS/DoT queries to their virtual TUN
			// DNS address (such as 10.8.0.1:53 or 10.8.0.1:853). Safely redirect DNS/DoT
			// ports to public resolvers without ever dialing any private/local IP on the VPS.
			if port == "53" || port == "853" {
				return s.dialPublicDNS(ctx, network, port)
			}
			return nil, errors.New("target policy: " + address)
		}
		conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.To4().String(), port))
		if err != nil {
			return nil, fmt.Errorf("target connect %s: %w", address, err)
		}
		return conn, nil
	}
	ips, e := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if e != nil {
		return nil, fmt.Errorf("target resolution %s: %w", host, e)
	}
	var last error
	for _, ip := range ips {
		if !publicIPv4(ip) {
			continue
		}
		if s.self != nil && s.self.Equal(ip) {
			continue
		}
		conn, e := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if e == nil {
			return conn, nil
		}
		last = e
	}
	if last != nil {
		return nil, fmt.Errorf("target connect %s: %w", address, last)
	}
	return nil, errors.New("target policy: " + address)
}


// vlessSessionState implements DeemXray latest probe 02 VLESSSession per plain smux.Session.
// MaxDNS (Noise), HTTP Custom, and 1FTunnel pass nil so their behavior stays 100% identical to v6.4.
type vlessSessionState struct {
	mu      sync.Mutex
	enabled bool
	bound   bool
	closed  bool
	uuid    [16]byte
	ready   chan struct{}
}

func newVLESSSessionState() *vlessSessionState {
	return &vlessSessionState{ready: make(chan struct{})}
}

func (v *vlessSessionState) Enable() {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.enabled = true
	v.mu.Unlock()
}

func (v *vlessSessionState) IsEnabled() bool {
	if v == nil {
		return false
	}
	v.mu.Lock()
	en := v.enabled
	v.mu.Unlock()
	return en
}

func (v *vlessSessionState) Bind(id [16]byte) error {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return errors.New("vless session closed")
	}
	if v.bound {
		if v.uuid != id {
			return errors.New("vless session identity mismatch")
		}
		return nil
	}
	v.uuid = id
	v.bound = true
	close(v.ready)
	return nil
}

func (v *vlessSessionState) WaitIdentity(timeout time.Duration) ([16]byte, bool) {
	var zero [16]byte
	if v == nil {
		return zero, false
	}
	v.mu.Lock()
	if v.bound {
		id := v.uuid
		v.mu.Unlock()
		return id, true
	}
	if v.closed {
		v.mu.Unlock()
		return zero, false
	}
	ch := v.ready
	v.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.bound {
			return v.uuid, true
		}
		return zero, false
	case <-timer.C:
		return zero, false
	}
}

func (v *vlessSessionState) Close() {
	if v == nil {
		return
	}
	v.mu.Lock()
	if !v.closed {
		v.closed = true
		if !v.bound {
			close(v.ready)
		}
	}
	v.mu.Unlock()
}

func (s *Server) handleStream(stream *smux.Stream, sess *smux.Session, clientID turbotunnel.ClientID, p *peer, authenticate func()) {
	s.handleVLESSConnWithSession(stream, sess, clientID, p, authenticate, &s.stats.hcLocalOK, nil)
}

func (s *Server) handleStreamWithSession(stream *smux.Stream, sess *smux.Session, clientID turbotunnel.ClientID, p *peer, authenticate func(), vlessSess *vlessSessionState) {
	s.handleVLESSConnWithSession(stream, sess, clientID, p, authenticate, &s.stats.hcLocalOK, vlessSess)
}

func (s *Server) handleVLESSConn(stream net.Conn, sess *smux.Session, clientID turbotunnel.ClientID, p *peer, authenticate func()) {
	s.handleVLESSConnWithSession(stream, sess, clientID, p, authenticate, &s.stats.hcLocalOK, nil)
}

func (s *Server) handleVLESSConnWithCounter(stream net.Conn, sess *smux.Session, clientID turbotunnel.ClientID, p *peer, authenticate func(), localCounter *atomic.Int64) {
	s.handleVLESSConnWithSession(stream, sess, clientID, p, authenticate, localCounter, nil)
}

func (s *Server) handleVLESSConnWithSession(stream net.Conn, sess *smux.Session, clientID turbotunnel.ClientID, p *peer, authenticate func(), localCounter *atomic.Int64, vlessSess *vlessSessionState) {
	defer stream.Close()
	if sess == nil {
		defer s.accounts.ReleaseLocalConn(stream)
	}
	_ = stream.SetDeadline(time.Now().Add(45 * time.Second))

	rw, firstByte, err := s.unwrapStreamTransport(stream)
	if err != nil {
		return
	}
	// DeemXray latest probe 02 handshake on plain smux session.
	// Lift the 512B anti-amplification budget early (same as Noise) while authTimeout
	// still enforces valid UUID authentication on the first data stream.
	if firstByte == 2 && vlessSess != nil && !vlessSess.IsEnabled() {
		vlessSess.Enable()
		if p != nil {
			p.authenticated.Store(true)
		}
		_, _ = rw.Write([]byte{2})
		return
	}
	// Legacy probe 01 handshake (when probe 02 is NOT active on this session)
	if firstByte == 1 && !vlessSess.IsEnabled() {
		_, _ = rw.Write([]byte{1})
		return
	}
	shortHeader := (firstByte == 1 && vlessSess.IsEnabled())
	if firstByte != 0 && !shortHeader {
		s.stats.authFail.Add(1)
		s.setLastAuthErr(fmt.Errorf("unexpected first byte 0x%02x", firstByte))
		return
	}

	var rawUUID [16]byte
	var addonsLen byte
	if shortHeader {
		idBound, ok := vlessSess.WaitIdentity(3 * time.Second)
		if !ok {
			s.stats.authFail.Add(1)
			s.setLastAuthErr(errors.New("vless session short header before authentication"))
			return
		}
		rawUUID = idBound
		var aBuf [1]byte
		if _, e := io.ReadFull(rw, aBuf[:]); e != nil {
			return
		}
		addonsLen = aBuf[0]
	} else {
		header := make([]byte, 17)
		if _, e := io.ReadFull(rw, header); e != nil {
			return
		}
		copy(rawUUID[:], header[:16])
		addonsLen = header[16]
	}

	var acc *liveAccount
	var authErr error
	if sess != nil {
		acc, authErr = s.accounts.AuthenticateSession(rawUUID, sess, clientID)
	} else {
		acc, authErr = s.accounts.AuthenticateLocalConn(rawUUID, stream)
	}
	if authErr != nil {
		s.stats.authFail.Add(1)
		s.setLastAuthErr(authErr)
		if errors.Is(authErr, ErrIPLimitExceeded) ||
			errors.Is(authErr, ErrAccountExpired) ||
			errors.Is(authErr, ErrQuotaExceeded) ||
			errors.Is(authErr, ErrAccountDisabled) {
			s.stats.limitReject.Add(1)
			if sess != nil {
				_ = sess.Close()
			}
		}
		return
	}
	if p != nil {
		p.authenticated.Store(true)
	}

	if addonsLen > 0 {
		if _, e := io.CopyN(io.Discard, rw, int64(addonsLen)); e != nil {
			return
		}
	}

	var cmdBuf [1]byte
	if _, e := io.ReadFull(rw, cmdBuf[:]); e != nil {
		return
	}
	command := cmdBuf[0]

	needSessionAck := vlessSess.IsEnabled() && firstByte == 0
	bindAndAckSession := func() bool {
		if !vlessSess.IsEnabled() {
			return true
		}
		if err := vlessSess.Bind(rawUUID); err != nil {
			s.stats.authFail.Add(1)
			s.setLastAuthErr(err)
			return false
		}
		if needSessionAck {
			if _, err := rw.Write([]byte{1}); err != nil {
				return false
			}
		}
		return true
	}

	// Command 3: Xray/sing-box VLESS Mux / XUDP (used for UDP DNS & multiplexed traffic)
	if command == 3 {
		if !bindAndAckSession() {
			return
		}
		if p != nil {
			p.authenticated.Store(true)
		}
		if authenticate != nil {
			authenticate()
		}
		s.stats.authOK.Add(1)
		if sess == nil && localCounter != nil {
			localCounter.Add(1)
		}
		s.stats.mux.Add(1)
		if _, e := rw.Write([]byte{0, 0}); e != nil {
			return
		}
		s.handleMux(rw, acc)
		return
	}

	if command != 1 && command != 2 {
		s.stats.dropped.Add(1)
		s.setLastDropReason(fmt.Sprintf("unsupported vless command %d", command))
		return
	}

	var reqRest [3]byte
	if _, e := io.ReadFull(rw, reqRest[:]); e != nil {
		return
	}
	port := int(reqRest[0])<<8 | int(reqRest[1])
	if port == 0 {
		s.stats.dropped.Add(1)
		s.setLastDropReason("vless port 0")
		return
	}
	size := 0
	switch reqRest[2] {
	case 1:
		size = 4
	case 2:
		var lenByte [1]byte
		if _, e := io.ReadFull(rw, lenByte[:]); e != nil {
			return
		}
		size = int(lenByte[0])
		if size == 0 {
			return
		}
	case 3:
		if port == 53 || port == 853 {
			size = 16
		} else {
			s.stats.dropped.Add(1)
			s.setLastDropReason(fmt.Sprintf("ipv6 target rejected port %d", port))
			return
		}
	default:
		s.stats.dropped.Add(1)
		s.setLastDropReason(fmt.Sprintf("unsupported atyp %d", reqRest[2]))
		return
	}
	raw := make([]byte, size)
	if _, e := io.ReadFull(rw, raw); e != nil {
		return
	}
	host := string(raw)
	if reqRest[2] == 1 {
		host = net.IP(raw).String()
	} else if reqRest[2] == 3 {
		// Redirect IPv6 DNS (port 53) to public IPv4 DNS resolver.
		host = "1.1.1.1"
	}
	if strings.ContainsAny(host, "\x00\r\n") || len(host) > 253 {
		return
	}
	if !bindAndAckSession() {
		return
	}
	if p != nil {
		p.authenticated.Store(true)
	}
	if authenticate != nil {
		authenticate()
	}
	s.stats.authOK.Add(1)
	if sess == nil && localCounter != nil {
		localCounter.Add(1)
	}
	ctx, cancel := context.WithTimeout(s.ctx, 12*time.Second)
	defer cancel()
	network := "tcp4"
	if command == 2 {
		network = "udp4"
	}
	remote, e := s.dial(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)))
	if e != nil {
		s.stats.connectFail.Add(1)
		s.setLastConnectErr(e)
		return
	}
	s.connectionsMu.Lock()
	if s.ctx.Err() != nil {
		s.connectionsMu.Unlock()
		remote.Close()
		return
	}
	s.connections[remote] = true
	s.connectionsMu.Unlock()
	defer func() {
		remote.Close()
		s.connectionsMu.Lock()
		delete(s.connections, remote)
		s.connectionsMu.Unlock()
	}()
	if _, e = rw.Write([]byte{0, 0}); e != nil {
		return
	}
	if command == 2 {
		s.stats.udp.Add(1)
		s.proxyUDP(rw, remote, acc)
		return
	}
	s.stats.tcp.Add(1)
	_ = rw.SetDeadline(time.Now().Add(10 * time.Minute))
	_ = remote.SetDeadline(time.Now().Add(10 * time.Minute))
	done := make(chan struct{})
	go func() {
		_, err := s.copyWithQuota(remote, rw, acc, &s.stats.tx)
		if errors.Is(err, ErrQuotaExceeded) || (sess != nil && sess.IsClosed()) {
			remote.Close()
		} else if c, ok := remote.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		close(done)
	}()
	_, _ = s.copyWithQuota(rw, remote, acc, &s.stats.rx)
	remote.Close()
	rw.Close()
	<-done
}

func (s *Server) copyWithQuota(dst io.Writer, src io.Reader, acc *liveAccount, globalCounter *atomic.Int64) (int64, error) {
	buf := make([]byte, 16*1024)
	var total int64
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if !s.accounts.AddUsage(acc, int64(nr)) {
				s.stats.quotaExceeded.Add(1)
				s.accounts.KickAccount(acc.uuid)
				return total, ErrQuotaExceeded
			}
			nw, ew := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
				globalCounter.Add(int64(nw))
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}

func (s *Server) proxyUDP(stream net.Conn, remote net.Conn, acc *liveAccount) {
	_ = stream.SetDeadline(time.Now().Add(60 * time.Second))
	_ = remote.SetDeadline(time.Now().Add(60 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer remote.Close()
		defer stream.Close()
		for {
			var h [2]byte
			if _, e := io.ReadFull(stream, h[:]); e != nil {
				return
			}
			n := int(h[0])<<8 | int(h[1])
			if n > 60000 {
				return
			}
			b := make([]byte, n)
			if _, e := io.ReadFull(stream, b); e != nil {
				return
			}
			if !s.accounts.AddUsage(acc, int64(n)) {
				s.stats.quotaExceeded.Add(1)
				s.accounts.KickAccount(acc.uuid)
				return
			}
			_ = remote.SetDeadline(time.Now().Add(60 * time.Second))
			if _, e := remote.Write(b); e != nil {
				return
			}
			s.stats.udpTX.Add(1)
			s.stats.tx.Add(int64(n))
			_ = stream.SetReadDeadline(time.Now().Add(60 * time.Second))
		}
	}()
	b := make([]byte, 60001)
	for {
		n, e := remote.Read(b)
		if e != nil {
			break
		}
		if n > 60000 {
			continue
		}
		if !s.accounts.AddUsage(acc, int64(n)) {
			s.stats.quotaExceeded.Add(1)
			s.accounts.KickAccount(acc.uuid)
			break
		}
		frame := append([]byte{byte(n >> 8), byte(n)}, b[:n]...)
		if _, e = stream.Write(frame); e != nil {
			break
		}
		s.stats.udpRX.Add(1)
		s.stats.rx.Add(int64(n))
		_ = stream.SetDeadline(time.Now().Add(60 * time.Second))
		_ = remote.SetReadDeadline(time.Now().Add(60 * time.Second))
	}
	remote.Close()
	stream.Close()
	<-done
}
