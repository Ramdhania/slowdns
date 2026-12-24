// Package engine is an experimental, unverified interoperability candidate.
// No compatibility with the user's existing server is claimed.
package engine

import (
	"dnsvlesslite/dns"
	"dnsvlesslite/transport"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

type Config struct {
	UUID        string `json:"uuid"`
	Domain      string `json:"domain"`
	Resolver    string `json:"resolver"`
	QType       string `json:"qtype"`
	SmuxVersion int    `json:"smuxVersion"`
	Performance bool   `json:"performance"`
	Sessions    int    `json:"sessions"`
	Listen      string `json:"listen"`
	Password    string `json:"password"`
	StatsFile   string `json:"statsFile"`
}

// session is one independent dnstt session: its own ClientID, UDP socket,
// DNSPacketConn (sendLoop + recvLoop), KCP connection, and smux session.
// Multiple sessions run in parallel to raise throughput, since a single
// dnstt session is capped by the per-query payload limit (~223 bytes).
type session struct {
	sess      *smux.Session
	kcp       *kcp.UDPSession
	packets   *transport.DNSPacketConn
	udp       net.PacketConn
	responses atomic.Int64
	confirmed atomic.Bool
}

type Tunnel struct {
	sessions []*session
	uuid     []byte
	once     sync.Once
	closed   chan struct{}
	rr       atomic.Uint64 // round-robin counter for stream allocation
}

func New(c Config) (*Tunnel, error) {
	id, err := hex.DecodeString(strings.ReplaceAll(c.UUID, "-", ""))
	if err != nil || len(id) != 16 {
		return nil, errors.New("invalid account ID")
	}
	var q uint16
	switch strings.ToUpper(c.QType) {
	case "NULL":
		q = 10
	case "TXT":
		q = 16
	case "SPF":
		q = 99
	case "URI":
		q = 256
	case "CAA":
		q = 257
	case "DNSKEY":
		q = 48
	default:
		return nil, errors.New("this core currently supports SPF, URI, CAA, DNSKEY, NULL and TXT")
	}
	zone, err := dns.ParseName(c.Domain)
	if err != nil {
		return nil, errors.New("invalid DNS zone")
	}
	remote, err := net.ResolveUDPAddr("udp", c.Resolver)
	if err != nil {
		return nil, errors.New("resolver address invalid")
	}
	if remote.Port < 1 {
		return nil, errors.New("resolver port invalid")
	}
	// Determine session count: explicit config, else 4 for performance mode, 1 otherwise.
	sessions := c.Sessions
	if sessions <= 0 {
		if c.Performance {
			sessions = 4
		} else {
			sessions = 1
		}
	}
	// MTU is the same for all sessions (depends only on the domain length).
	capacity := 254
	for _, label := range zone {
		capacity -= len(label) + 1
	}
	mtu := (capacity*63/64)*5/8 - 8 - 1 - 3 - 1
	if mtu < 80 {
		return nil, errors.New("DNS zone too long")
	}

	t := &Tunnel{uuid: id, closed: make(chan struct{})}
	for i := 0; i < sessions; i++ {
		s, err := newSession(c, q, zone, remote, mtu)
		if err != nil {
			for _, ss := range t.sessions {
				ss.sess.Close()
				ss.kcp.Close()
				ss.packets.Close()
				ss.udp.Close()
			}
			return nil, err
		}
		t.sessions = append(t.sessions, s)
	}
	return t, nil
}

// newSession creates one independent dnstt session with its own ClientID,
// UDP socket, DNS transport, KCP connection, and smux session.
func newSession(c Config, q uint16, zone dns.Name, remote *net.UDPAddr, mtu int) (*session, error) {
	udp, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	if socket, ok := udp.(*net.UDPConn); ok && c.Performance {
		socket.SetReadBuffer(1024 * 1024)
		socket.SetWriteBuffer(256 * 1024)
	}
	// The Android host routes this UDP connection through a protected loopback relay.
	pc := transport.NewDNSPacketConn(udp, remote, zone, q)

	conn, err := kcp.NewConn2(remote, nil, 0, 0, pc)
	if err != nil {
		pc.Close()
		udp.Close()
		return nil, err
	}
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 20, 0, 1)
	window := 256
	if c.Performance {
		window = 2048
	}
	conn.SetWindowSize(window, window)
	conn.SetACKNoDelay(true)
	conn.SetMtu(mtu)

	cfg := smux.DefaultConfig()
	cfg.Version = c.SmuxVersion
	if cfg.Version == 0 {
		cfg.Version = 2
	}
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 90 * time.Second
	cfg.MaxReceiveBuffer = 1024 * 1024
	cfg.MaxStreamBuffer = 128 * 1024
	if c.Performance {
		cfg.MaxReceiveBuffer = 4 * 1024 * 1024
		cfg.MaxStreamBuffer = 512 * 1024
	}
	sess, err := smux.Client(conn, cfg)
	if err != nil {
		conn.Close()
		pc.Close()
		udp.Close()
		return nil, err
	}
	return &session{sess: sess, kcp: conn, packets: pc, udp: udp}, nil
}

func (t *Tunnel) Close() {
	t.once.Do(func() {
		close(t.closed)
		for _, s := range t.sessions {
			s.sess.Close()
			s.kcp.Close()
			s.packets.Close()
			s.udp.Close()
		}
	})
}

// pickSession returns the next session in round-robin order.
func (t *Tunnel) pickSession() *session {
	n := uint64(len(t.sessions))
	idx := t.rr.Add(1) % n
	return t.sessions[idx]
}

func (t *Tunnel) Stats() map[string]int64 {
	s := map[string]int64{}
	anyConfirmed := false
	for _, sess := range t.sessions {
		ps := sess.packets.Stats()
		for k, v := range ps {
			s[k] += v
		}
		s["vlessResponses"] += sess.responses.Load()
		if sess.confirmed.Load() {
			anyConfirmed = true
		}
	}
	if anyConfirmed {
		s["sessionConfirmed"] = 1
	} else {
		s["sessionConfirmed"] = 0
	}
	s["sessions"] = int64(len(t.sessions))
	return s
}

func (t *Tunnel) Open(host string, port int, command byte) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("invalid target port")
	}
	sess := t.pickSession()
	stream, err := sess.sess.OpenStream()
	if err != nil {
		return nil, err
	}
	header := append([]byte{0}, t.uuid...)
	header = append(header, 0, command, byte(port>>8), byte(port))
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() != nil {
		header = append(header, 1)
		header = append(header, ip.To4()...)
	} else if ip != nil {
		header = append(header, 3)
		header = append(header, ip.To16()...)
	} else {
		if len(host) == 0 || len(host) > 253 {
			stream.Close()
			return nil, errors.New("invalid target host")
		}
		header = append(header, 2, byte(len(host)))
		header = append(header, host...)
	}
	stream.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err = stream.Write(header); err != nil {
		stream.Close()
		return nil, err
	}
	stream.SetWriteDeadline(time.Time{})
	return &vlessConn{Conn: stream, onResponse: func() { sess.responses.Add(1) }}, nil
}

// VerifySession performs the control-stream exchange on the first session to
// confirm the tunnel is established before any VLESS stream is opened.
func (t *Tunnel) VerifySession() error {
	if len(t.sessions) == 0 {
		return errors.New("no sessions")
	}
	var firstErr error
	for _, sess := range t.sessions {
		stream, err := sess.sess.OpenStream()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		stream.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err = stream.Write([]byte{1}); err != nil {
			stream.Close()
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		var reply [1]byte
		if _, err = io.ReadFull(stream, reply[:]); err != nil {
			stream.Close()
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		stream.Close()
		if reply[0] != 1 {
			if firstErr == nil {
				firstErr = errors.New("DNSTT control response rejected")
			}
			continue
		}
		sess.confirmed.Store(true)
	}
	return firstErr
}

type vlessConn struct {
	net.Conn
	prefix     sync.Once
	prefixErr  error
	onResponse func()
}

func (c *vlessConn) Read(b []byte) (int, error) {
	c.prefix.Do(func() {
		h := make([]byte, 2)
		_, c.prefixErr = io.ReadFull(c.Conn, h)
		if c.prefixErr == io.EOF {
			c.prefixErr = io.ErrUnexpectedEOF
		}
		if c.prefixErr != nil {
			return
		}
		if h[0] != 0 {
			c.prefixErr = errors.New("unexpected VLESS response version")
			return
		}
		if h[1] > 0 {
			_, c.prefixErr = io.CopyN(io.Discard, c.Conn, int64(h[1]))
			if c.prefixErr == io.EOF {
				c.prefixErr = io.ErrUnexpectedEOF
			}
		}
		if c.prefixErr == nil && c.onResponse != nil {
			c.onResponse()
		}
	})
	if c.prefixErr != nil {
		return 0, c.prefixErr
	}
	return c.Conn.Read(b)
}

// Preserve TCP half-close: app upload EOF must not discard a pending response.
func (c *vlessConn) CloseWrite() error {
	if stream, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return stream.CloseWrite()
	}
	return c.Conn.Close()
}
