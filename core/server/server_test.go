package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"dnsvlesslite/dns"
	"dnsvlesslite/engine"
	"dnsvlesslite/turbotunnel"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixtureConfig() Config {
	return Config{Listen: "127.0.0.1:0", AltListen: "127.0.0.1:0", Domain: "tunnel.example.invalid", Nameserver: "ns1.example.invalid", UUID: "11111111-1111-1111-1111-111111111111"}
}
func runFixture(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		s.Close()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
}
func TestRealServerClientTLSAndUDP(t *testing.T) {
	body := strings.Repeat("independent-real-server-", 2048)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", stringInt(len(body)))
		io.WriteString(w, body)
	}))
	defer target.Close()
	echo, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, e := echo.ReadFrom(b)
			if e != nil {
				return
			}
			echo.WriteTo(b[:n], addr)
		}
	}()
	for _, maxUDP := range []int{1232, 4096} {
		for _, kind := range []string{"SPF", "URI", "CAA", "DNSKEY", "NULL", "TXT"} {
			t.Run(kind+"-"+stringInt(maxUDP), func(t *testing.T) {
				cfg := fixtureConfig()
				cfg.MaxUDP = maxUDP
				s, e := New(cfg)
				if e != nil {
					t.Fatal(e)
				}
				s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
					dest := strings.TrimPrefix(target.URL, "https://")
					if network == "udp4" {
						dest = echo.LocalAddr().String()
					}
					return (&net.Dialer{}).DialContext(ctx, network, dest)
				}
				runFixture(t, s)
				tun, e := engine.New(engine.Config{UUID: s.cfg.UUID, Domain: s.cfg.Domain, Resolver: s.Addr(), QType: kind, SmuxVersion: 2, Performance: true})
				if e != nil {
					t.Fatal(e)
				}
				defer tun.Close()
				if e = tun.VerifySession(); e != nil {
					t.Fatal("control handshake", e)
				}
				conn, e := tun.Open("example.invalid", 443, 1)
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(15 * time.Second))
				config := target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				config.ServerName = "example.com"
				secure := tls.Client(conn, config)
				if e = secure.Handshake(); e != nil {
					t.Fatal("verified TLS", e)
				}
				io.WriteString(secure, "GET / HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n")
				all, e := io.ReadAll(secure)
				if e != nil || !bytes.Contains(all, []byte(body)) {
					t.Fatal("HTTP payload", len(all), e)
				}
				secure.Close()
				udp, e := tun.Open("example.invalid", 9000, 2)
				if e != nil {
					t.Fatal(e)
				}
				defer udp.Close()
				udp.SetDeadline(time.Now().Add(10 * time.Second))
				for _, n := range []int{0, 1, 31, 1200, 4096} {
					data := bytes.Repeat([]byte{0x5a}, n)
					udp.Write(append([]byte{byte(n >> 8), byte(n)}, data...))
					var h [2]byte
					if _, e = io.ReadFull(udp, h[:]); e != nil {
						t.Fatal("UDP header", e)
					}
					got := make([]byte, int(binary.BigEndian.Uint16(h[:])))
					if _, e = io.ReadFull(udp, got); e != nil || !bytes.Equal(got, data) {
						t.Fatal("UDP boundaries", n, e)
					}
				}
				if s.Snapshot()["authenticatedStreams"] < 2 {
					t.Fatal("missing authentication")
				}
			})
		}
	}
}
func stringInt(v int) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
func TestWrongUUIDNeverDials(t *testing.T) {
	s, e := New(fixtureConfig())
	if e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int64
	s.dial = func(context.Context, string, string) (net.Conn, error) { calls.Add(1); return nil, net.ErrClosed }
	runFixture(t, s)
	tun, e := engine.New(engine.Config{UUID: "22222222-2222-2222-2222-222222222222", Domain: s.cfg.Domain, Resolver: s.Addr(), QType: "SPF", SmuxVersion: 2})
	if e != nil {
		t.Fatal(e)
	}
	defer tun.Close()
	if e = tun.VerifySession(); e != nil {
		t.Fatal(e)
	}
	conn, e := tun.Open("example.invalid", 443, 1)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if _, e = conn.Read(b[:]); e == nil {
		t.Fatal("invalid account accepted")
	}
	if calls.Load() != 0 || s.Snapshot()["authFailed"] != 1 {
		t.Fatal("auth bypass")
	}
}
func TestDestinationPolicy(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.100.100.200", "169.254.169.254", "168.63.129.16", "172.16.1.2", "192.168.1.1", "192.0.2.2", "198.18.0.1", "203.0.113.2", "224.0.0.1", "255.255.255.255", "::1", "::ffff:127.0.0.1", "2001:4860:4860::8888"} {
		if publicIPv4(net.ParseIP(ip)) {
			t.Fatal("allowed private/reserved target", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		if !publicIPv4(net.ParseIP(ip)) {
			t.Fatal("blocked public target")
		}
	}
}
func TestDNSAuthorityTCPAndTruncation(t *testing.T) {
	c := fixtureConfig()
	c.MaxUDP = 4096
	s, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	runFixture(t, s)
	apex, _ := dns.ParseName(c.Domain)
	nsquery := dns.Message{ID: 42, Question: []dns.Question{{Name: apex, Type: 2, Class: 1}}}
	wire, _ := nsquery.WireFormat()
	conn, e := net.Dial("tcp", s.Addr())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write(append([]byte{byte(len(wire) >> 8), byte(len(wire))}, wire...))
	var h [2]byte
	io.ReadFull(conn, h[:])
	b := make([]byte, int(binary.BigEndian.Uint16(h[:])))
	if _, e = io.ReadFull(conn, b); e != nil {
		t.Fatal(e)
	}
	r, e := dns.MessageFromWireFormat(b)
	if e != nil || r.ID != 42 || len(r.Answer) != 1 || r.Answer[0].Type != 2 || r.Flags&0x400 == 0 {
		t.Fatal("authoritative NS")
	}
	id := turbotunnel.ClientID{1, 2, 3, 4, 5, 6, 7, 8}
	p := s.hub.get(id, true)
	p.authenticated.Store(true)
	packet := bytes.Repeat([]byte{0x5a}, 900)
	p.outgoing <- packet
	// An empty poll with a valid client ID and random-padding prefix.
	encoded := strings.ToLower(b32.EncodeToString(append(id[:], 224)))
	name, _ := dns.ParseName(encoded + "." + c.Domain)
	q := dns.Message{ID: 99, Question: []dns.Question{{Name: name, Type: 257, Class: 1}}, Additional: []dns.RR{{Type: 41, Class: 512}}}
	wire, _ = q.WireFormat()
	r, e = dns.MessageFromWireFormat(s.response(wire, false))
	if e != nil || r.Flags&0x200 == 0 || !bytes.Equal(p.stash, packet) {
		t.Fatal("truncation/stash")
	}
	r, e = dns.MessageFromWireFormat(s.response(wire, true))
	if e != nil || r.Flags&0x200 != 0 || len(r.Answer) != 1 || p.stash != nil {
		t.Fatal("TCP fallback")
	}
	outside, _ := dns.ParseName("outside.invalid")
	q.Question[0].Name = outside
	wire, _ = q.WireFormat()
	r, _ = dns.MessageFromWireFormat(s.response(wire, false))
	if r.Flags&15 != 5 {
		t.Fatal("not authoritative outside zone")
	}
}
func TestConfigBounds(t *testing.T) {
	good := fixtureConfig()
	good.Defaults()
	if e := good.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Config){func(c *Config) { c.UUID = "invalid" }, func(c *Config) { c.UUID = "00000000-0000-0000-0000-000000000000" }, func(c *Config) { c.MaxUDP = 8192 }, func(c *Config) { c.Window = 32768 }, func(c *Config) { c.Nameserver = "ns." + c.Domain }, func(c *Config) { c.Listen = "localhost:53" }} {
		c := good
		mutate(&c)
		if c.Validate() == nil {
			t.Fatal("invalid config accepted")
		}
	}
}

func TestStopCancelsIdleOutbound(t *testing.T) {
	s, e := New(fixtureConfig())
	if e != nil {
		t.Fatal(e)
	}
	remote := make(chan net.Conn, 1)
	s.dial = func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		remote <- b
		return a, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer s.Close()
	tun, e := engine.New(engine.Config{UUID: s.cfg.UUID, Domain: s.cfg.Domain, Resolver: s.Addr(), QType: "SPF", SmuxVersion: 2})
	if e != nil {
		t.Fatal(e)
	}
	defer tun.Close()
	if e = tun.VerifySession(); e != nil {
		t.Fatal(e)
	}
	conn, e := tun.Open("example.invalid", 443, 1)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	select {
	case b := <-remote:
		defer b.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("no outbound connection")
	}
	s.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle outbound prevented shutdown")
	}
}

func TestEncodeAnswers1FTunnelRecords(t *testing.T) {
	s, err := New(fixtureConfig())
	if err != nil {
		t.Fatal(err)
	}
	qname, _ := dns.ParseName("abcd." + s.cfg.Domain)
	payload := []byte("0123456789abcdef-1ftunnel")

	// AAAA (28): 2-byte big-endian length prefix + 15B chunks per record
	aaaaEmpty := s.encodeAnswers(qname, 28, nil, false)
	if len(aaaaEmpty) != 1 || len(aaaaEmpty[0].Data) != 16 || aaaaEmpty[0].Data[0] != 0 || aaaaEmpty[0].Data[1] != 0 || aaaaEmpty[0].Data[2] != 0 {
		t.Fatalf("unexpected empty AAAA encoding: %+v", aaaaEmpty)
	}
	aaaaRRs := s.encodeAnswers(qname, 28, payload, false)
	if len(aaaaRRs) != 2 {
		t.Fatalf("expected 2 AAAA records for %d bytes, got %d", len(payload), len(aaaaRRs))
	}
	var aaaaJoined []byte
	for i, rr := range aaaaRRs {
		if rr.Type != 28 || len(rr.Data) != 16 || int(rr.Data[0]) != i {
			t.Fatalf("bad AAAA record %d: %+v", i, rr)
		}
		aaaaJoined = append(aaaaJoined, rr.Data[1:]...)
	}
	nAAAA := int(binary.BigEndian.Uint16(aaaaJoined[:2]))
	if nAAAA != len(payload) || !bytes.Equal(aaaaJoined[2:2+nAAAA], payload) {
		t.Fatalf("AAAA decode mismatch: len=%d got=%q", nAAAA, aaaaJoined[2:2+nAAAA])
	}

	// A (1): 2-byte big-endian length prefix + 3B chunks per record
	aRRs := s.encodeAnswers(qname, 1, payload[:5], false)
	var aJoined []byte
	for i, rr := range aRRs {
		if rr.Type != 1 || len(rr.Data) != 4 || int(rr.Data[0]) != i {
			t.Fatalf("bad A record %d: %+v", i, rr)
		}
		aJoined = append(aJoined, rr.Data[1:]...)
	}
	nA := int(binary.BigEndian.Uint16(aJoined[:2]))
	if nA != 5 || !bytes.Equal(aJoined[2:2+nA], payload[:5]) {
		t.Fatalf("A decode mismatch: len=%d got=%q", nA, aJoined[2:2+nA])
	}

	// SVCB (64) & HTTPS (65): RFC 9460 ServiceMode prio=1, target=".", key=0xff00, uint16 len, payload
	for _, qt := range []uint16{64, 65} {
		rrs := s.encodeAnswers(qname, qt, payload, false)
		if len(rrs) != 1 || rrs[0].Type != qt {
			t.Fatalf("unexpected RR count/type for %d: %+v", qt, rrs)
		}
		d := rrs[0].Data
		if len(d) != 7+len(payload) || !bytes.Equal(d[:5], []byte{0x00, 0x01, 0x00, 0xff, 0x00}) || int(binary.BigEndian.Uint16(d[5:7])) != len(payload) || !bytes.Equal(d[7:], payload) {
			t.Fatalf("SVCB/HTTPS (%d) mismatch: %x", qt, d)
		}
	}
}

func TestOptimalNoiseKCPMTUFitsWireBudget(t *testing.T) {
	s, err := New(fixtureConfig())
	if err != nil {
		t.Fatal(err)
	}
	// Construct a near-maximum-length upstream QNAME (~240 bytes wire)
	// to ensure the chosen MTU never overflows the EDNS0 budget.
	label := strings.Repeat("a", 58)
	qname, err := dns.ParseName(label + "." + label + "." + label + "." + s.cfg.Domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, qt := range []uint16{1, 5, 10, 16, 28, 48, 64, 65, 99, 256, 257} {
		mtu := optimalNoiseKCPMTU(1232, qt, false, 1232)
		if (qt == 16 || qt == 65 || qt == 99 || qt == 10) && mtu != 450 {
			t.Fatalf("qtype %d expected 450B MTU on 1232B budget (1024B safe cap), got %d", qt, mtu)
		}
		payload := make([]byte, 2+mtu)
		binary.BigEndian.PutUint16(payload[:2], uint16(mtu))
		m := dns.Message{
			ID:         0x1234,
			Flags:      0x8400,
			Question:   []dns.Question{{Name: qname, Type: qt, Class: 1}},
			Answer:     s.encodeAnswers(qname, qt, payload, false),
			Additional: []dns.RR{{Type: 41, Class: 1232}},
		}
		wire, err := m.WireFormat()
		if err != nil {
			t.Fatalf("qtype %d wire encode failed: %v", qt, err)
		}
		if len(wire) > 1024 {
			t.Fatalf("qtype %d with MTU=%d produced %dB wire (>1024B)", qt, mtu, len(wire))
		}
	}
	if got := optimalNoiseKCPMTU(512, 65, false, 1232); got != 160 {
		t.Fatalf("512B budget expected 160B MTU, got %d", got)
	}
	if got := optimalNoiseKCPMTU(1232, 257, true, 1232); got > 480 || got < 160 {
		t.Fatalf("deemMode CAA expected 160..480B MTU, got %d", got)
	}
}

func TestDNSCacheAndDeemXrayMTU(t *testing.T) {
	c := newDNSIPv4Cache(time.Minute, 8)
	c.set("www.gstatic.com", []net.IP{net.IPv4(142, 251, 151, 120)})
	ips, ok := c.get("www.gstatic.com")
	if !ok || len(ips) != 1 || ips[0].String() != "142.251.151.120" {
		t.Fatalf("unexpected cached ips: ok=%v ips=%v", ok, ips)
	}
	// DeemXray SPF/TXT/NULL should get 860B MTU on 1232B budget (same as MaxDNS/1FTunnel),
	// while Base32 URI/CAA stays safely <= 480B.
	if got := optimalNoiseKCPMTU(1232, 99, true, 1232); got != 450 {
		t.Fatalf("deemMode SPF expected 450B MTU, got %d", got)
	}
	if got := optimalNoiseKCPMTU(1232, 256, true, 1232); got > 480 || got < 160 {
		t.Fatalf("deemMode URI expected 160..480B MTU, got %d", got)
	}
}
