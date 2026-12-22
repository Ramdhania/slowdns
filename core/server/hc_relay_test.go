package server

import (
	"bytes"
	"context"
	"crypto/sha1"
	"dnsvlesslite/dns"
	"dnsvlesslite/engine"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHCRelayMatchesZone(t *testing.T) {
	hcZone, err := dns.ParseName("hc.tunnel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	r := &hcRelay{zone: hcZone}

	makeQuery := func(name string, qtype uint16) []byte {
		n, err := dns.ParseName(name)
		if err != nil {
			t.Fatal(err)
		}
		m := dns.Message{
			ID:       0x1234,
			Flags:    0x0100,
			Question: []dns.Question{{Name: n, Type: qtype, Class: 1}},
		}
		wire, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}

	if !r.MatchesQuery(makeQuery("hc.tunnel.example.invalid", 16)) {
		t.Fatal("expected HC apex query to match")
	}
	if !r.MatchesQuery(makeQuery("abcd1234.HC.Tunnel.Example.Invalid", 65)) {
		t.Fatal("expected HC subdomain query (mixed case) to match")
	}
	for _, nonHC := range []string{
		"tunnel.example.invalid",
		"abcd1234.tunnel.example.invalid",
		"abcd1234.dx.tunnel.example.invalid",
		"abcd1234.not-hc.tunnel.example.invalid",
		"hc.other.example.invalid",
	} {
		if r.MatchesQuery(makeQuery(nonHC, 16)) {
			t.Fatalf("non-HC domain %q should not match HC relay", nonHC)
		}
	}
	if r.MatchesQuery([]byte{0, 1, 2}) {
		t.Fatal("truncated packet should not match")
	}
}

func TestHCRelayIsolatedFromPrimaryTunnel(t *testing.T) {
	// Start a mock loopback HC DNS backend.
	mockHC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockHC.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := mockHC.ReadFromUDP(buf)
			if err != nil {
				return
			}
			m, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil || len(m.Question) != 1 {
				continue
			}
			reply := dns.Message{
				ID:       m.ID,
				Flags:    0x8400,
				Question: m.Question,
				Answer: []dns.RR{{
					Name:  m.Question[0].Name,
					Type:  16,
					Class: 1,
					TTL:   60,
					Data:  dns.EncodeRDataTXT([]byte("hc-backend-ok")),
				}},
			}
			wire, err := reply.WireFormat()
			if err == nil {
				_, _ = mockHC.WriteToUDP(wire, addr)
			}
		}
	}()

	cfg := fixtureConfig()
	cfg.HCSubdomain = "hc"
	cfg.HCRelayTarget = mockHC.LocalAddr().String()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	echoMsg := []byte("primary-tunnel-unaffected")
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, len(echoMsg))
			if _, err := io.ReadFull(b, buf); err == nil {
				_, _ = b.Write(buf)
			}
		}()
		return a, nil
	}
	runFixture(t, s)

	// 1. Send an HC subdomain query and verify transparent relay + TXID preservation.
	hcName, _ := dns.ParseName("payload123.hc." + cfg.Domain)
	q := dns.Message{
		ID:       0xBEEF,
		Flags:    0x0100,
		Question: []dns.Question{{Name: hcName, Type: 16, Class: 1}},
	}
	qWire, _ := q.WireFormat()
	udpCli, err := net.Dial("udp4", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer udpCli.Close()
	_ = udpCli.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := udpCli.Write(qWire); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, 4096)
	n, err := udpCli.Read(respBuf)
	if err != nil {
		t.Fatal("HC relay response failed:", err)
	}
	rMsg, err := dns.MessageFromWireFormat(respBuf[:n])
	if err != nil || rMsg.ID != 0xBEEF || len(rMsg.Answer) != 1 {
		t.Fatalf("unexpected HC relay reply: id=0x%x answers=%d err=%v", rMsg.ID, len(rMsg.Answer), err)
	}
	if !bytes.Contains(rMsg.Answer[0].Data, []byte("hc-backend-ok")) {
		t.Fatalf("unexpected HC relay payload: %q", rMsg.Answer[0].Data)
	}
	if snap := s.Snapshot(); snap["hcRelayQueries"] != 1 || snap["hcRelayAnswers"] != 1 || snap["dnsQueries"] != 0 {
		t.Fatalf("HC relay leaked into primary DNS counters: %+v", snap)
	}

	// 2. Even if HC backend is stopped, primary tunnel continues working with zero blocking.
	mockHC.Close()
	_, _ = udpCli.Write(qWire) // Dropped/timed out on HC side; must not block main workers.

	tun, err := engine.New(engine.Config{
		UUID:        cfg.UUID,
		Domain:      cfg.Domain,
		Resolver:    s.Addr(),
		QType:       "SPF",
		SmuxVersion: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if err := tun.VerifySession(); err != nil {
		t.Fatal("primary tunnel verify failed:", err)
	}
	conn, err := tun.Open("example.invalid", 443, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(echoMsg)
	got := make([]byte, len(echoMsg))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, echoMsg) {
		t.Fatalf("primary tunnel echo failed: %q err=%v", got, err)
	}
}

func TestLocalVLESSLoopbackRawWSQuotaAndKick(t *testing.T) {
	cfg := fixtureConfig()
	cfg.HCVlessListen = "127.0.0.1:0"
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Create an account with MaxIP=1 and 100 KB quota to confirm HC multiple TCP streams
	// are not false-rejected by smux maxIP, while quota & kick still apply.
	accView, err := s.Accounts().CreateAccount("hcuser", "", 7, 1, 0.0001)
	if err != nil {
		t.Fatal(err)
	}
	uuidBytes, _ := hex.DecodeString(strings.ReplaceAll(accView.UUID, "-", ""))

	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}
	runFixture(t, s)

	buildVLESSReq := func(u []byte) []byte {
		host := "example.invalid"
		req := make([]byte, 0, 1+16+1+4+1+len(host))
		req = append(req, 0)
		req = append(req, u...)
		req = append(req, 0, 1, 0x01, 0xbb, 2, byte(len(host)))
		req = append(req, host...)
		return req
	}

	// 1. Open TWO concurrent Raw VLESS loopback connections with the same MaxIP=1 account.
	c1, err := net.Dial("tcp", s.HCVlessAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.Dial("tcp", s.HCVlessAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	for idx, c := range []net.Conn{c1, c2} {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(buildVLESSReq(uuidBytes)); err != nil {
			t.Fatalf("conn %d write req: %v", idx, err)
		}
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr != [2]byte{0, 0} {
			t.Fatalf("conn %d vless resp: %v %v", idx, hdr, err)
		}
		msg := []byte("hc-raw-ok")
		_, _ = c.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("conn %d echo: %q err=%v", idx, got, err)
		}
	}

	// 2. Active sessions should count the HC user as 1 online session (not 2).
	view, err := s.Accounts().GetAccount(accView.UUID)
	if err != nil || view.ActiveSessions != 1 {
		t.Fatalf("expected 1 active session for HC user, got %+v err=%v", view, err)
	}

	// 3. KickAccount must immediately disconnect active HC loopback connections.
	if kicked := s.Accounts().KickAccount(accView.UUID); kicked == 0 {
		t.Fatal("expected KickAccount to close HC loopback connections")
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b1 [1]byte
	if _, err := c1.Read(b1[:]); err == nil {
		t.Fatal("expected kicked HC connection to be closed")
	}

	// 4. WebSocket VLESS over loopback also works.
	wsC, err := net.Dial("tcp", s.HCVlessAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer wsC.Close()
	_ = wsC.SetDeadline(time.Now().Add(5 * time.Second))
	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	reqStr := "GET /vless HTTP/1.1\r\nHost: dns.example.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	_, _ = io.WriteString(wsC, reqStr)
	respHead := make([]byte, 512)
	rn, err := wsC.Read(respHead)
	if err != nil {
		t.Fatal("ws upgrade read:", err)
	}
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	expectedAccept := base64.StdEncoding.EncodeToString(sum[:])
	if !strings.Contains(string(respHead[:rn]), expectedAccept) {
		t.Fatalf("unexpected ws upgrade response: %q", string(respHead[:rn]))
	}
	// Send masked client binary frame containing VLESS header + "ws-hc"
	vlessWS := append(buildVLESSReq(uuidBytes), []byte("ws-hc")...)
	mask := [4]byte{0x11, 0x22, 0x33, 0x44}
	frame := make([]byte, 2+4+len(vlessWS))
	frame[0] = 0x82
	frame[1] = 0x80 | byte(len(vlessWS))
	copy(frame[2:6], mask[:])
	for i := range vlessWS {
		frame[6+i] = vlessWS[i] ^ mask[i&3]
	}
	_, _ = wsC.Write(frame)
	var fh [2]byte
	if _, err := io.ReadFull(wsC, fh[:]); err != nil {
		t.Fatal("ws read frame hdr:", err)
	}
	plen := int(fh[1] & 0x7f)
	if plen == 126 {
		var ext [2]byte
		_, _ = io.ReadFull(wsC, ext[:])
		plen = int(binary.BigEndian.Uint16(ext[:]))
	}
	wsOut := make([]byte, plen)
	if _, err := io.ReadFull(wsC, wsOut); err != nil {
		t.Fatal("ws read payload:", err)
	}
	if !bytes.Equal(wsOut, []byte{0, 0}) {
		// Server may coalesce {0,0} and "ws-hc" or send separately.
		if !bytes.Equal(wsOut, append([]byte{0, 0}, []byte("ws-hc")...)) {
			t.Fatalf("unexpected ws vless response: %x", wsOut)
		}
	}

	// 5. Invalid UUID must be rejected.
	badC, err := net.Dial("tcp", s.HCVlessAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer badC.Close()
	_ = badC.SetDeadline(time.Now().Add(2 * time.Second))
	badUUID := make([]byte, 16)
	badUUID[15] = 9
	_, _ = badC.Write(buildVLESSReq(badUUID))
	if _, err := badC.Read(b1[:]); err == nil {
		t.Fatal("invalid UUID accepted on local VLESS listener")
	}
	if s.Snapshot()["hcLocalStreams"] < 3 {
		t.Fatalf("expected >= 3 hcLocalStreams, got %d", s.Snapshot()["hcLocalStreams"])
	}
}
