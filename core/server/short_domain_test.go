package server

import (
	"bytes"
	"context"
	"dnsvlesslite/dns"
	"dnsvlesslite/engine"
	"io"
	"net"
	"testing"
	"time"
)

func TestParallelShortDomainsRoutingAndValidation(t *testing.T) {
	mockHC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockHC.Close()
	mockFT, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockFT.Close()

	serveMock := func(sock *net.UDPConn, tag string) {
		buf := make([]byte, 4096)
		for {
			n, addr, err := sock.ReadFromUDP(buf)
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
					Data:  dns.EncodeRDataTXT([]byte(tag)),
				}},
			}
			if wire, err := reply.WireFormat(); err == nil {
				_, _ = sock.WriteToUDP(wire, addr)
			}
		}
	}
	go serveMock(mockHC, "hc-short-ok")
	go serveMock(mockFT, "1ft-short-ok")

	cfg := fixtureConfig()
	cfg.Domain = "mx.example.invalid"
	cfg.DXDomain = "dx.example.invalid"
	cfg.Nameserver = "sg.example.invalid"
	cfg.HCDomain = "hc.example.invalid"
	cfg.HCRelayTarget = mockHC.LocalAddr().String()
	cfg.FTDomain = "1ft.example.invalid"
	cfg.FTRelayTarget = mockFT.LocalAddr().String()
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid parallel short domains config rejected: %v", err)
	}
	if cfg.EffectiveDXDomain() != "dx.example.invalid" || cfg.EffectiveHCDomain() != "hc.example.invalid" || cfg.EffectiveFTDomain() != "1ft.example.invalid" {
		t.Fatalf("effective domains mismatch: dx=%s hc=%s ft=%s", cfg.EffectiveDXDomain(), cfg.EffectiveHCDomain(), cfg.EffectiveFTDomain())
	}

	// Reject collision between nameserver and any tunnel domain
	badNS := cfg
	badNS.Nameserver = "dx.example.invalid"
	if err := badNS.Validate(); err == nil {
		t.Fatal("expected error when nameserver == dxDomain")
	}
	badHC := cfg
	badHC.HCDomain = cfg.FTDomain
	if err := badHC.Validate(); err == nil {
		t.Fatal("expected error when hcDomain == ftDomain")
	}

	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	echoMsg := []byte("parallel-short-domain-echo")
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}
	runFixture(t, s)

	sendDNS := func(qnameStr string, qtype uint16, txid uint16) dns.Message {
		qname, _ := dns.ParseName(qnameStr)
		q := dns.Message{ID: txid, Flags: 0x0100, Question: []dns.Question{{Name: qname, Type: qtype, Class: 1}}}
		qWire, _ := q.WireFormat()
		cli, err := net.Dial("udp4", s.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = cli.Write(qWire)
		respBuf := make([]byte, 4096)
		n, err := cli.Read(respBuf)
		if err != nil {
			t.Fatalf("DNS query %s failed: %v", qnameStr, err)
		}
		rMsg, err := dns.MessageFromWireFormat(respBuf[:n])
		if err != nil || rMsg.ID != txid {
			t.Fatalf("unexpected reply for %s: id=0x%x err=%v", qnameStr, rMsg.ID, err)
		}
		return rMsg
	}

	// 1. HC short domain routes to mockHC
	rHC := sendDNS("payload.hc.example.invalid", 16, 0x1010)
	if len(rHC.Answer) != 1 || !bytes.Contains(rHC.Answer[0].Data, []byte("hc-short-ok")) {
		t.Fatalf("expected hc-short-ok, got %+v", rHC.Answer)
	}
	// 2. 1FT short domain routes to mockFT
	rFT := sendDNS("payload.1ft.example.invalid", 16, 0x2020)
	if len(rFT.Answer) != 1 || !bytes.Contains(rFT.Answer[0].Data, []byte("1ft-short-ok")) {
		t.Fatalf("expected 1ft-short-ok, got %+v", rFT.Answer)
	}
	// 3. Apex NS query on dx.example.invalid returns NS sg.example.invalid (authoritative, not REFUSED)
	rDXApex := sendDNS("dx.example.invalid", 2, 0x3030)
	if rDXApex.Flags&0x000f != 0 || len(rDXApex.Answer) != 1 {
		t.Fatalf("expected authoritative NS answer on dx.example.invalid, got flags=0x%x answers=%d", rDXApex.Flags, len(rDXApex.Answer))
	}
	// 4. Primary MaxDNS tunnel works on mx.example.invalid
	tunMX, err := engine.New(engine.Config{
		UUID:        cfg.UUID,
		Domain:      "mx.example.invalid",
		Resolver:    s.Addr(),
		QType:       "SPF",
		SmuxVersion: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunMX.Close()
	if err := tunMX.VerifySession(); err != nil {
		t.Fatal("mx.example.invalid tunnel verify failed:", err)
	}
	conn, err := tunMX.Open("example.invalid", 443, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(echoMsg)
	got := make([]byte, len(echoMsg))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, echoMsg) {
		t.Fatalf("mx tunnel echo failed: %q err=%v", got, err)
	}
	// 5. DeemXray tunnel works on dx.example.invalid
	tunDX, err := engine.New(engine.Config{
		UUID:        cfg.UUID,
		Domain:      "dx.example.invalid",
		Resolver:    s.Addr(),
		QType:       "SPF",
		SmuxVersion: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunDX.Close()
	if err := tunDX.VerifySession(); err != nil {
		t.Fatal("dx.example.invalid tunnel verify failed:", err)
	}

	// 6. Verify trailing base32 label literally named "dx" is NOT stripped when alreadyDeem=true
	dxZone, _ := dns.ParseName("dx.example.invalid")
	// 15 bytes (8B ClientID + tag 230 + 6B padding) = 24 base32 chars; low 10 bits 0x0077 -> "DX"
	raw15 := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 230, 0x01, 0x02, 0x03, 0x04, 0x00, 0x77}
	enc15 := b32.EncodeToString(raw15)
	if len(enc15) != 24 || enc15[22:] != "DX" {
		t.Fatalf("test vector sanity check failed: enc15=%q", enc15)
	}
	qWithDXTail, _ := dns.ParseName(enc15[:22] + ".dx.dx.example.invalid")
	if _, _, deem, ok := upstreamWithZoneMode(qWithDXTail, dxZone, true); !ok || !deem {
		t.Fatalf("expected alreadyDeem=true to preserve valid base32 trailing dx label, got ok=%v deem=%v", ok, deem)
	}
	// Meanwhile legacy mode (alreadyDeem=false) still strips explicit .dx. prefix on main zone
	mainZone, _ := dns.ParseName("mx.example.invalid")
	qLegacyDX, _ := dns.ParseName(enc15 + ".dx.mx.example.invalid")
	if _, _, deem, ok := upstreamWithZoneMode(qLegacyDX, mainZone, false); !ok || !deem {
		t.Fatalf("expected legacy .dx. prefix on mainZone to set deem=true, got ok=%v deem=%v", ok, deem)
	}
}
