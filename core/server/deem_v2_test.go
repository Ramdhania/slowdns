package server

import (
	"bytes"
	"context"
	"dnsvlesslite/dns"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

func decodeWireNameBase32ForTest(t *testing.T, rdata []byte) ([]byte, int) {
	t.Helper()
	var buf []byte
	off := 0
	for off < len(rdata) {
		l := int(rdata[off])
		off++
		if l == 0 {
			decoded, err := b32.DecodeString(string(buf))
			if err != nil {
				t.Fatalf("base32 decode %q failed: %v", string(buf), err)
			}
			return decoded, off
		}
		if off+l > len(rdata) {
			t.Fatalf("truncated wire name at off=%d len=%d", off, l)
		}
		buf = append(buf, rdata[off:off+l]...)
		off += l
	}
	t.Fatal("missing root label terminator in wire name")
	return nil, 0
}

func TestDeemAll42QTypesRoundTripAndOverflow(t *testing.T) {
	all42 := []uint16{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 26,
		28, 33, 35, 36, 37, 39, 43, 44, 45, 46, 47, 48, 49, 52, 53, 55, 59, 60,
		61, 99, 256, 257,
	}
	for _, qt := range all42 {
		if !supported(qt) {
			t.Fatalf("expected QTYPE %d to be supported", qt)
		}
	}
	if !supported(64) || !supported(65) {
		t.Fatal("expected SVCB(64) and HTTPS(65) to remain supported")
	}

	sample := []byte("DeemXray-v2-42-QTYPE-binary-payload-\x00\x01\x02\xff\xfe\x7f-test")
	for _, qt := range all42 {
		if qt == 1 || qt == 28 {
			continue
		}
		if !isDeemSingleRR(qt) {
			t.Fatalf("expected isDeemSingleRR(%d) == true", qt)
		}
		// Empty poll payload must always return valid non-nil RDATA
		if emptyRData := encodeRDataDeem(qt, nil); emptyRData == nil {
			t.Fatalf("encodeRDataDeem(%d, nil) returned nil", qt)
		}
		rdata := encodeRDataDeem(qt, sample)
		if rdata == nil {
			t.Fatalf("encodeRDataDeem(%d) returned nil for %dB sample", qt, len(sample))
		}
		var got []byte
		switch qt {
		case 10, 49, 61:
			got = rdata
		case 16, 99:
			var err error
			got, err = dns.DecodeRDataTXT(rdata)
			if err != nil {
				t.Fatalf("DecodeRDataTXT(%d): %v", qt, err)
			}
		case 2, 3, 4, 5, 7, 8, 9, 12, 39:
			var consumed int
			got, consumed = decodeWireNameBase32ForTest(t, rdata)
			if consumed != len(rdata) {
				t.Fatalf("QTYPE %d trailing bytes: consumed=%d len=%d", qt, consumed, len(rdata))
			}
		case 6:
			var consumed int
			got, consumed = decodeWireNameBase32ForTest(t, rdata)
			if len(rdata)-consumed != 21 || rdata[consumed] != 0 {
				t.Fatalf("SOA tail mismatch: rem=%d", len(rdata)-consumed)
			}
			serial := binary.BigEndian.Uint32(rdata[consumed+1 : consumed+5])
			refresh := binary.BigEndian.Uint32(rdata[consumed+5 : consumed+9])
			retry := binary.BigEndian.Uint32(rdata[consumed+9 : consumed+13])
			expire := binary.BigEndian.Uint32(rdata[consumed+13 : consumed+17])
			minimum := binary.BigEndian.Uint32(rdata[consumed+17 : consumed+21])
			if serial != 1 || refresh != 3600 || retry != 600 || expire != 86400 || minimum != 60 {
				t.Fatalf("SOA timers mismatch: %d %d %d %d %d", serial, refresh, retry, expire, minimum)
			}
		case 11:
			if !bytes.Equal(rdata[:5], []byte{0, 0, 0, 0, 6}) {
				t.Fatalf("WKS prefix mismatch: %x", rdata[:5])
			}
			got = rdata[5:]
		case 13:
			n1 := int(rdata[0])
			s1 := rdata[1 : 1+n1]
			n2 := int(rdata[1+n1])
			s2 := rdata[2+n1 : 2+n1+n2]
			var err error
			got, err = b32.DecodeString(string(s1) + string(s2))
			if err != nil {
				t.Fatalf("HINFO base32 decode: %v", err)
			}
		case 14, 17:
			p1, c1 := decodeWireNameBase32ForTest(t, rdata)
			p2, c2 := decodeWireNameBase32ForTest(t, rdata[c1:])
			if c1+c2 != len(rdata) {
				t.Fatalf("two-name QTYPE %d trailing bytes", qt)
			}
			got = append(p1, p2...)
		case 15, 21, 36:
			if !bytes.Equal(rdata[:2], []byte{0x00, 0x0a}) {
				t.Fatalf("QTYPE %d prefix mismatch: %x", qt, rdata[:2])
			}
			got, _ = decodeWireNameBase32ForTest(t, rdata[2:])
		case 18:
			if !bytes.Equal(rdata[:2], []byte{0x00, 0x01}) {
				t.Fatalf("AFSDB prefix mismatch: %x", rdata[:2])
			}
			got, _ = decodeWireNameBase32ForTest(t, rdata[2:])
		case 26:
			if !bytes.Equal(rdata[:2], []byte{0x00, 0x0a}) {
				t.Fatalf("PX prefix mismatch: %x", rdata[:2])
			}
			p1, c1 := decodeWireNameBase32ForTest(t, rdata[2:])
			p2, _ := decodeWireNameBase32ForTest(t, rdata[2+c1:])
			got = append(p1, p2...)
		case 33:
			if !bytes.Equal(rdata[:6], []byte{0, 0, 0, 0, 0, 0}) {
				t.Fatalf("SRV prefix mismatch: %x", rdata[:6])
			}
			got, _ = decodeWireNameBase32ForTest(t, rdata[6:])
		case 35:
			if !bytes.Equal(rdata[:6], []byte{0x00, 0x0a, 0x00, 0x01, 0x01, 'u'}) || rdata[len(rdata)-1] != 0 {
				t.Fatalf("NAPTR framing mismatch: %x", rdata[:6])
			}
			n1 := int(rdata[6])
			s1 := rdata[7 : 7+n1]
			n2 := int(rdata[7+n1])
			s2 := rdata[8+n1 : 8+n1+n2]
			var err error
			got, err = b32.DecodeString(string(s1) + string(s2))
			if err != nil {
				t.Fatalf("NAPTR decode: %v", err)
			}
		case 37:
			if !bytes.Equal(rdata[:5], []byte{0, 1, 0, 0, 1}) {
				t.Fatalf("CERT prefix mismatch: %x", rdata[:5])
			}
			got = rdata[5:]
		case 43, 59:
			if !bytes.Equal(rdata[:4], []byte{0, 0, 0, 0}) {
				t.Fatalf("DS/CDS prefix mismatch: %x", rdata[:4])
			}
			got = rdata[4:]
		case 44:
			if !bytes.Equal(rdata[:2], []byte{1, 1}) {
				t.Fatalf("SSHFP prefix mismatch: %x", rdata[:2])
			}
			got = rdata[2:]
		case 45:
			if !bytes.Equal(rdata[:3], []byte{10, 0, 2}) {
				t.Fatalf("IPSECKEY prefix mismatch: %x", rdata[:3])
			}
			got = rdata[3:]
		case 46:
			if !bytes.Equal(rdata[:19], make([]byte, 19)) {
				t.Fatalf("RRSIG prefix mismatch: %x", rdata[:19])
			}
			got = rdata[19:]
		case 47:
			var consumed int
			got, consumed = decodeWireNameBase32ForTest(t, rdata)
			if !bytes.Equal(rdata[consumed:], []byte{0x00, 0x01, 0x00}) {
				t.Fatalf("NSEC suffix mismatch: %x", rdata[consumed:])
			}
		case 48, 60:
			if !bytes.Equal(rdata[:4], []byte{0, 0, 3, 0}) {
				t.Fatalf("DNSKEY/CDNSKEY prefix mismatch: %x", rdata[:4])
			}
			got = rdata[4:]
		case 52, 53:
			if !bytes.Equal(rdata[:3], []byte{3, 1, 1}) {
				t.Fatalf("TLSA/SMIMEA prefix mismatch: %x", rdata[:3])
			}
			got = rdata[3:]
		case 55:
			if int(rdata[0]) != len(sample) || rdata[1] != 0 || rdata[2] != 0 || rdata[3] != 0 {
				t.Fatalf("HIP prefix mismatch: %x", rdata[:4])
			}
			got = rdata[4:]
		case 256:
			if !bytes.Equal(rdata[:4], []byte{0x00, 0x0a, 0x00, 0x01}) {
				t.Fatalf("URI prefix mismatch: %x", rdata[:4])
			}
			ln := int(rdata[4])
			var err error
			got, err = b32.DecodeString(string(rdata[5 : 5+ln]))
			if err != nil {
				t.Fatalf("URI decode: %v", err)
			}
		case 257:
			if !bytes.Equal(rdata[:7], append([]byte{0x00, 0x05}, []byte("issue")...)) {
				t.Fatalf("CAA prefix mismatch: %x", rdata[:7])
			}
			var err error
			got, err = b32.DecodeString(string(rdata[7:]))
			if err != nil {
				t.Fatalf("CAA decode: %v", err)
			}
		}
		if !bytes.Equal(got, sample) {
			t.Fatalf("QTYPE %d round-trip mismatch: got %q want %q", qt, got, sample)
		}
	}

	// Overflow guards: oversized payloads on hard-capped extra QTYPEs must return nil
	big := bytes.Repeat([]byte{0xab}, 400)
	for _, qt := range []uint16{5, 6, 13, 14, 15, 26, 33, 35, 47, 55} {
		if got := encodeRDataDeem(qt, big); got != nil {
			t.Fatalf("expected nil overflow for QTYPE %d with 400B payload, got %dB", qt, len(got))
		}
	}
	// All 6 main QTYPEs (SPF, TXT, NULL, DNSKEY, CAA, URI) must keep full 480B MTU and encode 400B cleanly (100% v6.6)
	for _, qt := range []uint16{99, 16, 10, 48, 257, 256} {
		if deemSafeKCPMTU(480, qt) != 480 {
			t.Fatalf("main QTYPE %d unexpectedly reduced MTU to %d", qt, deemSafeKCPMTU(480, qt))
		}
		if got := encodeRDataDeem(qt, big); got == nil {
			t.Fatalf("main QTYPE %d unexpectedly returned nil for 400B payload", qt)
		}
	}
	// Verify NULL (10) zero-copy behavior (same backing array, identical to v6.6)
	nullOut := encodeRDataDeem(10, sample)
	if len(nullOut) != len(sample) || &nullOut[0] != &sample[0] {
		t.Fatal("expected NULL (10) encodeRDataDeem to be zero-copy")
	}
	// Extra QTYPE safe KCP MTU checks
	if deemSafeKCPMTU(480, 5) != 148 || deemSafeKCPMTU(480, 55) != 244 || deemSafeKCPMTU(480, 14) != 300 {
		t.Fatal("deemSafeKCPMTU returned unexpected bounds for extra QTYPEs")
	}
}

func TestDeemProbe02AndLegacyProbe01VLESSSession(t *testing.T) {
	cfg := fixtureConfig()
	cfg.Defaults()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}

	rawUUID, err := parseUUIDBytes(cfg.UUID)
	if err != nil {
		t.Fatal(err)
	}
	destTail := func() []byte {
		host := "example.invalid"
		b := []byte{0x00, 0x01, 0x01, 0xbb, 0x02, byte(len(host))}
		return append(b, host...)
	}

	// --- Subtest A: DeemXray latest probe 02 (full header + 0x01 ACK, then short header 0x01 without UUID) ---
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	smuxCfg := smux.DefaultConfig()
	smuxCfg.Version = 2
	cliSess, err := smux.Client(cConn, smuxCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cliSess.Close()
	srvSess, err := smux.Server(sConn, smuxCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srvSess.Close()

	peerObj := s.hub.get([8]byte{1, 2, 3, 4, 5, 6, 7, 8}, true)
	vs := newVLESSSessionState()
	defer vs.Close()
	go func() {
		for {
			st, err := srvSess.AcceptStream()
			if err != nil {
				return
			}
			go s.handleStreamWithSession(st, srvSess, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, peerObj, nil, vs)
		}
	}()

	// 1. Probe 02 must echo 0x02 AND immediately lift the 512B budget cap via p.authenticated
	probeSt, err := cliSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = probeSt.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := probeSt.Write([]byte{2}); err != nil {
		t.Fatal(err)
	}
	var pReply [1]byte
	if _, err := io.ReadFull(probeSt, pReply[:]); err != nil || pReply[0] != 2 {
		t.Fatalf("probe 02 failed: reply=%x err=%v", pReply, err)
	}
	_ = probeSt.Close()
	if !peerObj.authenticated.Load() {
		t.Fatal("expected probe 02 to lift p.authenticated early so initial budget is not capped at 512B")
	}

	// 2. First data stream: Full header (0x00 + 16B UUID + tail) -> expects 1B ACK (0x01) + 2B VLESS resp (0x00 0x00)
	st1, err := cliSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st1.Close()
	_ = st1.SetDeadline(time.Now().Add(3 * time.Second))
	fullHdr := append([]byte{0x00}, rawUUID[:]...)
	fullHdr = append(fullHdr, destTail()...)
	if _, err := st1.Write(fullHdr); err != nil {
		t.Fatal(err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(st1, ack[:]); err != nil || ack[0] != 0x01 {
		t.Fatalf("expected 1B VLESS session ACK 0x01, got %x err=%v", ack, err)
	}
	msg1 := []byte("hello-probe02-stream1")
	if _, err := st1.Write(msg1); err != nil {
		t.Fatal(err)
	}
	var vlessResp [2]byte
	if _, err := io.ReadFull(st1, vlessResp[:]); err != nil || vlessResp != [2]byte{0, 0} {
		t.Fatalf("expected VLESS resp 00 00, got %x err=%v", vlessResp, err)
	}
	echo1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(st1, echo1); err != nil || !bytes.Equal(echo1, msg1) {
		t.Fatalf("stream1 echo mismatch: %q err=%v", echo1, err)
	}

	// 3. Second data stream: Short header (0x01 + tail, NO UUID!) -> expects direct 2B VLESS resp (0x00 0x00)
	st2, err := cliSess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	_ = st2.SetDeadline(time.Now().Add(3 * time.Second))
	shortHdr := append([]byte{0x01}, destTail()...)
	if _, err := st2.Write(shortHdr); err != nil {
		t.Fatal(err)
	}
	msg2 := []byte("hello-probe02-short-header-stream2")
	if _, err := st2.Write(msg2); err != nil {
		t.Fatal(err)
	}
	var vlessResp2 [2]byte
	if _, err := io.ReadFull(st2, vlessResp2[:]); err != nil || vlessResp2 != [2]byte{0, 0} {
		t.Fatalf("expected direct VLESS resp 00 00 on short header, got %x err=%v", vlessResp2, err)
	}
	echo2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(st2, echo2); err != nil || !bytes.Equal(echo2, msg2) {
		t.Fatalf("stream2 echo mismatch: %q err=%v", echo2, err)
	}

	// --- Subtest B: Legacy DeemXray probe 01 (NO 0x01 session ACK on data stream!) ---
	cLeg, sLeg := net.Pipe()
	defer cLeg.Close()
	defer sLeg.Close()
	cliLeg, err := smux.Client(cLeg, smuxCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cliLeg.Close()
	srvLeg, err := smux.Server(sLeg, smuxCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srvLeg.Close()

	vsLeg := newVLESSSessionState()
	defer vsLeg.Close()
	go func() {
		for {
			st, err := srvLeg.AcceptStream()
			if err != nil {
				return
			}
			go s.handleStreamWithSession(st, srvLeg, [8]byte{9, 9, 9, 9, 9, 9, 9, 9}, nil, nil, vsLeg)
		}
	}()

	pLeg, err := cliLeg.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = pLeg.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = pLeg.Write([]byte{1})
	if _, err := io.ReadFull(pLeg, pReply[:]); err != nil || pReply[0] != 1 {
		t.Fatalf("legacy probe 01 failed: %x err=%v", pReply, err)
	}
	_ = pLeg.Close()

	stLeg, err := cliLeg.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stLeg.Close()
	_ = stLeg.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = stLeg.Write(fullHdr)
	msgLeg := []byte("hello-legacy-probe01")
	_, _ = stLeg.Write(msgLeg)
	var respLeg [2]byte
	if _, err := io.ReadFull(stLeg, respLeg[:]); err != nil || respLeg != [2]byte{0, 0} {
		t.Fatalf("legacy probe 01 stream expected direct 00 00 (no 0x01 ACK), got %x err=%v", respLeg, err)
	}
	echoLeg := make([]byte, len(msgLeg))
	if _, err := io.ReadFull(stLeg, echoLeg); err != nil || !bytes.Equal(echoLeg, msgLeg) {
		t.Fatalf("legacy echo mismatch: %q err=%v", echoLeg, err)
	}
}


func TestMaxDNS547All24QTypesAndDeemIsolation(t *testing.T) {
	zone, err := dns.ParseName("s.example.com")
	if err != nil {
		t.Fatal(err)
	}
	qname, err := dns.ParseName("abcd.s.example.com")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{zone: zone}

	// 1. Verify MaxDNS 5.47 non-.dx A(1) & AAAA(28) encode raw 4B/16B chunks (NO 1B seq prefix),
	//    while DeemXray (.dx, deemMode=true) STILL uses the exact 1B seq prefix untouched.
	pkt := []byte("HELLO-MAXDNS-547-PAYLOAD-0123456789")
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(pkt)))
	copy(framed[2:], pkt)

	for _, qt := range []uint16{1, 28} {
		// Non-.dx (MaxDNS 5.47): raw concatenated RR.Data
		ansMax := s.encodeAnswersForZone(qname, qt, framed, false, zone)
		if len(ansMax) == 0 {
			t.Fatalf("MaxDNS qtype=%d returned empty answers", qt)
		}
		var concat []byte
		for _, rr := range ansMax {
			concat = append(concat, rr.Data...)
		}
		gotLen := int(binary.BigEndian.Uint16(concat[:2]))
		if gotLen != len(pkt) || !bytes.Equal(concat[2:2+gotLen], pkt) {
			t.Fatalf("MaxDNS qtype=%d round-trip mismatch: gotLen=%d data=%q", qt, gotLen, concat[2:min(len(concat), 2+len(pkt))])
		}

		// DeemXray (.dx, deemMode=true): MUST keep exact 1B seq prefix untouched!
		ansDeem := s.encodeAnswersForZone(qname, qt, framed, true, zone)
		if len(ansDeem) == 0 || ansDeem[0].Data[0] != 0 {
			t.Fatalf("DeemXray qtype=%d missing seq=0 header", qt)
		}
		if len(ansDeem) > 1 && ansDeem[1].Data[0] != 1 {
			t.Fatalf("DeemXray qtype=%d missing seq=1 header, got %d", qt, ansDeem[1].Data[0])
		}
		var deemRebuilt []byte
		for _, rr := range ansDeem {
			deemRebuilt = append(deemRebuilt, rr.Data[1:]...)
		}
		if !bytes.Equal(deemRebuilt[:len(framed)], framed) {
			t.Fatalf("DeemXray qtype=%d payload mismatch", qt)
		}
	}

	// 2. Verify maxDNSSafeKCPMTU leaves all 10 high-capacity QTYPEs untouched and caps name/A/AAAA QTYPEs.
	for _, hi := range []uint16{10, 16, 43, 44, 48, 52, 65, 99, 256, 257} {
		if got := maxDNSSafeKCPMTU(480, hi); got != 480 {
			t.Fatalf("maxDNSSafeKCPMTU(480, %d) = %d, want 480", hi, got)
		}
	}
	if got := maxDNSSafeKCPMTU(480, 5); got != 130 {
		t.Fatalf("CNAME cap = %d, want 130", got)
	}
	if got := maxDNSSafeKCPMTU(480, 64); got != 130 {
		t.Fatalf("SVCB cap = %d, want 130", got)
	}
	for _, nm := range []uint16{2, 3, 4, 6, 7, 8, 9, 12, 14, 15, 33} {
		if got := maxDNSSafeKCPMTU(480, nm); got != 134 {
			t.Fatalf("name QTYPE %d cap = %d, want 134", nm, got)
		}
		ans := s.encodeAnswersForZone(qname, nm, make([]byte, got), false, zone)
		if len(ans) == 0 {
			t.Fatalf("MaxDNS name QTYPE %d failed to encode %dB payload", nm, got)
		}
	}
	if got := maxDNSSafeKCPMTU(480, 1); got != 220 {
		t.Fatalf("A cap = %d, want 220", got)
	}
	if got := maxDNSSafeKCPMTU(600, 28); got != 480 {
		t.Fatalf("AAAA cap = %d, want 480", got)
	}

	// 3. Verify encodeBase32DomainName rejects >255B wire name instead of emitting invalid DNS packet.
	if encodeBase32DomainName(make([]byte, 200), zone) != nil {
		t.Fatal("expected nil for >255B wire name in encodeBase32DomainName")
	}
}
