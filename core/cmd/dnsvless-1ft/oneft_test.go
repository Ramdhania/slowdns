package main

import (
	"bytes"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func decode1FTResponseForTest(t *testing.T, answers []dns.RR, qtype uint16) []byte {
	t.Helper()
	if len(answers) == 0 {
		t.Fatalf("empty answers for qtype %d", qtype)
	}
	switch qtype {
	case 10, 37, 44, 52, 61:
		return answers[0].Data
	case 16:
		p, err := dns.DecodeRDataTXT(answers[0].Data)
		if err != nil {
			t.Fatalf("TXT decode: %v", err)
		}
		return p
	case 64, 65:
		d := answers[0].Data
		if len(d) < 7 || d[2] != 0 || binary.BigEndian.Uint16(d[3:5]) != 0xff00 {
			t.Fatalf("SVCB/HTTPS header mismatch: %x", d[:min(len(d), 7)])
		}
		ln := int(binary.BigEndian.Uint16(d[5:7]))
		if len(d[7:]) != ln {
			t.Fatalf("SVCB/HTTPS len mismatch: got %d want %d", len(d[7:]), ln)
		}
		return d[7:]
	case 2, 5, 15, 33:
		d := answers[0].Data
		off := 0
		if qtype == 15 {
			off = 2
		} else if qtype == 33 {
			off = 6
		}
		nameBytes := d[off:]
		if !bytes.HasSuffix(nameBytes, dnsttInvalidSuffixWire) {
			t.Fatalf("qtype %d missing .dnstt.invalid. suffix", qtype)
		}
		rem := nameBytes[:len(nameBytes)-len(dnsttInvalidSuffixWire)]
		var b32Buf []byte
		for len(rem) > 0 {
			l := int(rem[0])
			b32Buf = append(b32Buf, rem[1:1+l]...)
			rem = rem[1+l:]
		}
		out, err := b32NoPad.DecodeString(strings.ToUpper(string(b32Buf)))
		if err != nil {
			t.Fatalf("qtype %d base32 decode: %v", qtype, err)
		}
		return out
	case 1, 28:
		rrLen := 4
		if qtype == 28 {
			rrLen = 16
		}
		chunks := make([][]byte, len(answers))
		for _, rr := range answers {
			if len(rr.Data) != rrLen {
				t.Fatalf("qtype %d bad rrLen=%d", qtype, len(rr.Data))
			}
			seq := int(rr.Data[0])
			chunks[seq] = rr.Data[1:]
		}
		totalLen := int(binary.BigEndian.Uint16(chunks[0][:2]))
		expected := (totalLen + rrLen) / (rrLen - 1)
		if len(answers) != expected {
			t.Fatalf("qtype %d answer count=%d want=%d", qtype, len(answers), expected)
		}
		var out []byte
		out = append(out, chunks[0][2:]...)
		for i := 1; i < len(chunks); i++ {
			out = append(out, chunks[i]...)
		}
		return out[:totalLen]
	default:
		t.Fatalf("unexpected qtype %d", qtype)
		return nil
	}
}

func TestAll14QTypesRoundTrip(t *testing.T) {
	qname, err := dns.ParseName("abcd.0.1ft.example.com")
	if err != nil {
		t.Fatal(err)
	}
	all14 := []uint16{1, 2, 5, 10, 15, 16, 28, 33, 37, 44, 52, 61, 64, 65}
	sample := []byte("1FTunnel-v2-ENGINE2-XQ-14QTYPE-\x00\x01\x02\xfe\xff-payload-test-ok")

	for _, qt := range all14 {
		if !isSupported1FTQType(qt) {
			t.Fatalf("qtype %d not marked supported", qt)
		}
		emptyAns := encode1FTAnswers(qname, qt, nil)
		if got := decode1FTResponseForTest(t, emptyAns, qt); len(got) != 0 {
			t.Fatalf("qtype %d empty round-trip got %d bytes", qt, len(got))
		}
		ans := encode1FTAnswers(qname, qt, sample)
		got := decode1FTResponseForTest(t, ans, qt)
		if !bytes.Equal(got, sample) {
			t.Fatalf("qtype %d round-trip mismatch: got %x want %x", qt, got, sample)
		}
		q := dns.Message{
			ID:       0x1234,
			Flags:    0x0100,
			Question: []dns.Question{{Name: qname, Type: qt, Class: 1}},
		}
		maxPay := maxRawPayload1FT(qt, 1232, qnameWireLength(qname), true)
		if maxPay < 100 {
			t.Fatalf("qtype %d maxPay too small: %d", qt, maxPay)
		}
		big := bytes.Repeat([]byte{0x5a}, maxPay)
		bigAns := encode1FTAnswers(qname, qt, big)
		if bigAns == nil {
			t.Fatalf("qtype %d encode1FTAnswers returned nil for maxPay=%d", qt, maxPay)
		}
		wire, err := build1FTDNSResponse(&q, bigAns, dns.RcodeNoError, true, 1232)
		if err != nil {
			t.Fatalf("qtype %d WireFormat error: %v", qt, err)
		}
		if len(wire) > 1232 {
			t.Fatalf("qtype %d wire len %d exceeded budget 1232 (maxPay=%d)", qt, len(wire), maxPay)
		}
	}
}

func TestXQMaskAndPacketCodec(t *testing.T) {
	orig := []byte("0123456789abcdef-xq-splitmix64-mask-test!")
	buf := append([]byte(nil), orig...)
	xqMask(0x42, buf)
	if bytes.Equal(buf, orig) {
		t.Fatal("xqMask did not modify buffer")
	}
	xqMask(0x42, buf)
	if !bytes.Equal(buf, orig) {
		t.Fatal("xqMask is not self-inverse")
	}

	pkt := xqPacket{
		Flags:      xqFlagData | xqFlagSack | xqFlagMore | xqFlagNonce,
		Nonce:      0x1337,
		Ack:        0x0009,
		SackBase:   0x000a,
		SackBitmap: []byte{0x05, 0x01},
		Seq:        0x002a,
		Data:       []byte("hello-xq-engine2"),
	}
	encoded := pkt.appendTo(nil)
	parsed, err := xqParse(encoded)
	if err != nil {
		t.Fatalf("xqParse failed: %v", err)
	}
	if parsed.Flags != pkt.Flags || parsed.Nonce != pkt.Nonce || parsed.Ack != pkt.Ack ||
		parsed.SackBase != pkt.SackBase || !bytes.Equal(parsed.SackBitmap, pkt.SackBitmap) ||
		parsed.Seq != pkt.Seq || !bytes.Equal(parsed.Data, pkt.Data) {
		t.Fatalf("xqPacket round-trip mismatch: %+v vs %+v", parsed, pkt)
	}
}

func testNoiseClientKKHandshake(t *testing.T, rw net.Conn, cliPriv, cliPub, srvPub []byte) net.Conn {
	t.Helper()
	ephPriv, ephPub, err := generateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ss := newNoiseKKSymmetricState(cliPub, srvPub, []byte(dnsttNoisePrologue))
	ss.mixHash(ephPub)
	es, err := curve25519.X25519(ephPriv, srvPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.mixKey(es); err != nil {
		t.Fatal(err)
	}
	ssDH, err := curve25519.X25519(cliPriv, srvPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.mixKey(ssDH); err != nil {
		t.Fatal(err)
	}
	tag1, err := ss.encryptAndHash(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg1 := append(ephPub, tag1...)
	if err := writeNoiseFrame(rw, msg1); err != nil {
		t.Fatal(err)
	}
	msg2, err := readNoiseHandshakeFrame(rw)
	if err != nil {
		t.Fatal(err)
	}
	remoteE := msg2[:noiseKeyLen]
	ss.mixHash(remoteE)
	ee, err := curve25519.X25519(ephPriv, remoteE)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.mixKey(ee); err != nil {
		t.Fatal(err)
	}
	se, err := curve25519.X25519(cliPriv, remoteE)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.mixKey(se); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.decryptAndHash(msg2[noiseKeyLen:]); err != nil {
		t.Fatalf("client decrypt msg2 failed: %v", err)
	}
	sendCS, recvCS, err := ss.split()
	if err != nil {
		t.Fatal(err)
	}
	return &noiseConn{Conn: rw, send: sendCS, recv: recvCS}
}

func TestNoiseKKAndNKAppLock(t *testing.T) {
	srvPriv, srvPub, err := generateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cliPriv, cliPub, err := generateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	origKeys := known1FTClientKeys
	known1FTClientKeys = append([]knownClientKey{{label: "KK-test", pub: cliPub}}, origKeys...)
	defer func() { known1FTClientKeys = origKeys }()

	if b, err := hex.DecodeString(oneFTClientPubLatestHex); err != nil || len(b) != 32 {
		t.Fatal("invalid latest client pubkey")
	}
	if b, err := hex.DecodeString(oneFTClientPubLegacyHex); err != nil || len(b) != 32 {
		t.Fatal("invalid legacy client pubkey")
	}

	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()

	srvErrCh := make(chan error, 1)
	go func() {
		nconn, mode, err := newNoise1FTServerConn(s1, srvPriv, srvPub, true)
		if err != nil {
			srvErrCh <- err
			return
		}
		if mode != "KK-test" {
			srvErrCh <- errors.New("unexpected mode " + mode)
			return
		}
		buf := make([]byte, 32)
		n, err := nconn.Read(buf)
		if err != nil {
			srvErrCh <- err
			return
		}
		_, err = nconn.Write(buf[:n])
		srvErrCh <- err
	}()

	cliConn := testNoiseClientKKHandshake(t, c1, cliPriv, cliPub, srvPub)
	want := []byte("1FTunnel-Noise-KK-OK")
	if _, err := cliConn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := cliConn.Read(got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Noise_KK echo mismatch: got %q want %q", got, want)
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestXQConnFullDuplexAndOutOfOrderSACK(t *testing.T) {
	id := turbotunnel.ClientID{1, 2, 3, 4, 5, 6, 7, 8}
	conn := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer conn.Close()

	now := time.Now()
	reply1, ok := conn.onPacketAndBuildReply(now, xqPacket{
		Flags: xqFlagData | xqFlagNonce,
		Nonce: 1,
		Ack:   0,
		Seq:   1,
		Data:  []byte("WORLD"),
	}, 500, 0)
	if !ok {
		t.Fatal("expected alive session")
	}
	p1, err := xqParse(reply1)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Ack != 0 || p1.Flags&xqFlagSack == 0 || p1.SackBase != 1 || len(p1.SackBitmap) == 0 || p1.SackBitmap[0]&1 == 0 {
		t.Fatalf("expected SACK for seq=1, got %+v", p1)
	}

	downPayload := bytes.Repeat([]byte("D"), 600)
	if _, err := conn.Write(downPayload); err != nil {
		t.Fatal(err)
	}

	reply2, ok := conn.onPacketAndBuildReply(now.Add(10*time.Millisecond), xqPacket{
		Flags: xqFlagData | xqFlagNonce,
		Nonce: 2,
		Ack:   0,
		Seq:   0,
		Data:  []byte("HELLO"),
	}, 200, 0)
	if !ok {
		t.Fatal("expected alive session")
	}
	p2, err := xqParse(reply2)
	if err != nil {
		t.Fatal(err)
	}
	if p2.Ack != 2 {
		t.Fatalf("expected Ack=2 after draining seq 0+1, got %d", p2.Ack)
	}
	if p2.Flags&xqFlagData == 0 || p2.Flags&xqFlagMore == 0 || p2.Seq != 0 {
		t.Fatalf("expected DATA+MORE seq=0, got flags=0x%x seq=%d len=%d", p2.Flags, p2.Seq, len(p2.Data))
	}

	readBuf := make([]byte, 16)
	n, err := conn.Read(readBuf)
	if err != nil {
		t.Fatal(err)
	}
	if string(readBuf[:n]) != "HELLOWORLD" {
		t.Fatalf("unexpected reassembled upstream: %q", string(readBuf[:n]))
	}
	if conn.currentAck() != 2 {
		t.Fatalf("expected currentAck() == 2, got %d", conn.currentAck())
	}
	for _, qt := range []uint16{1, 2, 5, 10, 15, 16, 28, 33, 37, 44, 52, 61, 64, 65} {
		m1232 := safeKCPMTUFor1FTQType(qt, 1232)
		m512 := safeKCPMTUFor1FTQType(qt, 512)
		if m1232 < 80 || m512 < 80 || m512 > m1232 {
			t.Fatalf("bad KCP MTU bounds for qtype %d: m1232=%d m512=%d", qt, m1232, m512)
		}
	}
}

func TestXQRACKFastRetransmitAndProbeStepDown(t *testing.T) {
	// 1. Test Adaptive Response-Size Probe step-down (resolver drops >512B responses):
	id1 := turbotunnel.ClientID{9, 9, 9, 9, 1, 2, 3, 4}
	c1 := newXQConn(id1, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c1.Close()

	// Write 1200 bytes (> xqSafeFloorCap=440) to trigger clean 1-RTT probe.
	stream := make([]byte, 1200)
	for i := range stream {
		stream[i] = byte(i & 0xff)
	}
	if _, err := c1.Write(stream); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	// First poll gets 1140B probe chunk (seq=0).
	r0, ok := c1.onPacketAndBuildReply(t0, xqPacket{Flags: xqFlagNonce, Nonce: 1, Ack: 0}, 1145, 0)
	if !ok {
		t.Fatal("expected alive")
	}
	p0, err := xqParse(r0)
	if err != nil || p0.Flags&xqFlagData == 0 || p0.Seq != 0 || len(p0.Data) <= xqMidProbeCap {
		t.Fatalf("expected large initial probe chunk, got seq=%d len=%d err=%v", p0.Seq, len(p0.Data), err)
	}
	// Simulate resolver dropping >512B responses: polls arrive with Ack=0 after probe delays.
	// Try 2 of 1140B at +250ms, then step-down to 820B at +500ms, try 2 of 820B at +750ms, then lock 440B at +1000ms!
	now := t0
	var delivered []byte
	var wantSeq uint16
	for step := 0; step < 20; step++ {
		now = now.Add(260 * time.Millisecond)
		raw, alive := c1.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 2), Ack: wantSeq}, 1145, 0)
		if !alive {
			t.Fatal("session died during probe step-down")
		}
		pkt, err := xqParse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if pkt.Flags&xqFlagData != 0 && len(pkt.Data) <= xqSafeFloorCap {
			if pkt.Seq != wantSeq {
				t.Fatalf("stream corruption during step-down: got seq=%d want=%d", pkt.Seq, wantSeq)
			}
			delivered = append(delivered, pkt.Data...)
			wantSeq++
		}
		if len(delivered) == len(stream) {
			break
		}
	}
	if !bytes.Equal(delivered, stream) {
		t.Fatalf("step-down stream mismatch: got %d bytes want %d bytes", len(delivered), len(stream))
	}
	st := c1.stats()
	if st.capState != xqCapLocked || st.chunkCap != xqSafeFloorCap {
		t.Fatalf("expected locked cap=%d, got state=%d cap=%d", xqSafeFloorCap, st.capState, st.chunkCap)
	}

	// 2. Test RACK + SACK bit-0 immediate hole retransmit on locked full-speed connection:
	id2 := turbotunnel.ClientID{8, 8, 8, 8, 5, 6, 7, 8}
	c2 := newXQConn(id2, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c2.Close()
	c2.mu.Lock()
	c2.capState = xqCapLocked
	c2.chunkCap = 100
	c2.mu.Unlock()

	if _, err := c2.Write(bytes.Repeat([]byte("X"), 500)); err != nil {
		t.Fatal(err)
	}
	t1 := time.Now()
	// Send seq 0, 1, 2, 3 (100B each)
	for i := 0; i < 4; i++ {
		raw, _ := c2.onPacketAndBuildReply(t1.Add(time.Duration(i)*2*time.Millisecond), xqPacket{Flags: xqFlagNonce, Nonce: uint16(i + 1), Ack: 0}, 200, 0)
		pkt, err := xqParse(raw)
		if err != nil || pkt.Seq != uint16(i) {
			t.Fatalf("expected seq %d, got %+v err=%v", i, pkt, err)
		}
	}
	// Simulate seq=0 and seq=2 lost; seq=1 and seq=3 received -> Ack=0, SackBase=1, SackBitmap=[0b00000101] (bits 0 and 2 set, bit 1=seq 2 is 0!)
	tSack := t1.Add(40 * time.Millisecond)
	rRet1, _ := c2.onPacketAndBuildReply(tSack, xqPacket{
		Flags:      xqFlagSack | xqFlagNonce,
		Nonce:      10,
		Ack:        0,
		SackBase:   1,
		SackBitmap: []byte{0x05},
	}, 200, 0)
	pRet1, err := xqParse(rRet1)
	if err != nil || pRet1.Flags&xqFlagData == 0 || pRet1.Seq != 0 {
		t.Fatalf("expected immediate RACK retransmit of seq=0, got %+v err=%v", pRet1, err)
	}
	rRet2, _ := c2.onPacketAndBuildReply(tSack.Add(1*time.Millisecond), xqPacket{
		Flags:      xqFlagSack | xqFlagNonce,
		Nonce:      11,
		Ack:        0,
		SackBase:   1,
		SackBitmap: []byte{0x05},
	}, 200, 0)
	pRet2, err := xqParse(rRet2)
	if err != nil || pRet2.Flags&xqFlagData == 0 || pRet2.Seq != 2 {
		t.Fatalf("expected immediate RACK retransmit of SACK bit-0 hole seq=2, got %+v err=%v", pRet2, err)
	}
}
