package main

import (
	"bytes"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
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
		for _, budget := range []int{512, 1232} {
			q := dns.Message{
				ID:       0x1234,
				Flags:    0x0100,
				Question: []dns.Question{{Name: qname, Type: qt, Class: 1}},
			}
			maxPay := maxRawPayload1FT(qt, budget, qnameWireLength(qname), true)
			big := bytes.Repeat([]byte{0x5a}, maxPay)
			bigAns := encode1FTAnswers(qname, qt, big)
			if bigAns == nil {
				t.Fatalf("qtype %d budget=%d encode1FTAnswers nil for maxPay=%d", qt, budget, maxPay)
			}
			wire, err := build1FTDNSResponse(&q, bigAns, dns.RcodeNoError, true, 1232)
			if err != nil {
				t.Fatalf("qtype %d budget=%d WireFormat error: %v", qt, budget, err)
			}
			if len(wire) > budget {
				t.Fatalf("qtype %d budget=%d wire len %d exceeded budget", qt, budget, len(wire))
			}
		}
	}
}

func TestDupQueryCache(t *testing.T) {
	c := newDupQueryCache()
	q1Name, err := dns.ParseName("AbCdEf.0.1ft.example.com")
	if err != nil {
		t.Fatal(err)
	}
	q1 := dns.Message{
		ID:       0x1111,
		Flags:    0x0100,
		Question: []dns.Question{{Name: q1Name, Type: 61, Class: 1}},
	}
	ans := encode1FTAnswers(q1Name, 61, []byte("cached-payload"))
	wire, err := build1FTDNSResponse(&q1, ans, dns.RcodeNoError, true, 1232)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixNano()
	c.Store(61, q1Name, wire, now)

	// Resolver retries with 0x20-randomized case AND RD=0:
	q2Name, _ := dns.ParseName("aBcDeF.0.1FT.ExAmPlE.cOm")
	q2 := dns.Message{
		ID:       0x9999,
		Flags:    0x0000,
		Question: []dns.Question{{Name: q2Name, Type: 61, Class: 1}},
	}
	q2Raw, err := q2.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := c.Lookup(61, q2Name, 0x9999, 0x0000, q2Raw, now+int64(500*time.Millisecond))
	if !ok {
		t.Fatal("expected cache hit for 0x20-randomized QNAME")
	}
	respMsg, err := dns.MessageFromWireFormat(got)
	if err != nil {
		t.Fatalf("parse cached resp: %v", err)
	}
	if respMsg.ID != 0x9999 || respMsg.Flags&0x0100 != 0 {
		t.Fatalf("expected ID=0x9999 RD=0, got ID=0x%x flags=0x%x", respMsg.ID, respMsg.Flags)
	}
	if respMsg.Question[0].Name.String() != q2Name.String() {
		t.Fatalf("0x20 case mismatch: got %q want %q", respMsg.Question[0].Name.String(), q2Name.String())
	}
	if _, ok := c.Lookup(61, q2Name, 0x2222, 0x0000, q2Raw, now+int64(2*time.Second)); ok {
		t.Fatal("expected expired entry miss after 2s")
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

func TestXQUpwardWireProbe512And1232(t *testing.T) {
	// Case A: Resolver enforces strict 512B UDP wire limit -> starts at 512B (0 initial drops),
	// probes 768B (dropped), pops cleanly back to sendBuf, locks at 512B with zero stream corruption!
	id512 := turbotunnel.ClientID{1, 1, 1, 1, 2, 2, 2, 2}
	c512 := newXQConn(id512, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c512.Close()

	stream := make([]byte, 6000)
	for i := range stream {
		stream[i] = byte((i * 31) & 0xff)
	}
	if _, err := c512.Write(stream); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	var delivered []byte
	var wantSeq uint16
	for step := 0; step < 60; step++ {
		now = now.Add(220 * time.Millisecond)
		raw, wlim, alive := c512.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 1), Ack: wantSeq}, 61, 1232, 45, true, 0)
		if !alive {
			t.Fatal("session died on 512B resolver")
		}
		if wlim > 512 {
			// Simulate 512B resolver dropping >512B answer!
			continue
		}
		pkt, err := xqParse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if pkt.Flags&xqFlagData != 0 {
			if pkt.Seq != wantSeq {
				t.Fatalf("512B stream corruption: got seq=%d want=%d", pkt.Seq, wantSeq)
			}
			delivered = append(delivered, pkt.Data...)
			wantSeq++
		}
		if len(delivered) == len(stream) {
			break
		}
	}
	if !bytes.Equal(delivered, stream) {
		t.Fatalf("512B stream mismatch: got %d bytes want %d", len(delivered), len(stream))
	}
	if st := c512.stats(); st.wireCap != 512 || st.capState != xqCapLocked {
		t.Fatalf("expected locked wireCap=512, got cap=%d state=%d", st.wireCap, st.capState)
	}

	// Case B: Resolver supports full 1232B EDNS0 -> starts at 512B, probes 768 -> 1024 -> 1232 and locks 1232B!
	id1232 := turbotunnel.ClientID{3, 3, 3, 3, 4, 4, 4, 4}
	c1232 := newXQConn(id1232, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c1232.Close()
	if _, err := c1232.Write(bytes.Repeat([]byte("A"), 20000)); err != nil {
		t.Fatal(err)
	}
	var seq1232 uint16
	t2 := time.Now()
	for step := 0; step < 30; step++ {
		t2 = t2.Add(40 * time.Millisecond)
		raw, _, alive := c1232.onPacketAndBuildReply(t2, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 1), Ack: seq1232}, 61, 1232, 45, true, 0)
		if !alive {
			t.Fatal("session died on 1232B resolver")
		}
		pkt, err := xqParse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if pkt.Flags&xqFlagData != 0 && pkt.Seq == seq1232 {
			seq1232++
		}
	}
	if st := c1232.stats(); st.wireCap != 1232 || st.capState != xqCapLocked {
		t.Fatalf("expected promoted locked wireCap=1232, got cap=%d state=%d", st.wireCap, st.capState)
	}
}

func TestXQByteQueueAndHighConcurrencyUploadRing(t *testing.T) {
	// 1. Verify circular xqByteQueue wraparound + PushFront integrity
	q := newXQByteQueue(4096, 16384)
	var expected []byte
	for round := 0; round < 20; round++ {
		blk := bytes.Repeat([]byte{byte('A' + (round % 26))}, 1000)
		if n := q.Write(blk); n != len(blk) {
			t.Fatalf("round %d write=%d want=%d", round, n, len(blk))
		}
		expected = append(expected, blk...)
		got := q.Take(700)
		if !bytes.Equal(got, expected[:700]) {
			t.Fatalf("round %d take mismatch", round)
		}
		expected = expected[700:]
	}
	prefix := []byte("PROBE-RESTORED-FRONT")
	q.PushFront(prefix)
	expected = append(prefix, expected...)
	rest := q.Take(q.Len())
	if !bytes.Equal(rest, expected) {
		t.Fatalf("PushFront+drain mismatch: got %d want %d", len(rest), len(expected))
	}

	// 2. Verify 4096-slot O(1) receive ring & bitset SACK under 2048-chunk out-of-order upload!
	id := turbotunnel.ClientID{5, 6, 7, 8, 9, 10, 11, 12}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c.Close()

	now := time.Now()
	// Upload 1500 chunks with seq=0, 10, 500 missing (out-of-order)
	missing := map[uint16]bool{0: true, 10: true, 500: true}
	for seq := uint16(0); seq < 1500; seq++ {
		if missing[seq] {
			continue
		}
		payload := []byte{byte(seq >> 8), byte(seq & 0xff), 'U', 'P'}
		raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{
			Flags: xqFlagData | xqFlagNonce,
			Nonce: seq + 1,
			Ack:   0,
			Seq:   seq,
			Data:  payload,
		}, 44, 1232, 240, true, 0)
		if !alive {
			t.Fatalf("session died at upload seq=%d", seq)
		}
		rp, err := xqParse(raw)
		if err != nil {
			t.Fatalf("bad reply at seq=%d: %v", seq, err)
		}
		if seq == 15 {
			// Verify SACK bitmap marks seq=1..9 as 1, seq=10 as 0, seq=11..15 as 1!
			if rp.Flags&xqFlagSack == 0 || rp.SackBase != 1 {
				t.Fatalf("expected SACK base=1 at seq=15, got %+v", rp)
			}
			// seq=10 is offset 9 from base=1 -> byte 1, bit 1 must be 0; seq=11 (offset 10 -> byte 1, bit 2) must be 1!
			if len(rp.SackBitmap) < 2 || (rp.SackBitmap[1]&(1<<1)) != 0 || (rp.SackBitmap[1]&(1<<2)) == 0 {
				t.Fatalf("unexpected SACK bitmap at seq=15: %08b %08b", rp.SackBitmap[0], rp.SackBitmap[1])
			}
		}
	}

	// Deliver the 3 missing chunks -> all 1500 * 4 = 6000 bytes must drain contiguously with Ack=1500!
	for _, seq := range []uint16{0, 10, 500} {
		payload := []byte{byte(seq >> 8), byte(seq & 0xff), 'U', 'P'}
		raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{
			Flags: xqFlagData | xqFlagNonce,
			Nonce: 3000 + seq,
			Ack:   0,
			Seq:   seq,
			Data:  payload,
		}, 44, 1232, 240, true, 0)
		if !alive {
			t.Fatalf("died filling gap seq=%d", seq)
		}
		if seq == 500 {
			rp, err := xqParse(raw)
			if err != nil || rp.Ack != 1500 || rp.Flags&xqFlagSack != 0 {
				t.Fatalf("expected Ack=1500 with no SACK after filling all gaps, got %+v err=%v", rp, err)
			}
		}
	}

	got := make([]byte, 6000)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("ReadFull 6000B failed: %v", err)
	}
	for seq := uint16(0); seq < 1500; seq++ {
		off := int(seq) * 4
		if got[off] != byte(seq>>8) || got[off+1] != byte(seq&0xff) || got[off+2] != 'U' || got[off+3] != 'P' {
			t.Fatalf("data mismatch at seq=%d: %x", seq, got[off:off+4])
		}
	}
}

func TestXQUploadBurstLossAllZeroSACK(t *testing.T) {
	// Simulate 300-chunk burst drop (seq 0..299 lost, seq 300..310 received) during upload:
	// Server MUST still emit FlagSack covering 1..310 (including all-zero bytes for 1..299!)
	// so client xq.Sender.OnAck immediately fast-retransmits all missing chunks!
	id := turbotunnel.ClientID{7, 7, 7, 7, 1, 2, 3, 4}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c.Close()

	// Lock wireCap=1232 as in active upload session
	c.mu.Lock()
	c.wireCap = 1232
	c.capState = xqCapLocked
	c.mu.Unlock()

	now := time.Now()
	var lastReply []byte
	for seq := uint16(300); seq <= 310; seq++ {
		raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{
			Flags: xqFlagData | xqFlagNonce,
			Nonce: seq,
			Ack:   0,
			Seq:   seq,
			Data:  []byte("UP-BURST"),
		}, 52, 1232, 240, true, 0)
		if !alive {
			t.Fatal("session died")
		}
		lastReply = raw
	}
	rp, err := xqParse(lastReply)
	if err != nil {
		t.Fatalf("xqParse failed: %v", err)
	}
	if rp.Flags&xqFlagSack == 0 || rp.Ack != 0 || rp.SackBase != 1 {
		t.Fatalf("expected full SACK base=1 for 300-chunk burst gap, got %+v", rp)
	}
	// Full 255B upload-only SACK covers all 310 bits (39 bytes) in ONE reply!
	if len(rp.SackBitmap) < 39 {
		t.Fatalf("expected >=39 bytes SACK bitmap covering seq 1..310, got %d bytes", len(rp.SackBitmap))
	}
	// seq 300 is offset 299 from base=1 -> byte 37, bit 3 must be 1; byte 0 (seq 1..8) must be 0!
	if rp.SackBitmap[0] != 0 || (rp.SackBitmap[299/8]&(1<<uint(299%8))) == 0 {
		t.Fatalf("unexpected SACK bitmap bits: byte0=0x%02x byte37=0x%02x", rp.SackBitmap[0], rp.SackBitmap[37])
	}
}

func TestXQCWNDBoundAndSpanCapNoBufferbloat(t *testing.T) {
	id := turbotunnel.ClientID{11, 22, 33, 44, 55, 66, 77, 88}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c.Close()

	// Lock wireCap=1232 and fill sendBuf with enough data to test cwnd pacing.
	c.mu.Lock()
	c.wireCap = 1232
	c.capState = xqCapLocked
	c.mu.Unlock()
	if _, err := c.Write(bytes.Repeat([]byte("D"), 512*1024)); err != nil {
		t.Fatal(err)
	}

	// 1. Without ACKs, server must stop sending new chunks once inFlightCnt reaches cwnd (24).
	now := time.Now()
	dataSent := 0
	for step := 0; step < 50; step++ {
		now = now.Add(1 * time.Millisecond)
		raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 1), Ack: 0}, 52, 1232, 45, true, 0)
		if !alive {
			t.Fatal("session unexpectedly closed")
		}
		rp, err := xqParse(raw)
		if err != nil {
			t.Fatalf("parse reply: %v", err)
		}
		if rp.Flags&xqFlagData != 0 {
			dataSent++
		}
	}
	if dataSent != xqInitCWND {
		t.Fatalf("expected strictly %d chunks in flight (cwnd bound), got %d", xqInitCWND, dataSent)
	}

	// 2. Even if chunks >0 are SACKed (keeping inFlightCnt low), inFlightSpan must stop at xqMaxSpanChunks (208).
	c.mu.Lock()
	c.cwnd = xqMaxCWND
	c.mu.Unlock()
	for seq := uint16(1); seq < 260; seq++ {
		now = now.Add(1 * time.Millisecond)
		sackBM := []byte{0xff}
		if seq >= 2 {
			c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce | xqFlagSack, Nonce: seq, Ack: 0, SackBase: seq - 1, SackBitmap: sackBM}, 52, 1232, 45, true, 0)
		} else {
			c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: seq, Ack: 0}, 52, 1232, 45, true, 0)
		}
	}
	c.mu.Lock()
	span := int(uint16(c.sndNext - c.sndUna))
	c.mu.Unlock()
	if span > xqMaxSpanChunks {
		t.Fatalf("inFlightSpan=%d exceeded xqMaxSpanChunks=%d (Android 256KiB overflow risk)", span, xqMaxSpanChunks)
	}

	// 3. Low-RTT (18ms) mobile jitter (130ms) must not shrink cwnd; severe bloat (260ms) shrinks down to floor xqMinCWND (20).
	c.mu.Lock()
	c.hasRTT = true
	c.minRTT = 18 * time.Millisecond
	c.srtt = 130 * time.Millisecond
	c.cwnd = 40
	c.epochAcked = 20
	c.epochRetran = 0
	c.cwndEpochAt = now.Add(-time.Second)
	c.updateCWNDLocked(now)
	afterJitter := c.cwnd
	c.srtt = 260 * time.Millisecond
	for i := 0; i < 10; i++ {
		c.epochAcked = 10
		c.epochRetran = 0
		c.cwndEpochAt = now.Add(-time.Second)
		c.updateCWNDLocked(now)
	}
	afterSevere := c.cwnd
	c.mu.Unlock()
	if afterJitter < 40 {
		t.Fatalf("normal 130ms jitter at 18ms minRTT shrank cwnd to %d", afterJitter)
	}
	if afterSevere != xqMinCWND {
		t.Fatalf("expected severe bloat floor %d, got %d", xqMinCWND, afterSevere)
	}
}

func TestXQRRLAdaptiveCWNDLimit(t *testing.T) {
	cases := []struct {
		rtt  time.Duration
		want int
	}{
		{0, xqMaxCWND},
		{10 * time.Millisecond, xqRRLMinCWND},
		{20 * time.Millisecond, 72},
		{21 * time.Millisecond, 74},
		{36 * time.Millisecond, 110},
		{84 * time.Millisecond, xqMaxCWND},
		{120 * time.Millisecond, xqMaxCWND},
		{2 * time.Second, xqMaxCWND},
	}
	for _, tc := range cases {
		if got := rrlCWNDLimit(tc.rtt); got != tc.want {
			t.Fatalf("rrlCWNDLimit(%v)=%d want %d", tc.rtt, got, tc.want)
		}
	}

	// Healthy 21ms path must cap cwnd at 74 (anti-RRL), while healthy 100ms path reaches full 224.
	id := turbotunnel.ClientID{21, 22, 23, 24, 25, 26, 27, 28}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c.Close()
	now := time.Now()
	c.mu.Lock()
	c.hasRTT = true
	c.minRTT = 21 * time.Millisecond
	c.srtt = 25 * time.Millisecond
	for i := 0; i < 30; i++ {
		c.epochAcked = 32
		c.epochRetran = 0
		c.cwndEpochAt = now.Add(-time.Second)
		c.updateCWNDLocked(now)
	}
	lowRTTCap := c.cwnd
	c.minRTT = 100 * time.Millisecond
	c.srtt = 110 * time.Millisecond
	for i := 0; i < 30; i++ {
		c.epochAcked = 32
		c.epochRetran = 0
		c.cwndEpochAt = now.Add(-time.Second)
		c.updateCWNDLocked(now)
	}
	normRTTCap := c.cwnd
	c.mu.Unlock()
	if lowRTTCap != 74 {
		t.Fatalf("expected 21ms anti-RRL cwnd=74, got %d", lowRTTCap)
	}
	if normRTTCap != xqMaxCWND {
		t.Fatalf("expected 100ms full cwnd=%d, got %d", xqMaxCWND, normRTTCap)
	}
}

func TestXQPostDownloadUploadNoDeadlockAndKeepAliveMore(t *testing.T) {
	id := turbotunnel.ClientID{31, 32, 33, 34, 35, 36, 37, 38}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer c.Close()

	// Lock wireCap=1232 (post-download steady state) and enqueue downstream data.
	c.mu.Lock()
	c.wireCap = 1232
	c.capState = xqCapLocked
	c.hasRTT = true
	c.minRTT = 20 * time.Millisecond
	c.srtt = 35 * time.Millisecond
	c.rttvar = 8 * time.Millisecond
	c.mu.Unlock()
	if _, err := c.Write(bytes.Repeat([]byte("X"), 256*1024)); err != nil {
		t.Fatal(err)
	}

	// 1. Download phase: send full cwnd (24) chunks on short 41B empty polls.
	now := time.Now()
	for i := 0; i < xqInitCWND; i++ {
		now = now.Add(time.Millisecond)
		raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(i + 1), Ack: 0}, 52, 1232, 41, true, 0)
		if !alive {
			t.Fatal("session died during download")
		}
		rp, err := xqParse(raw)
		if err != nil || rp.Flags&xqFlagData == 0 {
			t.Fatalf("step %d: expected download DATA chunk, err=%v flags=%x", i, err, rp.Flags)
		}
		// Chunk must fit inside a worst-case 255B upload query!
		maxUploadRetrans := maxRawPayload1FT(52, 1232, 255, true) - 5
		if len(rp.Data) > maxUploadRetrans {
			t.Fatalf("download chunk len=%d exceeds 255B upload query retrans limit=%d", len(rp.Data), maxUploadRetrans)
		}
	}

	// 2. While cwnd-limited (inFlightCnt == 24), paced keep-alive FlagMore must fire every ~8ms so client never stalls.
	moreSeen := 0
	for i := 0; i < 4; i++ {
		now = now.Add(10 * time.Millisecond)
		raw, _, _ := c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(100 + i), Ack: 0}, 52, 1232, 41, true, 0)
		rp, err := xqParse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if rp.Flags&xqFlagData == 0 && rp.Flags&xqFlagMore != 0 {
			moreSeen++
		}
	}
	if moreSeen < 3 {
		t.Fatalf("expected paced keep-alive FlagMore while cwnd-limited, got only %d/4", moreSeen)
	}

	// 3. Switch immediately to UPLOAD phase (255B QNAME + OOO SACK) while chunk 0 (sndUna) is lost!
	// After headRTO (90ms), chunk 0 MUST be retransmitted directly on a full 255B upload query (zero deadlock!).
	now = now.Add(120 * time.Millisecond)
	raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{
		Flags: xqFlagData,
		Ack:   0,
		Seq:   1, // OOO upload chunk -> activates c.oooCount > 0
		Data:  bytes.Repeat([]byte("U"), 100),
	}, 52, 1232, 255, true, 0)
	if !alive {
		t.Fatal("session died on upload transition")
	}
	rp, err := xqParse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Flags&xqFlagData == 0 || rp.Seq != 0 {
		t.Fatalf("post-download upload deadlock! expected Head RTO retransmit of seq=0 on 255B upload query, got flags=%x seq=%d", rp.Flags, rp.Seq)
	}
}
