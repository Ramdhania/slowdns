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
		raw, wlim, alive := c512.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 1), Ack: wantSeq}, 61, 1232, 45, true, 0, 1)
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
		raw, _, alive := c1232.onPacketAndBuildReply(t2, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 1), Ack: seq1232}, 61, 1232, 45, true, 0, 1)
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
		}, 44, 1232, 240, true, 0, 1)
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
		}, 44, 1232, 240, true, 0, 1)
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
		}, 52, 1232, 240, true, 0, 1)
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

func TestXQ100UsersFairCWNDAutoShrinkAndCloseCleanup(t *testing.T) {
	// 1. Fair CWND must have ZERO impact for 1..20 active users and scale smoothly for 100+ users.
	for _, n := range []int{0, 1, 5, 10, 20} {
		if got := fairCWNDLimit(n); got != xqMaxCWND {
			t.Fatalf("fairCWNDLimit(%d)=%d want full %d", n, got, xqMaxCWND)
		}
	}
	if got := fairCWNDLimit(100); got != 44 {
		t.Fatalf("fairCWNDLimit(100)=%d want 44", got)
	}
	if got := fairCWNDLimit(250); got != xqFairMinCWND {
		t.Fatalf("fairCWNDLimit(250)=%d want floor %d", got, xqFairMinCWND)
	}

	// 2. Circular ring buffer stays warm during active drain (zero hot-path churn)
	//    and shrinks back to xqInitBufCap ONLY when idle >= 5s.
	q := newXQByteQueue(xqInitBufCap, xqMaxSendBuffer)
	big := bytes.Repeat([]byte("M"), 512*1024)
	if n := q.Write(big); n != len(big) {
		t.Fatalf("write=%d want=%d", n, len(big))
	}
	if len(q.buf) < 512*1024 {
		t.Fatalf("expected buffer growth >=512KiB, got %d", len(q.buf))
	}
	out := make([]byte, len(big))
	if n := q.Read(out); n != len(big) || !bytes.Equal(out, big) {
		t.Fatalf("read mismatch: n=%d", n)
	}
	if len(q.buf) < 512*1024 {
		t.Fatalf("buffer shrank prematurely on active drain: got %d", len(q.buf))
	}
	if !q.ShrinkIfEmpty(xqShrinkBufThresh, xqInitBufCap) || len(q.buf) != xqInitBufCap {
		t.Fatalf("expected idle ShrinkIfEmpty to %d, got %d", xqInitBufCap, len(q.buf))
	}

	// 2b. Verify idle-gated maybeShrinkBuffers on xqConn & dupCache.PurgeExpired.
	idS := turbotunnel.ClientID{1, 2, 3, 4, 5, 6, 7, 8}
	cs := newXQConn(idS, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	defer cs.Close()
	cs.mu.Lock()
	cs.sendBuf.Write(bytes.Repeat([]byte("S"), 128*1024))
	cs.sendBuf.Read(make([]byte, 128*1024))
	cs.lastSendAt = time.Now()
	cs.mu.Unlock()
	cs.maybeShrinkBuffers(time.Now().Add(2 * time.Second))
	cs.mu.Lock()
	if len(cs.sendBuf.buf) < 128*1024 {
		cs.mu.Unlock()
		t.Fatalf("maybeShrinkBuffers shrank too early at 2s")
	}
	cs.mu.Unlock()
	cs.maybeShrinkBuffers(time.Now().Add(6 * time.Second))
	cs.mu.Lock()
	if len(cs.sendBuf.buf) != xqInitBufCap {
		gotLen := len(cs.sendBuf.buf)
		cs.mu.Unlock()
		t.Fatalf("expected maybeShrinkBuffers to shrink at 6s, got %d", gotLen)
	}
	cs.mu.Unlock()
	dc := newDupQueryCache()
	qn, _ := dns.ParseName("purge.0.1ft.example.com")
	tBase := time.Now().UnixNano()
	dc.Store(61, qn, make([]byte, 64), tBase)
	dc.PurgeExpired(tBase + int64(2*time.Second))
	if _, ok := dc.Lookup(61, qn, 1, 0, make([]byte, 64), tBase+int64(2*time.Second)); ok {
		t.Fatal("expected expired entry purged")
	}

	// 3. Close() releases buffers/maps immediately and subsequent calls remain nil-safe.
	id := turbotunnel.ClientID{10, 20, 30, 40, 50, 60, 70, 80}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 512)
	if _, err := c.Write(bytes.Repeat([]byte("Z"), 128*1024)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if st := c.stats(); st.sendBufLen != 0 || st.inFlight != 0 {
		t.Fatalf("expected zeroed stats after Close(), got %+v", st)
	}
	reply, _, alive := c.onPacketAndBuildReply(time.Now(), xqPacket{Flags: xqFlagNonce, Nonce: 1}, 61, 1232, 45, true, 0, 100)
	if alive || len(reply) == 0 || reply[0]&xqFlagReset == 0 {
		t.Fatalf("expected reset reply on closed conn, got alive=%v reply=%x", alive, reply)
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected ErrClosed on Write after Close, got %v", err)
	}
	if n, err := c.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on Read after Close, got n=%d err=%v", n, err)
	}
}


func TestXQ0726ProtocolAlignmentSmoothDownloadAndFullUploadSACK(t *testing.T) {
	id := turbotunnel.ClientID{41, 42, 43, 44, 45, 46, 47, 48}
	c := newXQConn(id, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 2048)
	defer c.Close()

	// 1. Verify exact 1FTunnel 0.7.26 xq.Config.norm() Window=2048 & RTO (Init=1000ms, Min=300ms, Max=3000ms).
	if c.maxWin != xqMaxWindowChunks || xqMaxWindowChunks != 2048 {
		t.Fatalf("expected Window=2048, got maxWin=%d const=%d", c.maxWin, xqMaxWindowChunks)
	}
	c.mu.Lock()
	initRTO := c.headRTOLocked(1)
	c.hasRTT = true
	c.minRTT = 20 * time.Millisecond
	c.srtt = 35 * time.Millisecond
	c.rttvar = 8 * time.Millisecond
	minRTO := c.headRTOLocked(1)
	maxRTO := c.headRTOLocked(10)
	c.wireCap = 1232
	c.capState = xqCapLocked
	c.mu.Unlock()
	if initRTO != 1000*time.Millisecond || minRTO != 300*time.Millisecond || maxRTO != 3000*time.Millisecond {
		t.Fatalf("RTO mismatch vs 0.7.26 xq.Config.norm(): init=%v min=%v max=%v", initRTO, minRTO, maxRTO)
	}

	// 2. Self-clocked FlagMore download pacing (ZERO hard stall when reaching cwnd):
	// Below cwnd (32): replies carry FlagData | FlagMore (+2 client credits).
	// At cwnd (32..48): replies STILL carry FlagData without FlagMore (+1 credit -> rock-steady pipeline, zero stutter!).
	if _, err := c.Write(bytes.Repeat([]byte("D"), 512*1024)); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	moreCount := 0
	steadyDataCount := 0
	for step := 0; step < 48; step++ {
		now = now.Add(time.Millisecond)
		raw, _, alive := c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(step + 1), Ack: 0}, 52, 1232, 41, true, 0, 1)
		if !alive {
			t.Fatal("session died during download ramp")
		}
		rp, err := xqParse(raw)
		if err != nil {
			t.Fatalf("parse reply: %v", err)
		}
		if rp.Flags&xqFlagData == 0 {
			t.Fatalf("step %d: unexpected ACK-only stall while inFlight <= cwnd+16", step)
		}
		if step < xqInitCWND-1 && rp.Flags&xqFlagMore != 0 {
			moreCount++
		}
		if step >= xqInitCWND && rp.Flags&xqFlagMore == 0 {
			steadyDataCount++
		}
		maxUploadRetrans := maxRawPayload1FT(52, 1232, 255, true) - 5
		if len(rp.Data) > maxUploadRetrans {
			t.Fatalf("download chunk len=%d exceeds 255B upload query retrans limit=%d", len(rp.Data), maxUploadRetrans)
		}
	}
	if moreCount < xqInitCWND-2 {
		t.Fatalf("expected FlagMore ramp-up credits, got %d", moreCount)
	}
	if steadyDataCount != 16 {
		t.Fatalf("expected 16 steady FlagData-only (+1 credit) replies at cwnd, got %d", steadyDataCount)
	}

	// 3. Smooth proportional drain above cwnd+16: first reply at inFlight==48 advances pipe to 49 (>cwnd+16),
	// then the next 16 replies skip 1-in-8 (2 ACK-only, 14 FlagData -> 87.5% FlagData, zero collapse).
	now = now.Add(time.Millisecond)
	if _, _, alive := c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: 99, Ack: 0}, 52, 1232, 41, true, 0, 1); !alive {
		t.Fatal("session died entering proportional drain")
	}
	ackOnlyCount := 0
	dataCount := 0
	for step := 0; step < 16; step++ {
		now = now.Add(time.Millisecond)
		raw, _, _ := c.onPacketAndBuildReply(now, xqPacket{Flags: xqFlagNonce, Nonce: uint16(100 + step), Ack: 0}, 52, 1232, 41, true, 0, 1)
		rp, err := xqParse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if rp.Flags&xqFlagData != 0 {
			dataCount++
		} else {
			ackOnlyCount++
		}
	}
	if ackOnlyCount != 2 || dataCount != 14 {
		t.Fatalf("expected smooth 1-in-8 proportional drain (2 ACK-only, 14 FlagData), got ackOnly=%d data=%d", ackOnlyCount, dataCount)
	}

	// 4. Full 255-byte (2040-bit) piggybacked SACK during 10 Mbps upload even when FlagData carries a small smux frame!
	idU := turbotunnel.ClientID{51, 52, 53, 54, 55, 56, 57, 58}
	cu := newXQConn(idU, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}, 2048)
	defer cu.Close()
	cu.mu.Lock()
	cu.wireCap = 1232
	cu.capState = xqCapLocked
	cu.mu.Unlock()
	// Enqueue an 8-byte smux WINDOW_UPDATE frame downstream.
	if _, err := cu.Write([]byte("SMUXWIN8")); err != nil {
		t.Fatal(err)
	}
	// Simulate 1800-chunk upload window with seq=0 lost (seq=1800 received OOO).
	rawU, _, aliveU := cu.onPacketAndBuildReply(now, xqPacket{
		Flags: xqFlagData,
		Ack:   0,
		Seq:   1800,
		Data:  bytes.Repeat([]byte("U"), 100),
	}, 52, 1232, 245, true, 0, 1)
	if !aliveU {
		t.Fatal("upload session closed")
	}
	rpU, err := xqParse(rawU)
	if err != nil {
		t.Fatal(err)
	}
	if rpU.Flags&xqFlagData == 0 || rpU.Flags&xqFlagSack == 0 {
		t.Fatalf("expected piggybacked FlagData+FlagSack on upload reply, got flags=0x%x", rpU.Flags)
	}
	if len(rpU.SackBitmap) < 200 {
		t.Fatalf("expected full 0.7.26 piggybacked SACK (>=200 bytes for 1800-chunk upload window), got only %d bytes", len(rpU.SackBitmap))
	}

	// 5. Post-download upload Head RTO recovery (300ms MinRTO) on full 255B upload query without deadlock.
	now = now.Add(320 * time.Millisecond)
	rawR, _, aliveR := c.onPacketAndBuildReply(now, xqPacket{
		Flags: xqFlagData,
		Ack:   0,
		Seq:   1,
		Data:  bytes.Repeat([]byte("U"), 100),
	}, 52, 1232, 255, true, 0, 1)
	if !aliveR {
		t.Fatal("session died on post-download upload transition")
	}
	rpR, err := xqParse(rawR)
	if err != nil {
		t.Fatal(err)
	}
	if rpR.Flags&xqFlagData == 0 || rpR.Seq != 0 {
		t.Fatalf("post-download upload deadlock! expected Head RTO retransmit of seq=0, got flags=0x%x seq=%d", rpR.Flags, rpR.Seq)
	}

	// 6. Congestion calibration: healthy 20ms path grows smoothly to full xqMaxCWND (224); severe bloat backs off to xqMinCWND (24).
	c.mu.Lock()
	c.minRTT = 20 * time.Millisecond
	c.srtt = 45 * time.Millisecond
	c.cwnd = xqInitCWND
	for i := 0; i < 20; i++ {
		c.epochAcked = 32
		c.epochRetran = 0
		c.cwndEpochAt = now.Add(-time.Second)
		c.updateCWNDLocked(now, xqMaxCWND)
	}
	grown := c.cwnd
	c.srtt = 360 * time.Millisecond
	for i := 0; i < 20; i++ {
		c.epochAcked = 32
		c.epochRetran = 0
		c.cwndEpochAt = now.Add(-time.Second)
		c.updateCWNDLocked(now, xqMaxCWND)
	}
	shrunk := c.cwnd
	c.mu.Unlock()
	if grown != xqMaxCWND {
		t.Fatalf("healthy 20ms path should reach full xqMaxCWND=%d, got %d", xqMaxCWND, grown)
	}
	if shrunk != xqMinCWND {
		t.Fatalf("severe bloat should back off to xqMinCWND=%d, got %d", xqMinCWND, shrunk)
	}
}
