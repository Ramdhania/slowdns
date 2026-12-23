package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"dnsvlesslite/turbotunnel"
)

const (
	xqFlagData  byte = 1 << 0 // 0x01
	xqFlagSack  byte = 1 << 1 // 0x02
	xqFlagReset byte = 1 << 2 // 0x04
	xqFlagMore  byte = 1 << 3 // 0x08
	xqFlagNonce byte = 1 << 4 // 0x10

	xqMaxWindowChunks = 512
	xqMaxSendBuffer   = 4 * 1024 * 1024
	xqMaxRecvBuffer   = 4 * 1024 * 1024
	xqMaxOOOChunks    = 2048

	xqDefaultInitRTO = 300 * time.Millisecond
	xqMinHeadRTO     = 150 * time.Millisecond
	xqMaxHeadRTO     = 2000 * time.Millisecond
	xqBaseWireCap    = 512 // Exact v6.6 sc-fast22 scSizeAttach starting wire cap
)

const (
	xqCapWarmup  = 0 // Flowing at proven wireCap (starts 512B), ready to probe next upward step
	xqCapProbing = 1 // Waiting 1 RTT on single isolated probeSeq at probeTargetWire
	xqCapLocked  = 2 // Locked at highest proven wireCap for this resolver path
)

var xqUpwardWireSteps = [...]int{768, 1024, 1232}

var (
	errXQShort       = errors.New("xq: packet too short")
	errXQUnknownFlag = errors.New("xq: unknown flag")
	errXQEmptyData   = errors.New("xq: DATA flag without payload")
	errXQEmptySack   = errors.New("xq: SACK flag without bitmap")
	errXQTrailing    = errors.New("xq: trailing bytes without DATA flag")
)

type xqPacket struct {
	Flags      byte
	Nonce      uint16
	Ack        uint16
	SackBase   uint16
	SackBitmap []byte
	Seq        uint16
	Data       []byte
}

// xqMask applies the exact SplitMix64 XOR stream cipher used by libdnstt.so xq.Mask.
func xqMask(seed byte, p []byte) {
	state := uint64(seed)
	for len(p) >= 8 {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z = z ^ (z >> 31)
		v := binary.LittleEndian.Uint64(p[:8]) ^ z
		binary.LittleEndian.PutUint64(p[:8], v)
		p = p[8:]
	}
	if len(p) > 0 {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z = z ^ (z >> 31)
		for i := range p {
			p[i] ^= byte(z >> (8 * i))
		}
	}
}

func xqParse(raw []byte) (xqPacket, error) {
	var pkt xqPacket
	if len(raw) == 0 {
		return pkt, errXQShort
	}
	flags := raw[0]
	pkt.Flags = flags
	if flags&0xe0 != 0 {
		return pkt, errXQUnknownFlag
	}
	minLen := 3
	if flags&xqFlagNonce != 0 {
		minLen = 5
	}
	if flags&xqFlagSack != 0 {
		minLen += 3
	}
	if flags&xqFlagData != 0 {
		minLen += 2
	}
	if len(raw) < minLen {
		return pkt, errXQShort
	}
	off := 1
	if flags&xqFlagNonce != 0 {
		pkt.Nonce = binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
	}
	pkt.Ack = binary.BigEndian.Uint16(raw[off : off+2])
	off += 2
	if flags&xqFlagSack != 0 {
		sackLen := int(raw[off])
		off++
		pkt.SackBase = binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
		if sackLen == 0 {
			return pkt, errXQEmptySack
		}
		need := off + sackLen
		if flags&xqFlagData != 0 {
			need += 2
		}
		if len(raw) < need {
			return pkt, errXQShort
		}
		pkt.SackBitmap = raw[off : off+sackLen]
		off += sackLen
	}
	if flags&xqFlagData != 0 {
		if len(raw) < off+2 {
			return pkt, errXQShort
		}
		pkt.Seq = binary.BigEndian.Uint16(raw[off : off+2])
		off += 2
		pkt.Data = raw[off:]
		if len(pkt.Data) == 0 {
			return pkt, errXQEmptyData
		}
	} else if len(raw) != off {
		return pkt, errXQTrailing
	}
	return pkt, nil
}

func (pkt *xqPacket) appendTo(dst []byte) []byte {
	dst = append(dst, pkt.Flags)
	if pkt.Flags&xqFlagNonce != 0 {
		dst = binary.BigEndian.AppendUint16(dst, pkt.Nonce)
	}
	dst = binary.BigEndian.AppendUint16(dst, pkt.Ack)
	if pkt.Flags&xqFlagSack != 0 {
		dst = append(dst, byte(len(pkt.SackBitmap)))
		dst = binary.BigEndian.AppendUint16(dst, pkt.SackBase)
		dst = append(dst, pkt.SackBitmap...)
	}
	if pkt.Flags&xqFlagData != 0 {
		dst = binary.BigEndian.AppendUint16(dst, pkt.Seq)
		dst = append(dst, pkt.Data...)
	}
	return dst
}

func xqResetReply() []byte {
	return []byte{xqFlagReset, 0x00, 0x00}
}

type xqSentChunk struct {
	seq         uint16
	data        []byte
	sentAt      time.Time
	firstSentAt time.Time
	delivered   bool
	queued      bool
	sends       int
}

type xqStats struct {
	txChunks   int64
	retrans    int64
	acked      int64
	downBytes  int64
	upBytes    int64
	srtt       time.Duration
	wireCap    int
	capState   int
	inFlight   int
	sendBufLen int
}

type xqConn struct {
	id         turbotunnel.ClientID
	localAddr  net.Addr
	remoteAddr net.Addr

	mu          sync.Mutex
	closed      bool
	lastActive  time.Time
	lastWriteAt time.Time

	// RTT & RACK state (matching libdnstt.so xq.Sender)
	hasRTT       bool
	srtt         time.Duration
	rttvar       time.Duration
	minRTT       time.Duration
	hasMaxDeliv  bool
	maxDelivSent time.Time
	maxDelivSeq  uint16
	lastSendAt   time.Time
	tailProbed   bool

	// Exact v6.6 sc-fast22 upward DNS wire-size probing: 512 -> 768 -> 1024 -> 1232
	wireCap         int
	capState        int
	probeIdx        int
	probeSeq        uint16
	probeTargetWire int
	probeTries      int

	// Sender (server -> client)
	sndUna       uint16
	sndNext      uint16
	inFlightCnt  int
	inflight     map[uint16]*xqSentChunk
	retransQueue []uint16
	sendBuf      []byte
	maxWin       int

	// Receiver (client -> server)
	rcvNext    uint16
	ooo        map[uint16][]byte
	oooMaxSeq  uint16
	sackCursor uint16
	recvBuf    []byte

	// Telemetry
	txChunks  int64
	retrans   int64
	ackedCnt  int64
	downBytes int64
	upBytes   int64

	readSignal    chan struct{}
	writeSignal   chan struct{}
	sendReady     chan struct{}
	closedCh      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
}

func newXQConn(id turbotunnel.ClientID, localAddr net.Addr, maxWin int) *xqConn {
	if maxWin < 64 {
		maxWin = 256
	}
	if maxWin > xqMaxWindowChunks {
		maxWin = xqMaxWindowChunks
	}
	return &xqConn{
		id:           id,
		localAddr:    localAddr,
		remoteAddr:   id,
		lastActive:   time.Now(),
		wireCap:      xqBaseWireCap,
		capState:     xqCapWarmup,
		inflight:     make(map[uint16]*xqSentChunk, 256),
		retransQueue: make([]uint16, 0, 64),
		ooo:          make(map[uint16][]byte, 64),
		maxWin:       maxWin,
		readSignal:   make(chan struct{}, 1),
		writeSignal:  make(chan struct{}, 1),
		sendReady:    make(chan struct{}, 1),
		closedCh:     make(chan struct{}),
	}
}

func (c *xqConn) signalRead() {
	select {
	case c.readSignal <- struct{}{}:
	default:
	}
}

func (c *xqConn) signalWrite() {
	select {
	case c.writeSignal <- struct{}{}:
	default:
	}
}

func (c *xqConn) signalSendReady() {
	select {
	case c.sendReady <- struct{}{}:
	default:
	}
}

func (c *xqConn) stats() xqStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return xqStats{
		txChunks:   c.txChunks,
		retrans:    c.retrans,
		acked:      c.ackedCnt,
		downBytes:  c.downBytes,
		upBytes:    c.upBytes,
		srtt:       c.srtt,
		wireCap:    c.wireCap,
		capState:   c.capState,
		inFlight:   c.inFlightCnt,
		sendBufLen: len(c.sendBuf),
	}
}

func (c *xqConn) headRTOLocked(sends int) time.Duration {
	rto := xqDefaultInitRTO
	if c.hasRTT {
		rto = c.srtt + 4*c.rttvar
		if rto < xqMinHeadRTO {
			rto = xqMinHeadRTO
		}
		if rto > xqMaxHeadRTO {
			rto = xqMaxHeadRTO
		}
	}
	for i := 1; i < sends && rto < xqMaxHeadRTO; i++ {
		rto *= 2
	}
	if rto > xqMaxHeadRTO {
		rto = xqMaxHeadRTO
	}
	return rto
}

// rackThresholdLocked matches libdnstt.so xq.(*Sender).nextWithLimit (0x6eddc4..0x6edde4):
// threshold = srtt + max(srtt/4, 2*rttvar).
func (c *xqConn) rackThresholdLocked() time.Duration {
	if !c.hasRTT {
		return xqDefaultInitRTO
	}
	reo := c.srtt / 4
	if 2*c.rttvar > reo {
		reo = 2 * c.rttvar
	}
	return c.srtt + reo
}

func (c *xqConn) enqueueRetransLocked(seq uint16, ch *xqSentChunk) {
	if ch == nil || ch.delivered || ch.queued {
		return
	}
	ch.queued = true
	c.retransQueue = append(c.retransQueue, seq)
}

func (c *xqConn) deliverLocked(now time.Time, seq uint16, ch *xqSentChunk) {
	if ch == nil || ch.delivered {
		return
	}
	ch.delivered = true
	ch.queued = false
	if c.inFlightCnt > 0 {
		c.inFlightCnt--
	}
	c.ackedCnt++
	c.tailProbed = false

	// If our upward wire-size probe chunk was ACKed, immediately promote wireCap!
	if c.capState == xqCapProbing && seq == c.probeSeq {
		c.wireCap = c.probeTargetWire
		c.probeIdx++
		if c.probeIdx >= len(xqUpwardWireSteps) {
			c.capState = xqCapLocked
		} else {
			c.capState = xqCapWarmup
		}
	}

	// Jacobson/Karels RTT estimator on first-transmission delivery (exact libdnstt.so).
	if ch.sends == 1 {
		rtt := now.Sub(ch.firstSentAt)
		if rtt < time.Millisecond {
			rtt = time.Millisecond
		}
		if rtt < 10*time.Second {
			if !c.hasRTT {
				c.srtt = rtt
				c.rttvar = rtt / 2
				c.minRTT = rtt
				c.hasRTT = true
			} else {
				if rtt < c.minRTT {
					c.minRTT = rtt
				}
				diff := c.srtt - rtt
				if diff < 0 {
					diff = -diff
				}
				c.srtt = (7*c.srtt + rtt) / 8
				c.rttvar = (3*c.rttvar + diff) / 4
			}
		}
	}

	// Update RACK watermark (skip spurious retransmit deliveries where elapsed < minRTT).
	if ch.sends > 1 && c.hasRTT && now.Sub(ch.sentAt) < c.minRTT {
		return
	}
	if !c.hasMaxDeliv || ch.sentAt.After(c.maxDelivSent) ||
		(ch.sentAt.Equal(c.maxDelivSent) && int16(seq-c.maxDelivSeq) > 0) {
		c.maxDelivSent = ch.sentAt
		c.maxDelivSeq = seq
		c.hasMaxDeliv = true
	}
}

// onPacketAndBuildReply processes an incoming XQ query and builds the reply sized strictly
// to the session's proven DNS wire cap (starting at 512B, probing up to min(budget, maxUDP)).
func (c *xqConn) onPacketAndBuildReply(
	now time.Time,
	pkt xqPacket,
	qtype uint16,
	budget int,
	qnameWireLen int,
	hasOPT bool,
	piggybackWait time.Duration,
) ([]byte, int, bool) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return xqResetReply(), xqBaseWireCap, false
	}
	c.lastActive = now
	if pkt.Flags&xqFlagReset != 0 {
		c.closeLocked()
		c.mu.Unlock()
		return xqResetReply(), xqBaseWireCap, false
	}

	// 1. Process incoming ACK + SACK for server->client sender.
	c.onAckLocked(now, pkt.Ack, pkt.SackBase, pkt.SackBitmap)

	// 2. Process incoming DATA chunk for client->server receiver.
	if pkt.Flags&xqFlagData != 0 && len(pkt.Data) > 0 {
		c.onChunkLocked(pkt.Seq, pkt.Data)
	}

	// 3. Tiny piggyback wait only on data-bearing queries when no downstream data is queued yet.
	if piggybackWait > 0 && len(c.sendBuf) == 0 && len(c.retransQueue) == 0 && c.capState != xqCapProbing {
		c.mu.Unlock()
		timer := time.NewTimer(piggybackWait)
		select {
		case <-c.sendReady:
		case <-c.closedCh:
		case <-timer.C:
		}
		timer.Stop()
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return xqResetReply(), xqBaseWireCap, false
		}
		now = time.Now()
	}

	// 4. Build downstream XQ packet obeying proven wireCap (and upward probe target when probing).
	reply, effWireLimit := c.buildReplyLocked(now, qtype, budget, qnameWireLen, hasOPT)
	c.mu.Unlock()
	return reply, effWireLimit, true
}

func (c *xqConn) onAckLocked(now time.Time, ack uint16, sackBase uint16, sackBitmap []byte) {
	inFlightSpan := int(int16(c.sndNext - c.sndUna))
	ackAdvance := int(int16(ack - c.sndUna))
	if ackAdvance > inFlightSpan {
		return
	}
	acked := false
	for ackAdvance > 0 {
		ch := c.inflight[c.sndUna]
		if ch != nil && !ch.delivered {
			c.deliverLocked(now, c.sndUna, ch)
			acked = true
		}
		delete(c.inflight, c.sndUna)
		c.sndUna++
		ackAdvance--
	}

	if len(sackBitmap) > 0 {
		if int16(ack-c.sndUna) >= 0 && int16(c.sndNext-ack) > 0 {
			c.enqueueRetransLocked(ack, c.inflight[ack])
		}
		if int16(sackBase-ack) > 0 {
			for bi, b := range sackBitmap {
				for bit := 0; bit < 8; bit++ {
					seq := sackBase + uint16(bi*8+bit)
					if int16(seq-c.sndUna) < 0 || int16(c.sndNext-seq) <= 0 {
						continue
					}
					ch := c.inflight[seq]
					if ch == nil {
						continue
					}
					if b&(1<<uint(bit)) != 0 {
						if !ch.delivered {
							c.deliverLocked(now, seq, ch)
							acked = true
						}
					} else {
						c.enqueueRetransLocked(seq, ch)
					}
				}
			}
		}
		for int16(c.sndNext-c.sndUna) > 0 {
			ch := c.inflight[c.sndUna]
			if ch != nil && !ch.delivered {
				break
			}
			delete(c.inflight, c.sndUna)
			c.sndUna++
			acked = true
		}
	}

	if acked {
		c.signalWrite()
	}
}

func (c *xqConn) onChunkLocked(seq uint16, data []byte) {
	diff := int16(seq - c.rcvNext)
	if diff < 0 {
		return
	}
	if int(diff) >= xqMaxOOOChunks {
		return
	}
	if diff == 0 {
		if len(c.recvBuf)+len(data) > xqMaxRecvBuffer {
			return
		}
		c.recvBuf = append(c.recvBuf, data...)
		c.upBytes += int64(len(data))
		c.rcvNext++
		for {
			nextChunk, ok := c.ooo[c.rcvNext]
			if !ok {
				break
			}
			if len(c.recvBuf)+len(nextChunk) > xqMaxRecvBuffer {
				break
			}
			delete(c.ooo, c.rcvNext)
			c.recvBuf = append(c.recvBuf, nextChunk...)
			c.rcvNext++
		}
		c.signalRead()
		return
	}
	if _, exists := c.ooo[seq]; exists {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	c.ooo[seq] = cp
	c.upBytes += int64(len(data))
	if len(c.ooo) == 1 || int16(seq-c.oooMaxSeq) > 0 {
		c.oooMaxSeq = seq
	}
}

func (c *xqConn) buildSackLocked(maxBytes int) (uint16, []byte) {
	if len(c.ooo) == 0 || maxBytes <= 0 {
		return 0, nil
	}
	if maxBytes > 255 {
		maxBytes = 255
	}
	span := int(int16(c.oooMaxSeq - c.rcvNext))
	if span <= 0 {
		return 0, nil
	}
	start := c.rcvNext + 1
	if span > maxBytes*8 {
		if int16(c.sackCursor-(c.rcvNext+1)) > 0 && int16(c.oooMaxSeq-c.sackCursor) >= 0 {
			start = c.sackCursor
		}
	}
	bitsNeeded := int(int16(c.oooMaxSeq-start)) + 1
	if bitsNeeded <= 0 {
		start = c.rcvNext + 1
		bitsNeeded = span
	}
	nBytes := (bitsNeeded + 7) / 8
	if nBytes > maxBytes {
		nBytes = maxBytes
	}
	c.sackCursor = start + uint16(nBytes*8)

	bm := make([]byte, nBytes)
	anySet := false
	for i := 0; i < nBytes*8; i++ {
		seq := start + uint16(i)
		if _, ok := c.ooo[seq]; ok {
			bm[i/8] |= 1 << uint(i%8)
			anySet = true
		}
	}
	if !anySet {
		return 0, nil
	}
	for len(bm) > 1 && bm[len(bm)-1] == 0 {
		bm = bm[:len(bm)-1]
	}
	return start, bm
}

func (c *xqConn) nextProbeTargetLocked(budget int) (int, bool) {
	for c.probeIdx < len(xqUpwardWireSteps) {
		cand := xqUpwardWireSteps[c.probeIdx]
		if cand > budget {
			if budget > c.wireCap+64 {
				return budget, true
			}
			return 0, false
		}
		if cand > c.wireCap {
			return cand, true
		}
		c.probeIdx++
	}
	return 0, false
}

// buildReplyLocked selects the next XQ chunk (Head RTO -> RACK -> Upward Probe -> New Chunk -> Tail Probe)
// while guaranteeing every DNS response fits strictly inside the proven wireCap (512 -> 768 -> 1024 -> 1232).
func (c *xqConn) buildReplyLocked(now time.Time, qtype uint16, budget, qnameWireLen int, hasOPT bool) ([]byte, int) {
	pkt := xqPacket{
		Ack: c.rcvNext,
	}
	effWire := c.wireCap
	if effWire > budget {
		effWire = budget
	}
	if effWire < xqBaseWireCap && budget >= xqBaseWireCap {
		effWire = xqBaseWireCap
	}

	maxPayload := maxRawPayload1FT(qtype, effWire, qnameWireLen, hasOPT)
	if maxPayload < 3 {
		return pkt.appendTo(make([]byte, 0, 3)), effWire
	}

	sackReserve := 0
	if len(c.ooo) > 0 && maxPayload > 32 {
		sackReserve = maxPayload / 10
		if sackReserve < 6 {
			sackReserve = 6
		}
		if sackReserve > 24 {
			sackReserve = 24
		}
	}
	maxData := maxPayload - 5 - sackReserve
	if maxData < 1 && maxPayload >= 6 {
		maxData = maxPayload - 5
	}

	var outSeq uint16
	var outData []byte
	hasData := false
	wantMore := false
	replyWireLimit := effWire

	// 1. Priority 1: Head RTO on oldest unacked chunk (sndUna).
	for int16(c.sndNext-c.sndUna) > 0 {
		ch := c.inflight[c.sndUna]
		if ch == nil || ch.delivered {
			delete(c.inflight, c.sndUna)
			c.sndUna++
			continue
		}
		if c.capState == xqCapProbing && c.sndUna == c.probeSeq {
			break // handled by probe block below
		}
		if now.Sub(ch.sentAt) >= c.headRTOLocked(ch.sends) {
			// Mid-session safety valve if resolver shrinks path MTU mid-session.
			if ch.sends >= 4 && c.wireCap > xqBaseWireCap {
				nextW := c.wireCap - 256
				if nextW < xqBaseWireCap {
					nextW = xqBaseWireCap
				}
				c.wireCap = nextW
				c.capState = xqCapLocked
			}
			if len(ch.data) <= maxData {
				ch.sentAt = now
				ch.sends++
				ch.queued = false
				c.lastSendAt = now
				c.txChunks++
				c.retrans++
				outSeq, outData, hasData, wantMore = ch.seq, ch.data, true, true
			} else {
				// Needs shorter empty poll QNAME to fit inside effWire.
				wantMore = true
			}
		}
		break
	}

	// 2. Priority 2: Exact libdnstt.so RACK fast retransmit from SACK hole queue.
	if !hasData && len(c.retransQueue) > 0 {
		rackThresh := c.rackThresholdLocked()
		var chosen *xqSentChunk
		var chosenSeq uint16
		kept := c.retransQueue[:0]
		for _, seq := range c.retransQueue {
			if int16(seq-c.sndUna) < 0 || int16(c.sndNext-seq) <= 0 {
				continue
			}
			ch := c.inflight[seq]
			if ch == nil || ch.delivered || !ch.queued {
				continue
			}
			if chosen == nil && len(ch.data) <= maxData && now.Sub(ch.sentAt) >= rackThresh {
				rackEligible := c.hasMaxDeliv &&
					(ch.sentAt.Before(c.maxDelivSent) ||
						(ch.sentAt.Equal(c.maxDelivSent) && int16(seq-c.maxDelivSeq) < 0))
				if rackEligible {
					chosen = ch
					chosenSeq = seq
					continue
				}
			}
			kept = append(kept, seq)
		}
		c.retransQueue = kept
		if chosen != nil {
			chosen.sentAt = now
			chosen.sends++
			chosen.queued = false
			c.lastSendAt = now
			c.txChunks++
			c.retrans++
			outSeq, outData, hasData = chosenSeq, chosen.data, true
			wantMore = len(c.sendBuf) > 0 || len(c.retransQueue) > 0
		}
	}

	// 3. Priority 3: Manage active upward wire-size probe (if any).
	if !hasData && c.capState == xqCapProbing {
		ch := c.inflight[c.probeSeq]
		if ch == nil || ch.delivered {
			c.wireCap = c.probeTargetWire
			c.probeIdx++
			if c.probeIdx >= len(xqUpwardWireSteps) {
				c.capState = xqCapLocked
			} else {
				c.capState = xqCapWarmup
			}
		} else {
			wait := 180 * time.Millisecond
			if c.hasRTT {
				w := (c.srtt * 9) / 4
				if w > wait {
					wait = w
				}
				if wait > 450*time.Millisecond {
					wait = 450 * time.Millisecond
				}
			}
			probeMaxPay := maxRawPayload1FT(qtype, c.probeTargetWire, qnameWireLen, hasOPT)
			if now.Sub(ch.sentAt) < wait {
				// Keep client pipeline alive with FlagMore while probe chunk is in flight.
				wantMore = true
			} else if c.probeTries < 2 && len(ch.data)+5 <= probeMaxPay {
				c.probeTries++
				ch.sentAt = now
				ch.sends++
				c.lastSendAt = now
				c.txChunks++
				c.retrans++
				outSeq, outData, hasData, wantMore = ch.seq, ch.data, true, true
				replyWireLimit = c.probeTargetWire
				maxPayload = probeMaxPay
			} else {
				// Upward probe failed! Because probeSeq == sndNext-1 (no chunk > probeSeq exists),
				// cleanly return probeSeq's bytes to front of sendBuf and lock proven wireCap!
				delete(c.inflight, c.probeSeq)
				c.sndNext = c.probeSeq
				if c.inFlightCnt > 0 {
					c.inFlightCnt--
				}
				restored := make([]byte, len(ch.data)+len(c.sendBuf))
				copy(restored, ch.data)
				copy(restored[len(ch.data):], c.sendBuf)
				c.sendBuf = restored
				c.capState = xqCapLocked
			}
		}
	}

	// 4. Priority 4: Send new chunk (or initiate 1-RTT upward wire-size probe once pipeline is hot).
	inFlightSpan := int(uint16(c.sndNext - c.sndUna))
	if !hasData && c.capState != xqCapProbing && len(c.sendBuf) > 0 && c.inFlightCnt < c.maxWin && inFlightSpan < c.maxWin-1 {
		startedProbe := false
		// Only launch upward probe on a short poll query (qnameWireLen <= 90) once >=4 chunks have been ACKed.
		if c.capState == xqCapWarmup && c.ackedCnt >= 4 && qnameWireLen <= 90 && len(c.ooo) == 0 {
			if targetWire, ok := c.nextProbeTargetLocked(budget); ok {
				probeMaxPay := maxRawPayload1FT(qtype, targetWire, qnameWireLen, hasOPT)
				probeDataLen := probeMaxPay - 5
				if probeDataLen > maxData+64 && len(c.sendBuf) >= probeDataLen {
					chunkData := make([]byte, probeDataLen)
					copy(chunkData, c.sendBuf[:probeDataLen])
					c.sendBuf = c.sendBuf[probeDataLen:]
					if len(c.sendBuf) == 0 {
						c.sendBuf = c.sendBuf[:0]
					}
					seq := c.sndNext
					c.sndNext++
					c.inFlightCnt++
					c.inflight[seq] = &xqSentChunk{
						seq:         seq,
						data:        chunkData,
						sentAt:      now,
						firstSentAt: now,
						sends:       1,
					}
					c.capState = xqCapProbing
					c.probeSeq = seq
					c.probeTargetWire = targetWire
					c.probeTries = 1
					c.lastSendAt = now
					c.txChunks++
					c.downBytes += int64(probeDataLen)
					outSeq, outData, hasData, wantMore = seq, chunkData, true, true
					replyWireLimit = targetWire
					maxPayload = probeMaxPay
					startedProbe = true
				}
			} else {
				c.capState = xqCapLocked
			}
		}

		if !startedProbe && maxData >= 1 {
			n := len(c.sendBuf)
			if n > maxData {
				n = maxData
			}
			chunkData := make([]byte, n)
			copy(chunkData, c.sendBuf[:n])
			c.sendBuf = c.sendBuf[n:]
			if len(c.sendBuf) == 0 {
				c.sendBuf = c.sendBuf[:0]
			}
			seq := c.sndNext
			c.sndNext++
			c.inFlightCnt++
			c.inflight[seq] = &xqSentChunk{
				seq:         seq,
				data:        chunkData,
				sentAt:      now,
				firstSentAt: now,
				sends:       1,
			}
			c.lastSendAt = now
			c.txChunks++
			c.downBytes += int64(n)
			outSeq, outData, hasData = seq, chunkData, true
			wantMore = len(c.sendBuf) > 0 || len(c.retransQueue) > 0
		}
	}

	// 5. Priority 5: Tail Loss Probe (matching libdnstt.so xq.(*Sender).tailProbe).
	if !hasData && c.capState != xqCapProbing && !c.tailProbed && c.inFlightCnt > 0 && int16(c.sndNext-c.sndUna) > 0 &&
		now.Sub(c.lastSendAt) >= c.rackThresholdLocked() {
		for seq := c.sndNext - 1; int16(seq-c.sndUna) >= 0; seq-- {
			ch := c.inflight[seq]
			if ch == nil || ch.delivered {
				continue
			}
			if len(ch.data) <= maxData {
				c.tailProbed = true
				ch.sentAt = now
				ch.sends++
				ch.queued = false
				c.lastSendAt = now
				c.txChunks++
				c.retrans++
				outSeq, outData, hasData = seq, ch.data, true
			}
			break
		}
	}

	if hasData {
		pkt.Flags |= xqFlagData
		pkt.Seq = outSeq
		pkt.Data = outData
	} else if !wantMore {
		// Preserve client pipeline across brief TCP read gaps (<150ms since last downstream write).
		recentDown := !c.lastWriteAt.IsZero() && now.Sub(c.lastWriteAt) < 150*time.Millisecond
		wantMore = len(c.sendBuf) > 0 || len(c.retransQueue) > 0 || (recentDown && c.inFlightCnt > 0)
	}

	if len(c.ooo) > 0 {
		used := 3
		if pkt.Flags&xqFlagData != 0 {
			used += 2 + len(pkt.Data)
		}
		remForSack := maxPayload - used - 3
		if remForSack > 0 {
			if base, bm := c.buildSackLocked(remForSack); len(bm) > 0 {
				pkt.Flags |= xqFlagSack
				pkt.SackBase = base
				pkt.SackBitmap = bm
			}
		}
	}

	if wantMore {
		pkt.Flags |= xqFlagMore
	}

	return pkt.appendTo(make([]byte, 0, maxPayload)), replyWireLimit
}

func (c *xqConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.recvBuf) > 0 {
			n := copy(p, c.recvBuf)
			c.recvBuf = c.recvBuf[n:]
			if len(c.recvBuf) == 0 {
				c.recvBuf = c.recvBuf[:0]
			}
			c.mu.Unlock()
			return n, nil
		}
		if c.closed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		dl := c.readDeadline
		c.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, &xqTimeoutError{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}
		select {
		case <-c.readSignal:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case <-timerCh:
			return 0, &xqTimeoutError{}
		}
	}
}

func (c *xqConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return written, net.ErrClosed
		}
		space := xqMaxSendBuffer - len(c.sendBuf)
		if space > 0 {
			n := len(p)
			if n > space {
				n = space
			}
			c.sendBuf = append(c.sendBuf, p[:n]...)
			c.lastWriteAt = time.Now()
			written += n
			p = p[n:]
			c.mu.Unlock()
			c.signalSendReady()
			continue
		}
		dl := c.writeDeadline
		c.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return written, &xqTimeoutError{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}
		select {
		case <-c.writeSignal:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return written, net.ErrClosed
		case <-timerCh:
			return written, &xqTimeoutError{}
		}
	}
	return written, nil
}

func (c *xqConn) closeLocked() {
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
}

func (c *xqConn) Close() error {
	c.mu.Lock()
	c.closeLocked()
	c.mu.Unlock()
	return nil
}

func (c *xqConn) currentAck() uint16 {
	c.mu.Lock()
	ack := c.rcvNext
	c.mu.Unlock()
	return ack
}

func (c *xqConn) isIdle(now time.Time, timeout time.Duration) bool {
	c.mu.Lock()
	idle := c.closed || now.Sub(c.lastActive) > timeout
	c.mu.Unlock()
	return idle
}

func (c *xqConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *xqConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *xqConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	c.signalRead()
	c.signalWrite()
	return nil
}

func (c *xqConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	c.signalRead()
	return nil
}

func (c *xqConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	c.signalWrite()
	return nil
}

type xqTimeoutError struct{}

func (*xqTimeoutError) Error() string   { return "i/o timeout" }
func (*xqTimeoutError) Timeout() bool   { return true }
func (*xqTimeoutError) Temporary() bool { return true }
