package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"dnsvlesslite/turbotunnel"
)

const (
	xqFlagData  byte = 1 << 0 // 0x01
	xqFlagSack  byte = 1 << 1 // 0x02
	xqFlagReset byte = 1 << 2 // 0x04
	xqFlagMore  byte = 1 << 3 // 0x08
	xqFlagNonce byte = 1 << 4 // 0x10

	xqMaxWindowChunks = 2048 // Exact 1FTunnel 0.7.26 libdnstt.so SC_XQ_WINDOW default (2048)
	xqMaxSpanChunks   = 4095 // Exact 1FTunnel 0.7.26 xq.Config.norm() Span-1 (4096-1)
	xqInitBufCap      = 16 * 1024
	xqShrinkBufThresh = 64 * 1024 // Only shrink idle buffers larger than 64 KiB after 5s quiet
	xqShrinkIdleAfter = 5 * time.Second
	xqMaxSendBuffer   = 1024 * 1024 // 1 MiB (>60 Mbps at 120ms RTT, 4x lower peak RAM for 100+ users)
	xqMaxRecvBuffer   = 1024 * 1024
	xqRcvRingSize     = 4096 // Power-of-2 ring matching libdnstt.so (SC_XQ_WINDOW=2048 -> Span=4096)
	xqRcvRingMask     = xqRcvRingSize - 1
	xqRcvBitmapBytes  = xqRcvRingSize / 8 // 512 bytes
	xqMaxSackBytes    = 255               // Exact Endpoint.Build: full 2040-bit SACK even when piggybacking on FlagData

	xqInitCWND       = 32   // Fast FlagMore ramp-up for 20+ Mbps download
	xqMinCWND        = 24   // Smooth congestion floor without stalling
	xqFairMinCWND    = 24   // Floor per active user under 100-200+ concurrency
	xqMaxCWND        = 224  // Full speed for 1..20 concurrent users
	xqFairFullUsers  = 20   // Zero scaling impact when <=20 sessions active
	xqFairTotalInFly = 4480 // Global in-flight chunk budget across all active sessions
	xqDefaultInitRTO = 1000 * time.Millisecond // Exact 1FTunnel 0.7.26 xq.Config.norm() InitRTO (1000ms)
	xqMinHeadRTO     = 300 * time.Millisecond  // Exact 1FTunnel 0.7.26 xq.Config.norm() MinRTO (300ms, prevents spurious retrans)
	xqMaxHeadRTO     = 3000 * time.Millisecond // Exact 1FTunnel 0.7.26 xq.Config.norm() MaxRTO (3000ms)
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

// ==============================================================================
// Zero-allocation circular byte ring buffer (mirrors libdnstt.so xq.byteQueue)
// ==============================================================================

type xqByteQueue struct {
	buf  []byte
	head int
	size int
	max  int
}

func newXQByteQueue(initCap, maxCap int) xqByteQueue {
	if initCap < 4096 {
		initCap = 4096
	}
	if initCap > maxCap {
		initCap = maxCap
	}
	return xqByteQueue{
		buf: make([]byte, initCap),
		max: maxCap,
	}
}

func (q *xqByteQueue) Len() int   { return q.size }
func (q *xqByteQueue) Space() int { return q.max - q.size }

func (q *xqByteQueue) ensure(need int) {
	if need <= len(q.buf) {
		return
	}
	newCap := len(q.buf)
	if newCap < 4096 {
		newCap = 4096
	}
	for newCap < need && newCap < q.max {
		newCap *= 2
	}
	if newCap > q.max {
		newCap = q.max
	}
	nb := make([]byte, newCap)
	if q.size > 0 {
		first := len(q.buf) - q.head
		if first > q.size {
			first = q.size
		}
		copy(nb, q.buf[q.head:q.head+first])
		if q.size > first {
			copy(nb[first:], q.buf[:q.size-first])
		}
	}
	q.buf = nb
	q.head = 0
}

func (q *xqByteQueue) Write(p []byte) int {
	avail := q.max - q.size
	if avail <= 0 || len(p) == 0 {
		return 0
	}
	n := len(p)
	if n > avail {
		n = avail
	}
	q.ensure(q.size + n)
	capLen := len(q.buf)
	tail := (q.head + q.size) % capLen
	first := capLen - tail
	if first > n {
		first = n
	}
	copy(q.buf[tail:tail+first], p[:first])
	if n > first {
		copy(q.buf[:n-first], p[first:n])
	}
	q.size += n
	return n
}

func (q *xqByteQueue) Read(dst []byte) int {
	if q.size == 0 || len(dst) == 0 {
		return 0
	}
	n := len(dst)
	if n > q.size {
		n = q.size
	}
	capLen := len(q.buf)
	first := capLen - q.head
	if first > n {
		first = n
	}
	copy(dst[:first], q.buf[q.head:q.head+first])
	if n > first {
		copy(dst[first:n], q.buf[:n-first])
	}
	q.head = (q.head + n) % capLen
	q.size -= n
	if q.size == 0 {
		q.head = 0
	}
	return n
}

// ShrinkIfEmpty releases excess ring capacity only when called from the idle sweeper,
// avoiding any reallocation churn during active downloads or uploads.
func (q *xqByteQueue) ShrinkIfEmpty(thresh, target int) bool {
	if q.size == 0 && len(q.buf) > thresh {
		q.buf = make([]byte, target)
		q.head = 0
		return true
	}
	return false
}

func (q *xqByteQueue) Reset() {
	q.buf = nil
	q.head = 0
	q.size = 0
}

func (q *xqByteQueue) Take(n int) []byte {
	if q.size == 0 || n <= 0 {
		return nil
	}
	if n > q.size {
		n = q.size
	}
	out := make([]byte, n)
	q.Read(out)
	return out
}

// PushFront restores a failed probe chunk back to the exact front of the ring buffer.
func (q *xqByteQueue) PushFront(p []byte) {
	if len(p) == 0 {
		return
	}
	q.ensure(q.size + len(p))
	capLen := len(q.buf)
	newHead := (q.head - len(p)) % capLen
	if newHead < 0 {
		newHead += capLen
	}
	first := capLen - newHead
	if first > len(p) {
		first = len(p)
	}
	copy(q.buf[newHead:newHead+first], p[:first])
	if len(p) > first {
		copy(q.buf[:len(p)-first], p[first:])
	}
	q.head = newHead
	q.size += len(p)
}

// ==============================================================================
// XQ Packet Codec & SplitMix64 Mask (exact libdnstt.so wire format)
// ==============================================================================

type xqPacket struct {
	Flags      byte
	Nonce      uint16
	Ack        uint16
	SackBase   uint16
	SackBitmap []byte
	Seq        uint16
	Data       []byte
}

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
	minRTT     time.Duration
	wireCap    int
	cwnd       int
	capState   int
	inFlight   int
	sendBufLen int
}

type xqConn struct {
	id         turbotunnel.ClientID
	localAddr  net.Addr
	remoteAddr net.Addr

	lastActiveNano atomic.Int64
	closedFlag     atomic.Bool

	mu     sync.Mutex
	closed bool

	// RTT, RACK & BBR/Vegas FlagMore pacing state
	hasRTT       bool
	srtt         time.Duration
	rttvar       time.Duration
	minRTT       time.Duration
	hasMaxDeliv  bool
	maxDelivSent time.Time
	maxDelivSeq  uint16
	lastSendAt        time.Time
	lastRecvAt        time.Time
	lastKeepAliveMore time.Time
	tailProbed        bool

	// Adaptive concurrency target (self-clocked via FlagMore bit matching libdnstt.so 0.7.26)
	cwnd        int
	cwndEpochAt time.Time
	epochAcked  int
	epochRetran int
	drainTick   uint32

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
	sendBuf      xqByteQueue
	maxWin       int

	// O(1) 4096-slot Receiver ring + bitset (exact libdnstt.so xq.Receiver design!)
	rcvNext    uint16
	oooRing    [xqRcvRingSize][]byte
	oooBits    [xqRcvBitmapBytes]byte
	oooCount   int
	oooMaxSeq  uint16
	sackCursor uint16
	recvBuf    xqByteQueue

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
	now := time.Now()
	c := &xqConn{
		id:           id,
		localAddr:    localAddr,
		remoteAddr:   id,
		cwnd:         xqInitCWND,
		cwndEpochAt:  now,
		wireCap:      xqBaseWireCap,
		capState:     xqCapWarmup,
		inflight:     make(map[uint16]*xqSentChunk, 64),
		retransQueue: make([]uint16, 0, 32),
		sendBuf:      newXQByteQueue(xqInitBufCap, xqMaxSendBuffer),
		recvBuf:      newXQByteQueue(xqInitBufCap, xqMaxRecvBuffer),
		maxWin:       maxWin,
		readSignal:   make(chan struct{}, 1),
		writeSignal:  make(chan struct{}, 1),
		sendReady:    make(chan struct{}, 1),
		closedCh:     make(chan struct{}),
	}
	c.lastActiveNano.Store(now.UnixNano())
	return c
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
		minRTT:     c.minRTT,
		wireCap:    c.wireCap,
		cwnd:       c.cwnd,
		capState:   c.capState,
		inFlight:   c.inFlightCnt,
		sendBufLen: c.sendBuf.Len(),
	}
}

// fairCWNDLimit returns the per-session concurrency ceiling based on active sessions.
// For 1..20 active sessions, returns full xqMaxCWND (224) with zero speed reduction.
// For 100+ users on 2 vCPU / 2 GB RAM, shares the global in-flight budget fairly down to 24.
func fairCWNDLimit(activeSessions int) int {
	if activeSessions <= xqFairFullUsers {
		return xqMaxCWND
	}
	lim := xqFairTotalInFly / activeSessions
	if lim < xqFairMinCWND {
		lim = xqFairMinCWND
	}
	if lim > xqMaxCWND {
		lim = xqMaxCWND
	}
	return lim
}

func (c *xqConn) updateCWNDLocked(now time.Time, maxCWND int) {
	if !c.hasRTT {
		return
	}
	// Adjust target in-flight window once per RTT (min 120ms) to keep ISP DNS resolver
	// right at maximum throughput WITHOUT bufferbloat (srtt explosion 67ms -> 683ms).
	interval := c.srtt
	if interval < 120*time.Millisecond {
		interval = 120 * time.Millisecond
	}
	if interval > 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	if now.Sub(c.cwndEpochAt) < interval {
		return
	}
	c.cwndEpochAt = now
	acked := c.epochAcked
	retr := c.epochRetran
	c.epochAcked = 0
	c.epochRetran = 0
	if acked == 0 && retr == 0 {
		return
	}

	// Detect genuine resolver congestion (calibrated for 1FTunnel 0.7.26 20+ Mbps paths).
	highRTT := c.minRTT > 0 && c.srtt > (c.minRTT*5)/2+120*time.Millisecond
	severeRTT := c.minRTT > 0 && c.srtt > c.minRTT*4+220*time.Millisecond
	highLoss := acked > 16 && retr*100 > (acked+retr)*8

	if severeRTT {
		c.cwnd = (c.cwnd * 3) / 4
	} else if highRTT || highLoss {
		c.cwnd = (c.cwnd * 7) / 8
	} else if acked >= 4 {
		// Healthy path: grow smoothly to fill BDP.
		step := c.cwnd / 4
		if step < 6 {
			step = 6
		}
		if step > 32 {
			step = 32
		}
		c.cwnd += step
	}

	if c.cwnd < xqMinCWND {
		c.cwnd = xqMinCWND
	}
	maxCap := maxCWND
	if maxCap <= 0 || maxCap > xqMaxCWND {
		maxCap = xqMaxCWND
	}
	if c.maxWin < maxCap {
		maxCap = c.maxWin
	}
	if c.cwnd > maxCap {
		c.cwnd = maxCap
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
	c.epochAcked++
	c.tailProbed = false

	if c.capState == xqCapProbing && seq == c.probeSeq {
		c.wireCap = c.probeTargetWire
		c.probeIdx++
		if c.probeIdx >= len(xqUpwardWireSteps) {
			c.capState = xqCapLocked
		} else {
			c.capState = xqCapWarmup
		}
	}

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

func (c *xqConn) onPacketAndBuildReply(
	now time.Time,
	pkt xqPacket,
	qtype uint16,
	budget int,
	qnameWireLen int,
	hasOPT bool,
	piggybackWait time.Duration,
	activeSessions int,
) ([]byte, int, bool) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return xqResetReply(), xqBaseWireCap, false
	}
	c.lastActiveNano.Store(now.UnixNano())
	if pkt.Flags&xqFlagReset != 0 {
		c.closeLocked()
		c.mu.Unlock()
		return xqResetReply(), xqBaseWireCap, false
	}

	// 1. Process incoming ACK + SACK for server->client sender.
	c.onAckLocked(now, pkt.Ack, pkt.SackBase, pkt.SackBitmap)

	// 2. Process incoming DATA chunk into O(1) 4096-slot receive ring.
	if pkt.Flags&xqFlagData != 0 && len(pkt.Data) > 0 {
		c.lastRecvAt = now
		c.onChunkLocked(pkt.Seq, pkt.Data)
	}

	// 3. Update RTT-aware cwnd bounded by fair multi-user ceiling (zero impact for 1..20 users).
	fairCap := fairCWNDLimit(activeSessions)
	c.updateCWNDLocked(now, fairCap)

	// 4. Tiny handshake-only piggyback (never sleep during upload or active downloads!).
	if piggybackWait > 0 && c.ackedCnt < 2 && c.oooCount == 0 && c.sendBuf.Len() == 0 && len(c.retransQueue) == 0 && c.capState != xqCapProbing {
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

	// 5. Build downstream XQ packet.
	reply, effWireLimit := c.buildReplyLocked(now, qtype, budget, qnameWireLen, hasOPT, fairCap)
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

// onChunkLocked inserts an incoming client->server chunk in O(1) using the 4096-slot ring + bitset,
// matching libdnstt.so xq.(*Receiver).OnChunk + drain exactly.
func (c *xqConn) onChunkLocked(seq uint16, data []byte) {
	diff := int16(seq - c.rcvNext)
	if diff < 0 || int(diff) >= xqRcvRingSize {
		return
	}
	slot := int(seq & xqRcvRingMask)
	if diff == 0 {
		if c.oooRing[slot] != nil {
			c.drainOOOLocked()
			c.signalRead()
			return
		}
		if len(data) > c.recvBuf.Space() {
			return
		}
		c.recvBuf.Write(data)
		c.upBytes += int64(len(data))
		c.rcvNext++
		c.drainOOOLocked()
		c.signalRead()
		return
	}
	// Out-of-order chunk: store in ring slot and mark bitset.
	if c.oooRing[slot] != nil {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	c.oooRing[slot] = cp
	c.oooBits[slot>>3] |= 1 << uint(slot&7)
	if c.oooCount == 0 || int16(seq-c.oooMaxSeq) > 0 {
		c.oooMaxSeq = seq
	}
	c.oooCount++
	c.upBytes += int64(len(data))
}

func (c *xqConn) drainOOOLocked() {
	for c.oooCount > 0 {
		slot := int(c.rcvNext & xqRcvRingMask)
		chunk := c.oooRing[slot]
		if chunk == nil {
			break
		}
		if len(chunk) > c.recvBuf.Space() {
			break
		}
		c.recvBuf.Write(chunk)
		c.oooRing[slot] = nil
		c.oooBits[slot>>3] &^= 1 << uint(slot&7)
		c.oooCount--
		c.rcvNext++
	}
}

// buildSackLocked mirrors libdnstt.so xq.(*Receiver).AppendSack in O(nBytes) (~50ns, zero map lookups!).
func (c *xqConn) buildSackLocked(maxBytes int) (uint16, []byte) {
	if c.oooCount == 0 || maxBytes <= 0 {
		return 0, nil
	}
	if maxBytes > xqMaxSackBytes {
		maxBytes = xqMaxSackBytes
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
	bitOff := uint(start & 7)
	byteIdx := int((start & xqRcvRingMask) >> 3)
	byteMask := xqRcvBitmapBytes - 1
	for i := 0; i < nBytes; i++ {
		lo := c.oooBits[byteIdx] >> bitOff
		nextIdx := (byteIdx + 1) & byteMask
		var hi byte
		if bitOff > 0 {
			hi = c.oooBits[nextIdx] << (8 - bitOff)
		}
		bm[i] = lo | hi
		byteIdx = nextIdx
	}
	// Exact libdnstt.so xq.(*Receiver).AppendSack behavior:
	// Mask unused high bits in the final byte, and NEVER strip or drop zero bytes!
	// Every 0-bit inside [start..start+nBytes*8) explicitly triggers client RACK fast-retransmit
	// during upload burst losses.
	if remBits := bitsNeeded & 7; remBits > 0 && bitsNeeded < nBytes*8 {
		bm[nBytes-1] &= byte((1 << uint(remBits)) - 1)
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

func (c *xqConn) buildReplyLocked(now time.Time, qtype uint16, budget, qnameWireLen int, hasOPT bool, fairCap int) ([]byte, int) {
	effCWND := c.cwnd
	if fairCap > 0 && effCWND > fairCap {
		effCWND = fairCap
	}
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

	// Exact 1FTunnel 0.7.26 xq.(*Endpoint).Build reserve: maxPayload/10 when OOO upload SACK is active.
	sackReserve := 0
	if c.oooCount > 0 && maxPayload > 32 {
		sackReserve = maxPayload / 10
		if sackReserve < 3 {
			sackReserve = 0
		}
	}
	maxRetransData := maxPayload - 5
	maxData := maxRetransData - sackReserve
	if maxData < 1 && maxPayload >= 6 {
		maxData = maxRetransData
	}
	// Cap newly created chunks so every in-flight chunk remains retransmittable
	// even when the client switches immediately from short download polls (41B QNAME)
	// to full-length upload queries (255B QNAME) — prevents post-download upload deadlock!
	safeChunkData := maxData
	if uploadSafePay := maxRawPayload1FT(qtype, effWire, 255, hasOPT); uploadSafePay > 5 {
		uploadSafeData := uploadSafePay - 5
		if uploadSafeData >= 64 && uploadSafeData < safeChunkData {
			safeChunkData = uploadSafeData
		}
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
			break
		}
		if now.Sub(ch.sentAt) >= c.headRTOLocked(ch.sends) {
			if ch.sends >= 4 && c.wireCap > xqBaseWireCap {
				nextW := c.wireCap - 256
				if nextW < xqBaseWireCap {
					nextW = xqBaseWireCap
				}
				// Only shrink wireCap if the pending head chunk still fits at nextW (avoid self-deadlock).
				if nextMax := maxRawPayload1FT(qtype, nextW, 45, hasOPT) - 5; len(ch.data) <= nextMax {
					c.wireCap = nextW
					c.capState = xqCapLocked
				}
			}
			if len(ch.data) <= maxRetransData {
				ch.sentAt = now
				ch.sends++
				ch.queued = false
				c.lastSendAt = now
				c.txChunks++
				c.retrans++
				c.epochRetran++
				outSeq, outData, hasData = ch.seq, ch.data, true
				wantMore = c.inFlightCnt < effCWND && (c.sendBuf.Len() > 0 || len(c.retransQueue) > 0)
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
			if chosen == nil && len(ch.data) <= maxRetransData && now.Sub(ch.sentAt) >= rackThresh {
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
			c.epochRetran++
			outSeq, outData, hasData = chosenSeq, chosen.data, true
			wantMore = c.inFlightCnt < effCWND && (c.sendBuf.Len() > 0 || len(c.retransQueue) > 0)
		}
	}

	// 3. Priority 3: Manage active upward wire-size probe.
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
				wantMore = c.inFlightCnt < 4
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
				delete(c.inflight, c.probeSeq)
				c.sndNext = c.probeSeq
				if c.inFlightCnt > 0 {
					c.inFlightCnt--
				}
				c.sendBuf.PushFront(ch.data)
				c.capState = xqCapLocked
			}
		}
	}

	// 4. Priority 4: Send new chunk matching 1FTunnel 0.7.26 xq.(*Sender).nextWithLimit.
	// Never hard-block at effCWND (blocking sends ACK-only -> client debt=0 -> 500ms-1s download stutter).
	// Self-clock steadily via FlagData (+1 credit) / FlagData|FlagMore (+2 credits), and gently drain
	// only 1-in-8 replies if pipe overshoots effCWND+16.
	inFlightSpan := int(uint16(c.sndNext - c.sndUna))
	spanCap := xqMaxSpanChunks
	if c.maxWin*2-1 > 0 && c.maxWin*2-1 < spanCap {
		spanCap = c.maxWin*2 - 1
	}
	gentleDrain := false
	if c.inFlightCnt > effCWND+16 && c.inFlightCnt > 32 {
		c.drainTick++
		if (c.drainTick & 7) == 0 {
			gentleDrain = true
		}
	} else {
		c.drainTick = 0
	}
	if !hasData && !gentleDrain && c.capState != xqCapProbing && c.sendBuf.Len() > 0 && c.inFlightCnt < c.maxWin && inFlightSpan < spanCap {
		startedProbe := false
		if c.capState == xqCapWarmup && c.ackedCnt >= 4 && qnameWireLen <= 90 && c.oooCount == 0 {
			if targetWire, ok := c.nextProbeTargetLocked(budget); ok {
				probeMaxPay := maxRawPayload1FT(qtype, targetWire, qnameWireLen, hasOPT)
				probeDataLen := probeMaxPay - 5
				if probeDataLen > maxData+64 && c.sendBuf.Len() >= probeDataLen {
					chunkData := c.sendBuf.Take(probeDataLen)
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
					c.downBytes += int64(len(chunkData))
					outSeq, outData, hasData, wantMore = seq, chunkData, true, true
					replyWireLimit = targetWire
					maxPayload = probeMaxPay
					startedProbe = true
				}
			} else {
				c.capState = xqCapLocked
			}
		}

		if !startedProbe && safeChunkData >= 1 {
			chunkData := c.sendBuf.Take(safeChunkData)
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
			c.downBytes += int64(len(chunkData))
			outSeq, outData, hasData = seq, chunkData, true
			// BBR/Vegas FlagMore pacing:
			//   - FlagData + FlagMore (+2 credits): grow pipeline while inFlightCnt < cwnd
			//   - FlagData alone      (+1 credit) : hold exact steady pipeline at cwnd (NO ISP resolver flood!)
			wantMore = c.inFlightCnt < effCWND && (c.sendBuf.Len() > 0 || len(c.retransQueue) > 0)
		}
	}

	// 5. Priority 5: Tail Loss Probe.
	if !hasData && c.capState != xqCapProbing && !c.tailProbed && c.inFlightCnt > 0 && int16(c.sndNext-c.sndUna) > 0 &&
		now.Sub(c.lastSendAt) >= c.rackThresholdLocked() {
		for seq := c.sndNext - 1; int16(seq-c.sndUna) >= 0; seq-- {
			ch := c.inflight[seq]
			if ch == nil || ch.delivered {
				continue
			}
			if len(ch.data) <= maxRetransData {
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

	// Paced poll keep-alive when cwnd/span-limited with pending work:
	// Prevents the client from draining its poll pipeline to 0 and entering
	// 200ms-1s idle backoff sleep (the download "stop-and-resume" stall).
	if !hasData && !gentleDrain && !wantMore && (c.sendBuf.Len() > 0 || len(c.retransQueue) > 0 || c.inFlightCnt > 0) {
		keepGap := 15 * time.Millisecond
		if c.hasRTT && c.minRTT > 0 {
			keepGap = c.minRTT / 4
			if keepGap < 8*time.Millisecond {
				keepGap = 8 * time.Millisecond
			}
			if keepGap > 25*time.Millisecond {
				keepGap = 25 * time.Millisecond
			}
		}
		if c.lastKeepAliveMore.IsZero() || now.Sub(c.lastKeepAliveMore) >= keepGap {
			wantMore = true
			c.lastKeepAliveMore = now
		}
	}

	if hasData {
		pkt.Flags |= xqFlagData
		pkt.Seq = outSeq
		pkt.Data = outData
	}

	// Exact 1FTunnel 0.7.26 xq.(*Endpoint).Build: allow up to full 255-byte (2040-bit) SACK
	// even when piggybacking on small FlagData control frames during 10+ Mbps uploads.
	if c.oooCount > 0 {
		used := 3
		if pkt.Flags&xqFlagData != 0 {
			used += 2 + len(pkt.Data)
		}
		remForSack := maxPayload - used - 3
		if remForSack > xqMaxSackBytes {
			remForSack = xqMaxSackBytes
		}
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
		if c.recvBuf.Len() > 0 {
			n := c.recvBuf.Read(p)
			// Drain any OOO chunks that were waiting on recvBuf space.
			if c.oooCount > 0 {
				c.drainOOOLocked()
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
		if c.sendBuf.Space() > 0 {
			n := c.sendBuf.Write(p)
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
		c.closedFlag.Store(true)
		close(c.closedCh)
		// Release session buffers & ring references immediately so GC reclaims RAM at 100+ users.
		c.sendBuf.Reset()
		c.recvBuf.Reset()
		c.inflight = nil
		c.retransQueue = nil
		for i := range c.oooRing {
			c.oooRing[i] = nil
		}
		c.oooCount = 0
		c.inFlightCnt = 0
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
	if c.closedFlag.Load() {
		return true
	}
	return now.UnixNano()-c.lastActiveNano.Load() > int64(timeout)
}

func (c *xqConn) lastActivity() time.Time {
	return time.Unix(0, c.lastActiveNano.Load())
}

// maybeShrinkBuffers shrinks idle send/recv ring buffers back to 16 KiB only after
// >=5s without data transfer in that direction, so active transfers have zero churn.
func (c *xqConn) maybeShrinkBuffers(now time.Time) {
	if c.closedFlag.Load() {
		return
	}
	c.mu.Lock()
	if !c.closed {
		if c.sendBuf.Len() == 0 && (c.lastSendAt.IsZero() || now.Sub(c.lastSendAt) >= xqShrinkIdleAfter) {
			c.sendBuf.ShrinkIfEmpty(xqShrinkBufThresh, xqInitBufCap)
		}
		if c.recvBuf.Len() == 0 && c.oooCount == 0 && (c.lastRecvAt.IsZero() || now.Sub(c.lastRecvAt) >= xqShrinkIdleAfter) {
			c.recvBuf.ShrinkIfEmpty(xqShrinkBufThresh, xqInitBufCap)
		}
	}
	c.mu.Unlock()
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
