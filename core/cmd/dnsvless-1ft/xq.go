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

	xqMaxWindowChunks = 2048
	xqMaxSendBuffer   = 4 * 1024 * 1024
	xqMaxRecvBuffer   = 4 * 1024 * 1024
	xqMaxOOOChunks    = 2048
	xqDefaultRTO      = 350 * time.Millisecond
	xqMinRTO          = 120 * time.Millisecond
	xqMaxRTO          = 1500 * time.Millisecond
)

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
	sacked      bool
	passedBy    int
	retries     int
}

type xqConn struct {
	id         turbotunnel.ClientID
	localAddr  net.Addr
	remoteAddr net.Addr

	mu         sync.Mutex
	closed     bool
	lastActive time.Time
	srtt       time.Duration
	rto        time.Duration

	// Sender (server -> client)
	sndUna   uint16
	sndNext  uint16
	inflight map[uint16]*xqSentChunk
	sendBuf  []byte
	maxWin   int

	// Receiver (client -> server)
	rcvNext    uint16
	ooo        map[uint16][]byte
	oooMaxSeq  uint16
	sackCursor uint16
	recvBuf    []byte

	readSignal    chan struct{}
	writeSignal   chan struct{}
	sendReady     chan struct{}
	closedCh      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
}

func newXQConn(id turbotunnel.ClientID, localAddr net.Addr, maxWin int) *xqConn {
	if maxWin < 64 {
		maxWin = 512
	}
	if maxWin > xqMaxWindowChunks {
		maxWin = xqMaxWindowChunks
	}
	return &xqConn{
		id:          id,
		localAddr:   localAddr,
		remoteAddr:  id,
		lastActive:  time.Now(),
		rto:         xqDefaultRTO,
		inflight:    make(map[uint16]*xqSentChunk, 256),
		ooo:         make(map[uint16][]byte, 64),
		maxWin:      maxWin,
		readSignal:  make(chan struct{}, 1),
		writeSignal: make(chan struct{}, 1),
		sendReady:   make(chan struct{}, 1),
		closedCh:    make(chan struct{}),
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

func (c *xqConn) hasImmediateDownstreamLocked(now time.Time) bool {
	if len(c.sendBuf) > 0 {
		return true
	}
	if len(c.inflight) > 0 {
		rto := c.rto
		if rto < xqMinRTO {
			rto = xqMinRTO
		}
		fastDelay := c.srtt / 2
		if fastDelay < 40*time.Millisecond {
			fastDelay = 40 * time.Millisecond
		}
		scanned := 0
		for seq := c.sndUna; int16(c.sndNext-seq) > 0 && scanned < c.maxWin; seq++ {
			scanned++
			ch, ok := c.inflight[seq]
			if !ok || ch.sacked {
				continue
			}
			age := now.Sub(ch.sentAt)
			if (ch.passedBy >= 2 && age >= fastDelay) || age >= rto {
				return true
			}
		}
	}
	return false
}

func (c *xqConn) onPacketAndBuildReply(now time.Time, pkt xqPacket, maxPayload int, piggybackWait time.Duration) ([]byte, bool) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return xqResetReply(), false
	}
	c.lastActive = now
	if pkt.Flags&xqFlagReset != 0 {
		c.closeLocked()
		c.mu.Unlock()
		return xqResetReply(), false
	}

	// 1. Process incoming ACK + SACK for server->client sender.
	c.onAckLocked(now, pkt.Ack, pkt.SackBase, pkt.SackBitmap)

	// 2. Process incoming DATA chunk for client->server receiver.
	if pkt.Flags&xqFlagData != 0 && len(pkt.Data) > 0 {
		c.onChunkLocked(pkt.Seq, pkt.Data)
	}

	// 3. Brief piggyback wait (only if no downstream data is queued yet) so Noise handshake
	//    responses and fast interactive replies ride back on the same DNS query without extra RTT.
	if piggybackWait > 0 && !c.hasImmediateDownstreamLocked(now) {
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
			return xqResetReply(), false
		}
		now = time.Now()
	}

	// 4. Build downstream XQ packet (ACK + optional DATA + optional SACK + FlagMore).
	reply := c.buildReplyLocked(now, maxPayload)
	c.mu.Unlock()
	return reply, true
}

func (c *xqConn) onAckLocked(now time.Time, ack uint16, sackBase uint16, sackBitmap []byte) {
	acked := false
	for int16(ack-c.sndUna) > 0 && int16(c.sndNext-c.sndUna) > 0 {
		if ch, ok := c.inflight[c.sndUna]; ok {
			if ch.retries == 0 {
				rtt := now.Sub(ch.firstSentAt)
				if rtt > 0 && rtt < 10*time.Second {
					if c.srtt == 0 {
						c.srtt = rtt
					} else {
						c.srtt = (7*c.srtt + rtt) / 8
					}
					rto := c.srtt * 2
					if rto < xqMinRTO {
						rto = xqMinRTO
					}
					if rto > xqMaxRTO {
						rto = xqMaxRTO
					}
					c.rto = rto
				}
			}
			delete(c.inflight, c.sndUna)
			acked = true
		}
		c.sndUna++
	}

	if len(sackBitmap) > 0 {
		var highestSacked uint16
		hasSacked := false
		for bi, b := range sackBitmap {
			if b == 0 {
				continue
			}
			for bit := 0; bit < 8; bit++ {
				if b&(1<<uint(bit)) == 0 {
					continue
				}
				seq := sackBase + uint16(bi*8+bit)
				if int16(seq-c.sndUna) >= 0 && int16(c.sndNext-seq) > 0 {
					if ch, ok := c.inflight[seq]; ok && !ch.sacked {
						ch.sacked = true
						acked = true
					}
					if !hasSacked || int16(seq-highestSacked) > 0 {
						highestSacked = seq
						hasSacked = true
					}
				}
			}
		}
		for int16(c.sndNext-c.sndUna) > 0 {
			ch, ok := c.inflight[c.sndUna]
			if ok && !ch.sacked {
				break
			}
			delete(c.inflight, c.sndUna)
			c.sndUna++
			acked = true
		}
		if hasSacked {
			for seq := c.sndUna; int16(highestSacked-seq) > 0; seq++ {
				if ch, ok := c.inflight[seq]; ok && !ch.sacked {
					ch.passedBy++
				}
			}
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

func (c *xqConn) buildReplyLocked(now time.Time, maxPayload int) []byte {
	pkt := xqPacket{
		Ack: c.rcvNext,
	}
	if maxPayload < 3 {
		return pkt.appendTo(make([]byte, 0, 3))
	}

	sackReserve := 0
	if len(c.ooo) > 0 && maxPayload > 32 {
		sackReserve = 12
		if maxPayload < 80 {
			sackReserve = 6
		}
	}
	maxData := maxPayload - 5 - sackReserve
	if maxData < 1 && maxPayload >= 6 {
		maxData = maxPayload - 5
		sackReserve = 0
	}

	var chosen *xqSentChunk
	var retransmitExtra bool
	if maxData >= 1 && len(c.inflight) > 0 {
		rto := c.rto
		if rto < xqMinRTO {
			rto = xqMinRTO
		}
		fastDelay := c.srtt / 2
		if fastDelay < 40*time.Millisecond {
			fastDelay = 40 * time.Millisecond
		}
		scanned := 0
		for seq := c.sndUna; int16(c.sndNext-seq) > 0 && scanned < c.maxWin; seq++ {
			scanned++
			ch, ok := c.inflight[seq]
			if !ok || ch.sacked {
				continue
			}
			age := now.Sub(ch.sentAt)
			needFast := ch.passedBy >= 2 && age >= fastDelay
			needRTO := age >= rto
			if !needFast && !needRTO {
				continue
			}
			if len(ch.data) <= maxPayload-5 {
				if chosen == nil {
					chosen = ch
				} else {
					retransmitExtra = true
					break
				}
			} else {
				// Chunk needs a shorter poll query to fit; request immediate poll via FlagMore.
				retransmitExtra = true
			}
		}
	}

	if chosen != nil {
		chosen.sentAt = now
		chosen.passedBy = 0
		chosen.retries++
		pkt.Flags |= xqFlagData
		pkt.Seq = chosen.seq
		pkt.Data = chosen.data
	} else if maxData >= 1 && len(c.sendBuf) > 0 {
		inFlightSpan := int(uint16(c.sndNext - c.sndUna))
		if inFlightSpan < c.maxWin {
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
			c.inflight[seq] = &xqSentChunk{
				seq:         seq,
				data:        chunkData,
				sentAt:      now,
				firstSentAt: now,
			}
			pkt.Flags |= xqFlagData
			pkt.Seq = seq
			pkt.Data = chunkData
			c.signalWrite()
		}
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

	if len(c.sendBuf) > 0 || retransmitExtra {
		pkt.Flags |= xqFlagMore
	}

	return pkt.appendTo(make([]byte, 0, maxPayload))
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
