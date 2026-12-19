package server

import (
	"dnsvlesslite/turbotunnel"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxPeerOutgoingQueue  = 1024
	noiseMaxOutgoingQueue = maxPeerOutgoingQueue
	maxPeerStash          = 64
)

type peer struct {
	id            turbotunnel.ClientID
	last          atomic.Int64
	authenticated atomic.Bool
	isNoise       atomic.Bool
	deemMode      atomic.Bool
	budget        atomic.Int32
	kcpMTU        atomic.Int32
	qtype         atomic.Uint32
	outgoing      chan []byte
	send          sync.Mutex
	stash         [][]byte
	stashFails    int
}
type tagged struct {
	data []byte
	id   turbotunnel.ClientID
}
type packetHub struct {
	mu       sync.Mutex
	peers    map[turbotunnel.ClientID]*peer
	maxPeers int
	incoming chan tagged
	done     chan struct{}
	once     sync.Once
	drops    atomic.Int64
}

func newHub(maxPeers int) *packetHub {
	if maxPeers < 32 {
		maxPeers = 32
	}
	return &packetHub{
		peers:    make(map[turbotunnel.ClientID]*peer),
		maxPeers: maxPeers,
		incoming: make(chan tagged, 16384),
		done:     make(chan struct{}),
	}
}

func (h *packetHub) get(id turbotunnel.ClientID, create bool) *peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.peers[id]
	now := time.Now().UnixNano()
	if p == nil && create {
		for key, old := range h.peers {
			if now-old.last.Load() > int64(120*time.Second) {
				delete(h.peers, key)
			}
		}
		if len(h.peers) >= h.maxPeers {
			return nil
		}
		p = &peer{id: id, outgoing: make(chan []byte, maxPeerOutgoingQueue)}
		h.peers[id] = p
	}
	if p != nil {
		p.last.Store(now)
	}
	return p
}

func (h *packetHub) feed(p *peer, b []byte) {
	select {
	case <-h.done:
		return
	default:
	}
	select {
	case h.incoming <- tagged{append([]byte(nil), b...), p.id}:
	default:
		h.drops.Add(1)
	}
}

func (h *packetHub) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-h.done:
		return 0, nil, net.ErrClosed
	case p := <-h.incoming:
		return copy(b, p.data), p.id, nil
	}
}

func (h *packetHub) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-h.done:
		return 0, net.ErrClosed
	default:
	}
	id, ok := addr.(turbotunnel.ClientID)
	if !ok {
		return 0, errors.New("invalid tunnel peer")
	}
	p := h.get(id, false)
	if p == nil {
		return len(b), nil
	}
	if len(p.outgoing) >= maxPeerOutgoingQueue {
		h.drops.Add(1)
		return len(b), nil
	}
	select {
	case p.outgoing <- append([]byte(nil), b...):
	default:
		h.drops.Add(1)
	}
	return len(b), nil
}

func (h *packetHub) Close() error                     { h.once.Do(func() { close(h.done) }); return nil }
func (h *packetHub) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (h *packetHub) SetDeadline(time.Time) error      { return errors.New("deadline unsupported") }
func (h *packetHub) SetReadDeadline(time.Time) error  { return errors.New("deadline unsupported") }
func (h *packetHub) SetWriteDeadline(time.Time) error { return errors.New("deadline unsupported") }
