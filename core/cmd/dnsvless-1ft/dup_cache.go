package main

import (
	"dnsvlesslite/dns"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dupShardCount = 64
	dupShardCap   = 512 // 64 * 512 = 32768 cached queries (100+ users ready)
	dupEntryTTL   = 1500 * time.Millisecond
)

type dupEntry struct {
	keyHash      uint64
	qtype        uint16
	qname        string
	qnameWireLen int
	wire         []byte
	expNano      int64
}

type dupShard struct {
	mu      sync.Mutex
	ring    [dupShardCap]dupEntry
	byKey   map[string]int
	nextIdx int
}

// dupQueryCache caches recent DNS responses keyed by (QTYPE, lowercase QNAME)
// so resolver retries receive the exact same answer while strictly preserving
// the incoming query's 2-byte DNS ID, RD flag bit, AND exact 0x20 QNAME casing.
type dupQueryCache struct {
	shards [dupShardCount]dupShard
	hits   atomic.Int64
}

func newDupQueryCache() *dupQueryCache {
	c := &dupQueryCache{}
	for i := range c.shards {
		c.shards[i].byKey = make(map[string]int, dupShardCap)
	}
	return c
}

func makeDupKey(qtype uint16, name dns.Name) (string, uint64, int) {
	total := 2
	qnameWireLen := 1 // root 0x00
	for _, lbl := range name {
		total += 1 + len(lbl)
		qnameWireLen += 1 + len(lbl)
	}
	buf := make([]byte, total)
	binary.BigEndian.PutUint16(buf[:2], qtype)
	off := 2
	var h uint64 = 14695981039346656037 // FNV-1a 64-bit
	h ^= uint64(buf[0])
	h *= 1099511628211
	h ^= uint64(buf[1])
	h *= 1099511628211
	for _, lbl := range name {
		buf[off] = byte(len(lbl))
		h ^= uint64(buf[off])
		h *= 1099511628211
		off++
		for _, ch := range lbl {
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			buf[off] = ch
			h ^= uint64(ch)
			h *= 1099511628211
			off++
		}
	}
	return string(buf), h, qnameWireLen
}

// Lookup returns a cached wire response updated with the incoming query's exact
// DNS ID, RD flag (bit 8), and 0x20-randomized Question QNAME bytes.
func (c *dupQueryCache) Lookup(qtype uint16, name dns.Name, queryID, queryFlags uint16, rawQuery []byte, nowNano int64) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	key, h, qnameWireLen := makeDupKey(qtype, name)
	sh := &c.shards[h&(dupShardCount-1)]
	sh.mu.Lock()
	idx, ok := sh.byKey[key]
	if !ok {
		sh.mu.Unlock()
		return nil, false
	}
	ent := &sh.ring[idx]
	if ent.expNano < nowNano || ent.qname != key || len(ent.wire) < 12+qnameWireLen || ent.qnameWireLen != qnameWireLen {
		delete(sh.byKey, key)
		sh.mu.Unlock()
		return nil, false
	}
	out := make([]byte, len(ent.wire))
	copy(out, ent.wire)
	sh.mu.Unlock()

	// Update DNS ID, sync RD bit (0x0100), and copy exact incoming 0x20 QNAME bytes!
	// Because Answer RRs use compression pointer 0xc00c -> offset 12, this fixes BOTH
	// Question and Answer name casing in one copy.
	binary.BigEndian.PutUint16(out[:2], queryID)
	flags := binary.BigEndian.Uint16(out[2:4])
	flags = (flags &^ 0x0100) | (queryFlags & 0x0100)
	binary.BigEndian.PutUint16(out[2:4], flags)
	if len(rawQuery) >= 12+qnameWireLen {
		copy(out[12:12+qnameWireLen], rawQuery[12:12+qnameWireLen])
	}
	c.hits.Add(1)
	return out, true
}

func (c *dupQueryCache) Store(qtype uint16, name dns.Name, wire []byte, nowNano int64) {
	if c == nil || len(wire) < 12 {
		return
	}
	key, h, qnameWireLen := makeDupKey(qtype, name)
	if len(wire) < 12+qnameWireLen {
		return
	}
	cp := make([]byte, len(wire))
	copy(cp, wire)
	exp := nowNano + int64(dupEntryTTL)

	sh := &c.shards[h&(dupShardCount-1)]
	sh.mu.Lock()
	if idx, exists := sh.byKey[key]; exists {
		sh.ring[idx].wire = cp
		sh.ring[idx].qnameWireLen = qnameWireLen
		sh.ring[idx].expNano = exp
		sh.mu.Unlock()
		return
	}
	slot := sh.nextIdx
	sh.nextIdx = (sh.nextIdx + 1) & (dupShardCap - 1)
	old := &sh.ring[slot]
	if old.qname != "" {
		if curIdx, ok := sh.byKey[old.qname]; ok && curIdx == slot {
			delete(sh.byKey, old.qname)
		}
	}
	sh.ring[slot] = dupEntry{
		keyHash:      h,
		qtype:        qtype,
		qname:        key,
		qnameWireLen: qnameWireLen,
		wire:         cp,
		expNano:      exp,
	}
	sh.byKey[key] = slot
	sh.mu.Unlock()
}

// PurgeExpired clears expired wire slices from all shards so RAM returns to baseline after busy bursts.
func (c *dupQueryCache) PurgeExpired(nowNano int64) {
	if c == nil {
		return
	}
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		for idx := range sh.ring {
			ent := &sh.ring[idx]
			if ent.wire != nil && ent.expNano < nowNano {
				if curIdx, ok := sh.byKey[ent.qname]; ok && curIdx == idx {
					delete(sh.byKey, ent.qname)
				}
				*ent = dupEntry{}
			}
		}
		sh.mu.Unlock()
	}
}
