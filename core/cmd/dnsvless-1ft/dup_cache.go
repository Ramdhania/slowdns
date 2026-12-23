package main

import (
	"dnsvlesslite/dns"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dupShardCount = 16
	dupShardCap   = 256 // 16 * 256 = 4096 cached queries
	dupEntryTTL   = 3 * time.Second
)

type dupEntry struct {
	keyHash uint64
	qtype   uint16
	qname   string
	wire    []byte
	expNano int64
}

type dupShard struct {
	mu      sync.Mutex
	ring    [dupShardCap]dupEntry
	byKey   map[string]int
	nextIdx int
}

// dupQueryCache caches recent DNS responses keyed by (QTYPE, lowercase QNAME)
// so resolver retries receive the exact same answer (with updated 2-byte DNS ID)
// without consuming a new tunnel chunk, matching v6.6 sc-fast22 scDupTable.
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

func makeDupKey(qtype uint16, name dns.Name) (string, uint64) {
	total := 2
	for _, lbl := range name {
		total += 1 + len(lbl)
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
	return string(buf), h
}

func (c *dupQueryCache) Lookup(qtype uint16, name dns.Name, queryID uint16, nowNano int64) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	key, h := makeDupKey(qtype, name)
	sh := &c.shards[h&(dupShardCount-1)]
	sh.mu.Lock()
	idx, ok := sh.byKey[key]
	if !ok {
		sh.mu.Unlock()
		return nil, false
	}
	ent := &sh.ring[idx]
	if ent.expNano < nowNano || ent.qname != key || len(ent.wire) < 12 {
		delete(sh.byKey, key)
		sh.mu.Unlock()
		return nil, false
	}
	out := make([]byte, len(ent.wire))
	copy(out, ent.wire)
	sh.mu.Unlock()

	binary.BigEndian.PutUint16(out[:2], queryID)
	c.hits.Add(1)
	return out, true
}

func (c *dupQueryCache) Store(qtype uint16, name dns.Name, wire []byte, nowNano int64) {
	if c == nil || len(wire) < 12 {
		return
	}
	key, h := makeDupKey(qtype, name)
	cp := make([]byte, len(wire))
	copy(cp, wire)
	exp := nowNano + int64(dupEntryTTL)

	sh := &c.shards[h&(dupShardCount-1)]
	sh.mu.Lock()
	if idx, exists := sh.byKey[key]; exists {
		sh.ring[idx].wire = cp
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
		keyHash: h,
		qtype:   qtype,
		qname:   key,
		wire:    cp,
		expNano: exp,
	}
	sh.byKey[key] = slot
	sh.mu.Unlock()
}
