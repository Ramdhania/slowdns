package server

import (
	"bytes"
	"dnsvlesslite/dns"
	"dnsvlesslite/turbotunnel"
	"encoding/base32"
	"encoding/binary"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func supported(q uint16) bool {
	switch q {
	case 1, 5, 10, 16, 28, 48, 64, 65, 99, 256, 257:
		return true
	}
	return false
}

// fallbackType picks a qtype the server can always encode when the requested
// qtype is not supported. TXT (16) is the most widely forwarded record type
// by DNS resolvers, so it is the safest fallback for tunnel data.
func fallbackType() uint16 { return 16 }

func encodeRData(q uint16, p []byte) []byte {
	switch q {
	case 10: // NULL: raw binary payload
		return p
	case 16, 99: // TXT / SPF: length-prefixed raw binary chunks (0x00 when empty)
		return dns.EncodeRDataTXT(p)
	case 48: // DNSKEY (App MaxDNS MAX/dnskey): flags=257(0x0101), proto=3, algo=8(RSASHA256) + raw binary payload
		data := make([]byte, 4+len(p))
		data[0] = 0x01
		data[1] = 0x01
		data[2] = 0x03
		data[3] = 0x08
		copy(data[4:], p)
		return data
	case 256: // URI (App MaxDNS): priority=10(0x000a), weight=1(0x0001) + raw binary payload
		data := make([]byte, 4+len(p))
		data[0] = 0x00
		data[1] = 0x0a
		data[2] = 0x00
		data[3] = 0x01
		copy(data[4:], p)
		return data
	case 257: // CAA (App MaxDNS MAX/CUSTOM/caa): flags=0, taglen=1, tag="x" + raw binary payload
		data := make([]byte, 3+len(p))
		data[0] = 0x00
		data[1] = 0x01
		data[2] = 'x'
		copy(data[3:], p)
		return data
	}
	return nil
}

// encodeRDataDeem encodes DNS RDATA matching nus.hackdeem.biz.id for App DeemXray & DnsVlessL (dx.<domain>).
func encodeRDataDeem(q uint16, p []byte) []byte {
	switch q {
	case 10: // NULL: raw binary payload
		return p
	case 16, 99: // TXT / SPF: length-prefixed raw binary chunks (0x00 when empty)
		return dns.EncodeRDataTXT(p)
	case 48: // DNSKEY (DeemXray/hackdeem): flags=0, proto=3, algo=0 + raw binary payload
		data := make([]byte, 4+len(p))
		data[0] = 0x00
		data[1] = 0x00
		data[2] = 0x03
		data[3] = 0x00
		copy(data[4:], p)
		return data
	case 256: // URI (DeemXray/hackdeem): priority=10(0x000a), weight=1(0x0001) + TXT-framed UPPERCASE base32
		txt := dns.EncodeRDataTXT([]byte(b32.EncodeToString(p)))
		data := make([]byte, 4+len(txt))
		data[0] = 0x00
		data[1] = 0x0a
		data[2] = 0x00
		data[3] = 0x01
		copy(data[4:], txt)
		return data
	case 257: // CAA (DeemXray/hackdeem): flags=0, taglen=5, tag="issue" + UPPERCASE base32
		enc := b32.EncodeToString(p)
		data := make([]byte, 7+len(enc))
		data[0] = 0x00
		data[1] = 0x05
		copy(data[2:7], "issue")
		copy(data[7:], enc)
		return data
	}
	return encodeRData(q, p)
}

func encodeBase32DomainName(p []byte, zone dns.Name) []byte {
	enc := strings.ToLower(b32.EncodeToString(p))
	var b []byte
	for len(enc) > 0 {
		n := len(enc)
		if n > 63 {
			n = 63
		}
		b = append(b, byte(n))
		b = append(b, enc[:n]...)
		enc = enc[n:]
	}
	return append(b, wireName(zone)...)
}

func (s *Server) encodeAnswers(qname dns.Name, q uint16, p []byte, deemMode bool) []dns.RR {
	if deemMode {
		switch q {
		case 10, 16, 48, 99, 256, 257:
			return []dns.RR{{Name: qname, Type: q, Class: 1, TTL: 60, Data: encodeRDataDeem(q, p)}}
		}
	}
	switch q {
	case 28: // AAAA (1FTunnel/dnstt format): 2-byte big-endian length prefix + multi-record (1B seq + 15B data)
		buf := make([]byte, 2+len(p))
		binary.BigEndian.PutUint16(buf[:2], uint16(len(p)))
		copy(buf[2:], p)
		var out []dns.RR
		for seq, off := 0, 0; off < len(buf) && seq < 256; seq, off = seq+1, off+15 {
			rec := make([]byte, 16)
			rec[0] = byte(seq)
			copy(rec[1:], buf[off:])
			out = append(out, dns.RR{Name: qname, Type: 28, Class: 1, TTL: 60, Data: rec})
		}
		return out

	case 1: // A (1FTunnel/dnstt format): 2-byte big-endian length prefix + multi-record (1B seq + 3B data)
		buf := make([]byte, 2+len(p))
		binary.BigEndian.PutUint16(buf[:2], uint16(len(p)))
		copy(buf[2:], p)
		var out []dns.RR
		for seq, off := 0, 0; off < len(buf) && seq < 256; seq, off = seq+1, off+3 {
			rec := make([]byte, 4)
			rec[0] = byte(seq)
			copy(rec[1:], buf[off:])
			out = append(out, dns.RR{Name: qname, Type: 1, Class: 1, TTL: 60, Data: rec})
		}
		return out

	case 5: // CNAME: base32 labels + zone
		return []dns.RR{{Name: qname, Type: 5, Class: 1, TTL: 0, Data: encodeBase32DomainName(p, s.zone)}}

	case 64, 65: // SVCB & HTTPS (1FT2 mode): RFC 9460 ServiceMode (prio=1, target=".", SvcParamKey=0xff00, uint16 len, raw payload)
		data := make([]byte, 7+len(p))
		data[0] = 0x00
		data[1] = 0x01
		data[2] = 0x00
		data[3] = 0xff
		data[4] = 0x00
		binary.BigEndian.PutUint16(data[5:7], uint16(len(p)))
		copy(data[7:], p)
		return []dns.RR{{Name: qname, Type: q, Class: 1, TTL: 60, Data: data}}

	default:
		return []dns.RR{{Name: qname, Type: q, Class: 1, TTL: 60, Data: encodeRData(q, p)}}
	}
}

func wireName(n dns.Name) []byte {
	var b []byte
	for _, label := range n {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

func (s *Server) soa() dns.RR {
	n, _ := dns.ParseName("hostmaster." + s.cfg.Domain)
	b := append(wireName(s.nameserver), wireName(n)...)
	for _, v := range []uint32{1, 3600, 600, 86400, 0} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return dns.RR{Name: s.zone, Type: 6, Class: 1, TTL: 0, Data: b}
}

func upstream(q dns.Name, zone dns.Name) (turbotunnel.ClientID, [][]byte, bool) {
	id, packets, _, ok := upstreamWithMode(q, zone)
	return id, packets, ok
}

func upstreamWithMode(q dns.Name, zone dns.Name) (turbotunnel.ClientID, [][]byte, bool, bool) {
	var id turbotunnel.ClientID
	prefix, ok := q.TrimSuffix(zone)
	if !ok || len(prefix) == 0 {
		return id, nil, false, false
	}
	deemMode := false
	if len(prefix) >= 2 && bytes.EqualFold(prefix[len(prefix)-1], []byte("dx")) {
		deemMode = true
		prefix = prefix[:len(prefix)-1]
	}
	encoded := bytes.ToUpper(bytes.Join(prefix, nil))
	if len(encoded) > 400 {
		return id, nil, deemMode, false
	}
	decoded, e := b32.DecodeString(string(encoded))
	if e != nil || len(decoded) < 9 {
		return id, nil, deemMode, false
	}
	copy(id[:], decoded[:8])
	b := decoded[8:]
	var packets [][]byte
	for len(b) > 0 {
		n := int(b[0])
		b = b[1:]
		if n >= 224 {
			n -= 224
			if n > len(b) {
				return id, nil, deemMode, false
			}
			b = b[n:]
			continue
		}
		if n > len(b) {
			return id, nil, deemMode, false
		}
		p := b[:n]
		b = b[n:]
		if len(p) < 24 || p[4] < 81 || p[4] > 84 {
			return id, nil, deemMode, false
		}
		// Check every concatenated KCP segment's declared payload length.
		remaining := p
		for len(remaining) > 0 {
			if len(remaining) < 24 || remaining[4] < 81 || remaining[4] > 84 {
				return id, nil, deemMode, false
			}
			l := int(binary.LittleEndian.Uint32(remaining[20:24]))
			if l > len(remaining)-24 {
				return id, nil, deemMode, false
			}
			remaining = remaining[24+l:]
		}
		packets = append(packets, p)
	}
	return id, packets, deemMode, true
}

func (s *Server) response(query []byte, tcp bool) []byte {
	m, e := dns.MessageFromWireFormat(query)
	if e != nil || m.Flags&0x8000 != 0 {
		return nil
	}
	budget := 512
	r := dns.Message{ID: m.ID, Flags: 0x8000 | (m.Flags & 0x0100), Question: m.Question}
	send := func() []byte {
		b, e := r.WireFormat()
		if e != nil {
			return nil
		}
		return b
	}
	finish := func() []byte {
		wire := send()
		if len(wire) > budget {
			r.Flags |= 0x0200
			r.Answer = nil
			r.Authority = nil
			wire = send()
		}
		return wire
	}
	if len(m.Question) != 1 || m.Opcode() != 0 {
		r.Flags |= 1
		r.Question = nil
		return finish()
	}
	q := m.Question[0]
	_, inside := q.Name.TrimSuffix(s.zone)
	if !inside {
		r.Flags |= 5
		return finish()
	}
	r.Flags |= 0x0400
	if q.Class != 1 {
		r.Flags |= 4
		return finish()
	}
	opt := false
	for _, rr := range m.Additional {
		if rr.Type == 41 {
			if opt {
				r.Flags |= 1
				return finish()
			}
			opt = true
			if rr.TTL>>16&255 != 0 {
				r.Additional = []dns.RR{{Type: 41, Class: uint16(s.cfg.MaxUDP), TTL: 0x01000000}}
				return finish()
			}
			budget = int(rr.Class)
			if budget < 512 {
				budget = 512
			}
		}
	}
	if budget > s.cfg.MaxUDP || tcp {
		budget = s.cfg.MaxUDP
	}
	if opt {
		r.Additional = []dns.RR{{Type: 41, Class: uint16(s.cfg.MaxUDP)}}
	}
	if bytes.EqualFold(bytes.Join(q.Name, []byte{'.'}), bytes.Join(s.zone, []byte{'.'})) {
		if q.Type == 2 {
			r.Answer = []dns.RR{{Name: s.zone, Type: 2, Class: 1, TTL: 60, Data: wireName(s.nameserver)}}
		} else if q.Type == 6 {
			r.Answer = []dns.RR{s.soa()}
		} else {
			r.Authority = []dns.RR{s.soa()}
		}
		return finish()
	}
	effType := q.Type
	if !supported(effType) {
		effType = fallbackType()
	}
	id, packets, deemMode, ok := upstreamWithMode(q.Name, s.zone)
	if !ok {
		r.Flags |= 3
		return finish()
	}
	p := s.hub.get(id, len(packets) > 0)
	if p == nil {
		r.Answer = s.encodeAnswers(q.Name, effType, nil, deemMode)
		return finish()
	}
	for _, packet := range packets {
		s.hub.feed(p, packet)
	}
	if !tcp && budget > 0 {
		p.budget.Store(int32(budget))
	}
	rt := s.CurrentTuning()
	// Cap UDP DNS answers at live rt.UDPCap (default 1024B on 1232B configs)
	// to avoid silent >1050B UDP drops on mobile operator resolvers while still
	// packing 2x450B KCP segments cleanly into short poll answers.
	if !tcp && s.cfg.MaxUDP <= 1232 && rt.UDPCap >= MinUDPCap && budget > rt.UDPCap {
		budget = rt.UDPCap
	}
	p.qtype.Store(uint32(effType))
	p.deemMode.Store(deemMode)
	// Never hold the state-map lock while waiting for KCP output.
	p.send.Lock()
	defer p.send.Unlock()
	if !p.authenticated.Load() && budget > 512 {
		budget = 512
	}
	payload := make([]byte, 0, budget)
	waited := false
	popStash := func() []byte {
		if len(p.stash) == 0 {
			return nil
		}
		pkt := p.stash[0]
		p.stash[0] = nil
		p.stash = p.stash[1:]
		if len(p.stash) == 0 {
			p.stash = nil
		}
		return pkt
	}
	pushFrontStash := func(pkt []byte) {
		if len(p.stash) >= maxPeerStash {
			s.hub.drops.Add(1)
			return
		}
		p.stash = append([][]byte{pkt}, p.stash...)
	}
	for {
		packet := popStash()
		if packet == nil {
			select {
			case packet = <-p.outgoing:
			default:
				if len(payload) > 0 {
					r.Answer = s.encodeAnswers(q.Name, effType, payload, deemMode)
					return finish()
				}
				// Piggyback ACK (default 10 ms, live-tunable 0..20 ms): when this query
				// carried an upstream KCP packet, wait briefly OUTSIDE p.send.Lock() so
				// KCP ACK / fast replies ride the same DNS round-trip without blocking polls.
				if !waited && len(packets) > 0 && rt.PiggybackAckMs > 0 && len(s.jobs) < 12 {
					waited = true
					p.send.Unlock()
					timer := time.NewTimer(time.Duration(rt.PiggybackAckMs) * time.Millisecond)
					select {
					case packet = <-p.outgoing:
					case <-timer.C:
					case <-s.ctx.Done():
					}
					timer.Stop()
					p.send.Lock()
					if packet != nil && len(p.stash) > 0 {
						if len(p.stash) < maxPeerStash {
							p.stash = append(p.stash, packet)
						} else {
							s.hub.drops.Add(1)
						}
						packet = popStash()
					} else if packet == nil && len(p.stash) > 0 {
						packet = popStash()
					}
				}
			}
		}
		if len(packet) == 0 {
			break
		}
		candidate := append(payload, byte(len(packet)>>8), byte(len(packet)))
		candidate = append(candidate, packet...)
		r.Answer = s.encodeAnswers(q.Name, effType, candidate, deemMode)
		wire := send()
		if len(wire) > budget {
			if len(payload) == 0 {
				p.stashFails++
				if p.stashFails >= 3 {
					p.stashFails = 0
					s.hub.drops.Add(1)
				} else {
					pushFrontStash(packet)
					r.Flags |= 0x0200
				}
			} else {
				pushFrontStash(packet)
			}
			break
		}
		p.stashFails = 0
		payload = candidate
	}
	r.Answer = s.encodeAnswers(q.Name, effType, payload, deemMode)
	return finish()
}
