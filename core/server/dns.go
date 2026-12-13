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
	case 10:
		return p
	case 16, 99:
		return dns.EncodeRDataTXT(p)
	case 48:
		return append([]byte{1, 0, 3, 253}, p...)
	case 256: // URI (MaxDNS / EmbengDNS format): priority(10), weight(1), "https://x/" + base32
		return append([]byte{0, 10, 0, 1}, []byte("https://x/"+strings.ToLower(b32.EncodeToString(p)))...)
	case 257: // CAA (MaxDNS / EmbengDNS / CUSTOM mode format): flags(0), taglen(5), "issue", 63-char dot-separated base32 + ".x"
		enc := strings.ToLower(b32.EncodeToString(p))
		if enc == "" {
			return []byte{0, 5, 'i', 's', 's', 'u', 'e', 'x'}
		}
		var sb strings.Builder
		sb.Grow(len(enc) + len(enc)/63 + 2)
		for i := 0; i < len(enc); i += 63 {
			if i > 0 {
				sb.WriteByte('.')
			}
			end := i + 63
			if end > len(enc) {
				end = len(enc)
			}
			sb.WriteString(enc[i:end])
		}
		sb.WriteString(".x")
		return append([]byte{0, 5, 'i', 's', 's', 'u', 'e'}, []byte(sb.String())...)
	}
	return nil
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

func (s *Server) encodeAnswers(qname dns.Name, q uint16, p []byte) []dns.RR {
	switch q {
	case 28: // AAAA: multi-record (1B seq + 15B data per 16-byte record, EmbengDNS/DNSTT compatible)
		if len(p) == 0 {
			return []dns.RR{{Name: qname, Type: 28, Class: 1, TTL: 0, Data: make([]byte, 16)}}
		}
		var out []dns.RR
		seq := 0
		for off := 0; off < len(p) && seq < 256; off += 15 {
			var rec [16]byte
			rec[0] = byte(seq)
			copy(rec[1:], p[off:])
			out = append(out, dns.RR{Name: qname, Type: 28, Class: 1, TTL: 0, Data: rec[:]})
			seq++
		}
		return out

	case 1: // A: multi-record (1B seq + 3B data per 4-byte record)
		if len(p) == 0 {
			return []dns.RR{{Name: qname, Type: 1, Class: 1, TTL: 0, Data: make([]byte, 4)}}
		}
		var out []dns.RR
		seq := 0
		for off := 0; off < len(p) && seq < 256; off += 3 {
			var rec [4]byte
			rec[0] = byte(seq)
			copy(rec[1:], p[off:])
			out = append(out, dns.RR{Name: qname, Type: 1, Class: 1, TTL: 0, Data: rec[:]})
			seq++
		}
		return out

	case 5: // CNAME: base32 labels + zone
		return []dns.RR{{Name: qname, Type: 5, Class: 1, TTL: 0, Data: encodeBase32DomainName(p, s.zone)}}

	case 64: // SVCB: priority(0) + target base32 labels + zone
		data := append([]byte{0, 0}, encodeBase32DomainName(p, s.zone)...)
		return []dns.RR{{Name: qname, Type: 64, Class: 1, TTL: 0, Data: data}}

	case 65: // HTTPS (1FT2 mode): RFC 9460 ServiceMode (prio=1, target=".", SvcParamKey=0xff00, uint16 len, raw payload)
		data := make([]byte, 7+len(p))
		data[0] = 0x00
		data[1] = 0x01
		data[2] = 0x00
		data[3] = 0xff
		data[4] = 0x00
		binary.BigEndian.PutUint16(data[5:7], uint16(len(p)))
		copy(data[7:], p)
		return []dns.RR{{Name: qname, Type: 65, Class: 1, TTL: 60, Data: data}}

	case 257: // CAA with TTL=60 for resolver/MaxDNS CUSTOM compatibility
		return []dns.RR{{Name: qname, Type: 257, Class: 1, TTL: 60, Data: encodeRData(257, p)}}

	default:
		return []dns.RR{{Name: qname, Type: q, Class: 1, TTL: 0, Data: encodeRData(q, p)}}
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
	var id turbotunnel.ClientID
	prefix, ok := q.TrimSuffix(zone)
	if !ok || len(prefix) == 0 {
		return id, nil, false
	}
	encoded := bytes.ToUpper(bytes.Join(prefix, nil))
	if len(encoded) > 400 {
		return id, nil, false
	}
	decoded, e := b32.DecodeString(string(encoded))
	if e != nil || len(decoded) < 9 {
		return id, nil, false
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
				return id, nil, false
			}
			b = b[n:]
			continue
		}
		if n > len(b) {
			return id, nil, false
		}
		p := b[:n]
		b = b[n:]
		if len(p) < 24 || p[4] < 81 || p[4] > 84 {
			return id, nil, false
		}
		// Check every concatenated KCP segment's declared payload length.
		remaining := p
		for len(remaining) > 0 {
			if len(remaining) < 24 || remaining[4] < 81 || remaining[4] > 84 {
				return id, nil, false
			}
			l := int(binary.LittleEndian.Uint32(remaining[20:24]))
			if l > len(remaining)-24 {
				return id, nil, false
			}
			remaining = remaining[24+l:]
		}
		packets = append(packets, p)
	}
	return id, packets, true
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
	id, packets, ok := upstream(q.Name, s.zone)
	if !ok {
		r.Flags |= 3
		return finish()
	}
	p := s.hub.get(id, len(packets) > 0)
	if p == nil {
		r.Answer = s.encodeAnswers(q.Name, effType, nil)
		return finish()
	}
	for _, packet := range packets {
		s.hub.feed(p, packet)
	}
	if !tcp && budget > 0 {
		p.budget.Store(int32(budget))
	}
	// Never hold the state-map lock while waiting for KCP output.
	p.send.Lock()
	defer p.send.Unlock()
	if !p.authenticated.Load() && budget > 512 {
		budget = 512
	}
	payload := make([]byte, 0, budget)
	for {
		packet := p.stash
		p.stash = nil
		if packet == nil {
			select {
			case packet = <-p.outgoing:
			default:
				if len(payload) > 0 {
					r.Answer = s.encodeAnswers(q.Name, effType, payload)
					return finish()
				}
				if len(s.jobs) < 4 {
					timer := time.NewTimer(200 * time.Microsecond)
					select {
					case packet = <-p.outgoing:
					case <-timer.C:
					case <-s.ctx.Done():
					}
					timer.Stop()
				}
			}
		}
		if len(packet) == 0 {
			break
		}
		candidate := append(payload, byte(len(packet)>>8), byte(len(packet)))
		candidate = append(candidate, packet...)
		r.Answer = s.encodeAnswers(q.Name, effType, candidate)
		wire := send()
		if len(wire) > budget {
			p.stash = packet
			if len(payload) == 0 {
				r.Flags |= 0x0200
			}
			break
		}
		payload = candidate
	}
	r.Answer = s.encodeAnswers(q.Name, effType, payload)
	return finish()
}
