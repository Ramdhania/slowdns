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
	case 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 26,
		28, 33, 35, 36, 37, 39, 43, 44, 45, 46, 47, 48, 49, 52, 53, 55, 59, 60,
		61, 64, 65, 99, 256, 257:
		return true
	}
	return false
}

// isDeemSingleRR reports whether qtype q uses DeemXray single-RR RDATA encoding
// matching xray-core transport/internet/dnstt encodeDownstreamRData.
func isDeemSingleRR(q uint16) bool {
	switch q {
	case 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 26,
		33, 35, 36, 37, 39, 43, 44, 45, 46, 47, 48, 49, 52, 53, 55, 59, 60,
		61, 99, 256, 257:
		return true
	}
	return false
}

// deemSafeKCPMTU caps the KCP MTU ONLY for additional DeemXray QTYPEs that have a hard
// per-answer RDATA limit (single-name 156B, HIP 255B, two-name/dual-string 312B).
// All 6 main QTYPEs (SPF, TXT, NULL, DNSKEY, CAA, URI) and high-capacity types keep full MTU untouched (100% v6.6).
func deemSafeKCPMTU(mtu int, q uint16) int {
	capMTU := mtu
	switch q {
	case 2, 3, 4, 5, 6, 7, 8, 9, 12, 15, 18, 21, 33, 36, 39, 47:
		capMTU = 148
	case 55:
		capMTU = 244
	case 13, 14, 17, 26, 35:
		capMTU = 300
	}
	if capMTU < mtu {
		return capMTU
	}
	return mtu
}

// maxDNSSafeKCPMTU caps the KCP MTU ONLY for non-.dx (MaxDNS 5.47) QTYPEs that have
// a hard per-answer payload limit (name-based 134B, CNAME/SVCB+zone 130B, A 220B, AAAA 480B).
// All 10 high-capacity QTYPEs (TXT, SPF, NULL, DNSKEY, CAA, URI, DS/tech1, SSHFP/tech2,
// TLSA/tech3, HTTPS/1ft2) keep full MTU untouched. DeemXray (.dx) never calls this function.
func maxDNSSafeKCPMTU(mtu int, q uint16) int {
	capMTU := mtu
	switch q {
	case 5, 64: // CNAME, SVCB (base32 labels + zone suffix <= 255B wire name)
		capMTU = 130
	case 2, 3, 4, 6, 7, 8, 9, 12, 14, 15, 33: // NS, MD, MF, SOA, MB, MG, MR, PTR, MINFO, MX, SRV (MaxDNS 5.47 map=134)
		capMTU = 134
	case 1: // A raw multi-RR (4B/RR, MaxDNS 5.47 map=231)
		capMTU = 220
	case 28: // AAAA raw multi-RR (16B/RR, MaxDNS 5.47 map=511)
		capMTU = 480
	}
	if capMTU < mtu {
		return capMTU
	}
	return mtu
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
	if isDeemSingleRR(q) {
		return encodeRDataDeem(q, p)
	}
	return nil
}

// encodeNameRDataDeem encodes p as UPPERCASE base32 labels (max 63 bytes each) terminated by 0x00.
// Matches xray-core transport/internet/dnstt.encodeNameRData (returns nil if wire length > 255).
func encodeNameRDataDeem(p []byte) []byte {
	enc := b32.EncodeToString(p)
	if len(enc) == 0 {
		return []byte{0}
	}
	labels := (len(enc) + 62) / 63
	wireLen := len(enc) + labels + 1
	if wireLen > 255 {
		return nil
	}
	out := make([]byte, 0, wireLen)
	for len(enc) > 0 {
		n := len(enc)
		if n > 63 {
			n = 63
		}
		out = append(out, byte(n))
		out = append(out, enc[:n]...)
		enc = enc[n:]
	}
	out = append(out, 0)
	return out
}

func encodeNameRDataWithPrefixDeem(prefix, p []byte) []byte {
	name := encodeNameRDataDeem(p)
	if name == nil {
		return nil
	}
	out := make([]byte, len(prefix)+len(name))
	copy(out, prefix)
	copy(out[len(prefix):], name)
	return out
}

func encodeTwoNameRDataDeem(prefix, p []byte) []byte {
	mid := len(p) / 2
	n1 := encodeNameRDataDeem(p[:mid])
	n2 := encodeNameRDataDeem(p[mid:])
	if n1 == nil || n2 == nil {
		return nil
	}
	out := make([]byte, len(prefix)+len(n1)+len(n2))
	copy(out, prefix)
	copy(out[len(prefix):], n1)
	copy(out[len(prefix)+len(n1):], n2)
	return out
}

// encodeRDataDeem encodes DNS RDATA byte-for-byte matching DeemXray (xray-core transport/internet/dnstt)
// for all 40 single-RR QTYPEs on the dx.<domain> zone.
func encodeRDataDeem(q uint16, p []byte) []byte {
	switch q {
	case 10, 49, 61: // NULL, DHCID, OPENPGPKEY: raw binary payload (zero-copy, exact v6.6)
		return p
	case 16, 99: // TXT, SPF: length-prefixed raw binary chunks
		return dns.EncodeRDataTXT(p)
	case 2, 3, 4, 5, 7, 8, 9, 12, 39: // NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME
		return encodeNameRDataDeem(p)
	case 6: // SOA: mname(p) + rname(.) + serial(1), refresh(3600), retry(600), expire(86400), minimum(60)
		name := encodeNameRDataDeem(p)
		if name == nil {
			return nil
		}
		out := make([]byte, 0, len(name)+21)
		out = append(out, name...)
		out = append(out, 0)
		for _, v := range []uint32{1, 3600, 600, 86400, 60} {
			out = binary.BigEndian.AppendUint32(out, v)
		}
		return out
	case 11: // WKS: 0.0.0.0 + proto=6(TCP) + raw payload
		out := make([]byte, 5+len(p))
		out[4] = 6
		copy(out[5:], p)
		return out
	case 13: // HINFO: 2 length-prefixed UPPERCASE base32 character-strings (max 510 chars)
		enc := b32.EncodeToString(p)
		if len(enc) > 510 {
			return nil
		}
		n1 := len(enc)
		if n1 > 255 {
			n1 = 255
		}
		n2 := len(enc) - n1
		out := make([]byte, 0, len(enc)+2)
		out = append(out, byte(n1))
		out = append(out, enc[:n1]...)
		out = append(out, byte(n2))
		out = append(out, enc[n1:]...)
		return out
	case 14, 17: // MINFO, RP: two wire names splitting p in half
		return encodeTwoNameRDataDeem(nil, p)
	case 15, 21, 36: // MX, RT, KX: preference=10(0x000a) + wire name
		return encodeNameRDataWithPrefixDeem([]byte{0x00, 0x0a}, p)
	case 18: // AFSDB: subtype=1(0x0001) + wire name
		return encodeNameRDataWithPrefixDeem([]byte{0x00, 0x01}, p)
	case 26: // PX: preference=10(0x000a) + two wire names
		return encodeTwoNameRDataDeem([]byte{0x00, 0x0a}, p)
	case 33: // SRV: priority=0, weight=0, port=0 + wire name
		return encodeNameRDataWithPrefixDeem([]byte{0, 0, 0, 0, 0, 0}, p)
	case 35: // NAPTR: order=10, pref=1, flags="u" + 2 base32 strings + replacement(".")
		enc := b32.EncodeToString(p)
		if len(enc) > 510 {
			return nil
		}
		n1 := len(enc)
		if n1 > 255 {
			n1 = 255
		}
		n2 := len(enc) - n1
		out := make([]byte, 0, len(enc)+9)
		out = append(out, 0x00, 0x0a, 0x00, 0x01, 0x01, 'u', byte(n1))
		out = append(out, enc[:n1]...)
		out = append(out, byte(n2))
		out = append(out, enc[n1:]...)
		out = append(out, 0x00)
		return out
	case 37: // CERT: type=1(PKIX), keyTag=0, algo=1 + raw payload
		out := make([]byte, 5+len(p))
		out[1] = 1
		out[4] = 1
		copy(out[5:], p)
		return out
	case 43, 59: // DS, CDS: 4 zero header bytes + raw payload
		out := make([]byte, 4+len(p))
		copy(out[4:], p)
		return out
	case 44: // SSHFP: algo=1, fpType=1 + raw payload
		out := make([]byte, 2+len(p))
		out[0] = 1
		out[1] = 1
		copy(out[2:], p)
		return out
	case 45: // IPSECKEY: prec=10, gwType=0, algo=2 + raw payload
		out := make([]byte, 3+len(p))
		out[0] = 10
		out[1] = 0
		out[2] = 2
		copy(out[3:], p)
		return out
	case 46: // RRSIG: 18 zero header bytes + signer(".") + raw payload
		out := make([]byte, 19+len(p))
		copy(out[19:], p)
		return out
	case 47: // NSEC: nextDomain(p) + type bitmap [0x00, 0x01, 0x00]
		name := encodeNameRDataDeem(p)
		if name == nil {
			return nil
		}
		out := make([]byte, len(name)+3)
		copy(out, name)
		out[len(name)] = 0x00
		out[len(name)+1] = 0x01
		out[len(name)+2] = 0x00
		return out
	case 48, 60: // DNSKEY, CDNSKEY: flags=0, proto=3, algo=0 + raw payload
		out := make([]byte, 4+len(p))
		out[2] = 0x03
		copy(out[4:], p)
		return out
	case 52, 53: // TLSA, SMIMEA: usage=3, selector=1, matching=1 + raw payload
		out := make([]byte, 3+len(p))
		out[0] = 3
		out[1] = 1
		out[2] = 1
		copy(out[3:], p)
		return out
	case 55: // HIP: hitLen(1B) + pkAlgo(0) + pkLen(0x0000) + raw payload (max 255B)
		if len(p) > 255 {
			return nil
		}
		out := make([]byte, 4+len(p))
		out[0] = byte(len(p))
		copy(out[4:], p)
		return out
	case 256: // URI (exact v6.6): priority=10(0x000a), weight=1(0x0001) + TXT-framed UPPERCASE base32
		txt := dns.EncodeRDataTXT([]byte(b32.EncodeToString(p)))
		out := make([]byte, 4+len(txt))
		out[0] = 0x00
		out[1] = 0x0a
		out[2] = 0x00
		out[3] = 0x01
		copy(out[4:], txt)
		return out
	case 257: // CAA: flags=0, taglen=5, tag="issue" + UPPERCASE base32
		enc := b32.EncodeToString(p)
		out := make([]byte, 7+len(enc))
		out[0] = 0x00
		out[1] = 0x05
		copy(out[2:7], "issue")
		copy(out[7:], enc)
		return out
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
	out := append(b, wireName(zone)...)
	if len(out) > 255 {
		return nil
	}
	return out
}

func (s *Server) encodeAnswers(qname dns.Name, q uint16, p []byte, deemMode bool) []dns.RR {
	return s.encodeAnswersForZone(qname, q, p, deemMode, s.zone)
}

func (s *Server) encodeAnswersForZone(qname dns.Name, q uint16, p []byte, deemMode bool, zone dns.Name) []dns.RR {
	if deemMode && isDeemSingleRR(q) {
		data := encodeRDataDeem(q, p)
		if data == nil {
			return nil
		}
		return []dns.RR{{Name: qname, Type: q, Class: 1, TTL: 60, Data: data}}
	}
	switch q {
	case 28: // AAAA: DeemXray (.dx) uses 1B seq + 15B data; MaxDNS 5.47 (!deemMode) uses raw 16B/RR
		if len(p) == 0 {
			return []dns.RR{{Name: qname, Type: 28, Class: 1, TTL: 0, Data: make([]byte, 16)}}
		}
		if deemMode {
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
		}
		var out []dns.RR
		for off := 0; off < len(p); off += 16 {
			var rec [16]byte
			copy(rec[:], p[off:])
			out = append(out, dns.RR{Name: qname, Type: 28, Class: 1, TTL: 0, Data: rec[:]})
		}
		return out

	case 1: // A: DeemXray (.dx) uses 1B seq + 3B data; MaxDNS 5.47 (!deemMode) uses raw 4B/RR
		if len(p) == 0 {
			return []dns.RR{{Name: qname, Type: 1, Class: 1, TTL: 0, Data: make([]byte, 4)}}
		}
		if deemMode {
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
		}
		var out []dns.RR
		for off := 0; off < len(p); off += 4 {
			var rec [4]byte
			copy(rec[:], p[off:])
			out = append(out, dns.RR{Name: qname, Type: 1, Class: 1, TTL: 0, Data: rec[:]})
		}
		return out

	case 5: // CNAME: base32 labels + zone
		name := encodeBase32DomainName(p, zone)
		if name == nil {
			return nil
		}
		return []dns.RR{{Name: qname, Type: 5, Class: 1, TTL: 0, Data: name}}

	case 64: // SVCB: priority(0) + target base32 labels + zone
		name := encodeBase32DomainName(p, zone)
		if name == nil {
			return nil
		}
		data := append([]byte{0, 0}, name...)
		return []dns.RR{{Name: qname, Type: 64, Class: 1, TTL: 60, Data: data}}

	case 65: // HTTPS (1FT2 mode, zivpn/esqueen format): RFC 9460 ServiceMode (prio=1, target=".", SvcParamKey=0xff00, uint16 len, raw payload)
		data := make([]byte, 7+len(p))
		data[0] = 0x00
		data[1] = 0x01
		data[2] = 0x00
		data[3] = 0xff
		data[4] = 0x00
		binary.BigEndian.PutUint16(data[5:7], uint16(len(p)))
		copy(data[7:], p)
		return []dns.RR{{Name: qname, Type: 65, Class: 1, TTL: 60, Data: data}}

	default:
		data := encodeRData(q, p)
		if data == nil {
			return nil
		}
		return []dns.RR{{Name: qname, Type: q, Class: 1, TTL: 60, Data: data}}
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
	return s.soaFor(s.zone)
}

func (s *Server) soaFor(zone dns.Name) dns.RR {
	zoneStr := string(bytes.Join(zone, []byte{'.'}))
	if zoneStr == "" {
		zoneStr = s.cfg.Domain
	}
	n, _ := dns.ParseName("hostmaster." + zoneStr)
	b := append(wireName(s.nameserver), wireName(n)...)
	for _, v := range []uint32{1, 3600, 600, 86400, 0} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return dns.RR{Name: zone, Type: 6, Class: 1, TTL: 0, Data: b}
}

func upstream(q dns.Name, zone dns.Name) (turbotunnel.ClientID, [][]byte, bool) {
	id, packets, _, ok := upstreamWithMode(q, zone)
	return id, packets, ok
}

func upstreamWithMode(q dns.Name, zone dns.Name) (turbotunnel.ClientID, [][]byte, bool, bool) {
	return upstreamWithZoneMode(q, zone, false)
}

func upstreamWithZoneMode(q dns.Name, zone dns.Name, alreadyDeem bool) (turbotunnel.ClientID, [][]byte, bool, bool) {
	var id turbotunnel.ClientID
	prefix, ok := q.TrimSuffix(zone)
	if !ok || len(prefix) == 0 {
		return id, nil, false, false
	}
	deemMode := alreadyDeem
	if !alreadyDeem && len(prefix) >= 2 && bytes.EqualFold(prefix[len(prefix)-1], []byte("dx")) {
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
	activeZone := s.zone
	forcedDeem := false
	inside := false
	if len(s.dxZone) > 0 {
		if _, okDX := q.Name.TrimSuffix(s.dxZone); okDX {
			activeZone = s.dxZone
			forcedDeem = true
			inside = true
		}
	}
	if !inside {
		_, inside = q.Name.TrimSuffix(s.zone)
	}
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
	if bytes.EqualFold(bytes.Join(q.Name, []byte{'.'}), bytes.Join(activeZone, []byte{'.'})) {
		if q.Type == 2 {
			r.Answer = []dns.RR{{Name: activeZone, Type: 2, Class: 1, TTL: 60, Data: wireName(s.nameserver)}}
		} else if q.Type == 6 {
			r.Answer = []dns.RR{s.soaFor(activeZone)}
		} else {
			r.Authority = []dns.RR{s.soaFor(activeZone)}
		}
		return finish()
	}
	effType := q.Type
	if !supported(effType) {
		effType = fallbackType()
	}
	id, packets, deemMode, ok := upstreamWithZoneMode(q.Name, activeZone, forcedDeem)
	if !ok {
		r.Flags |= 3
		return finish()
	}
	p := s.hub.get(id, len(packets) > 0)
	if p == nil {
		r.Answer = s.encodeAnswersForZone(q.Name, effType, nil, deemMode, activeZone)
		return finish()
	}
	if !tcp && budget > 0 {
		p.budget.Store(int32(budget))
	}
	if deemMode {
		if !p.deemMode.Load() {
			p.deemMode.Store(true)
		}
		prevQT := p.deemQType.Load()
		if prevQT != uint32(effType) {
			p.deemQType.Store(uint32(effType))
			if prevQT != 0 {
				s.syncDeemPeerMTU(p, effType)
			}
		}
	} else {
		prevQT := p.lastQType.Load()
		if prevQT != uint32(effType) {
			p.lastQType.Store(uint32(effType))
			if prevQT != 0 {
				s.syncNonDeemPeerMTU(p, effType)
			}
		}
	}
	for _, packet := range packets {
		s.hub.feed(p, packet)
	}
	rt := s.CurrentTuning()
	// At default v4.1-strict (udpCap == 1232), keep full EDNS0 budget untouched.
	if !tcp && s.cfg.MaxUDP <= 1232 && rt.UDPCap > 0 && rt.UDPCap < 1232 && budget > rt.UDPCap {
		budget = rt.UDPCap
		if budget < 128 {
			budget = 128
		}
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
					r.Answer = s.encodeAnswersForZone(q.Name, effType, payload, deemMode, activeZone)
					return finish()
				}
				if len(s.jobs) < 4 {
					waitDur := 200 * time.Microsecond
					if rt.PiggybackAckMs > 0 && len(packets) > 0 {
						waitDur = time.Duration(rt.PiggybackAckMs) * time.Millisecond
					}
					timer := time.NewTimer(waitDur)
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
		ans := s.encodeAnswersForZone(q.Name, effType, candidate, deemMode, activeZone)
		if ans == nil {
			p.stash = packet
			if len(payload) == 0 {
				r.Flags |= 0x0200
			}
			break
		}
		r.Answer = ans
		wire := send()
		if len(wire) == 0 || len(wire) > budget {
			p.stash = packet
			if len(payload) == 0 {
				r.Flags |= 0x0200
			}
			break
		}
		payload = candidate
	}
	r.Answer = s.encodeAnswersForZone(q.Name, effType, payload, deemMode, activeZone)
	return finish()
}
