package main

import (
	"dnsvlesslite/dns"
	"encoding/base32"
	"encoding/binary"
	"strings"
)

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// Fixed suffix ".dnstt.invalid." expected by libdnstt.so for name-based QTYPEs (NS/CNAME/MX/SRV).
var dnsttInvalidSuffixWire = []byte{
	5, 'd', 'n', 's', 't', 't',
	7, 'i', 'n', 'v', 'a', 'l', 'i', 'd',
	0,
}

func isSupported1FTQType(q uint16) bool {
	switch q {
	case 1, 2, 5, 10, 15, 16, 28, 33, 37, 44, 52, 61, 64, 65:
		return true
	}
	return false
}

func qnameWireLength(name dns.Name) int {
	n := 1
	for _, lbl := range name {
		n += 1 + len(lbl)
	}
	return n
}

func encodeName1FT(p []byte) []byte {
	enc := strings.ToLower(b32NoPad.EncodeToString(p))
	labels := 0
	if len(enc) > 0 {
		labels = (len(enc) + 62) / 63
	}
	wireLen := len(enc) + labels + len(dnsttInvalidSuffixWire)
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
	out = append(out, dnsttInvalidSuffixWire...)
	return out
}

// encode1FTAnswers encodes downstream tunnel bytes p into DNS Answer RRs matching
// libdnstt.so dns.DecodeTunnelResponse for all 14 1FTunnel QTYPEs.
func encode1FTAnswers(qname dns.Name, qtype uint16, p []byte) []dns.RR {
	switch qtype {
	case 10, 37, 44, 52, 61: // 1FT6(NULL), AMY(CERT), FORCR(SSHFP), 1FT3(TLSA), 1FT4(OPENPGPKEY)
		return []dns.RR{{Name: qname, Type: qtype, Class: 1, TTL: 60, Data: p}}

	case 16: // 1FT5(TXT)
		return []dns.RR{{Name: qname, Type: 16, Class: 1, TTL: 60, Data: dns.EncodeRDataTXT(p)}}

	case 64, 65: // 1F(SVCB), 1FT2(HTTPS): prio=1, target=".", key=0xff00, uint16 BE len, raw payload
		if len(p) > 65535 {
			return nil
		}
		data := make([]byte, 7+len(p))
		data[0] = 0x00
		data[1] = 0x01
		data[2] = 0x00
		data[3] = 0xff
		data[4] = 0x00
		binary.BigEndian.PutUint16(data[5:7], uint16(len(p)))
		copy(data[7:], p)
		return []dns.RR{{Name: qname, Type: qtype, Class: 1, TTL: 60, Data: data}}

	case 2, 5: // 1FT7(NS), 1FT8(CNAME): base32 labels + .dnstt.invalid.
		name := encodeName1FT(p)
		if name == nil {
			return nil
		}
		return []dns.RR{{Name: qname, Type: qtype, Class: 1, TTL: 60, Data: name}}

	case 15: // 1FT9(MX): preference=10(0x000a) + base32 labels + .dnstt.invalid.
		name := encodeName1FT(p)
		if name == nil {
			return nil
		}
		data := make([]byte, 2+len(name))
		data[0] = 0x00
		data[1] = 0x0a
		copy(data[2:], name)
		return []dns.RR{{Name: qname, Type: 15, Class: 1, TTL: 60, Data: data}}

	case 33: // 1FT10(SRV): prio=0, weight=0, port=0 + base32 labels + .dnstt.invalid.
		name := encodeName1FT(p)
		if name == nil {
			return nil
		}
		data := make([]byte, 6+len(name))
		copy(data[6:], name)
		return []dns.RR{{Name: qname, Type: 33, Class: 1, TTL: 60, Data: data}}

	case 1, 28: // 1FT11(A: 4B/RR), 1FT12(AAAA: 16B/RR): seq(1B) + chunk; chunk 0 starts with uint16 BE totalLen
		rrLen := 4
		if qtype == 28 {
			rrLen = 16
		}
		chunkLen := rrLen - 1
		if len(p) > 65535 {
			return nil
		}
		framedLen := 2 + len(p)
		numRRs := (framedLen + chunkLen - 1) / chunkLen
		if numRRs == 0 {
			numRRs = 1
		}
		if numRRs > 256 {
			return nil
		}
		framed := make([]byte, framedLen)
		binary.BigEndian.PutUint16(framed[:2], uint16(len(p)))
		copy(framed[2:], p)
		out := make([]dns.RR, numRRs)
		for i := 0; i < numRRs; i++ {
			rec := make([]byte, rrLen)
			rec[0] = byte(i)
			start := i * chunkLen
			if start < len(framed) {
				copy(rec[1:], framed[start:])
			}
			out[i] = dns.RR{Name: qname, Type: qtype, Class: 1, TTL: 60, Data: rec}
		}
		return out
	}
	return nil
}

func maxRawPayload1FT(qtype uint16, budget, qnameWireLen int, hasOPT bool) int {
	optLen := 0
	if hasOPT {
		optLen = 11
	}
	avail := budget - 12 - (qnameWireLen + 4) - optLen
	if avail <= 12 {
		return 0
	}
	switch qtype {
	case 10, 37, 44, 52, 61:
		return avail - 12
	case 16:
		maxRData := avail - 12
		if maxRData <= 1 {
			return 0
		}
		chunks := (maxRData + 255) / 256
		n := maxRData - chunks
		if n < 0 {
			return 0
		}
		return n
	case 64, 65:
		n := avail - 12 - 7
		if n < 0 {
			return 0
		}
		return n
	case 2, 5, 15, 33:
		prefLen := 0
		if qtype == 15 {
			prefLen = 2
		} else if qtype == 33 {
			prefLen = 6
		}
		nameBudget := avail - 12 - prefLen
		if nameBudget > 255 {
			nameBudget = 255
		}
		rem := nameBudget - len(dnsttInvalidSuffixWire)
		if rem <= 1 {
			return 0
		}
		labels := (rem + 63) / 64
		maxB32 := rem - labels
		if maxB32 <= 0 {
			return 0
		}
		return (maxB32 * 5) / 8
	case 1, 28:
		rrLen := 4
		if qtype == 28 {
			rrLen = 16
		}
		perRRWire := 12 + rrLen
		maxRRs := avail / perRRWire
		if maxRRs > 256 {
			maxRRs = 256
		}
		if maxRRs <= 0 {
			return 0
		}
		n := maxRRs*(rrLen-1) - 2
		if n < 0 {
			return 0
		}
		return n
	}
	return 0
}

func build1FTDNSResponse(query *dns.Message, answers []dns.RR, rcode uint16, hasOPT bool, maxUDP int) ([]byte, error) {
	resp := dns.Message{
		ID:       query.ID,
		Flags:    0x8400 | (query.Flags & 0x0100) | (rcode & 0x000f),
		Question: query.Question,
		Answer:   answers,
	}
	if hasOPT {
		resp.Additional = []dns.RR{{Type: 41, Class: uint16(maxUDP)}}
	}
	return resp.WireFormat()
}

func makeSOA(domain dns.Name) dns.RR {
	var b []byte
	for _, lbl := range domain {
		b = append(b, byte(len(lbl)))
		b = append(b, lbl...)
	}
	b = append(b, 0)
	wire := append([]byte(nil), b...)
	wire = append(wire, b...)
	for _, v := range []uint32{1, 3600, 600, 86400, 60} {
		wire = binary.BigEndian.AppendUint32(wire, v)
	}
	return dns.RR{Name: domain, Type: 6, Class: 1, TTL: 60, Data: wire}
}
