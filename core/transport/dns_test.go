package transport

import (
	"bytes"
	"dnsvlesslite/dns"
	"strings"
	"testing"
)

func TestSelectedRecordCodecs(t *testing.T) {
	zone, _ := dns.ParseName("tunnel.example.invalid")
	// Cross the TXT 255-byte boundary used by the URI base32 character-strings.
	payload := append([]byte{2, 0}, bytes.Repeat([]byte{0x5a}, 512)...)
	encoded := []byte(strings.ToLower(base32Encoding.EncodeToString(payload)))
	for _, q := range []uint16{10, 16, 99, 48, 256, 257} {
		var data []byte
		switch q {
		case 10:
			data = payload
		case 16, 99:
			data = dns.EncodeRDataTXT(payload)
		case 48:
			data = append([]byte{1, 0, 3, 253}, payload...)
		case 256:
			data = append([]byte{0, 10, 0, 1}, dns.EncodeRDataTXT(encoded)...)
		case 257:
			data = append([]byte{0, 5, 'i', 's', 's', 'u', 'e'}, encoded...)
		}
		m := &dns.Message{Flags: 0x8180, Answer: []dns.RR{{Name: zone, Type: q, Class: 1, Data: data}}}
		if got := dnsResponsePayload(m, zone, q); !bytes.Equal(got, payload) {
			t.Fatalf("codec %d payload mismatch", q)
		}
	}
}
func TestMalformedSelectedRecordCodecs(t *testing.T) {
	zone, _ := dns.ParseName("tunnel.example.invalid")
	for _, test := range []struct {
		q    uint16
		data []byte
	}{{48, []byte{0, 0, 3}}, {256, []byte{0, 0, 0}}, {256, []byte{0, 0, 0, 0, 255, 1}}, {257, []byte{0}}, {257, []byte{0, 8, 'x'}}, {257, []byte{0, 1, 'x', '!'}}} {
		m := &dns.Message{Flags: 0x8180, Answer: []dns.RR{{Name: zone, Type: test.q, Class: 1, Data: test.data}}}
		if got := dnsResponsePayload(m, zone, test.q); got != nil {
			t.Fatalf("accepted malformed %d", test.q)
		}
	}
}
