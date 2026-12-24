package engine

import (
	"dnsvlesslite/dns"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func dnsQuery(t *testing.T, kind uint16) []byte {
	t.Helper()
	name, _ := dns.ParseName("example.invalid")
	m := dns.Message{ID: 0x1234, Flags: 0x0130, Question: []dns.Question{{Name: name, Type: kind, Class: 1}}, Additional: []dns.RR{{Type: 41, Class: 4096}}}
	b, e := m.WireFormat()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestCompatibilityDNS(t *testing.T) {
	for _, kind := range []uint16{28, 64, 65} {
		query := dnsQuery(t, kind)
		response, ok := compatibilityDNS(query)
		if !ok {
			t.Fatal("not filtered", kind)
		}
		m, e := dns.MessageFromWireFormat(response)
		if e != nil {
			t.Fatal(e)
		}
		if m.ID != 0x1234 || m.Flags&15 != 0 || m.Flags&0x8020 != 0x8000 || len(m.Question) != 1 || m.Question[0].Type != kind || len(m.Answer) != 0 || len(m.Additional) != 0 {
			t.Fatal("invalid NOERROR/NODATA policy")
		}
	}
	for _, kind := range []uint16{1, 16, 99} {
		if _, ok := compatibilityDNS(dnsQuery(t, kind)); ok {
			t.Fatal("IPv4/TXT/SPF unexpectedly filtered")
		}
	}
	for _, bad := range [][]byte{nil, {0}, {0, 1, 2}, make([]byte, 12)} {
		if _, ok := compatibilityDNS(bad); ok {
			t.Fatal("malformed query filtered")
		}
	}
	response := dnsQuery(t, 28)
	response[2] |= 0x80
	if _, ok := compatibilityDNS(response); ok {
		t.Fatal("response treated as query")
	}
}
func TestTCPDNSCompatibilityPolicy(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	var good, filtered atomic.Int64
	done := make(chan error, 1)
	go func() { done <- tcpDNS(b, &Tunnel{}, "198.18.0.2", &good, &filtered); b.Close() }()
	a.SetDeadline(time.Now().Add(3 * time.Second))
	for _, kind := range []uint16{28, 65} {
		q := dnsQuery(t, kind)
		a.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...))
		var h [2]byte
		if _, e := io.ReadFull(a, h[:]); e != nil {
			t.Fatal(e)
		}
		answer := make([]byte, int(binary.BigEndian.Uint16(h[:])))
		if _, e := io.ReadFull(a, answer); e != nil {
			t.Fatal(e)
		}
		m, e := dns.MessageFromWireFormat(answer)
		if e != nil || m.Flags&15 != 0 || len(m.Answer) != 0 {
			t.Fatal("bad policy reply")
		}
	}
	a.Close()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("TCP DNS did not close")
	}
	if good.Load() != 2 || filtered.Load() != 2 {
		t.Fatal("policy counters")
	}
}
