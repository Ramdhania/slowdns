package engine

import (
	"dnsvlesslite/dns"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// compatibilityDNS returns NOERROR/NODATA, not NXDOMAIN, so ordinary IPv4 A
// resolution remains available. IPv6 and HTTP/3 hints are unavailable in this
// explicit IPv4/TCP compatibility build. Outer tunnel SPF/NULL/TXT is unchanged.
func compatibilityDNS(query []byte) ([]byte, bool) {
	m, e := dns.MessageFromWireFormat(query)
	if e != nil || m.Flags&0xf800 != 0 || len(m.Question) != 1 || len(m.Answer) != 0 || len(m.Authority) != 0 {
		return nil, false
	}
	q := m.Question[0]
	if q.Class != 1 || (q.Type != 28 && q.Type != 64 && q.Type != 65) {
		return nil, false
	}
	response := dns.Message{ID: m.ID, Flags: 0x8080 | (m.Flags & 0x0110), Question: m.Question}
	b, e := response.WireFormat()
	return b, e == nil
}
func (t *Tunnel) resolveDNS(host string, query []byte, filtered *atomic.Int64) ([]byte, error) {
	if response, ok := compatibilityDNS(query); ok {
		filtered.Add(1)
		return response, nil
	}
	if len(query) < 12 || len(query) > 60000 {
		return nil, errors.New("DNS message size")
	}
	// Virtual TUN resolver avoids browsers automatically upgrading a known public
	// resolver to DoH, bypassing the local compatibility policy. Actual requests
	// still travel through VLESS; no direct DNS fallback is used.
	if ip := net.ParseIP(host); host == "198.18.0.2" || (ip != nil && ip.To4() == nil) {
		host = "1.1.1.1"
	}
	remote, e := t.Open(host, 53, 1)
	if e != nil {
		return nil, e
	}
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(20 * time.Second))
	size := len(query)
	if _, e = remote.Write(append([]byte{byte(size >> 8), byte(size)}, query...)); e != nil {
		return nil, e
	}
	var h [2]byte
	if _, e = io.ReadFull(remote, h[:]); e != nil {
		return nil, e
	}
	n := int(h[0])<<8 | int(h[1])
	if n < 12 || n > 60000 {
		return nil, errors.New("DNS response size")
	}
	response := make([]byte, n)
	if _, e = io.ReadFull(remote, response); e != nil {
		return nil, e
	}
	if response[0] != query[0] || response[1] != query[1] || response[2]&0x80 == 0 {
		return nil, errors.New("DNS response mismatch")
	}
	return response, nil
}
func tcpDNS(local io.ReadWriter, t *Tunnel, host string, ok, filtered *atomic.Int64) error {
	for {
		var h [2]byte
		_, e := io.ReadFull(local, h[:])
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		n := int(h[0])<<8 | int(h[1])
		if n < 12 || n > 60000 {
			return errors.New("DNS query size")
		}
		query := make([]byte, n)
		if _, e = io.ReadFull(local, query); e != nil {
			return e
		}
		answer, e := t.resolveDNS(host, query, filtered)
		if e != nil {
			return e
		}
		if _, e = local.Write(append([]byte{byte(len(answer) >> 8), byte(len(answer))}, answer...)); e != nil {
			return e
		}
		ok.Add(1)
	}
}

type countedWriter struct {
	io.Writer
	count *atomic.Int64
}

func (w countedWriter) Write(b []byte) (int, error) {
	n, e := w.Writer.Write(b)
	w.count.Add(int64(n))
	return n, e
}
