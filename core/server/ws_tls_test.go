package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"dnsvlesslite/dns"
	"dnsvlesslite/transport"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

func dialTestWSClient(t *testing.T, conn net.Conn, host, path string) (*bufio.Reader, error) {
	t.Helper()
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %d", resp.StatusCode)
	}
	return br, nil
}

func writeMaskedClientWSFrame(w io.Writer, payload []byte) error {
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	n := len(payload)
	var hdr [10]byte
	hdr[0] = 0x82 // FIN + Binary
	hLen := 2
	if n < 126 {
		hdr[1] = 0x80 | byte(n)
	} else {
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hLen = 4
	}
	out := make([]byte, hLen+4+n)
	copy(out[:hLen], hdr[:hLen])
	copy(out[hLen:hLen+4], mask[:])
	for i := range payload {
		out[hLen+4+i] = payload[i] ^ mask[i&3]
	}
	_, err := w.Write(out)
	return err
}

func readServerWSFrame(br *bufio.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return nil, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(br, buf)
	return buf, err
}

func TestNoiseMaxDNSTLSWebSocketAndPlainWebSocketVLESS(t *testing.T) {
	dir := t.TempDir()
	cfg := fixtureConfig()
	cfg.PrivKeyFile = filepath.Join(dir, "server.key")
	cfg.PubKeyFile = filepath.Join(dir, "server.pub")
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	echoMsg := []byte("maxdns-tls-ws-vless-works!")
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, len(echoMsg))
			if _, err := io.ReadFull(b, buf); err == nil {
				_, _ = b.Write(buf)
			}
		}()
		return a, nil
	}
	runFixture(t, s)

	pubBytes, _ := hex.DecodeString(s.PublicKeyHex())
	uuidBytes, _ := hex.DecodeString(strings.ReplaceAll(cfg.UUID, "-", ""))
	zone, _ := dns.ParseName(cfg.Domain)
	remote, _ := net.ResolveUDPAddr("udp4", s.Addr())

	for _, useTLS := range []bool{true, false} {
		modeName := "plain-ws"
		if useTLS {
			modeName = "tls-ws"
		}
		t.Run(modeName, func(t *testing.T) {
			udpSock, err := net.ListenUDP("udp4", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer udpSock.Close()
			pkt := transport.NewDNSPacketConn(udpSock, remote, zone, 99)
			defer pkt.Close()
			kcpConn, err := kcp.NewConn2(remote, nil, 0, 0, pkt)
			if err != nil {
				t.Fatal(err)
			}
			defer kcpConn.Close()
			kcpConn.SetStreamMode(true)
			kcpConn.SetNoDelay(1, 10, 2, 1)
			kcpConn.SetWindowSize(256, 256)
			kcpConn.SetACKNoDelay(true)
			kcpConn.SetMtu(480)

			noiseC, err := NewNoiseClientConn(kcpConn, pubBytes)
			if err != nil {
				t.Fatal("noise handshake:", err)
			}
			scfg := smux.DefaultConfig()
			scfg.Version = 1
			sess, err := smux.Client(noiseC, scfg)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			stream, err := sess.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			stream.SetDeadline(time.Now().Add(15 * time.Second))

			var tunnelConn net.Conn = stream
			if useTLS {
				tc := tls.Client(stream, &tls.Config{
					ServerName:         cfg.Nameserver,
					InsecureSkipVerify: true,
					NextProtos:         []string{"http/1.1"},
				})
				if err := tc.Handshake(); err != nil {
					t.Fatal("tls handshake:", err)
				}
				tunnelConn = tc
			}

			br, err := dialTestWSClient(t, tunnelConn, cfg.Nameserver, "/vless")
			if err != nil {
				t.Fatal("ws upgrade:", err)
			}

			host := "example.invalid"
			req := make([]byte, 0, 1+16+1+4+1+len(host)+len(echoMsg))
			req = append(req, 0)
			req = append(req, uuidBytes...)
			req = append(req, 0, 1, 0x01, 0xbb, 2, byte(len(host)))
			req = append(req, host...)
			req = append(req, echoMsg...)
			if err := writeMaskedClientWSFrame(tunnelConn, req); err != nil {
				t.Fatal("write vless ws:", err)
			}

			var acc []byte
			want := append([]byte{0, 0}, echoMsg...)
			for len(acc) < len(want) {
				frame, err := readServerWSFrame(br)
				if err != nil {
					t.Fatalf("read ws resp failed after %d bytes: %v", len(acc), err)
				}
				acc = append(acc, frame...)
			}
			if !bytes.Equal(acc[:len(want)], want) {
				t.Fatalf("payload mismatch: got %q want %q", acc, want)
			}
		})
	}

	snap := s.Snapshot()
	if snap["tlsStreams"] < 1 || snap["wsStreams"] < 2 || snap["authenticatedStreams"] < 2 {
		t.Fatalf("unexpected stats: %+v", snap)
	}
}

func TestPrivateVPNTunnelDNSRedirectPolicy(t *testing.T) {
	s, err := New(fixtureConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Non-port-53 private/metadata targets must still be strictly rejected.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, blocked := range []string{"10.8.0.1:80", "10.8.0.1:443", "169.254.169.254:80", "127.0.0.1:8089"} {
		if _, err := s.dialPublic(ctx, "tcp4", blocked); err == nil || !strings.Contains(err.Error(), "target policy") {
			t.Fatalf("expected target policy rejection for %s, got: %v", blocked, err)
		}
	}

	// Port 53 and 853 on a private VPN TUN IP (like 10.8.0.1:53 / 10.8.0.1:853) must trigger
	// public DNS/DoT redirect instead of target policy rejection.
	for _, tc := range []struct {
		net  string
		addr string
	}{
		{"udp4", "10.8.0.1:53"},
		{"tcp4", "10.8.0.1:853"},
	} {
		before := s.Snapshot()["dnsRedirected"]
		c, err := s.dialPublic(ctx, tc.net, tc.addr)
		if err != nil {
			if strings.Contains(err.Error(), "target policy") {
				t.Fatalf("%s must redirect instead of target policy error: %v", tc.addr, err)
			}
		} else {
			_ = c.Close()
		}
		if s.Snapshot()["dnsRedirected"] != before+1 {
			t.Fatalf("expected dnsRedirected to increment for %s", tc.addr)
		}
	}
}

func TestHTTPS1FT2Encoding(t *testing.T) {
	s, err := New(fixtureConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	qname, err := dns.ParseName("test." + s.cfg.Domain)
	if err != nil {
		t.Fatal(err)
	}

	// Empty payload must produce exact 7-byte 1FT2 HTTPS ServiceMode RDATA: 000100ff000000
	emptyRRs := s.encodeAnswers(qname, 65, nil, false)
	if len(emptyRRs) != 1 || emptyRRs[0].Type != 65 || emptyRRs[0].TTL != 60 {
		t.Fatalf("unexpected empty 1FT2 RR metadata: %+v", emptyRRs)
	}
	wantEmpty := []byte{0x00, 0x01, 0x00, 0xff, 0x00, 0x00, 0x00}
	if !bytes.Equal(emptyRRs[0].Data, wantEmpty) {
		t.Fatalf("empty 1FT2 RDATA mismatch: got %x want %x", emptyRRs[0].Data, wantEmpty)
	}

	// Non-empty payload must carry raw binary bytes under SvcParamKey 0xff00
	payload := []byte{0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	rrs := s.encodeAnswers(qname, 65, payload, false)
	want := append([]byte{0x00, 0x01, 0x00, 0xff, 0x00, 0x00, 0x06}, payload...)
	if len(rrs) != 1 || !bytes.Equal(rrs[0].Data, want) {
		t.Fatalf("1FT2 payload RDATA mismatch: got %x want %x", rrs[0].Data, want)
	}
}

func TestCAAAndURIMaxDNSEncoding(t *testing.T) {
	payload := []byte{0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	// Empty CAA must produce exact 3-byte header: flags=0, taglen=1, tag="x"
	emptyCAA := encodeRData(257, nil)
	wantEmptyCAA := []byte{0x00, 0x01, 'x'}
	if !bytes.Equal(emptyCAA, wantEmptyCAA) {
		t.Fatalf("empty CAA RDATA mismatch: got %x want %x", emptyCAA, wantEmptyCAA)
	}
	// Non-empty CAA must carry raw binary payload directly after 00 01 'x'
	caa := encodeRData(257, payload)
	wantCAA := append([]byte{0x00, 0x01, 'x'}, payload...)
	if !bytes.Equal(caa, wantCAA) {
		t.Fatalf("CAA RDATA mismatch: got %x want %x", caa, wantCAA)
	}

	uri := encodeRData(256, payload)
	wantURI := append([]byte{0x00, 0x0a, 0x00, 0x01}, payload...)
	if !bytes.Equal(uri, wantURI) {
		t.Fatalf("URI RDATA mismatch: got %x want %x", uri, wantURI)
	}
	dnskey := encodeRData(48, payload)
	wantDNSKEY := append([]byte{0x01, 0x01, 0x03, 0x08}, payload...)
	if !bytes.Equal(dnskey, wantDNSKEY) {
		t.Fatalf("DNSKEY RDATA mismatch: got %x want %x", dnskey, wantDNSKEY)
	}
}

func TestDeemXrayHackdeemEncoding(t *testing.T) {
	payload := []byte{0x00, 0x18, 0x01, 0x00, 0x00, 0x00, 0x52}
	b32Upper := b32.EncodeToString(payload)

	// DNSKEY (48): 00 00 03 00 + raw binary
	dkEmpty := encodeRDataDeem(48, nil)
	if !bytes.Equal(dkEmpty, []byte{0x00, 0x00, 0x03, 0x00}) {
		t.Fatalf("Deem DNSKEY empty mismatch: %x", dkEmpty)
	}
	dk := encodeRDataDeem(48, payload)
	if !bytes.Equal(dk, append([]byte{0x00, 0x00, 0x03, 0x00}, payload...)) {
		t.Fatalf("Deem DNSKEY payload mismatch: %x", dk)
	}

	// URI (256): 00 0a 00 01 + TXT-framed UPPERCASE base32
	uriEmpty := encodeRDataDeem(256, nil)
	if !bytes.Equal(uriEmpty, []byte{0x00, 0x0a, 0x00, 0x01, 0x00}) {
		t.Fatalf("Deem URI empty mismatch: %x", uriEmpty)
	}
	uri := encodeRDataDeem(256, payload)
	wantURI := append([]byte{0x00, 0x0a, 0x00, 0x01, byte(len(b32Upper))}, []byte(b32Upper)...)
	if !bytes.Equal(uri, wantURI) {
		t.Fatalf("Deem URI payload mismatch: got %x want %x", uri, wantURI)
	}

	// CAA (257): 00 05 "issue" + UPPERCASE base32
	caaEmpty := encodeRDataDeem(257, nil)
	if !bytes.Equal(caaEmpty, []byte{0x00, 0x05, 'i', 's', 's', 'u', 'e'}) {
		t.Fatalf("Deem CAA empty mismatch: %x", caaEmpty)
	}
	caa := encodeRDataDeem(257, payload)
	wantCAA := append([]byte{0x00, 0x05, 'i', 's', 's', 'u', 'e'}, []byte(b32Upper)...)
	if !bytes.Equal(caa, wantCAA) {
		t.Fatalf("Deem CAA payload mismatch: got %x want %x", caa, wantCAA)
	}
}
