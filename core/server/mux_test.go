package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"dnsvlesslite/dns"
	"dnsvlesslite/transport"
	"encoding/binary"
	"encoding/hex"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

func TestVLESSMuxXUDPOverNoiseTLSWS(t *testing.T) {
	dir := t.TempDir()
	cfg := fixtureConfig()
	cfg.PrivKeyFile = filepath.Join(dir, "server.key")
	cfg.PubKeyFile = filepath.Join(dir, "server.pub")
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	dnsReply := []byte("dns-udp-response-ok")
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 64)
			if n, err := b.Read(buf); err == nil && n > 0 {
				_, _ = b.Write(dnsReply)
			}
		}()
		return a, nil
	}
	runFixture(t, s)

	pubBytes, _ := hex.DecodeString(s.PublicKeyHex())
	uuidBytes, _ := hex.DecodeString(strings.ReplaceAll(cfg.UUID, "-", ""))
	zone, _ := dns.ParseName(cfg.Domain)
	remote, _ := net.ResolveUDPAddr("udp4", s.Addr())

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
	kcpConn.SetNoDelay(0, 40, 0, 1)
	kcpConn.SetWindowSize(256, 256)
	kcpConn.SetMtu(480)

	noiseC, err := NewNoiseClientConn(kcpConn, pubBytes)
	if err != nil {
		t.Fatal("noise:", err)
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

	tc := tls.Client(stream, &tls.Config{
		ServerName:         cfg.Nameserver,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal("tls:", err)
	}
	br, err := dialTestWSClient(t, tc, cfg.Nameserver, "/vless")
	if err != nil {
		t.Fatal("ws:", err)
	}

	// Build VLESS Mux (command=3) header + 1 XUDP New frame targeting 8.8.8.8:53
	var vlessReq []byte
	vlessReq = append(vlessReq, 0)           // version
	vlessReq = append(vlessReq, uuidBytes...) // UUID
	vlessReq = append(vlessReq, 0)           // addonsLen
	vlessReq = append(vlessReq, 3)           // command = 3 (Mux / XUDP)

	// Mux New frame: sid=1, status=1(New), opt=1(Data), net=2(UDP), port=53, atyp=1(IPv4), 8.8.8.8
	meta := []byte{
		0x00, 0x01, // sid = 1
		0x01,       // status = New
		0x01,       // opt = Data
		0x02,       // network = UDP
		0x00, 0x35, // port = 53
		0x01,       // atyp = IPv4
		8, 8, 8, 8, // 8.8.8.8
	}
	queryData := []byte("dns-query")
	var muxFrame []byte
	muxFrame = binary.BigEndian.AppendUint16(muxFrame, uint16(len(meta)))
	muxFrame = append(muxFrame, meta...)
	muxFrame = binary.BigEndian.AppendUint16(muxFrame, uint16(len(queryData)))
	muxFrame = append(muxFrame, queryData...)

	if err := writeMaskedClientWSFrame(tc, append(vlessReq, muxFrame...)); err != nil {
		t.Fatal("write mux:", err)
	}

	// Expect [0x00, 0x00] VLESS response + Mux Keep frame containing dnsReply
	wantMin := 2 + 8 + len(dnsReply)
	var acc []byte
	for len(acc) < wantMin {
		fr, err := readServerWSFrame(br)
		if err != nil {
			t.Fatalf("read ws mux resp failed (%d/%d bytes): %v", len(acc), wantMin, err)
		}
		acc = append(acc, fr...)
	}
	if acc[0] != 0 || acc[1] != 0 {
		t.Fatalf("bad VLESS response header: %x", acc[:2])
	}
	respFrame := acc[2:]
	if binary.BigEndian.Uint16(respFrame[0:2]) != 4 || binary.BigEndian.Uint16(respFrame[2:4]) != 1 || respFrame[4] != muxStatusKeep || respFrame[5] != muxOptData {
		t.Fatalf("unexpected mux frame header: %x", respFrame[:8])
	}
	dlen := int(binary.BigEndian.Uint16(respFrame[6:8]))
	got := respFrame[8 : 8+dlen]
	if !bytes.Equal(got, dnsReply) {
		t.Fatalf("mux reply mismatch: got %q want %q", got, dnsReply)
	}

	snap := s.Snapshot()
	if snap["muxStreams"] < 1 || snap["udpStreams"] < 1 {
		t.Fatalf("expected muxStreams>=1 and udpStreams>=1, got %+v", snap)
	}
}
