package server

import (
	"bytes"
	"context"
	"dnsvlesslite/dns"
	"dnsvlesslite/engine"
	"dnsvlesslite/transport"
	"encoding/hex"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

func TestNoiseKeypairPersistence(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "server.key")
	pubPath := filepath.Join(dir, "server.pub")

	priv1, pub1, err := LoadOrCreateNoiseKeypair(privPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(priv1) != 32 || len(pub1) != 32 {
		t.Fatalf("unexpected key sizes: %d / %d", len(priv1), len(pub1))
	}

	priv2, pub2, err := LoadOrCreateNoiseKeypair(privPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv1, priv2) || !bytes.Equal(pub1, pub2) {
		t.Fatal("keypair changed across reload")
	}

	gotHex, err := ReadPublicKeyHex(privPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if gotHex != hex.EncodeToString(pub1) {
		t.Fatalf("pubkey mismatch: %s != %s", gotHex, hex.EncodeToString(pub1))
	}
}

func TestNoiseHandshakeAndTransportBothPrologues(t *testing.T) {
	priv, pub, err := GenerateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		prologue []byte
	}{
		{"dnstt-standard", []byte(dnsttNoisePrologue)},
		{"empty-prologue", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			srvCh := make(chan net.Conn, 1)
			errCh := make(chan error, 1)
			go func() {
				sc, err := NewNoiseServerConn(c2, priv, pub)
				if err != nil {
					errCh <- err
					return
				}
				srvCh <- sc
			}()

			cliConn, err := NewNoiseClientConnWithPrologue(c1, pub, tc.prologue)
			if err != nil {
				t.Fatal("client handshake failed:", err)
			}
			var srvConn net.Conn
			select {
			case err := <-errCh:
				t.Fatal("server handshake failed:", err)
			case srvConn = <-srvCh:
			}

			payload := bytes.Repeat([]byte("noise-vless-payload-"), 512)
			go func() {
				_, _ = cliConn.Write(payload)
			}()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(srvConn, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("decrypted payload mismatch")
			}
		})
	}
}

func TestDualModePlainAndNoiseVLESS(t *testing.T) {
	dir := t.TempDir()
	cfg := fixtureConfig()
	cfg.PrivKeyFile = filepath.Join(dir, "server.key")
	cfg.PubKeyFile = filepath.Join(dir, "server.pub")
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.PublicKeyHex()) != 64 {
		t.Fatalf("expected 64-char public key, got %q", s.PublicKeyHex())
	}

	echoMsg := []byte("dual-mode-vless-ok")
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

	// 1. Existing Plain Mode 2 client must still work seamlessly.
	tun, err := engine.New(engine.Config{
		UUID:        cfg.UUID,
		Domain:      cfg.Domain,
		Resolver:    s.Addr(),
		QType:       "SPF",
		SmuxVersion: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if err := tun.VerifySession(); err != nil {
		t.Fatal("plain mode verify:", err)
	}
	plainConn, err := tun.Open("example.invalid", 443, 1)
	if err != nil {
		t.Fatal(err)
	}
	plainConn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = plainConn.Write(echoMsg)
	plainGot := make([]byte, len(echoMsg))
	if _, err := io.ReadFull(plainConn, plainGot); err != nil || !bytes.Equal(plainGot, echoMsg) {
		t.Fatalf("plain mode echo failed: %q err=%v", plainGot, err)
	}
	plainConn.Close()

	// 2. Noise PublicKey client (test both smux v1 and smux v2) on the exact same server.
	pubBytes, _ := hex.DecodeString(s.PublicKeyHex())
	uuidBytes, _ := hex.DecodeString(strings.ReplaceAll(cfg.UUID, "-", ""))
	zone, _ := dns.ParseName(cfg.Domain)
	remote, _ := net.ResolveUDPAddr("udp4", s.Addr())

	for _, smuxVer := range []int{1, 2} {
		udpSock, err := net.ListenUDP("udp4", nil)
		if err != nil {
			t.Fatal(err)
		}
		pkt := transport.NewDNSPacketConn(udpSock, remote, zone, 99)
		kcpConn, err := kcp.NewConn2(remote, nil, 0, 0, pkt)
		if err != nil {
			pkt.Close()
			udpSock.Close()
			t.Fatal(err)
		}
		kcpConn.SetStreamMode(true)
		kcpConn.SetNoDelay(1, 10, 2, 1)
		kcpConn.SetWindowSize(256, 256)
		kcpConn.SetACKNoDelay(true)
		kcpConn.SetMtu(480)

		noiseC, err := NewNoiseClientConn(kcpConn, pubBytes)
		if err != nil {
			kcpConn.Close()
			pkt.Close()
			udpSock.Close()
			t.Fatalf("noise handshake (smux v%d) failed: %v", smuxVer, err)
		}
		scfg := smux.DefaultConfig()
		scfg.Version = smuxVer
		sess, err := smux.Client(noiseC, scfg)
		if err != nil {
			noiseC.Close()
			kcpConn.Close()
			pkt.Close()
			udpSock.Close()
			t.Fatal(err)
		}
		stream, err := sess.OpenStream()
		if err != nil {
			sess.Close()
			pkt.Close()
			udpSock.Close()
			t.Fatal(err)
		}
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		// VLESS request: ver=0, uuid(16), addLen=0, cmd=1(TCP), port=443, atyp=2(domain), host
		host := "example.invalid"
		req := make([]byte, 0, 1+16+1+4+1+len(host))
		req = append(req, 0)
		req = append(req, uuidBytes...)
		req = append(req, 0, 1, 0x01, 0xbb, 2, byte(len(host)))
		req = append(req, host...)
		if _, err := stream.Write(req); err != nil {
			t.Fatal(err)
		}
		var respHdr [2]byte
		if _, err := io.ReadFull(stream, respHdr[:]); err != nil || respHdr != [2]byte{0, 0} {
			t.Fatalf("noise smux v%d VLESS resp failed: %v %v", smuxVer, respHdr, err)
		}
		_, _ = stream.Write(echoMsg)
		got := make([]byte, len(echoMsg))
		if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, echoMsg) {
			t.Fatalf("noise smux v%d echo failed: %q err=%v", smuxVer, got, err)
		}
		stream.Close()
		sess.Close()
		kcpConn.Close()
		pkt.Close()
		udpSock.Close()
	}

	if s.Snapshot()["noiseSessionsOK"] < 2 {
		t.Fatalf("expected >= 2 noise sessions, got %d", s.Snapshot()["noiseSessionsOK"])
	}
}

func TestNoiseKKHandshakeAndTransport1FTunnel(t *testing.T) {
	peers := defaultNoiseKKPeers()
	if len(peers) != 1 || len(peers[0]) != noiseKeyLen {
		t.Fatalf("unexpected default 1FTunnel Noise_KK peer keys: %d", len(peers))
	}

	srvPriv, srvPub, err := GenerateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cliPriv, cliPub, err := GenerateNoiseKeypair()
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		sc, err := newNoiseServerConnWithKKPeers(c2, srvPriv, srvPub, [][]byte{cliPub})
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- sc
	}()

	cliConn, err := newNoiseKKClientConn(c1, cliPriv, cliPub, srvPub, []byte(dnsttNoisePrologue))
	if err != nil {
		t.Fatal("Noise_KK client handshake failed:", err)
	}
	var srvConn net.Conn
	select {
	case err := <-errCh:
		t.Fatal("Noise_KK server handshake failed:", err)
	case srvConn = <-srvCh:
	}

	clientToServer := bytes.Repeat([]byte("1ftunnel-kk-up-"), 256)
	serverToClient := bytes.Repeat([]byte("1ftunnel-kk-down-"), 256)

	go func() {
		_, _ = cliConn.Write(clientToServer)
	}()
	gotUp := make([]byte, len(clientToServer))
	if _, err := io.ReadFull(srvConn, gotUp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotUp, clientToServer) {
		t.Fatal("Noise_KK client-to-server payload mismatch")
	}

	go func() {
		_, _ = srvConn.Write(serverToClient)
	}()
	gotDown := make([]byte, len(serverToClient))
	if _, err := io.ReadFull(cliConn, gotDown); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotDown, serverToClient) {
		t.Fatal("Noise_KK server-to-client payload mismatch")
	}
}
