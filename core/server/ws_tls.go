package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFrameBytes = 4 * 1024 * 1024
	wsWriteChunk    = 32 * 1024
)

// initTLSConfig builds the TLS config used when clients send TLS+WebSocket VLESS
// inside the DNS/Noise tunnel (e.g. App MaxDNS on port 443).
// If tlsCertFile & tlsKeyFile are configured, it loads that certificate;
// otherwise it generates lightweight ECDSA P-256 certificates dynamically per SNI.
func initTLSConfig(c Config) (*tls.Config, error) {
	if c.TLSCertFile != "" || c.TLSKeyFile != "" {
		if c.TLSCertFile == "" || c.TLSKeyFile == "" {
			return nil, errors.New("both tlsCertFile and tlsKeyFile are required")
		}
		cert, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS keypair: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"http/1.1"},
		}, nil
	}

	defaultCert, err := generateSelfSignedCert(c.Nameserver, c.Domain)
	if err != nil {
		return nil, fmt.Errorf("generate self-signed TLS cert: %w", err)
	}

	var mu sync.RWMutex
	cache := map[string]*tls.Certificate{
		"": &defaultCert,
	}
	if c.Nameserver != "" {
		cache[strings.ToLower(c.Nameserver)] = &defaultCert
	}
	if c.Domain != "" {
		cache[strings.ToLower(c.Domain)] = &defaultCert
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := strings.ToLower(strings.TrimSpace(hello.ServerName))
			mu.RLock()
			if cert, ok := cache[sni]; ok {
				mu.RUnlock()
				return cert, nil
			}
			mu.RUnlock()

			if sni == "" || len(sni) > 253 {
				return &defaultCert, nil
			}
			cert, err := generateSelfSignedCert(sni, c.Nameserver)
			if err != nil {
				return &defaultCert, nil
			}
			mu.Lock()
			if len(cache) > 64 {
				cache = map[string]*tls.Certificate{"": &defaultCert}
			}
			cache[sni] = &cert
			mu.Unlock()
			return &cert, nil
		},
	}, nil
}

func generateSelfSignedCert(hosts ...string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	var dnsNames []string
	var ips []net.IP
	seen := make(map[string]bool)
	cn := "dns-vless"
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if cn == "dns-vless" {
			cn = h
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// ==============================================================================
// Minimal RFC 6455 WebSocket Server Adapter (Zero External Dependencies)
// ==============================================================================

type wsConn struct {
	net.Conn
	br      *bufio.Reader
	readMu  sync.Mutex
	writeMu sync.Mutex
	readBuf []byte
}

func upgradeWebSocket(conn net.Conn) (*wsConn, error) {
	br := bufio.NewReaderSize(conn, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, fmt.Errorf("read ws upgrade request: %w", err)
	}
	if req.Method != http.MethodGet {
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return nil, errors.New("ws requires GET")
	}
	wsKey := strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" || !strings.Contains(strings.ToLower(req.Header.Get("Upgrade")), "websocket") {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return nil, errors.New("missing websocket upgrade headers")
	}

	// Support optional Xray WebSocket Early Data carried in Sec-WebSocket-Protocol.
	var earlyData []byte
	if protoHdr := strings.TrimSpace(req.Header.Get("Sec-WebSocket-Protocol")); protoHdr != "" {
		if decoded, ok := decodeWSEarlyData(protoHdr); ok {
			earlyData = decoded
		}
	}

	sum := sha1.Sum([]byte(wsKey + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		return nil, err
	}

	return &wsConn{
		Conn:    conn,
		br:      br,
		readBuf: earlyData,
	}, nil
}

func decodeWSEarlyData(proto string) ([]byte, bool) {
	// Xray encodes early VLESS header using base64url (with or without padding).
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		b, err := enc.DecodeString(proto)
		if err == nil && len(b) >= 18 && b[0] == 0 {
			return b, true
		}
	}
	return nil, false
}

func (c *wsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, err
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7f)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}
		if payloadLen > wsMaxFrameBytes {
			return 0, errors.New("ws frame too large")
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return 0, err
			}
		}

		payload := make([]byte, int(payloadLen))
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i&3]
				}
			}
		}

		switch opcode {
		case 0x8: // Close
			_ = c.writeControlFrame(0x8, nil)
			return 0, io.EOF
		case 0x9: // Ping -> Pong
			_ = c.writeControlFrame(0xa, payload)
		case 0xa: // Pong
			continue
		case 0x0, 0x1, 0x2: // Continuation / Text / Binary data
			if len(payload) > 0 {
				c.readBuf = payload
			}
		default:
			return 0, errors.New("unsupported ws opcode")
		}
	}

	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > wsWriteChunk {
			chunk = chunk[:wsWriteChunk]
		}
		if err := c.writeFrameLocked(0x2, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *wsConn) writeControlFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(payload) > 125 {
		payload = payload[:125]
	}
	return c.writeFrameLocked(opcode, payload)
}

func (c *wsConn) writeFrameLocked(opcode byte, payload []byte) error {
	n := len(payload)
	var header [10]byte
	header[0] = 0x80 | (opcode & 0x0f)
	hLen := 2
	switch {
	case n < 126:
		header[1] = byte(n)
	case n <= 65535:
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		hLen = 4
	default:
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		hLen = 10
	}
	frame := make([]byte, hLen+n)
	copy(frame[:hLen], header[:hLen])
	copy(frame[hLen:], payload)
	_, err := c.Conn.Write(frame)
	return err
}

// unwrapStreamTransport transparently detects Raw VLESS (0x00/0x01),
// Plain WebSocket VLESS ('G'), or TLS (+ optional WebSocket) VLESS (0x16)
// inside a smux stream.
func (s *Server) unwrapStreamTransport(stream net.Conn) (net.Conn, byte, error) {
	var first [1]byte
	if _, err := io.ReadFull(stream, first[:]); err != nil {
		return nil, 0, err
	}

	// Fast path: Raw VLESS (0x00) or Mode 2 control ping (0x01)
	if first[0] == 0 || first[0] == 1 {
		return stream, first[0], nil
	}

	rw := net.Conn(&peekConn{Conn: stream, prefix: []byte{first[0]}})

	// Optional TLS wrapper (0x16 = TLS ClientHello, e.g. App MaxDNS port 443 tls=1)
	if first[0] == 0x16 && s.tlsCfg != nil {
		tlsConn := tls.Server(rw, s.tlsCfg)
		hsCtx, cancel := context.WithTimeout(s.ctx, 40*time.Second)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			s.stats.tlsFail.Add(1)
			s.setLastTLSErr(err)
			return nil, 0, err
		}
		s.stats.tlsOK.Add(1)
		rw = tlsConn

		if _, err := io.ReadFull(rw, first[:]); err != nil {
			return nil, 0, err
		}
		if first[0] == 0 || first[0] == 1 {
			return rw, first[0], nil
		}
		rw = &peekConn{Conn: rw, prefix: []byte{first[0]}}
	}

	// Optional HTTP WebSocket Upgrade ('G' = GET /vless HTTP/1.1)
	if first[0] == 'G' {
		ws, err := upgradeWebSocket(rw)
		if err != nil {
			s.stats.wsFail.Add(1)
			s.setLastWSErr(err)
			return nil, 0, err
		}
		s.stats.wsOK.Add(1)
		rw = ws
		if _, err := io.ReadFull(rw, first[:]); err != nil {
			return nil, 0, err
		}
		return rw, first[0], nil
	}

	return rw, first[0], nil
}
