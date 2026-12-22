package server

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	noiseProtocolName      = "Noise_NK_25519_ChaChaPoly_BLAKE2s"
	noiseKKProtocolName    = "Noise_KK_25519_ChaChaPoly_BLAKE2s"
	dnsttNoisePrologue     = "dnstt 2020-04-13"
	oneFTunnelPeerPubHex   = "848322c49d9bf2205c4a301889fba6ac5478956237a1c7a512fb906a8d834b0a"
	noiseKeyLen            = 32
	noiseMaxWriteChunk     = 4096
	noiseMaxHandshakeFrame = 4096
)

// GenerateNoiseKeypair creates a Curve25519 static keypair compatible with DNSTT/Noise.
func GenerateNoiseKeypair() (priv, pub []byte, err error) {
	priv = make([]byte, noiseKeyLen)
	if _, err = rand.Read(priv); err != nil {
		return nil, nil, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// LoadOrCreateNoiseKeypair loads server.key (or generates a new keypair if missing)
// and writes server.pub if pubPath is specified.
func LoadOrCreateNoiseKeypair(privPath, pubPath string) (priv, pub []byte, err error) {
	privPath = strings.TrimSpace(privPath)
	pubPath = strings.TrimSpace(pubPath)
	if privPath == "" {
		return nil, nil, nil
	}

	raw, readErr := os.ReadFile(privPath)
	if readErr == nil {
		decoded, decErr := decodeHexKey(string(raw))
		if decErr != nil {
			return nil, nil, fmt.Errorf("invalid private key in %s: %w", privPath, decErr)
		}
		priv = decoded
		pub, err = curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			return nil, nil, fmt.Errorf("derive public key: %w", err)
		}
	} else if os.IsNotExist(readErr) {
		priv, pub, err = GenerateNoiseKeypair()
		if err != nil {
			return nil, nil, fmt.Errorf("generate noise keypair: %w", err)
		}
		if err := writeKeyAtomic(privPath, hex.EncodeToString(priv)+"\n", 0o600); err != nil {
			return nil, nil, fmt.Errorf("save private key: %w", err)
		}
	} else {
		return nil, nil, fmt.Errorf("read private key: %w", readErr)
	}

	if pubPath != "" {
		wantPub := hex.EncodeToString(pub) + "\n"
		curPub, err := os.ReadFile(pubPath)
		if err != nil || strings.TrimSpace(string(curPub)) != strings.TrimSpace(wantPub) {
			if err := writeKeyAtomic(pubPath, wantPub, 0o644); err != nil {
				return nil, nil, fmt.Errorf("save public key: %w", err)
			}
		}
	}
	return priv, pub, nil
}

// ReadPublicKeyHex reads a 32-byte public key hex string from pubPath or derives it from privPath
// without creating or modifying files on disk.
func ReadPublicKeyHex(privPath, pubPath string) (string, error) {
	if p := strings.TrimSpace(pubPath); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			if key, err := decodeHexKey(string(raw)); err == nil {
				return hex.EncodeToString(key), nil
			}
		}
	}
	if p := strings.TrimSpace(privPath); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		priv, err := decodeHexKey(string(raw))
		if err != nil {
			return "", err
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(pub), nil
	}
	return "", nil
}

func decodeHexKey(s string) ([]byte, error) {
	clean := strings.ToLower(strings.TrimSpace(s))
	if len(clean) != noiseKeyLen*2 {
		return nil, errors.New("key must be 64 hex characters")
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != noiseKeyLen {
		return nil, errors.New("invalid hex key")
	}
	return b, nil
}

func writeKeyAtomic(path, content string, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".key-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ==============================================================================
// Noise_NK_25519_ChaChaPoly_BLAKE2s Cipher & Symmetric State
// ==============================================================================

func newBlake2sHash() hash.Hash {
	h, err := blake2s.New256(nil)
	if err != nil {
		panic(err)
	}
	return h
}

func blake2sHash(parts ...[]byte) []byte {
	h := newBlake2sHash()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

func noiseHMAC(key, data []byte) []byte {
	m := hmac.New(newBlake2sHash, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func noiseHKDF2(ck, ikm []byte) (out1, out2 []byte) {
	tempKey := noiseHMAC(ck, ikm)
	out1 = noiseHMAC(tempKey, []byte{0x01})
	buf := make([]byte, len(out1)+1)
	copy(buf, out1)
	buf[len(out1)] = 0x02
	out2 = noiseHMAC(tempKey, buf)
	return out1, out2
}

type noiseCipherState struct {
	aead cipher.AEAD
	n    uint64
}

func (c *noiseCipherState) initKey(key []byte) error {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return err
	}
	c.aead = aead
	c.n = 0
	return nil
}

func (c *noiseCipherState) hasKey() bool { return c.aead != nil }

func (c *noiseCipherState) encryptWithAD(ad, plaintext []byte) ([]byte, error) {
	if !c.hasKey() {
		return append([]byte(nil), plaintext...), nil
	}
	if c.n == math.MaxUint64 {
		return nil, errors.New("noise nonce exhausted")
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], c.n)
	c.n++
	return c.aead.Seal(nil, nonce[:], plaintext, ad), nil
}

func (c *noiseCipherState) decryptWithAD(ad, ciphertext []byte) ([]byte, error) {
	if !c.hasKey() {
		return append([]byte(nil), ciphertext...), nil
	}
	if c.n == math.MaxUint64 {
		return nil, errors.New("noise nonce exhausted")
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], c.n)
	c.n++
	return c.aead.Open(nil, nonce[:], ciphertext, ad)
}

type noiseSymmetricState struct {
	cs noiseCipherState
	ck []byte
	h  []byte
}

func newNoiseNKSymmetricState(responderPub, prologue []byte) *noiseSymmetricState {
	nameBytes := []byte(noiseProtocolName)
	var h []byte
	if len(nameBytes) <= 32 {
		h = make([]byte, 32)
		copy(h, nameBytes)
	} else {
		h = blake2sHash(nameBytes)
	}
	ss := &noiseSymmetricState{
		ck: append([]byte(nil), h...),
		h:  h,
	}
	ss.mixHash(prologue)
	// NK pre-message: <- s (responder static public key).
	ss.mixHash(responderPub)
	return ss
}

func newNoiseKKSymmetricState(initiatorPub, responderPub, prologue []byte) *noiseSymmetricState {
	nameBytes := []byte(noiseKKProtocolName)
	var h []byte
	if len(nameBytes) <= 32 {
		h = make([]byte, 32)
		copy(h, nameBytes)
	} else {
		h = blake2sHash(nameBytes)
	}
	ss := &noiseSymmetricState{
		ck: append([]byte(nil), h...),
		h:  h,
	}
	ss.mixHash(prologue)
	// KK pre-messages: -> s (initiator static public key), <- s (responder static public key).
	ss.mixHash(initiatorPub)
	ss.mixHash(responderPub)
	return ss
}

func (ss *noiseSymmetricState) mixHash(data []byte) {
	ss.h = blake2sHash(ss.h, data)
}

func (ss *noiseSymmetricState) mixKey(ikm []byte) error {
	var tempK []byte
	ss.ck, tempK = noiseHKDF2(ss.ck, ikm)
	return ss.cs.initKey(tempK)
}

func (ss *noiseSymmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	ct, err := ss.cs.encryptWithAD(ss.h, plaintext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ct)
	return ct, nil
}

func (ss *noiseSymmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := ss.cs.decryptWithAD(ss.h, ciphertext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return pt, nil
}

func (ss *noiseSymmetricState) split() (c1, c2 *noiseCipherState, err error) {
	k1, k2 := noiseHKDF2(ss.ck, nil)
	c1, c2 = &noiseCipherState{}, &noiseCipherState{}
	if err = c1.initKey(k1); err != nil {
		return nil, nil, err
	}
	if err = c2.initKey(k2); err != nil {
		return nil, nil, err
	}
	return c1, c2, nil
}

func readNoiseFrame(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 {
		return nil, errors.New("empty noise frame")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func writeNoiseFrame(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("noise frame too large")
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(msg)))
	copy(buf[2:], msg)
	_, err := w.Write(buf)
	return err
}

// noiseConn wraps an underlying net.Conn with Noise transport encryption.
type noiseConn struct {
	net.Conn
	recvMu sync.Mutex
	sendMu sync.Mutex
	recv   *noiseCipherState
	send   *noiseCipherState
	buf    []byte
}

func (c *noiseConn) Read(p []byte) (int, error) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	for len(c.buf) == 0 {
		frame, err := readNoiseFrame(c.Conn)
		if err != nil {
			return 0, err
		}
		pt, err := c.recv.decryptWithAD(nil, frame)
		if err != nil {
			return 0, errors.New("noise decrypt failed")
		}
		c.buf = pt
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *noiseConn) Write(p []byte) (int, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > noiseMaxWriteChunk {
			chunk = chunk[:noiseMaxWriteChunk]
		}
		ct, err := c.send.encryptWithAD(nil, chunk)
		if err != nil {
			return written, err
		}
		if err := writeNoiseFrame(c.Conn, ct); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func readNoiseHandshakeFrame(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < noiseKeyLen+chacha20poly1305.Overhead || n > noiseMaxHandshakeFrame {
		return nil, errors.New("invalid noise handshake frame length")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func defaultNoiseKKPeers() [][]byte {
	peerPub, err := hex.DecodeString(oneFTunnelPeerPubHex)
	if err != nil || len(peerPub) != noiseKeyLen {
		return nil
	}
	return [][]byte{peerPub}
}

// NewNoiseServerConn performs the responder side of Noise_NK_25519_ChaChaPoly_BLAKE2s
// (standard DNSTT / App MaxDNS) and falls back to Noise_KK_25519_ChaChaPoly_BLAKE2s
// for 1FTunnel 0.7.22+ clients.
func NewNoiseServerConn(rw net.Conn, serverPriv, serverPub []byte) (net.Conn, error) {
	return newNoiseServerConnWithKKPeers(rw, serverPriv, serverPub, defaultNoiseKKPeers())
}

func newNoiseServerConnWithKKPeers(rw net.Conn, serverPriv, serverPub []byte, kkPeers [][]byte) (net.Conn, error) {
	// Message 1: -> e, es (NK) or -> e, es, ss (KK)
	msg1, err := readNoiseHandshakeFrame(rw)
	if err != nil {
		return nil, err
	}
	remoteE := msg1[:noiseKeyLen]
	es, err := curve25519.X25519(serverPriv, remoteE)
	if err != nil {
		return nil, errors.New("noise es dh failed")
	}

	var ss *noiseSymmetricState
	var kkPeerPub []byte

	// 1. Try Noise_NK (DNSTT standard prologue & empty prologue)
	for _, prologue := range [][]byte{[]byte(dnsttNoisePrologue), nil} {
		cand := newNoiseNKSymmetricState(serverPub, prologue)
		cand.mixHash(remoteE)
		if err := cand.mixKey(es); err != nil {
			continue
		}
		if _, err := cand.decryptAndHash(msg1[noiseKeyLen:]); err == nil {
			ss = cand
			break
		}
	}

	// 2. Fallback to Noise_KK (1FTunnel 0.7.22+ app-lock handshake)
	if ss == nil {
		for _, peerPub := range kkPeers {
			if len(peerPub) != noiseKeyLen {
				continue
			}
			staticSS, dhErr := curve25519.X25519(serverPriv, peerPub)
			if dhErr != nil {
				continue
			}
			cand := newNoiseKKSymmetricState(peerPub, serverPub, []byte(dnsttNoisePrologue))
			cand.mixHash(remoteE)
			if err := cand.mixKey(es); err != nil {
				continue
			}
			if err := cand.mixKey(staticSS); err != nil {
				continue
			}
			if _, err := cand.decryptAndHash(msg1[noiseKeyLen:]); err == nil {
				ss = cand
				kkPeerPub = peerPub
				break
			}
		}
	}

	if ss == nil {
		return nil, errors.New("noise message 1 auth failed")
	}

	// Message 2: <- e, ee (NK) or <- e, ee, se (KK)
	ephPriv, ephPub, err := GenerateNoiseKeypair()
	if err != nil {
		return nil, err
	}
	ss.mixHash(ephPub)
	ee, err := curve25519.X25519(ephPriv, remoteE)
	if err != nil {
		return nil, errors.New("noise ee dh failed")
	}
	if err := ss.mixKey(ee); err != nil {
		return nil, err
	}
	if len(kkPeerPub) == noiseKeyLen {
		se, err := curve25519.X25519(ephPriv, kkPeerPub)
		if err != nil {
			return nil, errors.New("noise se dh failed")
		}
		if err := ss.mixKey(se); err != nil {
			return nil, err
		}
	}
	tag, err := ss.encryptAndHash(nil)
	if err != nil {
		return nil, err
	}
	msg2 := make([]byte, len(ephPub)+len(tag))
	copy(msg2, ephPub)
	copy(msg2[len(ephPub):], tag)
	if err := writeNoiseFrame(rw, msg2); err != nil {
		return nil, err
	}

	recvCS, sendCS, err := ss.split()
	if err != nil {
		return nil, err
	}
	return &noiseConn{
		Conn: rw,
		recv: recvCS,
		send: sendCS,
	}, nil
}

// newNoiseKKClientConn performs the initiator side of Noise_KK_25519_ChaChaPoly_BLAKE2s
// (used to verify 1FTunnel-compatible handshakes in unit tests).
func newNoiseKKClientConn(rw net.Conn, clientPriv, clientPub, serverPub, prologue []byte) (net.Conn, error) {
	ss := newNoiseKKSymmetricState(clientPub, serverPub, prologue)

	// Message 1: -> e, es, ss
	ephPriv, ephPub, err := GenerateNoiseKeypair()
	if err != nil {
		return nil, err
	}
	ss.mixHash(ephPub)
	es, err := curve25519.X25519(ephPriv, serverPub)
	if err != nil {
		return nil, errors.New("noise es dh failed")
	}
	if err := ss.mixKey(es); err != nil {
		return nil, err
	}
	staticSS, err := curve25519.X25519(clientPriv, serverPub)
	if err != nil {
		return nil, errors.New("noise ss dh failed")
	}
	if err := ss.mixKey(staticSS); err != nil {
		return nil, err
	}
	tag, err := ss.encryptAndHash(nil)
	if err != nil {
		return nil, err
	}
	msg1 := make([]byte, len(ephPub)+len(tag))
	copy(msg1, ephPub)
	copy(msg1[len(ephPub):], tag)
	if err := writeNoiseFrame(rw, msg1); err != nil {
		return nil, err
	}

	// Message 2: <- e, ee, se
	msg2, err := readNoiseHandshakeFrame(rw)
	if err != nil {
		return nil, err
	}
	remoteE := msg2[:noiseKeyLen]
	ss.mixHash(remoteE)
	ee, err := curve25519.X25519(ephPriv, remoteE)
	if err != nil {
		return nil, errors.New("noise ee dh failed")
	}
	if err := ss.mixKey(ee); err != nil {
		return nil, err
	}
	se, err := curve25519.X25519(clientPriv, remoteE)
	if err != nil {
		return nil, errors.New("noise se dh failed")
	}
	if err := ss.mixKey(se); err != nil {
		return nil, err
	}
	if _, err := ss.decryptAndHash(msg2[noiseKeyLen:]); err != nil {
		return nil, errors.New("noise message 2 auth failed")
	}

	sendCS, recvCS, err := ss.split()
	if err != nil {
		return nil, err
	}
	return &noiseConn{
		Conn: rw,
		recv: recvCS,
		send: sendCS,
	}, nil
}

// NewNoiseClientConn performs the initiator side of standard DNSTT Noise_NK_25519_ChaChaPoly_BLAKE2s.
func NewNoiseClientConn(rw net.Conn, serverPub []byte) (net.Conn, error) {
	return NewNoiseClientConnWithPrologue(rw, serverPub, []byte(dnsttNoisePrologue))
}

// NewNoiseClientConnWithPrologue performs the initiator side with a custom Noise prologue.
func NewNoiseClientConnWithPrologue(rw net.Conn, serverPub, prologue []byte) (net.Conn, error) {
	ss := newNoiseNKSymmetricState(serverPub, prologue)

	// Message 1: -> e, es
	ephPriv, ephPub, err := GenerateNoiseKeypair()
	if err != nil {
		return nil, err
	}
	ss.mixHash(ephPub)
	es, err := curve25519.X25519(ephPriv, serverPub)
	if err != nil {
		return nil, errors.New("noise es dh failed")
	}
	if err := ss.mixKey(es); err != nil {
		return nil, err
	}
	tag, err := ss.encryptAndHash(nil)
	if err != nil {
		return nil, err
	}
	msg1 := make([]byte, len(ephPub)+len(tag))
	copy(msg1, ephPub)
	copy(msg1[len(ephPub):], tag)
	if err := writeNoiseFrame(rw, msg1); err != nil {
		return nil, err
	}

	// Message 2: <- e, ee
	msg2, err := readNoiseHandshakeFrame(rw)
	if err != nil {
		return nil, err
	}
	remoteE := msg2[:noiseKeyLen]
	ss.mixHash(remoteE)
	ee, err := curve25519.X25519(ephPriv, remoteE)
	if err != nil {
		return nil, errors.New("noise ee dh failed")
	}
	if err := ss.mixKey(ee); err != nil {
		return nil, err
	}
	if _, err := ss.decryptAndHash(msg2[noiseKeyLen:]); err != nil {
		return nil, errors.New("noise message 2 auth failed")
	}

	sendCS, recvCS, err := ss.split()
	if err != nil {
		return nil, err
	}
	return &noiseConn{
		Conn: rw,
		recv: recvCS,
		send: sendCS,
	}, nil
}

// ==============================================================================
// Dual-Mode Auto-Detect Helper (Plain smux Mode 2 vs Noise + smux v1/v2)
// ==============================================================================

type peekConn struct {
	net.Conn
	prefix []byte
}

func (p *peekConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func isPlainSmuxHeader(hdr [2]byte) bool {
	// smux frame header: byte 0 = version (1 or 2), byte 1 = cmd (0..4)
	return (hdr[0] == 1 || hdr[0] == 2) && hdr[1] <= 4
}

// negotiateSessionConn inspects the first 2 bytes of the KCP stream to transparently
// support both Plain Mode 2 (smux v1/v2) and Noise PublicKey (smux v1/v2) on the same port.
func (s *Server) negotiateSessionConn(raw net.Conn, p *peer) (conn net.Conn, smuxVersion int, isNoise bool, err error) {
	_ = raw.SetDeadline(time.Now().Add(35 * time.Second))
	var hdr [2]byte
	if _, err = io.ReadFull(raw, hdr[:]); err != nil {
		return nil, 0, false, err
	}
	replayed := &peekConn{Conn: raw, prefix: []byte{hdr[0], hdr[1]}}

	if isPlainSmuxHeader(hdr) {
		_ = raw.SetDeadline(time.Time{})
		return replayed, int(hdr[0]), false, nil
	}

	if len(s.noisePriv) == 0 || len(s.noisePub) == 0 {
		return nil, 0, false, errors.New("noise public key mode not enabled")
	}

	encConn, err := NewNoiseServerConn(replayed, s.noisePriv, s.noisePub)
	if err != nil {
		return nil, 0, true, err
	}
	if p != nil {
		p.authenticated.Store(true)
	}

	// Auto-detect inner smux version (v1 or v2) inside the Noise tunnel.
	_ = raw.SetDeadline(time.Now().Add(60 * time.Second))
	var innerHdr [2]byte
	if _, err = io.ReadFull(encConn, innerHdr[:]); err != nil {
		_ = encConn.Close()
		return nil, 0, true, err
	}
	smuxVer := 2
	if isPlainSmuxHeader(innerHdr) {
		smuxVer = int(innerHdr[0])
	}
	_ = raw.SetDeadline(time.Time{})
	return &peekConn{Conn: encConn, prefix: []byte{innerHdr[0], innerHdr[1]}}, smuxVer, true, nil
}
