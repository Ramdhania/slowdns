package main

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

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	noiseProtocolKK        = "Noise_KK_25519_ChaChaPoly_BLAKE2s"
	noiseProtocolNK        = "Noise_NK_25519_ChaChaPoly_BLAKE2s"
	dnsttNoisePrologue     = "dnstt 2020-04-13"
	noiseKeyLen            = 32
	noiseMaxWriteChunk     = 4096
	noiseMaxHandshakeFrame = 4096

	// Official 1FTunnel client static public keys (Noise_KK):
	// 1. Latest 1FTunnel APK (libdnstt.so, Engine 2 XQ + 14 QTYPE)
	oneFTClientPubLatestHex = "d9aaae6f9c3e877e0ed3e7960ec212d625aa778cc20db07d1a89b9357edbc324"
	// 2. Legacy 1FTunnel APK (sc-fast22)
	oneFTClientPubLegacyHex = "848322c49d9bf2205c4a301889fba6ac5478956237a1c7a512fb906a8d834b0a"
)

type knownClientKey struct {
	label string
	pub   []byte
}

var known1FTClientKeys = func() []knownClientKey {
	kLatest, err1 := hex.DecodeString(oneFTClientPubLatestHex)
	kLegacy, err2 := hex.DecodeString(oneFTClientPubLegacyHex)
	if err1 != nil || err2 != nil || len(kLatest) != noiseKeyLen || len(kLegacy) != noiseKeyLen {
		panic("invalid hardcoded 1FTunnel client public key")
	}
	return []knownClientKey{
		{label: "KK-v2", pub: kLatest},
		{label: "KK-legacy", pub: kLegacy},
	}
}()

func generateNoiseKeypair() (priv, pub []byte, err error) {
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

func readNoiseKeyFile(path string) (priv, pub []byte, err error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, nil, err
	}
	priv, err = decodeHexKey(string(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid private key in %s: %w", path, err)
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, fmt.Errorf("derive public key: %w", err)
	}
	return priv, pub, nil
}

func writeKeyAtomic(path, content string, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".1ft-key-*.tmp")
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

func handleGenKey(privPath, pubPath string) error {
	priv, pub, err := generateNoiseKeypair()
	if err != nil {
		return err
	}
	privHex := hex.EncodeToString(priv) + "\n"
	pubHex := hex.EncodeToString(pub) + "\n"
	if privPath != "" {
		if err := writeKeyAtomic(privPath, privHex, 0o600); err != nil {
			return fmt.Errorf("write privkey: %w", err)
		}
	} else {
		fmt.Printf("privkey %s", privHex)
	}
	if pubPath != "" {
		if err := writeKeyAtomic(pubPath, pubHex, 0o644); err != nil {
			return fmt.Errorf("write pubkey: %w", err)
		}
	} else {
		fmt.Printf("pubkey %s", pubHex)
	}
	return nil
}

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

func initNoiseSymmetricState(protoName string, prologue []byte) *noiseSymmetricState {
	nameBytes := []byte(protoName)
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
	return ss
}

func newNoiseKKSymmetricState(initiatorPub, responderPub, prologue []byte) *noiseSymmetricState {
	ss := initNoiseSymmetricState(noiseProtocolKK, prologue)
	// KK pre-messages: -> s, <- s
	ss.mixHash(initiatorPub)
	ss.mixHash(responderPub)
	return ss
}

func newNoiseNKSymmetricState(responderPub, prologue []byte) *noiseSymmetricState {
	ss := initNoiseSymmetricState(noiseProtocolNK, prologue)
	// NK pre-message: <- s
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

// newNoise1FTServerConn performs a multi-mode Noise responder handshake:
//   1. Noise_KK with latest 1FTunnel client static key (libdnstt.so v2)
//   2. Noise_KK with legacy 1FTunnel client static key (sc-fast22)
//   3. Noise_NK fallback (only when appLockStrict == false)
func newNoise1FTServerConn(rw net.Conn, serverPriv, serverPub []byte, appLockStrict bool) (net.Conn, string, error) {
	msg1, err := readNoiseHandshakeFrame(rw)
	if err != nil {
		return nil, "", err
	}
	remoteE := msg1[:noiseKeyLen]
	es, err := curve25519.X25519(serverPriv, remoteE)
	if err != nil {
		return nil, "", errors.New("noise es dh failed")
	}

	prologue := []byte(dnsttNoisePrologue)
	var ss *noiseSymmetricState
	var matchedClientPub []byte
	var matchedMode string

	for _, kc := range known1FTClientKeys {
		ssDH, dhErr := curve25519.X25519(serverPriv, kc.pub)
		if dhErr != nil {
			continue
		}
		cand := newNoiseKKSymmetricState(kc.pub, serverPub, prologue)
		cand.mixHash(remoteE)
		if err := cand.mixKey(es); err != nil {
			continue
		}
		if err := cand.mixKey(ssDH); err != nil {
			continue
		}
		if _, err := cand.decryptAndHash(msg1[noiseKeyLen:]); err == nil {
			ss = cand
			matchedClientPub = kc.pub
			matchedMode = kc.label
			break
		}
	}

	if ss == nil && !appLockStrict {
		cand := newNoiseNKSymmetricState(serverPub, prologue)
		cand.mixHash(remoteE)
		if err := cand.mixKey(es); err == nil {
			if _, err := cand.decryptAndHash(msg1[noiseKeyLen:]); err == nil {
				ss = cand
				matchedMode = "NK"
			}
		}
	}

	if ss == nil {
		if appLockStrict {
			return nil, "", errors.New("noise auth failed (app lock strict: only 1FTunnel client accepted)")
		}
		return nil, "", errors.New("noise message 1 auth failed")
	}

	// Message 2: <- e, ee [, se for KK]
	ephPriv, ephPub, err := generateNoiseKeypair()
	if err != nil {
		return nil, "", err
	}
	ss.mixHash(ephPub)
	ee, err := curve25519.X25519(ephPriv, remoteE)
	if err != nil {
		return nil, "", errors.New("noise ee dh failed")
	}
	if err := ss.mixKey(ee); err != nil {
		return nil, "", err
	}
	if matchedClientPub != nil {
		se, err := curve25519.X25519(ephPriv, matchedClientPub)
		if err != nil {
			return nil, "", errors.New("noise se dh failed")
		}
		if err := ss.mixKey(se); err != nil {
			return nil, "", err
		}
	}
	tag, err := ss.encryptAndHash(nil)
	if err != nil {
		return nil, "", err
	}
	msg2 := make([]byte, len(ephPub)+len(tag))
	copy(msg2, ephPub)
	copy(msg2[len(ephPub):], tag)
	if err := writeNoiseFrame(rw, msg2); err != nil {
		return nil, "", err
	}

	recvCS, sendCS, err := ss.split()
	if err != nil {
		return nil, "", err
	}
	return &noiseConn{
		Conn: rw,
		recv: recvCS,
		send: sendCS,
	}, matchedMode, nil
}
