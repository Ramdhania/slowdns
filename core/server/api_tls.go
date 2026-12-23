package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// EnsureAPITLSCert loads an existing API TLS certificate or generates a fresh
// ECDSA P-256 self-signed certificate (valid 10 years) for HTTPS Master<->Node
// communication. Returns the lowercase SHA-256 hex fingerprint of the leaf cert.
func EnsureAPITLSCert(certPath, keyPath, nameserver, extraIP string) (string, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" || keyPath == "" {
		return "", errors.New("apiTlsCertFile and apiTlsKeyFile are required")
	}

	if _, err := os.Stat(certPath); err == nil {
		if _, kerr := os.Stat(keyPath); kerr == nil {
			if pair, lerr := tls.LoadX509KeyPair(certPath, keyPath); lerr == nil && len(pair.Certificate) > 0 {
				sum := sha256.Sum256(pair.Certificate[0])
				return hex.EncodeToString(sum[:]), nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate api tls key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", fmt.Errorf("generate api tls serial: %w", err)
	}

	cn := strings.TrimSpace(nameserver)
	if cn == "" {
		cn = "dns-vless-node"
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"DNS-VLESS Node API"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if cn != "localhost" && net.ParseIP(cn) == nil {
		tmpl.DNSNames = append(tmpl.DNSNames, cn)
	}
	if ip := net.ParseIP(strings.TrimSpace(extraIP)); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", fmt.Errorf("create api tls certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("marshal api tls key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return "", fmt.Errorf("write api tls cert: %w", err)
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return "", fmt.Errorf("write api tls key: %w", err)
	}

	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// ReadAPITLSFingerprint reads a PEM certificate file and returns its SHA-256 hex digest.
func ReadAPITLSFingerprint(certPath string) (string, error) {
	raw, err := os.ReadFile(strings.TrimSpace(certPath))
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || len(blk.Bytes) == 0 {
		return "", errors.New("invalid PEM certificate")
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

func loadAPITLSConfig(certPath, keyPath string) (*tls.Config, string, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("load api tls keypair: %w", err)
	}
	fp := ""
	if len(pair.Certificate) > 0 {
		sum := sha256.Sum256(pair.Certificate[0])
		fp = hex.EncodeToString(sum[:])
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
	}, fp, nil
}

func parseAllowedAPIAddrs(entries []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, cidr, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid apiAllowedIps entry %q: %w", s, err)
			}
			out = append(out, cidr)
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid apiAllowedIps IP %q", s)
		}
		if v4 := ip.To4(); v4 != nil {
			out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return out, nil
}

func isAPIRequestAllowed(remoteAddr string, allowed []*net.IPNet) bool {
	if len(allowed) == 0 {
		return true
	}
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	// Always allow loopback so local CLI (`dns-vlessctl`) and local bot keep working.
	if ip.IsLoopback() {
		return true
	}
	for _, cidr := range allowed {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
