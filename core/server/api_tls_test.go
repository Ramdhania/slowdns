package server

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestEnsureAPITLSCertAndPinVerification(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "api-tls.crt")
	keyPath := filepath.Join(dir, "api-tls.key")

	fp1, err := EnsureAPITLSCert(certPath, keyPath, "dns-sgdo.example.com", "203.0.113.10")
	if err != nil {
		t.Fatalf("EnsureAPITLSCert failed: %v", err)
	}
	if len(fp1) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %q", fp1)
	}

	// Second call must reuse existing cert with identical fingerprint
	fp2, err := EnsureAPITLSCert(certPath, keyPath, "dns-sgdo.example.com", "203.0.113.10")
	if err != nil || fp2 != fp1 {
		t.Fatalf("expected identical fingerprint on reload, got %q vs %q (err=%v)", fp2, fp1, err)
	}
	fpRead, err := ReadAPITLSFingerprint(certPath)
	if err != nil || fpRead != fp1 {
		t.Fatalf("ReadAPITLSFingerprint mismatch: %q vs %q (err=%v)", fpRead, fp1, err)
	}

	tlsCfg, fpLoaded, err := loadAPITLSConfig(certPath, keyPath)
	if err != nil || fpLoaded != fp1 {
		t.Fatalf("loadAPITLSConfig failed: fp=%q err=%v", fpLoaded, err)
	}

	// Spin up an HTTPS test server and verify SHA-256 pinning
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "yes"})
	}))
	ts.TLS = tlsCfg
	ts.StartTLS()
	defer ts.Close()

	makePinnedClient := func(expectedPin string) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true,
					VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
						if len(rawCerts) == 0 {
							return errors.New("no peer cert")
						}
						sum := sha256.Sum256(rawCerts[0])
						if hex.EncodeToString(sum[:]) != expectedPin {
							return errors.New("pin mismatch")
						}
						return nil
					},
				},
			},
		}
	}

	// Correct pin must succeed
	resp, err := makePinnedClient(fp1).Get(ts.URL)
	if err != nil {
		t.Fatalf("pinned HTTPS GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Wrong pin must be rejected
	if resp2, err := makePinnedClient("0000000000000000000000000000000000000000000000000000000000000000").Get(ts.URL); err == nil {
		resp2.Body.Close()
		t.Fatal("expected wrong TLS pin to fail")
	}
}

func TestAPIWhitelistMiddleware(t *testing.T) {
	nets, err := parseAllowedAPIAddrs([]string{"43.156.20.242", "10.99.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{apiAllowedNets: nets}
	s.cfg.APIToken = "tok-123"
	handler := s.withAPIAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		remote string
		token  string
		want   int
	}{
		{"43.156.20.242:55123", "tok-123", http.StatusOK},
		{"10.99.0.5:44112", "tok-123", http.StatusOK},
		{"127.0.0.1:41234", "tok-123", http.StatusOK},
		{"198.51.100.9:51234", "tok-123", http.StatusForbidden},
		{"43.156.20.242:55123", "wrong-tok", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.RemoteAddr = tc.remote
		req.Header.Set("X-API-Token", tc.token)
		rr := httptest.NewRecorder()
		handler(rr, req)
		if rr.Code != tc.want {
			t.Fatalf("remote=%s token=%s: got %d, want %d", tc.remote, tc.token, rr.Code, tc.want)
		}
	}
}
