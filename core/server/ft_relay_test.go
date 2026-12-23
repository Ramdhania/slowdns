package server

import (
	"bytes"
	"context"
	"dnsvlesslite/dns"
	"dnsvlesslite/engine"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFTRelayMatchesZone(t *testing.T) {
	ftZone, err := dns.ParseName("1ft.tunnel.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	r := &ftRelay{zone: ftZone}

	makeQuery := func(name string, qtype uint16) []byte {
		n, err := dns.ParseName(name)
		if err != nil {
			t.Fatal(err)
		}
		m := dns.Message{
			ID:       0x2234,
			Flags:    0x0100,
			Question: []dns.Question{{Name: n, Type: qtype, Class: 1}},
		}
		wire, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}

	if !r.MatchesQuery(makeQuery("1ft.tunnel.example.invalid", 16)) {
		t.Fatal("expected 1FT apex query to match")
	}
	if !r.MatchesQuery(makeQuery("abcd1234.1FT.Tunnel.Example.Invalid", 65)) {
		t.Fatal("expected 1FT subdomain query (mixed case) to match")
	}
	for _, nonFT := range []string{
		"tunnel.example.invalid",
		"abcd1234.tunnel.example.invalid",
		"abcd1234.hc.tunnel.example.invalid",
		"abcd1234.dx.tunnel.example.invalid",
		"abcd1234.not1ft.tunnel.example.invalid",
		"1ft.other.example.invalid",
	} {
		if r.MatchesQuery(makeQuery(nonFT, 16)) {
			t.Fatalf("non-1FT domain %q should not match 1FT relay", nonFT)
		}
	}
}

func TestFTRelayIsolatedFromPrimaryAndHC(t *testing.T) {
	mockHC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockHC.Close()
	mockFT, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer mockFT.Close()

	serveMock := func(sock *net.UDPConn, tag string) {
		buf := make([]byte, 4096)
		for {
			n, addr, err := sock.ReadFromUDP(buf)
			if err != nil {
				return
			}
			m, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil || len(m.Question) != 1 {
				continue
			}
			reply := dns.Message{
				ID:       m.ID,
				Flags:    0x8400,
				Question: m.Question,
				Answer: []dns.RR{{
					Name:  m.Question[0].Name,
					Type:  16,
					Class: 1,
					TTL:   60,
					Data:  dns.EncodeRDataTXT([]byte(tag)),
				}},
			}
			if wire, err := reply.WireFormat(); err == nil {
				_, _ = sock.WriteToUDP(wire, addr)
			}
		}
	}
	go serveMock(mockHC, "hc-ok")
	go serveMock(mockFT, "1ft-ok")

	cfg := fixtureConfig()
	cfg.HCSubdomain = "hc"
	cfg.HCRelayTarget = mockHC.LocalAddr().String()
	cfg.FTSubdomain = "1ft"
	cfg.FTRelayTarget = mockFT.LocalAddr().String()
	cfg.FTVlessListen = "127.0.0.1:0"
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	echoMsg := []byte("primary-still-works")
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}
	runFixture(t, s)

	sendDNS := func(qnameStr string, txid uint16) []byte {
		qname, _ := dns.ParseName(qnameStr)
		q := dns.Message{ID: txid, Flags: 0x0100, Question: []dns.Question{{Name: qname, Type: 16, Class: 1}}}
		qWire, _ := q.WireFormat()
		cli, err := net.Dial("udp4", s.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = cli.Write(qWire)
		respBuf := make([]byte, 4096)
		n, err := cli.Read(respBuf)
		if err != nil {
			t.Fatalf("DNS query %s failed: %v", qnameStr, err)
		}
		rMsg, err := dns.MessageFromWireFormat(respBuf[:n])
		if err != nil || rMsg.ID != txid || len(rMsg.Answer) != 1 {
			t.Fatalf("unexpected reply for %s: id=0x%x answers=%d err=%v", qnameStr, rMsg.ID, len(rMsg.Answer), err)
		}
		return rMsg.Answer[0].Data
	}

	if got := sendDNS("payload.hc."+cfg.Domain, 0x1111); !bytes.Contains(got, []byte("hc-ok")) {
		t.Fatalf("expected hc-ok, got %q", got)
	}
	if got := sendDNS("payload.1ft."+cfg.Domain, 0x2222); !bytes.Contains(got, []byte("1ft-ok")) {
		t.Fatalf("expected 1ft-ok, got %q", got)
	}

	snap := s.Snapshot()
	if snap["hcRelayQueries"] != 1 || snap["hcRelayAnswers"] != 1 ||
		snap["ftRelayQueries"] != 1 || snap["ftRelayAnswers"] != 1 ||
		snap["dnsQueries"] != 0 {
		t.Fatalf("cross-contamination in counters: %+v", snap)
	}

	// Stopping 1FT backend must NOT disrupt HC or Primary Tunnel.
	mockFT.Close()
	if got := sendDNS("payload2.hc."+cfg.Domain, 0x3333); !bytes.Contains(got, []byte("hc-ok")) {
		t.Fatalf("HC affected after 1FT stop: %q", got)
	}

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
		t.Fatal("primary tunnel verify failed:", err)
	}
	conn, err := tun.Open("example.invalid", 443, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(echoMsg)
	gotEcho := make([]byte, len(echoMsg))
	if _, err := io.ReadFull(conn, gotEcho); err != nil || !bytes.Equal(gotEcho, echoMsg) {
		t.Fatalf("primary tunnel echo failed: %q err=%v", gotEcho, err)
	}

	// Test 1FT local VLESS loopback listener increments ftLocalStreams (NOT hcLocalStreams).
	uuidBytes, _ := hex.DecodeString(strings.ReplaceAll(cfg.UUID, "-", ""))
	c, err := net.Dial("tcp", s.FTVlessAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	host := "example.invalid"
	req := make([]byte, 0, 1+16+1+4+1+len(host))
	req = append(req, 0)
	req = append(req, uuidBytes...)
	req = append(req, 0, 1, 0x01, 0xbb, 2, byte(len(host)))
	req = append(req, host...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr != [2]byte{0, 0} {
		t.Fatalf("1FT local vless resp: %v %v", hdr, err)
	}
	snap2 := s.Snapshot()
	if snap2["ftLocalStreams"] != 1 || snap2["hcLocalStreams"] != 0 {
		t.Fatalf("expected ftLocalStreams=1 and hcLocalStreams=0, got %+v", snap2)
	}
}

func TestOneFTTuningIsolationAndAPIEndpoint(t *testing.T) {
	dir := t.TempDir()
	tuningPath := filepath.Join(dir, "tuning.json")
	hcEnvPath := filepath.Join(dir, "hc.env")
	ftEnvPath := filepath.Join(dir, "1ft.env")

	s := &Server{
		tuning:   NewTuningManager(tuningPath, hcEnvPath),
		ftTuning: NewOneFTTuningManager(ftEnvPath),
	}
	s.cfg.APIToken = "secret-token"

	// Unauthorized must fail
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/system/1ft", bytes.NewBufferString(`{"appLock":true}`))
	rrNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystem1FT)(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrNoAuth.Code)
	}

	// Update 1FT preset & appLock -> writes ONLY 1ft.env, NEVER touches tuning.json or hc.env!
	req := httptest.NewRequest(http.MethodPost, "/api/system/1ft", bytes.NewBufferString(`{"preset":"stable","appLock":true}`))
	req.Header.Set("X-API-Token", "secret-token")
	rr := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystem1FT)(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/system/1ft status=%d body=%s", rr.Code, rr.Body.String())
	}
	var res struct {
		Tuning          OneFTTuning `json:"tuning"`
		ReloadTriggered bool        `json:"reloadTriggered"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Tuning.Preset != "stable" || res.Tuning.MTU != 1000 || res.Tuning.KCPWindow != 1024 || !res.Tuning.AppLock || !res.ReloadTriggered {
		t.Fatalf("unexpected 1ft update response: %+v", res)
	}
	rawEnv, err := os.ReadFile(ftEnvPath)
	if err != nil {
		t.Fatalf("1ft.env not written: %v", err)
	}
	if !strings.Contains(string(rawEnv), "FT_MTU=1000") || !strings.Contains(string(rawEnv), "FT_APP_LOCK=on") {
		t.Fatalf("unexpected 1ft.env content: %q", string(rawEnv))
	}
	if _, err := os.Stat(hcEnvPath); !os.IsNotExist(err) {
		t.Fatal("1FT update must NEVER touch hc.env")
	}
	if _, err := os.Stat(tuningPath); !os.IsNotExist(err) {
		t.Fatal("1FT update must NEVER touch tuning.json")
	}

	// Reload from disk preserves exact values
	m2 := NewOneFTTuningManager(ftEnvPath)
	if got := m2.Current(); got != res.Tuning {
		t.Fatalf("reloaded 1FT tuning mismatch: got %+v want %+v", got, res.Tuning)
	}

	// Modify KCP Interval, ACK NoDelay, and UDP RcvBuf via API
	reqExtra := httptest.NewRequest(http.MethodPost, "/api/system/1ft", bytes.NewBufferString(`{"kcpInterval":25,"kcpAckNoDelay":false,"udpRcvBuf":4194304}`))
	reqExtra.Header.Set("X-API-Token", "secret-token")
	rrExtra := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystem1FT)(rrExtra, reqExtra)
	if rrExtra.Code != http.StatusOK {
		t.Fatalf("POST extra 1ft fields status=%d body=%s", rrExtra.Code, rrExtra.Body.String())
	}
	m3 := NewOneFTTuningManager(ftEnvPath)
	gotExtra := m3.Current()
	if gotExtra.KCPInterval != 25 || gotExtra.KCPAckNoDelay || gotExtra.UDPRcvBuf != 4194304 || gotExtra.Preset != "custom" {
		t.Fatalf("extra 1FT fields did not persist: %+v", gotExtra)
	}

	// Reset Default must restore all 7 fields cleanly to DefaultOneFTTuning() without touching hc.env or tuning.json
	reqReset := httptest.NewRequest(http.MethodPost, "/api/system/1ft", bytes.NewBufferString(`{"reset":true}`))
	reqReset.Header.Set("X-API-Token", "secret-token")
	rrReset := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystem1FT)(rrReset, reqReset)
	if rrReset.Code != http.StatusOK {
		t.Fatalf("POST reset 1ft status=%d body=%s", rrReset.Code, rrReset.Body.String())
	}
	var resReset struct {
		Tuning          OneFTTuning `json:"tuning"`
		ReloadTriggered bool        `json:"reloadTriggered"`
	}
	if err := json.Unmarshal(rrReset.Body.Bytes(), &resReset); err != nil {
		t.Fatal(err)
	}
	if !resReset.ReloadTriggered || resReset.Tuning != DefaultOneFTTuning() {
		t.Fatalf("1FT reset mismatch: reload=%v got=%+v want=%+v", resReset.ReloadTriggered, resReset.Tuning, DefaultOneFTTuning())
	}
	m4 := NewOneFTTuningManager(ftEnvPath)
	if gotDef := m4.Current(); gotDef != DefaultOneFTTuning() {
		t.Fatalf("reloaded 1FT after reset mismatch: got %+v want %+v", gotDef, DefaultOneFTTuning())
	}
	if _, err := os.Stat(hcEnvPath); !os.IsNotExist(err) {
		t.Fatal("1FT reset must NEVER touch hc.env")
	}
	if _, err := os.Stat(tuningPath); !os.IsNotExist(err) {
		t.Fatal("1FT reset must NEVER touch tuning.json")
	}
}

func TestConfig1FTValidation(t *testing.T) {
	c := fixtureConfig()
	c.HCSubdomain = "hc"
	c.HCRelayTarget = "127.0.0.1:5353"
	c.HCVlessListen = "127.0.0.1:10080"
	c.FTSubdomain = "1ft"
	c.FTRelayTarget = "127.0.0.1:5354"
	c.FTVlessListen = "127.0.0.1:10081"
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("valid dual HC+1FT config rejected: %v", err)
	}

	// Subdomain collision with HC must be rejected
	cBad := c
	cBad.FTSubdomain = "hc"
	if err := cBad.Validate(); err == nil {
		t.Fatal("expected error when ftSubdomain == hcSubdomain")
	}

	// Relay port collision with HC must be rejected
	cBad2 := c
	cBad2.FTRelayTarget = c.HCRelayTarget
	if err := cBad2.Validate(); err == nil {
		t.Fatal("expected error when ftRelayTarget == hcRelayTarget")
	}

	// Local VLESS listen collision with HC must be rejected
	cBad3 := c
	cBad3.FTVlessListen = c.HCVlessListen
	if err := cBad3.Validate(); err == nil {
		t.Fatal("expected error when ftVlessListen == hcVlessListen")
	}
}
