package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	kcp "github.com/xtaci/kcp-go/v5"
)

func TestTuningManagerDefaultsPresetsResetPersistenceAndHCEnv(t *testing.T) {
	dir := t.TempDir()
	tuningPath := filepath.Join(dir, "tuning.json")
	hcEnvPath := filepath.Join(dir, "hc.env")

	m := NewTuningManager(tuningPath, hcEnvPath)
	def := m.Current()
	if def.Preset != "balanced" || def.UDPCap != 1024 || def.KCPWindow != 128 ||
		def.PiggybackAckMs != 10 || def.KCPIntervalMs != 20 || !def.KCPNoCongestion ||
		def.SmuxFrameSize != 2048 || def.HCMTU != 1232 {
		t.Fatalf("unexpected v5.0 defaults: %+v", def)
	}

	// Switch to lowping preset
	lp, hcChanged, err := m.Update(TuningPatch{Preset: "lowping"})
	if err != nil {
		t.Fatal(err)
	}
	if hcChanged {
		t.Fatal("preset switch should not change hcMTU")
	}
	if lp.Preset != "lowping" || lp.UDPCap != 950 || lp.KCPWindow != 64 || lp.PiggybackAckMs != 12 {
		t.Fatalf("unexpected lowping tuning: %+v", lp)
	}

	// Update HC MTU and explicit 0ms Piggyback ACK + congestion control ON (false)
	zero := 0
	noCong := false
	hcMTU := 950
	cust, hcChanged, err := m.Update(TuningPatch{
		PiggybackAckMs:  &zero,
		KCPNoCongestion: &noCong,
		HCMTU:           &hcMTU,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !hcChanged {
		t.Fatal("expected hcChanged=true when hcMTU updated")
	}
	if cust.Preset != "custom" || cust.PiggybackAckMs != 0 || cust.KCPNoCongestion || cust.HCMTU != 950 {
		t.Fatalf("unexpected custom tuning: %+v", cust)
	}

	rawEnv, err := os.ReadFile(hcEnvPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rawEnv)) != "HC_MTU=950" {
		t.Fatalf("unexpected hc.env content: %q", string(rawEnv))
	}

	// Reload from disk and verify zero/false values are preserved
	m2 := NewTuningManager(tuningPath, hcEnvPath)
	reloaded := m2.Current()
	if reloaded != cust {
		t.Fatalf("reloaded tuning mismatch: got %+v want %+v", reloaded, cust)
	}

	// Reset back to full v5.0 defaults (including HC MTU 1232)
	resetVal, hcChanged, err := m2.Update(TuningPatch{Reset: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hcChanged {
		t.Fatal("expected hcChanged=true when resetting hcMTU 950 -> 1232")
	}
	if resetVal != DefaultRuntimeTuning() {
		t.Fatalf("reset mismatch: got %+v want %+v", resetVal, DefaultRuntimeTuning())
	}
	rawEnv2, err := os.ReadFile(hcEnvPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rawEnv2)) != "HC_MTU=1232" {
		t.Fatalf("expected HC_MTU=1232 after reset, got %q", string(rawEnv2))
	}

	// Out-of-bounds validation must fail cleanly
	badMTU := 2000
	if _, _, err := m2.Update(TuningPatch{HCMTU: &badMTU}); err == nil {
		t.Fatal("expected validation error for hcMTU=2000")
	}
}

func TestOptimalNoiseKCPMTUWithCapRange(t *testing.T) {
	caps := []int{512, 700, 850, 950, 1024, 1100, 1232}
	for _, capVal := range caps {
		for _, qt := range []uint16{10, 16, 28, 48, 64, 65, 99, 256, 257} {
			mtu := optimalNoiseKCPMTUWithCap(1232, qt, false, 1232, capVal)
			if mtu < 50 || mtu > 1200 {
				t.Fatalf("cap=%d qt=%d out of range mtu=%d", capVal, qt, mtu)
			}
		}
	}
	if got := optimalNoiseKCPMTUWithCap(1232, 65, false, 1232, 1024); got != 450 {
		t.Fatalf("expected 450B at cap=1024, got %d", got)
	}
	if got := optimalNoiseKCPMTUWithCap(1232, 65, false, 1232, 1232); got != 540 {
		t.Fatalf("expected 540B at cap=1232, got %d", got)
	}
}

func TestAPITuningAndRebootEndpoints(t *testing.T) {
	dir := t.TempDir()
	s := &Server{
		tuning:      NewTuningManager(filepath.Join(dir, "tuning.json"), filepath.Join(dir, "hc.env")),
		kcpSessions: make(map[*kcp.UDPSession]*peer),
	}
	s.cfg.APIToken = "secret-token"
	s.cfg.Window = 8192
	s.cfg.MaxUDP = 1232

	req := httptest.NewRequest(http.MethodGet, "/api/tuning", nil)
	req.Header.Set("X-API-Token", "secret-token")
	rr := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPITuning)(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/tuning status=%d body=%s", rr.Code, rr.Body.String())
	}

	body := bytes.NewBufferString(`{"preset":"maxspeed","hcMTU":1000}`)
	req2 := httptest.NewRequest(http.MethodPost, "/api/tuning", body)
	req2.Header.Set("X-API-Token", "secret-token")
	rr2 := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPITuning)(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("POST /api/tuning status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var res struct {
		Tuning            RuntimeTuning `json:"tuning"`
		HCReloadTriggered bool          `json:"hcReloadTriggered"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Tuning.Preset != "maxspeed" || res.Tuning.UDPCap != 1232 || res.Tuning.KCPWindow != 256 || res.Tuning.HCMTU != 1000 || !res.HCReloadTriggered {
		t.Fatalf("unexpected POST /api/tuning response: %+v", res)
	}

	// Test Reset via POST /api/tuning
	reqReset := httptest.NewRequest(http.MethodPost, "/api/tuning", bytes.NewBufferString(`{"reset":true}`))
	reqReset.Header.Set("X-API-Token", "secret-token")
	rrReset := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPITuning)(rrReset, reqReset)
	if rrReset.Code != http.StatusOK {
		t.Fatalf("POST /api/tuning reset status=%d body=%s", rrReset.Code, rrReset.Body.String())
	}
	var resReset struct {
		Tuning            RuntimeTuning `json:"tuning"`
		HCReloadTriggered bool          `json:"hcReloadTriggered"`
	}
	if err := json.Unmarshal(rrReset.Body.Bytes(), &resReset); err != nil {
		t.Fatal(err)
	}
	if resReset.Tuning != DefaultRuntimeTuning() || !resReset.HCReloadTriggered {
		t.Fatalf("unexpected reset response: %+v", resReset)
	}

	// Test POST /api/system/reboot (unauthorized must fail, authorized writes .reboot-request)
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/system/reboot", nil)
	rrNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemReboot)(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrNoAuth.Code)
	}

	reqReb := httptest.NewRequest(http.MethodPost, "/api/system/reboot", nil)
	reqReb.Header.Set("X-API-Token", "secret-token")
	rrReb := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemReboot)(rrReb, reqReb)
	if rrReb.Code != http.StatusOK {
		t.Fatalf("POST /api/system/reboot status=%d body=%s", rrReb.Code, rrReb.Body.String())
	}
	rawTrig, err := os.ReadFile(filepath.Join(dir, ".reboot-request"))
	if err != nil {
		t.Fatalf("missing .reboot-request trigger file: %v", err)
	}
	if ts, err := strconv.ParseInt(strings.TrimSpace(string(rawTrig)), 10, 64); err != nil || ts <= 0 {
		t.Fatalf("invalid reboot timestamp: %q", string(rawTrig))
	}
}
