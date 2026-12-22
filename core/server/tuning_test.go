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

func TestTuningManagerIsolationAndDualHCMode(t *testing.T) {
	dir := t.TempDir()
	tuningPath := filepath.Join(dir, "tuning.json")
	hcEnvPath := filepath.Join(dir, "hc.env")

	m := NewTuningManager(tuningPath, hcEnvPath)
	def := m.Current()
	if def.Preset != "balanced" || def.UDPCap != 1024 || def.KCPWindow != 128 ||
		def.PiggybackAckMs != 10 || def.KCPIntervalMs != 20 || !def.KCPNoCongestion ||
		def.SmuxFrameSize != 2048 || def.HCMTUMode != HCMTUModePlain || def.HCMTU != 1232 {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	// Primary-server preset switch must NOT touch hc.env or trigger HC reload
	lp, hcReload, err := m.Update(TuningPatch{Preset: "lowping"})
	if err != nil {
		t.Fatal(err)
	}
	if hcReload {
		t.Fatal("primary preset switch must NOT trigger HC reload")
	}
	if _, err := os.Stat(hcEnvPath); !os.IsNotExist(err) {
		t.Fatal("primary preset switch must NOT create or touch hc.env")
	}
	if lp.Preset != "lowping" || lp.HCMTUMode != HCMTUModePlain {
		t.Fatalf("unexpected lowping state: %+v", lp)
	}

	// Switch HC to Custom -mtu 1000
	mtu1000 := 1000
	c1, hcReload, err := m.Update(TuningPatch{HCMTU: &mtu1000})
	if err != nil {
		t.Fatal(err)
	}
	if !hcReload || c1.HCMTUMode != HCMTUModeCustom || c1.HCMTU != 1000 {
		t.Fatalf("expected custom HC MTU 1000 with reload, got %+v reload=%v", c1, hcReload)
	}
	rawEnv, err := os.ReadFile(hcEnvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawEnv), "HC_MTU_MODE=custom") || !strings.Contains(string(rawEnv), "HC_MTU=1000") {
		t.Fatalf("unexpected hc.env: %q", string(rawEnv))
	}

	// Primary-server reset must NOT reset HC or trigger HC reload!
	r1, hcReload, err := m.Update(TuningPatch{Reset: true})
	if err != nil {
		t.Fatal(err)
	}
	if hcReload {
		t.Fatal("primary server Reset must NOT trigger HC reload")
	}
	if r1.Preset != "balanced" || r1.UDPCap != 1024 || r1.HCMTUMode != HCMTUModeCustom || r1.HCMTU != 1000 {
		t.Fatalf("primary reset unexpectedly altered HC: %+v", r1)
	}

	// Explicit switch back to Plain v4.7 mode triggers reload and writes HC_MTU_MODE=plain
	p1, hcReload, err := m.Update(TuningPatch{HCMTUMode: HCMTUModePlain})
	if err != nil {
		t.Fatal(err)
	}
	if !hcReload || p1.HCMTUMode != HCMTUModePlain || p1.HCMTU != 1000 {
		t.Fatalf("expected plain HC mode with reload, got %+v reload=%v", p1, hcReload)
	}
	rawEnv2, err := os.ReadFile(hcEnvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawEnv2), "HC_MTU_MODE=plain") {
		t.Fatalf("expected HC_MTU_MODE=plain in hc.env, got %q", string(rawEnv2))
	}

	// Clicking Plain again when already Plain must NOT trigger reload
	_, hcReloadAgain, err := m.Update(TuningPatch{HCMTUMode: HCMTUModePlain})
	if err != nil {
		t.Fatal(err)
	}
	if hcReloadAgain {
		t.Fatal("re-selecting plain when already plain must NOT trigger HC reload")
	}

	// Reload from disk preserves exact state (plain mode + remembered 1000)
	m2 := NewTuningManager(tuningPath, hcEnvPath)
	if got := m2.Current(); got != p1 {
		t.Fatalf("reloaded mismatch: got %+v want %+v", got, p1)
	}

	// Verify hc.env takes precedence over tuning.json on startup
	if err := os.WriteFile(hcEnvPath, []byte("HC_MTU_MODE=custom\nHC_MTU=900\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m3 := NewTuningManager(tuningPath, hcEnvPath)
	if got := m3.Current(); got.HCMTUMode != HCMTUModeCustom || got.HCMTU != 900 {
		t.Fatalf("expected hc.env to override tuning.json on startup, got %+v", got)
	}

	// Out-of-bounds HC MTU must fail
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
	if got := optimalNoiseKCPMTUWithCap(512, 65, false, 1232, 1024); got != 160 {
		t.Fatalf("expected 160B at 512B budget, got %d", got)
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

	// Switch HC to Custom -mtu 950 via API
	body := bytes.NewBufferString(`{"hcMTUMode":"custom","hcMTU":950}`)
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
	if res.Tuning.HCMTUMode != HCMTUModeCustom || res.Tuning.HCMTU != 950 || !res.HCReloadTriggered {
		t.Fatalf("unexpected POST /api/tuning response: %+v", res)
	}

	// Test POST /api/system/reboot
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

	// Test POST /api/system/restart (dns-vless-server + dns-vless-hc)
	reqRestartNoAuth := httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	rrRestartNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemRestart)(rrRestartNoAuth, reqRestartNoAuth)
	if rrRestartNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on /api/system/restart, got %d", rrRestartNoAuth.Code)
	}

	reqRestartGet := httptest.NewRequest(http.MethodGet, "/api/system/restart", nil)
	reqRestartGet.Header.Set("X-API-Token", "secret-token")
	rrRestartGet := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemRestart)(rrRestartGet, reqRestartGet)
	if rrRestartGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/system/restart, got %d", rrRestartGet.Code)
	}

	reqRestart := httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	reqRestart.Header.Set("X-API-Token", "secret-token")
	rrRestart := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemRestart)(rrRestart, reqRestart)
	if rrRestart.Code != http.StatusOK {
		t.Fatalf("POST /api/system/restart status=%d body=%s", rrRestart.Code, rrRestart.Body.String())
	}
	rawSrvTrig, err := os.ReadFile(filepath.Join(dir, ".restart-services-request"))
	if err != nil {
		t.Fatalf("missing .restart-services-request trigger file: %v", err)
	}
	if ts, err := strconv.ParseInt(strings.TrimSpace(string(rawSrvTrig)), 10, 64); err != nil || ts <= 0 {
		t.Fatalf("invalid service restart timestamp: %q", string(rawSrvTrig))
	}
}
