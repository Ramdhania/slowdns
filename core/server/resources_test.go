package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResourceManagerPresetsCustomAndIsolation(t *testing.T) {
	dir := t.TempDir()
	resEnv := filepath.Join(dir, "resources.env")
	hcEnv := filepath.Join(dir, "hc.env")
	ftEnv := filepath.Join(dir, "1ft.env")

	s := &Server{
		resources: NewResourceManager(resEnv),
	}
	s.cfg.APIToken = "secret-token"
	s.cfg.MaxSessions = 256
	s.cfg.MaxStreams = 2048
	s.cfg.MaxQPS = 50000

	// Unauthorized must fail
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/system/resources", bytes.NewBufferString(`{"profile":"max"}`))
	rrNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemResources)(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrNoAuth.Code)
	}

	// Default GET returns default profile
	reqGet := httptest.NewRequest(http.MethodGet, "/api/system/resources", nil)
	reqGet.Header.Set("X-API-Token", "secret-token")
	rrGet := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemResources)(rrGet, reqGet)
	if rrGet.Code != http.StatusOK {
		t.Fatalf("GET /api/system/resources status=%d body=%s", rrGet.Code, rrGet.Body.String())
	}
	var getRes struct {
		Resources ResourceStatus `json:"resources"`
	}
	if err := json.Unmarshal(rrGet.Body.Bytes(), &getRes); err != nil {
		t.Fatal(err)
	}
	if getRes.Resources.Profile != ResourceProfileDefault || getRes.Resources.SrvGoMemLimitMB != 384 || getRes.Resources.FTGoMemLimitMB != 192 {
		t.Fatalf("unexpected default resources: %+v", getRes.Resources)
	}

	// Switch to Max CpRm
	reqMax := httptest.NewRequest(http.MethodPost, "/api/system/resources", bytes.NewBufferString(`{"profile":"max"}`))
	reqMax.Header.Set("X-API-Token", "secret-token")
	rrMax := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemResources)(rrMax, reqMax)
	if rrMax.Code != http.StatusOK {
		t.Fatalf("POST max status=%d body=%s", rrMax.Code, rrMax.Body.String())
	}
	raw, err := os.ReadFile(resEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "RES_PROFILE=max") || !strings.Contains(string(raw), "SRV_GOMEMLIMIT_MB=1536") || !strings.Contains(string(raw), "CFG_MAX_STREAMS=4096") {
		t.Fatalf("unexpected resources.env: %q", string(raw))
	}
	// Must NEVER touch hc.env or 1ft.env
	if _, err := os.Stat(hcEnv); !os.IsNotExist(err) {
		t.Fatal("resources update must not touch hc.env")
	}
	if _, err := os.Stat(ftEnv); !os.IsNotExist(err) {
		t.Fatal("resources update must not touch 1ft.env")
	}

	// Verify all 3 new 2GB VPS presets: bal2g, hc1ft2g, hc1ftmax2g
	presetCases := []struct {
		name            string
		srvGo, srvMax   int
		ftGo, sess      int
		streams, qps    int
	}{
		{ResourceProfileBal2G, 768, 1024, 448, 384, 4096, 80000},
		{ResourceProfileHC1FT2G, 704, 960, 448, 320, 4096, 80000},
		{ResourceProfileHC1FTMax2G, 640, 896, 512, 256, 4096, 80000},
	}
	for _, tc := range presetCases {
		reqP := httptest.NewRequest(http.MethodPost, "/api/system/resources", bytes.NewBufferString(`{"profile":"`+tc.name+`"}`))
		reqP.Header.Set("X-API-Token", "secret-token")
		rrP := httptest.NewRecorder()
		s.withAPIAuth(s.handleAPISystemResources)(rrP, reqP)
		if rrP.Code != http.StatusOK {
			t.Fatalf("POST %s status=%d body=%s", tc.name, rrP.Code, rrP.Body.String())
		}
		curP := s.CurrentResourceStatus()
		if curP.Profile != tc.name || curP.SrvGoMemLimitMB != tc.srvGo || curP.SrvMemoryMaxMB != tc.srvMax ||
			curP.FTGoMemLimitMB != tc.ftGo || curP.MaxSessions != tc.sess || curP.MaxStreams != tc.streams || curP.MaxQPS != tc.qps {
			t.Fatalf("preset %s mismatch after reload: got %+v", tc.name, curP)
		}
	}

	// Custom free numeric values (e.g., 3072 MB, 0=unlimited MemoryMax, 1200 sessions)
	reqCust := httptest.NewRequest(http.MethodPost, "/api/system/resources", bytes.NewBufferString(`{"srvGoMemLimitMB":3072,"srvMemoryMaxMB":0,"ftGoMemLimitMB":1024,"maxSessions":1200,"maxStreams":8192,"maxQPS":250000}`))
	reqCust.Header.Set("X-API-Token", "secret-token")
	rrCust := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPISystemResources)(rrCust, reqCust)
	if rrCust.Code != http.StatusOK {
		t.Fatalf("POST custom status=%d body=%s", rrCust.Code, rrCust.Body.String())
	}
	cur := s.CurrentResourceStatus()
	if cur.Profile != ResourceProfileCustom || cur.SrvGoMemLimitMB != 3072 || cur.SrvMemoryMaxMB != 0 || cur.FTGoMemLimitMB != 1024 || cur.MaxSessions != 1200 || cur.MaxStreams != 8192 || cur.MaxQPS != 250000 {
		t.Fatalf("unexpected custom resources after reload: %+v", cur)
	}
}
