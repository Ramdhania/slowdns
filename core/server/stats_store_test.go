package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestStatsPersistenceAcrossRestartAndManualReset(t *testing.T) {
	dir := t.TempDir()
	statsPath := filepath.Join(dir, "server_stats.json")

	accMgr1, err := NewAccountManager(filepath.Join(dir, "accounts.json"), "")
	if err != nil {
		t.Fatal(err)
	}

	// Instance 1 accumulates counters (including HC relay & queueDrops)
	s1 := &Server{
		accounts:   accMgr1,
		hub:        newHub(32),
		hcRelay:    &hcRelay{},
		statsStore: NewStatsStore(statsPath),
	}
	s1.stats.queries.Store(12345)
	s1.stats.answers.Store(12000)
	s1.stats.tx.Store(536870912)
	s1.stats.rx.Store(1073741824)
	s1.stats.authOK.Store(420)
	s1.stats.noiseOK.Store(88)
	s1.stats.tlsOK.Store(33)
	s1.stats.wsOK.Store(77)
	s1.hub.drops.Store(19)
	s1.hcRelay.queries.Store(5000)
	s1.hcRelay.answers.Store(4950)
	s1.hcRelay.drops.Store(7)

	if err := s1.SaveStats(false); err != nil {
		t.Fatalf("SaveStats failed: %v", err)
	}
	if _, err := os.Stat(statsPath); err != nil {
		t.Fatalf("server_stats.json not created: %v", err)
	}

	// Instance 2 simulates server restart / update with fresh zeroed memory
	s2 := &Server{
		accounts:   accMgr1,
		hub:        newHub(32),
		hcRelay:    &hcRelay{},
		statsStore: NewStatsStore(statsPath),
	}
	s2.loadPersistedStats()

	snap := s2.Snapshot()
	if snap["dnsQueries"] != 12345 || snap["dnsAnswers"] != 12000 ||
		snap["txBytes"] != 536870912 || snap["rxBytes"] != 1073741824 ||
		snap["authenticatedStreams"] != 420 || snap["noiseSessionsOK"] != 88 ||
		snap["queueDrops"] != 19 ||
		snap["hcRelayQueries"] != 5000 || snap["hcRelayAnswers"] != 4950 || snap["hcRelayDrops"] != 7 {
		t.Fatalf("persisted stats mismatch after restart: %+v", snap)
	}

	// Increment new traffic after restart -> must add on top of persisted baseline
	s2.stats.tx.Add(100)
	s2.hcRelay.queries.Add(25)
	if got := s2.Snapshot()["txBytes"]; got != 536871012 {
		t.Fatalf("expected txBytes=536871012, got %d", got)
	}
	if got := s2.hcRelayQueries(); got != 5025 {
		t.Fatalf("expected hcRelayQueries=5025, got %d", got)
	}

	// Manual reset -> all counters must immediately read 0 (even with hcRelay.queries == 25)
	if err := s2.ResetStats(); err != nil {
		t.Fatalf("ResetStats failed: %v", err)
	}
	if s2.StatsResetAt() == "" {
		t.Fatal("expected non-empty StatsResetAt after ResetStats")
	}
	snapReset := s2.Snapshot()
	for _, k := range []string{"dnsQueries", "dnsAnswers", "txBytes", "rxBytes", "authenticatedStreams", "queueDrops", "hcRelayQueries", "hcRelayAnswers", "hcRelayDrops"} {
		if snapReset[k] != 0 {
			t.Fatalf("expected %s=0 after ResetStats, got %d", k, snapReset[k])
		}
	}

	// Further HC traffic after reset counts cleanly from 0
	s2.hcRelay.queries.Add(3)
	if got := s2.hcRelayQueries(); got != 3 {
		t.Fatalf("expected hcRelayQueries=3 after reset+3, got %d", got)
	}
	if err := s2.SaveStats(false); err != nil {
		t.Fatal(err)
	}

	// Instance 3 verifies post-reset traffic (3) persists cleanly
	s3 := &Server{
		accounts:   accMgr1,
		hub:        newHub(32),
		hcRelay:    &hcRelay{},
		statsStore: NewStatsStore(statsPath),
	}
	s3.loadPersistedStats()
	if got := s3.hcRelayQueries(); got != 3 {
		t.Fatalf("expected hcRelayQueries=3 on instance 3, got %d", got)
	}
	if s3.StatsResetAt() == "" {
		t.Fatal("expected StatsResetAt preserved on instance 3")
	}
}

func TestAPIStatusResetEndpoint(t *testing.T) {
	dir := t.TempDir()
	accMgr, err := NewAccountManager(filepath.Join(dir, "accounts.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		accounts:   accMgr,
		hub:        newHub(32),
		hcRelay:    &hcRelay{},
		statsStore: NewStatsStore(filepath.Join(dir, "server_stats.json")),
	}
	s.cfg.APIToken = "secret-token"
	s.stats.tx.Store(9999)
	s.hcRelay.queries.Store(77)

	// Unauthorized must be rejected
	reqNoAuth := httptest.NewRequest(http.MethodPost, "/api/status/reset", nil)
	rrNoAuth := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPIStatusReset)(rrNoAuth, reqNoAuth)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rrNoAuth.Code)
	}

	// GET must return 405
	reqGet := httptest.NewRequest(http.MethodGet, "/api/status/reset", nil)
	reqGet.Header.Set("X-API-Token", "secret-token")
	rrGet := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPIStatusReset)(rrGet, reqGet)
	if rrGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET, got %d", rrGet.Code)
	}

	// Authorized POST resets cleanly
	req := httptest.NewRequest(http.MethodPost, "/api/status/reset", nil)
	req.Header.Set("X-API-Token", "secret-token")
	rr := httptest.NewRecorder()
	s.withAPIAuth(s.handleAPIStatusReset)(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/status/reset status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Status       string           `json:"status"`
		StatsResetAt string           `json:"statsResetAt"`
		Stats        map[string]int64 `json:"stats"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "reset" || resp.StatsResetAt == "" || resp.Stats["txBytes"] != 0 || resp.Stats["hcRelayQueries"] != 0 {
		t.Fatalf("unexpected reset response: %+v", resp)
	}
}
