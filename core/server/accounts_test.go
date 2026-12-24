package server

import (
	"bytes"
	"dnsvlesslite/turbotunnel"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

func makeSmuxPair(t *testing.T) (*smux.Session, *smux.Session) {
	t.Helper()
	a, b := net.Pipe()
	scfg := smux.DefaultConfig()
	scfg.Version = 2
	srv, err := smux.Server(a, scfg)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := smux.Client(b, scfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
		_ = a.Close()
		_ = b.Close()
	})
	return srv, cli
}

func TestAccountManagerLifecycleAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	mgr, err := NewAccountManager(path, "")
	if err != nil {
		t.Fatal(err)
	}
	acc, err := mgr.CreateAccount("budi", "", 30, 2, 10.5)
	if err != nil {
		t.Fatal(err)
	}
	if acc.Name != "budi" || acc.MaxIP != 2 || acc.QuotaGB != 10.5 || !acc.Enabled || acc.Status != "active" {
		t.Fatalf("unexpected account view: %+v", acc)
	}
	if _, err := mgr.CreateAccount("budi", "", 10, 1, 5); err == nil {
		t.Fatal("expected duplicate account name error")
	}

	mgr2, err := NewAccountManager(path, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := mgr2.GetAccount("budi")
	if err != nil {
		t.Fatal(err)
	}
	if got.UUID != acc.UUID || got.QuotaBytes != acc.QuotaBytes || got.MaxIP != 2 {
		t.Fatalf("reloaded mismatch: %+v", got)
	}
}

func TestAccountLimitsExpiredAndQuota(t *testing.T) {
	mgr, err := NewAccountManager("", "")
	if err != nil {
		t.Fatal(err)
	}
	accView, err := mgr.CreateAccount("andi", "", 10, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parseUUIDBytes(accView.UUID)
	if err != nil {
		t.Fatal(err)
	}

	s1, _ := makeSmuxPair(t)
	s2, _ := makeSmuxPair(t)
	cid1 := turbotunnel.ClientID{1, 1, 1, 1, 1, 1, 1, 1}
	cid2 := turbotunnel.ClientID{2, 2, 2, 2, 2, 2, 2, 2}

	live, err := mgr.AuthenticateSession(raw, s1, cid1)
	if err != nil {
		t.Fatalf("first session failed: %v", err)
	}
	if _, err := mgr.AuthenticateSession(raw, s1, cid1); err != nil {
		t.Fatalf("same session rejected: %v", err)
	}
	if _, err := mgr.AuthenticateSession(raw, s2, cid2); err != ErrIPLimitExceeded {
		t.Fatalf("expected ErrIPLimitExceeded, got: %v", err)
	}

	mgr.ReleaseSession(s1)
	if _, err := mgr.AuthenticateSession(raw, s2, cid2); err != nil {
		t.Fatalf("second session after release failed: %v", err)
	}

	if ok := mgr.AddUsage(live, BytesPerGB+1); ok {
		t.Fatal("expected quota exceeded")
	}
	if _, err := mgr.AuthenticateSession(raw, s2, cid2); err != ErrQuotaExceeded {
		t.Fatalf("expected ErrQuotaExceeded, got: %v", err)
	}

	if _, err := mgr.ResetQuota("andi"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.AuthenticateSession(raw, s2, cid2); err != nil {
		t.Fatalf("after quota reset failed: %v", err)
	}

	live.mu.Lock()
	live.expiresAt = time.Now().UTC().Add(-time.Minute)
	live.mu.Unlock()
	if _, err := mgr.AuthenticateSession(raw, s2, cid2); err != ErrAccountExpired {
		t.Fatalf("expected ErrAccountExpired, got: %v", err)
	}
	mgr.EnforceAll()
	if !s2.IsClosed() {
		t.Fatal("expected EnforceAll to close expired session")
	}
}

func TestAdminHTTPAPIAndBulkOps(t *testing.T) {
	cfg := fixtureConfig()
	cfg.UUID = ""
	cfg.AccountsFile = filepath.Join(t.TempDir(), "accounts.json")
	cfg.APIListen = "127.0.0.1:0"
	cfg.APIToken = "secret-token-123"
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runFixture(t, s)

	base := "http://" + s.APIAddr()
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(base + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	for _, name := range []string{"vip1", "vip2"} {
		body := bytes.NewBufferString(`{"name":"` + name + `","days":30,"maxIP":2,"quotaGB":25}`)
		req, _ := http.NewRequest(http.MethodPost, base+"/api/accounts", body)
		req.Header.Set("X-API-Token", cfg.APIToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201, got %d", resp.StatusCode)
		}
	}

	// Bulk update global limits
	req, _ := http.NewRequest(http.MethodPost, base+"/api/bulk/limit", bytes.NewBufferString(`{"maxIP":3,"quotaGB":50}`))
	req.Header.Set("X-API-Token", cfg.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 bulk limit, got %d", resp.StatusCode)
	}

	// Delete all accounts
	req, _ = http.NewRequest(http.MethodDelete, base+"/api/accounts", nil)
	req.Header.Set("X-API-Token", cfg.APIToken)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var delRes struct {
		Deleted int `json:"deleted"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&delRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || delRes.Deleted != 2 {
		t.Fatalf("expected deleted=2, got status=%d deleted=%d", resp.StatusCode, delRes.Deleted)
	}
}

func TestAccountExportAndRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts.json")
	m, err := NewAccountManager(path, "")
	if err != nil {
		t.Fatal(err)
	}
	a1, err := m.CreateAccount("alice", "", 30, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := m.CreateAccount("bob", "", 15, 1, 5)
	if err != nil {
		t.Fatal(err)
	}

	exported := m.ExportRecords()
	if len(exported) != 2 {
		t.Fatalf("expected 2 exported records, got %d", len(exported))
	}

	// Invalid restore must fail without wiping live accounts
	if _, err := m.RestoreRecords([]AccountRecord{{UUID: "not-a-uuid", Name: "bad"}}); err == nil {
		t.Fatal("expected error for invalid restore record")
	}
	if len(m.ListAccounts()) != 2 {
		t.Fatalf("live accounts should remain intact after failed restore")
	}

	// Delete all, then restore exported snapshot
	if _, err := m.DeleteAllAccounts(); err != nil {
		t.Fatal(err)
	}
	if len(m.ListAccounts()) != 0 {
		t.Fatal("expected 0 accounts after DeleteAllAccounts")
	}

	n, err := m.RestoreRecords(exported)
	if err != nil || n != 2 {
		t.Fatalf("RestoreRecords failed: n=%d err=%v", n, err)
	}
	if _, err := m.GetAccount(a1.UUID); err != nil {
		t.Fatalf("missing restored alice: %v", err)
	}
	if _, err := m.GetAccount(a2.UUID); err != nil {
		t.Fatalf("missing restored bob: %v", err)
	}
}

func TestBulkPauseResumePreservesExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts.json")
	m, err := NewAccountManager(path, "")
	if err != nil {
		t.Fatal(err)
	}
	a1, err := m.CreateAccount("puser1", "", 10, 2, 10)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := m.CreateAccount("puser2", "", 0, 1, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Pause all accounts
	updated, _, err := m.SetAllEnabled(false)
	if err != nil || updated != 2 {
		t.Fatalf("SetAllEnabled(false) got updated=%d err=%v", updated, err)
	}
	if !m.IsAllPaused() {
		t.Fatal("expected IsAllPaused() == true")
	}

	// Reload from disk to ensure pausedRemainingSec & allPaused persist across restarts
	m2, err := NewAccountManager(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if !m2.IsAllPaused() {
		t.Fatal("expected IsAllPaused() == true after reload")
	}
	v1, err := m2.GetAccount(a1.UUID)
	if err != nil || !v1.Paused || v1.Enabled || v1.Status != "paused" || v1.PausedRemainingSec < 863900 {
		t.Fatalf("unexpected paused account view: %+v err=%v", v1, err)
	}

	// Simulate time passing, then resume
	time.Sleep(1100 * time.Millisecond)
	beforeResume := time.Now().UTC()
	updated, _, err = m2.SetAllEnabled(true)
	if err != nil || updated != 2 {
		t.Fatalf("SetAllEnabled(true) got updated=%d err=%v", updated, err)
	}
	if m2.IsAllPaused() {
		t.Fatal("expected IsAllPaused() == false after resume")
	}
	v1After, err := m2.GetAccount(a1.UUID)
	if err != nil || !v1After.Enabled || v1After.Paused || v1After.Status != "active" {
		t.Fatalf("unexpected resumed view: %+v err=%v", v1After, err)
	}
	// Remaining time after resume should still be ~10 days from beforeResume
	if v1After.ExpiresAt.Sub(beforeResume) < 9*24*time.Hour+23*time.Hour+59*time.Minute {
		t.Fatalf("expiry lost time during pause: expiresAt=%v beforeResume=%v", v1After.ExpiresAt, beforeResume)
	}
	v2After, err := m2.GetAccount(a2.UUID)
	if err != nil || !v2After.Enabled || !v2After.ExpiresAt.IsZero() {
		t.Fatalf("unlimited account corrupted after resume: %+v err=%v", v2After, err)
	}
}

func TestAllPausedEdgeCases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts.json")
	m, err := NewAccountManager(path, "")
	if err != nil {
		t.Fatal(err)
	}

	// Pausing with 0 accounts must NOT set allPaused=true
	if _, _, err := m.SetAllEnabled(false); err != nil {
		t.Fatal(err)
	}
	if m.IsAllPaused() {
		t.Fatal("expected IsAllPaused()==false when 0 accounts exist")
	}

	// Create 2 accounts, pause all, re-enable one by one -> allPaused must clear
	a1, err := m.CreateAccount("u1", "", 10, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := m.CreateAccount("u2", "", 10, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.SetAllEnabled(false); err != nil {
		t.Fatal(err)
	}
	if !m.IsAllPaused() {
		t.Fatal("expected IsAllPaused()==true")
	}
	if _, err := m.SetEnabled(a1.UUID, true); err != nil {
		t.Fatal(err)
	}
	if !m.IsAllPaused() {
		t.Fatal("expected IsAllPaused() still true while u2 remains disabled")
	}
	if _, err := m.SetEnabled(a2.UUID, true); err != nil {
		t.Fatal(err)
	}
	if m.IsAllPaused() {
		t.Fatal("expected IsAllPaused()==false once all accounts re-enabled")
	}

	// Pause all, then delete both accounts -> allPaused must clear
	if _, _, err := m.SetAllEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteAccount(a1.UUID); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteAccount(a2.UUID); err != nil {
		t.Fatal(err)
	}
	if m.IsAllPaused() {
		t.Fatal("expected IsAllPaused()==false after deleting last account")
	}
}
