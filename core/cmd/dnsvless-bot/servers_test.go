package main

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseJoinCodeValidAndInvalid(t *testing.T) {
	rawObj := JoinCodePayload{
		APIURL:     "https://203.0.113.55:8089",
		APIToken:   "abcdef1234567890",
		CertSHA256: strings.Repeat("a", 64),
		Domain:     "dnstt-sgdo.example.com",
		Nameserver: "dns-sgdo.example.com",
	}
	j, _ := json.Marshal(rawObj)
	code := "DNSVLESS-NODE:" + base64.RawURLEncoding.EncodeToString(j)

	// Should handle surrounding whitespace, markdown backticks, and header text
	got, err := ParseJoinCode("Join code:\n`" + code + "`\n")
	if err != nil {
		t.Fatalf("ParseJoinCode failed: %v", err)
	}
	if got.APIURL != rawObj.APIURL || got.APIToken != rawObj.APIToken || got.CertSHA256 != rawObj.CertSHA256 || got.Domain != rawObj.Domain {
		t.Fatalf("parsed payload mismatch: %+v", got)
	}

	// Reject bad prefix
	if _, err := ParseJoinCode("INVALID:abc"); err == nil {
		t.Fatal("expected error for invalid prefix")
	}
	// Reject bad fingerprint length
	badObj := rawObj
	badObj.CertSHA256 = "1234"
	jb, _ := json.Marshal(badObj)
	if _, err := ParseJoinCode("DNSVLESS-NODE:" + base64.RawURLEncoding.EncodeToString(jb)); err == nil {
		t.Fatal("expected error for short sha256 fingerprint")
	}
}

func TestBotStoreMultiServerLifecycleAndOwnerIsolation(t *testing.T) {
	dir := t.TempDir()
	st, err := NewBotStore(filepath.Join(dir, "bot_state.json"))
	if err != nil {
		t.Fatal(err)
	}

	st.EnsureLocalServer("http://127.0.0.1:8089", "local-tok")
	list := st.ListServers()
	if len(list) != 1 || list[0].ID != LocalServerID || !list[0].IsLocal || !list[0].Enabled {
		t.Fatalf("unexpected local server init: %+v", list)
	}

	sgdo, err := st.AddServer(ServerNode{
		Name:       "🇸🇬 SG DigitalOcean",
		APIURL:     "https://198.51.100.10:8089",
		APIToken:   "sgdo-tok",
		CertSHA256: strings.Repeat("b", 64),
		Enabled:    true,
		Domain:     "dnstt-sgdo.example.com",
	})
	if err != nil {
		t.Fatalf("AddServer failed: %v", err)
	}
	if sgdo.ID == "" || sgdo.ID == LocalServerID {
		t.Fatalf("invalid remote server id: %+v", sgdo)
	}

	// Duplicate API URL must be rejected
	if _, err := st.AddServer(ServerNode{
		Name:     "Dup",
		APIURL:   "https://198.51.100.10:8089/",
		APIToken: "other",
		Enabled:  true,
	}); err == nil {
		t.Fatal("expected duplicate APIURL error")
	}

	// Maintenance toggle hides from EnabledServers
	if err := st.SetServerEnabled(sgdo.ID, false); err != nil {
		t.Fatal(err)
	}
	if en := st.EnabledServers(); len(en) != 1 || en[0].ID != LocalServerID {
		t.Fatalf("expected only local enabled during maintenance, got %+v", en)
	}
	if err := st.SetServerEnabled(sgdo.ID, true); err != nil {
		t.Fatal(err)
	}

	// Record owners on both servers and verify ClearOwnersForServer is strictly scoped
	u := st.TouchUser(999, "budi", "Budi")
	if err := st.RecordAccountCreatedOnServer("11111111-1111-1111-1111-111111111111", "budi-local", LocalServerID, "🏠 Server Utama", u, true); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAccountCreatedOnServer("22222222-2222-2222-2222-222222222222", "budi-sgdo", sgdo.ID, sgdo.Name, u, false); err != nil {
		t.Fatal(err)
	}

	// Clearing sgdo owners MUST preserve local owner!
	if err := st.ClearOwnersForServer(sgdo.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.GetOwner("22222222-2222-2222-2222-222222222222"); ok {
		t.Fatal("expected sgdo owner removed")
	}
	if ow, ok := st.GetOwner("11111111-1111-1111-1111-111111111111"); !ok || ow.ServerID != LocalServerID {
		t.Fatalf("expected local owner preserved, got ok=%v ow=%+v", ok, ow)
	}

	// Local server (Server Utama) CAN be toggled OFF/ON on Telegram bot while staying in ListServers()
	if err := st.SetServerEnabled(LocalServerID, false); err != nil {
		t.Fatalf("SetServerEnabled(local, false) failed: %v", err)
	}
	if loc, ok := st.GetServer(LocalServerID); !ok || loc.Enabled {
		t.Fatalf("expected local server disabled on bot, got ok=%v enabled=%v", ok, loc.Enabled)
	}
	if len(st.ListServers()) != 2 {
		t.Fatalf("disabled local server must stay in ListServers() to show red Server Full, got %d", len(st.ListServers()))
	}
	if err := st.SetServerEnabled(LocalServerID, true); err != nil {
		t.Fatalf("SetServerEnabled(local, true) failed: %v", err)
	}

	// Local server cannot be deleted, remote server can
	if err := st.RemoveServer(LocalServerID); err == nil {
		t.Fatal("expected error deleting local server")
	}
	if err := st.RemoveServer(sgdo.ID); err != nil {
		t.Fatalf("RemoveServer remote failed: %v", err)
	}
	if len(st.ListServers()) != 1 {
		t.Fatalf("expected 1 server left, got %d", len(st.ListServers()))
	}
}

func TestBotStoreAutoBackupSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bot_state.json")
	st, err := NewBotStore(path)
	if err != nil {
		t.Fatal(err)
	}

	// Defaults: OFF, 24 hours (1 day)
	cfg := st.Settings()
	if cfg.AutoBackupEnabled || cfg.EffectiveAutoBackupHours() != 24 {
		t.Fatalf("unexpected auto-backup defaults: enabled=%v hours=%d", cfg.AutoBackupEnabled, cfg.EffectiveAutoBackupHours())
	}

	// Reject out-of-range intervals
	if err := st.UpdateAutoBackupIntervalHours(0); err == nil {
		t.Fatal("expected error for 0 hours")
	}
	if err := st.UpdateAutoBackupIntervalHours(721); err == nil {
		t.Fatal("expected error for >720 hours")
	}

	// Set to every 6 hours & enable ON
	if err := st.UpdateAutoBackupIntervalHours(6); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAutoBackupEnabled(true); err != nil {
		t.Fatal(err)
	}
	cfgOn := st.Settings()
	if !cfgOn.AutoBackupEnabled || cfgOn.EffectiveAutoBackupHours() != 6 || cfgOn.AutoBackupLastRun.IsZero() {
		t.Fatalf("unexpected enabled auto-backup state: %+v", cfgOn)
	}

	// Reload from disk and verify persistence
	st2, err := NewBotStore(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := st2.Settings()
	if !cfg2.AutoBackupEnabled || cfg2.EffectiveAutoBackupHours() != 6 || cfg2.AutoBackupLastRun.IsZero() {
		t.Fatalf("auto-backup settings lost after reload: %+v", cfg2)
	}

	// Formatting helper checks
	if got := formatAutoBackupInterval(6); got != "Setiap 6 Jam" {
		t.Fatalf("unexpected 6h label: %q", got)
	}
	if got := formatAutoBackupInterval(24); got != "Setiap 1 Hari (24 jam)" {
		t.Fatalf("unexpected 24h label: %q", got)
	}
	if got := formatAutoBackupInterval(72); got != "Setiap 3 Hari (72 jam)" {
		t.Fatalf("unexpected 72h label: %q", got)
	}

	// Disable OFF cleanly
	if err := st2.SetAutoBackupEnabled(false); err != nil {
		t.Fatal(err)
	}
	if st2.Settings().AutoBackupEnabled {
		t.Fatal("expected auto-backup OFF after SetAutoBackupEnabled(false)")
	}
}

func TestExtractRootDomainAndSuggestNextNodeSlot(t *testing.T) {
	cases := []struct {
		in       string
		wantRoot string
		wantSlot int
		wantOK   bool
	}{
		{"mx.budistoremail.my.id", "budistoremail.my.id", 0, true},
		{"mx1.budistoremail.my.id", "budistoremail.my.id", 1, true},
		{"mx12.budistoremail.my.id", "budistoremail.my.id", 12, true},
		{"dx2.budistoremail.my.id", "budistoremail.my.id", 2, true},
		{"hc3.budistoremail.my.id", "budistoremail.my.id", 3, true},
		{"1ft4.budistoremail.my.id", "budistoremail.my.id", 4, true},
		{"dnstt.budistoremail.my.id", "budistoremail.my.id", 0, true},
		{"dnstt-sgdo.budistoremail.my.id", "budistoremail.my.id", 0, true},
		{"example.com", "", 0, false},
	}
	for _, tc := range cases {
		root, slot, ok := extractRootDomainAndSlot(tc.in)
		if ok != tc.wantOK || root != tc.wantRoot || slot != tc.wantSlot {
			t.Fatalf("extractRootDomainAndSlot(%q) = (%q, %d, %v), want (%q, %d, %v)",
				tc.in, root, slot, ok, tc.wantRoot, tc.wantSlot, tc.wantOK)
		}
	}

	existing := []string{"mx.domainA.com", "mx1.domainA.com"}
	if slot, used := suggestNextNodeSlot(existing, "domainA.com"); slot != 2 || used != 2 {
		t.Fatalf("same domain with 0&1 used -> got (%d,%d), want (2,2)", slot, used)
	}
	if slot, used := suggestNextNodeSlot(existing, "domainB.com"); slot != 0 || used != 0 {
		t.Fatalf("different domain -> got (%d,%d), want (0,0)", slot, used)
	}
	if slot, used := suggestNextNodeSlot([]string{"dnstt.domainA.com"}, "domainA.com"); slot != 1 || used != 1 {
		t.Fatalf("legacy master same domain -> got (%d,%d), want (1,1)", slot, used)
	}
	if slot, used := suggestNextNodeSlot([]string{"mx.domainA.com", "mx2.domainA.com"}, "domainA.com"); slot != 1 || used != 2 {
		t.Fatalf("gap filling -> got (%d,%d), want (1,2)", slot, used)
	}
}
