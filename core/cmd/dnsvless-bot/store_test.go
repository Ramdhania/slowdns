package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBotStoreAccessAndForceJoin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bot_state.json")
	st, err := NewBotStore(path)
	if err != nil {
		t.Fatal(err)
	}

	// Default: PublicAccess ON, ForceJoin OFF
	cfg := st.Settings()
	if !cfg.IsPublicAccess() {
		t.Fatal("expected default PublicAccess=true")
	}
	if cfg.IsForceJoinEffective() {
		t.Fatal("expected default IsForceJoinEffective=false")
	}

	// Toggle PublicAccess OFF -> reload and verify persistence
	if err := st.SetPublicAccess(false); err != nil {
		t.Fatal(err)
	}
	st2, err := NewBotStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Settings().IsPublicAccess() {
		t.Fatal("expected PublicAccess=false after reload")
	}

	// ForceJoin ON with 0 channels must be treated as OFF
	if err := st2.SetForceJoinEnabled(true); err != nil {
		t.Fatal(err)
	}
	if st2.Settings().IsForceJoinEffective() {
		t.Fatal("expected ForceJoin ON with 0 channels to be treated as OFF")
	}

	// Add 2 channels -> now effective
	ch1, err := st2.AddForceJoinChannel(ForceJoinChannel{
		ChatID: "-1001111111111",
		Title:  "Channel Satu",
		URL:    "https://t.me/channelsatu",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.AddForceJoinChannel(ForceJoinChannel{
		ChatID: "-1002222222222",
		Title:  "Grup Dua",
		URL:    "https://t.me/+invite2",
	}); err != nil {
		t.Fatal(err)
	}
	// Duplicate must fail
	if _, err := st2.AddForceJoinChannel(ForceJoinChannel{
		ChatID: "-1001111111111",
		Title:  "Dup",
		URL:    "https://t.me/dup",
	}); err == nil {
		t.Fatal("expected duplicate channel error")
	}
	if !st2.Settings().IsForceJoinEffective() || len(st2.Settings().ForceJoinChannels) != 2 {
		t.Fatalf("expected ForceJoin effective with 2 channels, got: %+v", st2.Settings())
	}

	// Remove 1, still effective
	if err := st2.RemoveForceJoinChannel(ch1.ID); err != nil {
		t.Fatal(err)
	}
	if !st2.Settings().IsForceJoinEffective() || len(st2.Settings().ForceJoinChannels) != 1 {
		t.Fatal("expected ForceJoin still effective with 1 channel")
	}

	// Clear all -> ON with 0 channels becomes OFF again
	n, err := st2.ClearForceJoinChannels()
	if err != nil || n != 1 {
		t.Fatalf("expected clear 1 channel, got n=%d err=%v", n, err)
	}
	if st2.Settings().IsForceJoinEffective() {
		t.Fatal("expected ForceJoin to become OFF after clearing all channels")
	}
}

func TestLegacyBotStateDefaultsPublicAccessTrue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy_state.json")
	legacyJSON := `{"settings":{"maxIP":2,"quotaGB":10,"days":30,"defaultUserSlots":1},"users":{},"owners":{}}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0o640); err != nil {
		t.Fatal(err)
	}
	st, err := NewBotStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Settings().IsPublicAccess() {
		t.Fatal("legacy state without publicAccess key must default to true (ON)")
	}
}

func TestParseForceJoinInput(t *testing.T) {
	cid, u, err := parseForceJoinInput("@mychannel")
	if err != nil || cid != "@mychannel" || u != "https://t.me/mychannel" {
		t.Fatalf("unexpected @mychannel parse: %q %q %v", cid, u, err)
	}
	cid, u, err = parseForceJoinInput("https://t.me/mygroup?start=1")
	if err != nil || cid != "@mygroup" || u != "https://t.me/mygroup" {
		t.Fatalf("unexpected t.me parse: %q %q %v", cid, u, err)
	}
	cid, u, err = parseForceJoinInput("-1001234567890 https://t.me/+AbCdEf")
	if err != nil || cid != "-1001234567890" || u != "https://t.me/+AbCdEf" {
		t.Fatalf("unexpected private parse: %q %q %v", cid, u, err)
	}
	if _, _, err := parseForceJoinInput("https://t.me/+AbCdEf"); err == nil {
		t.Fatal("expected error for private invite link without chat ID")
	}
}

func TestBotStoreExportAndRestore(t *testing.T) {
	dir := t.TempDir()
	st, err := NewBotStore(filepath.Join(dir, "bot_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.TouchUser(1001, "budi", "Budi")
	if err := st.SetPublicAccess(false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddForceJoinChannel("-1001234567890", "Channel Test", "https://t.me/test"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetOwner("11111111-1111-1111-1111-111111111111", "acc1", 1001, "budi", "Budi"); err != nil {
		t.Fatal(err)
	}

	exported := st.ExportState()

	st2, err := NewBotStore(filepath.Join(dir, "bot_state_restored.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.RestoreState(exported); err != nil {
		t.Fatal(err)
	}
	if st2.Settings().IsPublicAccess() {
		t.Fatal("expected restored PublicAccess=false")
	}
	if len(st2.Settings().ForceJoinChannels) != 1 {
		t.Fatalf("expected 1 restored channel, got %d", len(st2.Settings().ForceJoinChannels))
	}
	if _, ok := st2.GetOwner("11111111-1111-1111-1111-111111111111"); !ok {
		t.Fatal("expected restored account owner")
	}
}

func TestBotStoreResetAllUsersQuota(t *testing.T) {
	st, err := NewBotStore(filepath.Join(t.TempDir(), "bot_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	u1 := st.TouchUser(2001, "user1", "User 1")
	u2 := st.TouchUser(2002, "user2", "User 2")
	uAdmin := st.TouchUser(9999, "admin", "Admin")
	if err := st.RecordAccountCreated("uuid-1", "a1", u1, true); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAccountCreated("uuid-2", "a2", u2, true); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAccountCreated("uuid-3", "a3", uAdmin, true); err != nil {
		t.Fatal(err)
	}
	n, err := st.ResetAllUsersQuota(map[int64]bool{9999: true})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 non-admin users reset, got %d", n)
	}
	g1, _ := st.GetUser(2001)
	g2, _ := st.GetUser(2002)
	ga, _ := st.GetUser(9999)
	if g1.SlotUsed != 0 || g2.SlotUsed != 0 {
		t.Fatalf("expected SlotUsed=0 for reset users, got %d and %d", g1.SlotUsed, g2.SlotUsed)
	}
	if ga.SlotUsed != 1 {
		t.Fatalf("expected admin SlotUsed untouched (1), got %d", ga.SlotUsed)
	}
}
