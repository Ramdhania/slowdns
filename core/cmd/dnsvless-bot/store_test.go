package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	if _, err := st.AddForceJoinChannel(ForceJoinChannel{
		ChatID: "-1001234567890",
		Title:  "Channel Test",
		URL:    "https://t.me/test",
	}); err != nil {
		t.Fatal(err)
	}
	uBudi, _ := st.GetUser(1001)
	if err := st.RecordAccountCreated("11111111-1111-1111-1111-111111111111", "acc1", uBudi, false); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAdminContactURL("https://t.me/admincontoh"); err != nil {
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
	if st2.Settings().AdminContactURL != "https://t.me/admincontoh" {
		t.Fatalf("expected restored AdminContactURL, got %q", st2.Settings().AdminContactURL)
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

func TestURIBuildersMaxDNS1FTunnelAndHC(t *testing.T) {
	bot := &Bot{
		cfg: BotConfig{
			DefaultQType:    "SPF",
			DefaultResolver: "112.215.198.248:53",
			MaxDNSResolver:  "112.215.198.248:53",
		},
	}
	acc := AccountView{
		UUID: "a2a808d8-31c5-4632-b465-e3eac11a97ac",
		Name: "trial4471",
	}
	pub := "1f8d8075eb40d51939fc76966530df3ee51099038e3ee50655d44a60a804d054"

	// 1. MaxDNS default: mode=max, port=80, tls=0, resolver without :53
	maxURI := bot.buildMaxDNSURI(acc, "dnstt.example.com", "dns.example.com", pub)
	if maxURI != "maxdns://"+pub+"@dns.example.com:53?domain=dnstt.example.com&mode=max&resolver=112.215.198.248&proto=vless&uuid="+acc.UUID+"&addr=dns.example.com&port=80&sni=dns.example.com&path=%2Fvless&net=ws&tls=0#trial4471" {
		t.Fatalf("unexpected MaxDNS default URI: %s", maxURI)
	}

	// 2. 1FTunnel Port 80 & 443 WS: exact same format, only port changes
	oneFT80 := bot.build1FTunnelURI(acc, "nsx-sg4-1forcr.zivpn.site", "sg4-1forcr.zivpn.site", pub, 80)
	want1FT80 := "vless://a2a808d8-31c5-4632-b465-e3eac11a97ac@sg4-1forcr.zivpn.site:80?type=ws&path=%2Fvless%3Fed%3D2048&security=none&host=sg4-1forcr.zivpn.site&encryption=none&slowdns=nsx-sg4-1forcr.zivpn.site&slowdnskey=" + pub + "#trial4471-slowdns"
	if oneFT80 != want1FT80 {
		t.Fatalf("1FTunnel WS:80 mismatch:\n got: %s\nwant: %s", oneFT80, want1FT80)
	}
	oneFT443 := bot.build1FTunnelURI(acc, "nsx-sg4-1forcr.zivpn.site", "sg4-1forcr.zivpn.site", pub, 443)
	want1FT443 := "vless://a2a808d8-31c5-4632-b465-e3eac11a97ac@sg4-1forcr.zivpn.site:443?type=ws&path=%2Fvless%3Fed%3D2048&security=none&host=sg4-1forcr.zivpn.site&encryption=none&slowdns=nsx-sg4-1forcr.zivpn.site&slowdnskey=" + pub + "#trial4471-slowdns"
	if oneFT443 != want1FT443 {
		t.Fatalf("1FTunnel WS:443 mismatch:\n got: %s\nwant: %s", oneFT443, want1FT443)
	}

	// 3. HC VLESS Port 80 & Port 443: exact same format, only port changes
	hc80 := bot.buildHCVlessURI(acc, "dns.example.com", 80)
	if hc80 != "vless://a2a808d8-31c5-4632-b465-e3eac11a97ac@dns.example.com:80?type=ws&path=%2Fvless%3Fed%3D2048&security=none&host=dns.example.com&encryption=none#trial4471-hc" {
		t.Fatalf("unexpected HC WS:80 URI: %s", hc80)
	}
	hc443 := bot.buildHCVlessURI(acc, "dns.example.com", 443)
	if hc443 != "vless://a2a808d8-31c5-4632-b465-e3eac11a97ac@dns.example.com:443?type=ws&path=%2Fvless%3Fed%3D2048&security=none&host=dns.example.com&encryption=none#trial4471-hc" {
		t.Fatalf("unexpected HC WS:443 URI: %s", hc443)
	}
}

func TestParseAdminContactInput(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"@Ramadhann121", "https://t.me/Ramadhann121"},
		{"Ramadhann121", "https://t.me/Ramadhann121"},
		{"t.me/Ramadhann121", "https://t.me/Ramadhann121"},
		{"https://t.me/Ramadhann121", "https://t.me/Ramadhann121"},
		{"https://t.me/@Ramadhann121", "https://t.me/Ramadhann121"},
		{"http://telegram.me/Ramadhann121?text=Halo", "https://t.me/Ramadhann121?text=Halo"},
	}
	for _, tc := range cases {
		got, err := parseAdminContactInput(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parseAdminContactInput(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "ab", "123456", "https://example.com/abc", "https://t.me/", "@bad name"} {
		if _, err := parseAdminContactInput(bad); err == nil {
			t.Fatalf("expected error for invalid admin contact %q", bad)
		}
	}
}

func TestParse1FTUDPRcvBufInput(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"0", 0},
		{"2097152", 2097152},
		{"2097152B", 2097152},
		{"512KB", 524288},
		{"512 k", 524288},
		{"2MB", 2097152},
		{"4 m", 4194304},
		{"1.5MB", 1572864},
		{"2,5MB", 2621440},
	}
	for _, tc := range cases {
		got, err := parse1FTUDPRcvBufInput(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parse1FTUDPRcvBufInput(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "-1", "-2MB", "abc", "10GB"} {
		if _, err := parse1FTUDPRcvBufInput(bad); err == nil {
			t.Fatalf("expected error for invalid udpRcvBuf input %q", bad)
		}
	}
}

type mockRoundTripFunc func(*http.Request) (*http.Response, error)

func (f mockRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPrivateChatOnlyFilter(t *testing.T) {
	cases := []struct {
		chat tgChat
		want bool
	}{
		{tgChat{ID: 123456, Type: "private"}, true},
		{tgChat{ID: 123456, Type: "PRIVATE"}, true},
		{tgChat{ID: -1001234567890, Type: "supergroup"}, false},
		{tgChat{ID: -123456, Type: "group"}, false},
		{tgChat{ID: -1009999999, Type: "channel"}, false},
		{tgChat{ID: 123456, Type: "group"}, false},
		{tgChat{ID: 123456, Type: ""}, true},
		{tgChat{ID: -1001234567890, Type: ""}, false},
	}
	for _, tc := range cases {
		if got := isPrivateChat(tc.chat); got != tc.want {
			t.Fatalf("isPrivateChat(%+v) = %v, want %v", tc.chat, got, tc.want)
		}
	}

	st, err := NewBotStore(filepath.Join(t.TempDir(), "bot_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tgCalls []string
	bot := &Bot{
		cfg:    BotConfig{BotToken: "123:test"},
		admins: map[int64]bool{999: true},
		store:  st,
		tgClient: &http.Client{
			Transport: mockRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				tgCalls = append(tgCalls, r.URL.Path)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"ok":true,"result":true}`)),
					Header:     make(http.Header),
				}, nil
			}),
		},
		pending: make(map[int64]PendingAction),
	}

	// 1. Group message (even from Admin!) must be silently ignored: zero Telegram calls, zero TouchUser.
	bot.handleMessage(&tgMessage{
		MessageID: 10,
		From:      &tgUser{ID: 999, Username: "admin", FirstName: "Admin"},
		Chat:      tgChat{ID: -100111222333, Type: "supergroup"},
		Text:      "/start",
	})
	if len(tgCalls) != 0 {
		t.Fatalf("expected zero Telegram API calls for group message, got %v", tgCalls)
	}
	if _, ok := st.GetUser(999); ok {
		t.Fatal("group message must not register user in BotStore")
	}

	// 2. Group callback must answer with toast only (no sendMessage/editMessageText, no TouchUser).
	bot.handleCallback(&tgCallbackQuery{
		ID:   "cb-group-1",
		From: tgUser{ID: 555, Username: "member", FirstName: "Member"},
		Message: &tgMessage{
			MessageID: 20,
			Chat:      tgChat{ID: -100111222333, Type: "supergroup"},
		},
		Data: "u:home",
	})
	if len(tgCalls) != 1 || !strings.HasSuffix(tgCalls[0], "/answerCallbackQuery") {
		t.Fatalf("expected only answerCallbackQuery for group callback, got %v", tgCalls)
	}
	if _, ok := st.GetUser(555); ok {
		t.Fatal("group callback must not register user in BotStore")
	}
}
