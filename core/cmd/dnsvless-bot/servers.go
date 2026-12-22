package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// JoinCodePayload is the compact JSON encoded inside DNSVLESS-NODE:<base64url>.
type JoinCodePayload struct {
	APIURL     string `json:"u"`
	APIToken   string `json:"t"`
	CertSHA256 string `json:"p"`
	Domain     string `json:"d,omitempty"`
	Nameserver string `json:"n,omitempty"`
}

// ParseJoinCode parses a 1-line `DNSVLESS-NODE:...` string copied from a Node VPS.
func ParseJoinCode(raw string) (JoinCodePayload, error) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "`'\"")
	s = strings.TrimSpace(s)
	// Extract line containing DNSVLESS-NODE: if user pasted extra text around it
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.Trim(line, "`'\""))
		if idx := strings.Index(line, "DNSVLESS-NODE:"); idx >= 0 {
			s = strings.TrimSpace(line[idx:])
			break
		}
	}
	if !strings.HasPrefix(s, "DNSVLESS-NODE:") {
		return JoinCodePayload{}, errors.New("format Join Code harus diawali DNSVLESS-NODE:")
	}
	b64 := strings.TrimSpace(strings.TrimPrefix(s, "DNSVLESS-NODE:"))
	// Remove any accidental whitespace/newlines inside base64
	b64 = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, b64)
	if b64 == "" {
		return JoinCodePayload{}, errors.New("isi Join Code kosong")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(b64)
		if err != nil {
			return JoinCodePayload{}, fmt.Errorf("base64 Join Code rusak: %w", err)
		}
	}
	var p JoinCodePayload
	if err := json.Unmarshal(decoded, &p); err != nil {
		return JoinCodePayload{}, fmt.Errorf("JSON Join Code tidak valid: %w", err)
	}
	p.APIURL = strings.TrimRight(strings.TrimSpace(p.APIURL), "/")
	p.APIToken = strings.TrimSpace(p.APIToken)
	p.CertSHA256 = strings.ToLower(strings.TrimSpace(p.CertSHA256))
	p.Domain = strings.TrimSpace(p.Domain)
	p.Nameserver = strings.TrimSpace(p.Nameserver)

	u, err := url.Parse(p.APIURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return JoinCodePayload{}, errors.New("URL API pada Join Code tidak valid")
	}
	if p.APIToken == "" {
		return JoinCodePayload{}, errors.New("apiToken pada Join Code kosong")
	}
	if p.CertSHA256 != "" {
		if len(p.CertSHA256) != 64 {
			return JoinCodePayload{}, errors.New("fingerprint SHA-256 sertifikat harus 64 karakter hex")
		}
		if _, err := hex.DecodeString(p.CertSHA256); err != nil {
			return JoinCodePayload{}, errors.New("fingerprint SHA-256 sertifikat bukan hex valid")
		}
	}
	return p, nil
}

// answerCallbackAlert displays a modal popup notification in Telegram (show_alert=true),
// e.g. when a user taps a server that has been switched OFF (Server Full) on the bot.
func (b *Bot) answerCallbackAlert(callbackID, text string) {
	payload := map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
		"show_alert":        true,
	}
	data, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/answerCallbackQuery", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader(data))
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (b *Bot) cachedTLSTransport(key string, tlsCfg *tls.Config) *http.Transport {
	b.tlsMu.RLock()
	if b.tlsTransports != nil {
		if tr, ok := b.tlsTransports[key]; ok {
			b.tlsMu.RUnlock()
			return tr
		}
	}
	b.tlsMu.RUnlock()

	b.tlsMu.Lock()
	defer b.tlsMu.Unlock()
	if b.tlsTransports == nil {
		b.tlsTransports = make(map[string]*http.Transport)
	}
	if tr, ok := b.tlsTransports[key]; ok {
		return tr
	}
	tr := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 6 * time.Second,
		TLSClientConfig:     tlsCfg,
	}
	b.tlsTransports[key] = tr
	return tr
}

func (b *Bot) httpClientForNode(node ServerNode, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	pin := strings.ToLower(strings.TrimSpace(node.CertSHA256))
	if pin != "" {
		tr := b.cachedTLSTransport("pin:"+pin, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("server tidak mengirim sertifikat TLS")
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
					return errors.New("sidik jari sertifikat TLS tidak cocok (anti-MITM)")
				}
				return nil
			},
		})
		return &http.Client{Timeout: timeout, Transport: tr}
	}
	// If local loopback uses self-signed HTTPS without pin, reuse cached loopback TLS transport
	if node.IsLocal && strings.HasPrefix(strings.ToLower(node.APIURL), "https://127.0.0.1") {
		tr := b.cachedTLSTransport("local-https", &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		})
		return &http.Client{Timeout: timeout, Transport: tr}
	}
	if timeout == 10*time.Second || timeout == 12*time.Second {
		return b.api
	}
	return &http.Client{Timeout: timeout, Transport: http.DefaultTransport}
}

func (b *Bot) callNodeAPIWithTimeout(node ServerNode, timeout time.Duration, method, path string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(node.APIURL), "/")
	if baseURL == "" {
		baseURL = b.cfg.APIURL
	}
	token := node.APIToken
	if token == "" && node.IsLocal {
		token = b.cfg.APIToken
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-API-Token", token)
	}
	client := b.httpClientForNode(node, timeout)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("%s", errObj.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if dst != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, dst)
	}
	return nil
}

func (b *Bot) callNodeAPI(node ServerNode, method, path string, body any, dst any) error {
	return b.callNodeAPIWithTimeout(node, 12*time.Second, method, path, body, dst)
}

func (b *Bot) serverByID(id string) ServerNode {
	if srv, ok := b.store.GetServer(id); ok {
		return srv
	}
	if srv, ok := b.store.GetServer(LocalServerID); ok {
		return srv
	}
	return ServerNode{
		ID:       LocalServerID,
		Name:     "🏠 Server Utama",
		APIURL:   b.cfg.APIURL,
		APIToken: b.cfg.APIToken,
		Enabled:  true,
		IsLocal:  true,
	}
}

func (b *Bot) adminServer(adminID int64) ServerNode {
	b.srvMu.RLock()
	id := b.selectedServer[adminID]
	b.srvMu.RUnlock()
	if id == "" {
		id = LocalServerID
	}
	return b.serverByID(id)
}

func (b *Bot) setAdminServer(adminID int64, serverID string) (ServerNode, bool) {
	srv, ok := b.store.GetServer(serverID)
	if !ok {
		return b.serverByID(LocalServerID), false
	}
	b.srvMu.Lock()
	b.selectedServer[adminID] = srv.ID
	b.srvMu.Unlock()
	return srv, true
}

func (b *Bot) callAdminAPI(adminID int64, method, path string, body any, dst any) error {
	return b.callNodeAPI(b.adminServer(adminID), method, path, body, dst)
}

func (b *Bot) findAccountServer(adminID int64, uuid string) ServerNode {
	if ow, ok := b.store.GetOwner(uuid); ok && strings.TrimSpace(ow.ServerID) != "" {
		if srv, exists := b.store.GetServer(ow.ServerID); exists {
			return srv
		}
	}
	return b.adminServer(adminID)
}

func (b *Bot) serverSwitchRow(target string) []tgButton {
	if len(b.store.ListServers()) <= 1 {
		return nil
	}
	return []tgButton{
		{Text: "🌐 Ganti Server", CallbackData: "a:srvs:pick:" + target},
	}
}

type nodeProbeResult struct {
	Node           ServerNode
	Online         bool
	LatencyMs      int64
	Domain         string
	Nameserver     string
	HCDomain       string
	FTDomain       string
	MaxSessions    int
	TotalAccounts  int64
	ActiveAccounts int64
	OnlineSessions int64
	AllPaused      bool
	APITLS         bool
	ErrMsg         string
}

func (b *Bot) probeNode(node ServerNode) nodeProbeResult {
	res := nodeProbeResult{Node: node, Domain: node.Domain}
	start := time.Now()
	var st struct {
		Domain         string `json:"domain"`
		Nameserver     string `json:"nameserver"`
		HCDomain       string `json:"hcDomain"`
		FTDomain       string `json:"ftDomain"`
		MaxSessions    int    `json:"maxSessions"`
		TotalAccounts  int64  `json:"totalAccounts"`
		ActiveAccounts int64  `json:"activeAccounts"`
		OnlineSessions int64  `json:"onlineSessions"`
		AllPaused      bool   `json:"allPaused"`
		APITLS         bool   `json:"apiTls"`
	}
	if err := b.callNodeAPIWithTimeout(node, 4*time.Second, http.MethodGet, "/api/status", nil, &st); err != nil {
		res.ErrMsg = err.Error()
		return res
	}
	res.Online = true
	res.LatencyMs = time.Since(start).Milliseconds()
	res.Domain = st.Domain
	res.Nameserver = st.Nameserver
	res.HCDomain = st.HCDomain
	res.FTDomain = st.FTDomain
	res.MaxSessions = st.MaxSessions
	res.TotalAccounts = st.TotalAccounts
	res.ActiveAccounts = st.ActiveAccounts
	res.OnlineSessions = st.OnlineSessions
	res.AllPaused = st.AllPaused
	res.APITLS = st.APITLS
	if st.Domain != "" && st.Domain != node.Domain {
		b.store.UpdateServerDomain(node.ID, st.Domain)
	}
	return res
}

func (b *Bot) probeAllNodes(nodes []ServerNode) []nodeProbeResult {
	results := make([]nodeProbeResult, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, node ServerNode) {
			defer wg.Done()
			results[idx] = b.probeNode(node)
		}(i, n)
	}
	wg.Wait()
	return results
}

// ==============================================================================
// Admin UI: Kelola Server Multi-VPS + Tambah Server + Tutorial Lengkap
// ==============================================================================

func (b *Bot) showAdminServers(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	nodes := b.store.ListServers()
	probes := b.probeAllNodes(nodes)
	activeSrv := b.adminServer(adminID)

	var sb strings.Builder
	if strings.TrimSpace(notice) != "" {
		sb.WriteString(notice)
		sb.WriteString("\n━━━━━━━━━━━━━━━━━━━━\n")
	}
	sb.WriteString(fmt.Sprintf("🌐 <b>KELOLA SERVER MULTI-VPS (%d)</b>\n", len(nodes)))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("• 🎯 Target Admin Aktif : <b>%s</b>\n", html.EscapeString(activeSrv.Name)))
	sb.WriteString("<i>Semua menu (Status, Tuning, HC, Kernel, My VPS, List Akun) mengarah ke server target aktif.</i>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")

	var rows [][]tgButton
	for i, p := range probes {
		marker := ""
		if p.Node.ID == activeSrv.ID {
			marker = " 👉"
		}
		stateIcon := "🟢"
		detail := fmt.Sprintf("Sesi %d/%d | Akun %d | %dms", p.OnlineSessions, p.MaxSessions, p.ActiveAccounts, p.LatencyMs)
		if !p.Online {
			stateIcon = "⚪"
			detail = "Offline"
		}
		botTag := ""
		if !p.Node.Enabled {
			botTag = " <i>(🔴 OFF di Bot • Server Full)</i>"
		}
		secTag := "Lokal"
		if !p.Node.IsLocal {
			if p.Node.CertSHA256 != "" {
				secTag = "HTTPS Pin"
			} else {
				secTag = "Remote"
			}
		}
		dom := p.Domain
		if dom == "" {
			dom = "-"
		}
		sb.WriteString(fmt.Sprintf("%d. %s <b>%s</b>%s%s\n   <code>%s</code> • %s • <i>%s</i>\n",
			i+1, stateIcon, html.EscapeString(p.Node.Name), marker, botTag,
			html.EscapeString(dom), detail, secTag))

		btnPrefix := stateIcon
		if p.Node.ID == activeSrv.ID {
			btnPrefix = "✅"
		}
		btnLabel := fmt.Sprintf("%s %s (%d)", btnPrefix, trimRunes(p.Node.Name, 16), p.OnlineSessions)
		if !p.Online {
			btnLabel = fmt.Sprintf("⚪ %s (Off)", trimRunes(p.Node.Name, 16))
		}
		togLabel := "🟢 Bot: ON"
		if !p.Node.Enabled {
			togLabel = "🔴 Bot: OFF (Full)"
		}
		rows = append(rows, []tgButton{
			{Text: btnLabel, CallbackData: "a:srv:" + p.Node.ID},
			{Text: togLabel, CallbackData: "a:srv:qtog:" + p.Node.ID},
		})
	}

	rows = append(rows,
		[]tgButton{
			{Text: "➕ Tambah Server (Join Code)", CallbackData: "a:srv:add"},
		},
		[]tgButton{
			{Text: "📖 Tutorial Tambah Server", CallbackData: "a:srv:tut:1"},
		},
		[]tgButton{
			{Text: "🔄 Refresh", CallbackData: "a:srvs"},
			{Text: "🔙 Panel Admin", CallbackData: "a:home"},
		},
	)
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showAdminServerPicker(chatID, msgID int64, adminID int64, target string) {
	b.clearPending(adminID)
	nodes := b.store.ListServers()
	probes := b.probeAllNodes(nodes)
	activeSrv := b.adminServer(adminID)

	var sb strings.Builder
	sb.WriteString("🌐 <b>PILIH SERVER TARGET ADMIN</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("Server aktif saat ini: <b>%s</b>\n", html.EscapeString(activeSrv.Name)))
	sb.WriteString("Ketuk server yang ingin Anda kelola:\n")

	var rows [][]tgButton
	for _, p := range probes {
		icon := "🟢"
		if !p.Online {
			icon = "🔴"
		}
		if p.Node.ID == activeSrv.ID {
			icon = "✅"
		}
		label := fmt.Sprintf("%s %s (%d/%d sesi)", icon, trimRunes(p.Node.Name, 20), p.OnlineSessions, p.MaxSessions)
		if !p.Online {
			label = fmt.Sprintf("🔴 %s (Offline)", trimRunes(p.Node.Name, 20))
		}
		rows = append(rows, []tgButton{
			{Text: label, CallbackData: "a:srv:pick:" + p.Node.ID + ":" + target},
		})
	}
	rows = append(rows, []tgButton{
		{Text: "🌐 Kelola Server", CallbackData: "a:srvs"},
		{Text: "🏠 Panel Admin", CallbackData: "a:home"},
	})
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) navigateAdminTarget(chatID, msgID int64, admin BotUser, target string) {
	switch target {
	case "status":
		b.showAdminStatus(chatID, msgID, admin.ID, "")
	case "tune":
		b.showAdminTuning(chatID, msgID, admin.ID, "")
	case "vps":
		b.showAdminMyVPS(chatID, msgID, admin.ID)
	case "accs":
		b.showAdminAccountsList(chatID, msgID, admin.ID, "active", 0)
	case "create":
		b.promptAdminCreateName(chatID, msgID, admin.ID)
	case "backup":
		b.showAdminBackupMenu(chatID, msgID, admin.ID)
	default:
		b.showAdminHome(chatID, msgID, admin.ID)
	}
}

func (b *Bot) showAdminServerDetail(chatID, msgID int64, adminID int64, serverID string, notice string) {
	b.clearPending(adminID)
	srv, ok := b.store.GetServer(serverID)
	if !ok {
		b.showAdminServers(chatID, msgID, adminID, "❌ Server tidak ditemukan.")
		return
	}
	p := b.probeNode(srv)
	activeSrv := b.adminServer(adminID)

	statusText := fmt.Sprintf("🟢 Online (<b>%d ms</b>)", p.LatencyMs)
	if !p.Online {
		statusText = "🔴 Offline — <code>" + html.EscapeString(trimRunes(p.ErrMsg, 100)) + "</code>"
	}
	userVis := "🟢 ON di Bot (user bisa buat akun baru)"
	togBtn := "🔴 Nonaktifkan di Bot (Tampil Server Full)"
	if !srv.Enabled {
		userVis = "🔴 OFF di Bot (user lihat merah &amp; notif Server Full • VPN tetap jalan)"
		togBtn = "🟢 Aktifkan di Bot (Buka untuk User)"
	}
	secText := "🏠 Loopback Lokal"
	if !srv.IsLocal {
		if srv.CertSHA256 != "" {
			pinShort := srv.CertSHA256
			if len(pinShort) > 12 {
				pinShort = pinShort[:12]
			}
			secText = fmt.Sprintf("🔒 HTTPS + SHA-256 Pin (<code>%s…</code>)", html.EscapeString(pinShort))
		} else {
			secText = "🌐 Remote API"
		}
	}
	selectedNote := ""
	if activeSrv.ID == srv.ID {
		selectedNote = " <b>(TARGET AKTIF)</b>"
	}
	hcLine := "⚪ Nonaktif"
	if p.HCDomain != "" {
		hcLine = "<code>" + html.EscapeString(p.HCDomain) + "</code>"
	}
	ftLine := "⚪ Nonaktif"
	if p.FTDomain != "" {
		ftLine = "<code>" + html.EscapeString(p.FTDomain) + "</code>"
	}
	domLine := p.Domain
	if domLine == "" {
		domLine = "-"
	}
	nsLine := p.Nameserver
	if nsLine == "" {
		nsLine = "-"
	}

	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	text := fmt.Sprintf(
		"%s🖥 <b>DETAIL SERVER: %s</b>%s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📡 Status API : %s\n"+
			"• 👁 Akses User : %s\n"+
			"• 🔐 Koneksi : %s\n"+
			"• 🔗 Endpoint : <code>%s</code>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌍 Domain : <code>%s</code>\n"+
			"• 🧭 Nameserver : <code>%s</code>\n"+
			"• 📱 HC Relay : %s\n"+
			"• 🚀 1FT Relay : %s\n"+
			"• 🔑 Akun VPN : <b>%d aktif</b> / %d total\n"+
			"• ⚡ Sesi Online : <b>%d</b> / %d",
		noticeBlock,
		html.EscapeString(srv.Name), selectedNote,
		statusText,
		userVis,
		secText,
		html.EscapeString(srv.APIURL),
		html.EscapeString(domLine),
		html.EscapeString(nsLine),
		hcLine,
		ftLine,
		p.ActiveAccounts, p.TotalAccounts,
		p.OnlineSessions, p.MaxSessions,
	)

	rows := [][]tgButton{
		{
			{Text: "✅ Pilih Jadi Target Admin", CallbackData: "a:srv:use:" + srv.ID},
		},
		{
			{Text: "📊 Status Server", CallbackData: "a:srv:go:" + srv.ID + ":status"},
			{Text: "🛠 Tuning Performa", CallbackData: "a:srv:go:" + srv.ID + ":tune"},
		},
		{
			{Text: "🖥 My VPS (htop/vnStat)", CallbackData: "a:srv:go:" + srv.ID + ":vps"},
			{Text: "📋 List Akun", CallbackData: "a:srv:go:" + srv.ID + ":accs"},
		},
		{
			{Text: "✏️ Ganti Nama", CallbackData: "a:srv:ren:" + srv.ID},
			{Text: "🔍 Tes Koneksi", CallbackData: "a:srv:test:" + srv.ID},
		},
		{
			{Text: togBtn, CallbackData: "a:srv:tog:" + srv.ID},
		},
	}
	if !srv.IsLocal {
		rows = append(rows, []tgButton{
			{Text: "🗑 Hapus Server dari Bot", CallbackData: "a:srv:del:" + srv.ID},
		})
	}
	rows = append(rows, []tgButton{
		{Text: "🔙 Kelola Server", CallbackData: "a:srvs"},
		{Text: "🏠 Panel Admin", CallbackData: "a:home"},
	})
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) promptAdminAddServerName(chatID, msgID int64, adminID int64) {
	b.setPending(adminID, PendingAction{Kind: "admin_srv_add_name"})
	text := "➕ <b>TAMBAH SERVER VPS BARU (1/2)</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Ketik <b>Nama / Label Server</b> yang akan tampil di menu User dan Admin.\n\n" +
		"Contoh:\n" +
		"• <code>🇸🇬 SG DigitalOcean</code>\n" +
		"• <code>🇸🇬 SG Leaseweb</code>\n" +
		"• <code>🇮🇩 ID Biznet</code>\n\n" +
		"<i>Belum menginstal VPS Node? Tekan tombol Tutorial di bawah untuk panduan lengkapnya.</i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "📖 Tutorial Tambah Server", CallbackData: "a:srv:tut:1"}},
			{{Text: "❌ Batal", CallbackData: "a:srvs"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminAddServerJoinCode(chatID, msgID int64, adminID int64, serverName string) {
	b.setPending(adminID, PendingAction{
		Kind:      "admin_srv_add_join",
		DraftName: serverName,
	})
	text := fmt.Sprintf(
		"➕ <b>TAMBAH SERVER VPS BARU (2/2)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Nama Server : <b>%s</b>\n\n"+
			"Sekarang tempel <b>1 baris Join Code</b> dari terminal VPS Node Anda:\n"+
			"<code>DNSVLESS-NODE:eyJ1IjoiaHR0cHM6Ly8...</code>\n\n"+
			"<i>Cara mendapatkan Join Code di VPS Node:</i>\n"+
			"<code>sudo dns-vlessctl join-code</code>\n\n"+
			"Bot akan otomatis memverifikasi koneksi <b>HTTPS + SHA-256 Pin</b> sebelum menyimpan server.",
		html.EscapeString(serverName),
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "📖 Tutorial Tambah Server", CallbackData: "a:srv:tut:2"}},
			{{Text: "❌ Batal", CallbackData: "a:srvs"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminAddServer(chatID int64, adminID int64, serverName, rawJoinCode string) {
	payload, err := ParseJoinCode(rawJoinCode)
	if err != nil {
		b.sendMessage(chatID,
			"❌ <b>Join Code Tidak Valid</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
				"Alasan: <code>"+html.EscapeString(err.Error())+"</code>\n\n"+
				"Silakan salin ulang 1 baris lengkap yang diawali <code>DNSVLESS-NODE:</code> dari perintah <code>sudo dns-vlessctl join-code</code> di VPS Node, lalu kirim lagi:",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{
				{{Text: "📖 Lihat Tutorial", CallbackData: "a:srv:tut:2"}},
				{{Text: "❌ Batal", CallbackData: "a:srvs"}},
			}},
		)
		return
	}

	candidate := ServerNode{
		Name:       serverName,
		APIURL:     payload.APIURL,
		APIToken:   payload.APIToken,
		CertSHA256: payload.CertSHA256,
		Enabled:    true,
		Domain:     payload.Domain,
	}

	// Verify live HTTPS + TLS Pin + Whitelist connection before saving
	probe := b.probeNode(candidate)
	if !probe.Online {
		b.sendMessage(chatID,
			"❌ <b>Gagal Terhubung ke VPS Node!</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
				"• 🔗 URL : <code>"+html.EscapeString(payload.APIURL)+"</code>\n"+
				"• ⚠️ Error : <code>"+html.EscapeString(trimRunes(probe.ErrMsg, 220))+"</code>\n\n"+
				"<b>Periksa 3 hal ini di VPS Node:</b>\n"+
				"1. Port <b>TCP 8089</b> sudah dibuka di Firewall Panel Provider (DigitalOcean / Tencent / Vultr / dll.).\n"+
				"2. IP publik VPS Master sudah masuk whitelist: <code>sudo dns-vlessctl node-allow &lt;IP_MASTER&gt;</code>.\n"+
				"3. Layanan aktif: <code>systemctl is-active dns-vless-server</code>.\n\n"+
				"Setelah diperbaiki, kirim ulang Join Code yang sama:",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{
				{{Text: "📖 Lihat Tutorial Firewall", CallbackData: "a:srv:tut:2"}},
				{{Text: "❌ Batal", CallbackData: "a:srvs"}},
			}},
		)
		return
	}

	if probe.Domain != "" {
		candidate.Domain = probe.Domain
	}
	saved, err := b.store.AddServer(candidate)
	if err != nil {
		b.clearPending(adminID)
		b.sendMessage(chatID,
			"❌ <b>Gagal Menyimpan Server:</b> <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kelola Server", CallbackData: "a:srvs"}}}},
		)
		return
	}
	b.clearPending(adminID)
	b.setAdminServer(adminID, saved.ID)

	b.showAdminServerDetail(chatID, 0, adminID, saved.ID,
		fmt.Sprintf("✅ <b>Server %s berhasil ditambahkan &amp; terverifikasi HTTPS (%d ms)!</b>", html.EscapeString(saved.Name), probe.LatencyMs))
}

func (b *Bot) promptAdminRenameServer(chatID, msgID int64, adminID int64, serverID string) {
	srv, ok := b.store.GetServer(serverID)
	if !ok {
		b.showAdminServers(chatID, msgID, adminID, "❌ Server tidak ditemukan.")
		return
	}
	b.setPending(adminID, PendingAction{
		Kind:           "admin_srv_rename",
		TargetServerID: srv.ID,
	})
	text := fmt.Sprintf(
		"✏️ <b>GANTI NAMA SERVER</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• Nama saat ini : <b>%s</b>\n\n"+
			"Ketik nama baru untuk server ini (contoh: <code>🇸🇬 SG Tencent</code> atau <code>🇸🇬 SG DigitalOcean</code>):",
		html.EscapeString(srv.Name),
	)
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:srv:" + srv.ID}}},
	})
}

func (b *Bot) confirmAdminDeleteServer(chatID, msgID int64, adminID int64, serverID string) {
	srv, ok := b.store.GetServer(serverID)
	if !ok || srv.IsLocal {
		b.showAdminServers(chatID, msgID, adminID, "⚠️ Server utama lokal tidak dapat dihapus.")
		return
	}
	text := fmt.Sprintf(
		"⚠️ <b>KONFIRMASI HAPUS SERVER</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Hapus server <b>%s</b> (<code>%s</code>) dari daftar Bot Master?\n\n"+
			"• ✅ Akun VPN di VPS Node tersebut <b>tidak dihapus</b> dan layanan di VPS Node tetap berjalan normal.\n"+
			"• 🔄 Anda bisa menambahkannya kembali kapan saja menggunakan Join Code.\n\n"+
			"Yakin ingin menghapus dari daftar bot?",
		html.EscapeString(srv.Name), html.EscapeString(srv.Domain),
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "🗑 Ya, Hapus Server", CallbackData: "a:srv:delok:" + srv.ID},
				{Text: "❌ Batal", CallbackData: "a:srv:" + srv.ID},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminAddServerTutorial(chatID, msgID int64, adminID int64, page int) {
	b.clearPending(adminID)
	var text string
	btn1 := "📄 Hal 1: DNS & Install"
	btn2 := "📄 Hal 2: Firewall & Join"
	if page != 2 {
		btn1 = "✅ Hal 1: DNS & Install"
		text = "📖 <b>TUTORIAL TAMBAH SERVER BARU (1/2)</b>\n" +
			"━━━━━━━━━━━━━━━━━━━━\n" +
			"Anda bisa menambah VPS baru tanpa batas (SG DigitalOcean, SG Leaseweb, ID, JP, dll.) dan mengontrol semuanya dari <b>1 Bot Telegram ini</b>.\n\n" +
			"<b>LANGKAH 1 — Tambah Record DNS (Cloudflare / Panel DNS)</b>\n" +
			"Cukup pakai <b>1 domain utama</b> yang sama, bedakan prefix-nya (misal <code>sgdo</code> untuk DigitalOcean):\n" +
			"• <code>A</code> : <code>dns-sgdo.domain.com</code> → <code>IP_VPS_BARU</code> <i>(DNS Only / Abu-abu)</i>\n" +
			"• <code>NS</code> : <code>dnstt-sgdo.domain.com</code> → <code>dns-sgdo.domain.com</code>\n" +
			"• <code>NS</code> : <code>hc.dnstt-sgdo.domain.com</code> → <code>dns-sgdo.domain.com</code> <i>(untuk HTTP Custom)</i>\n" +
			"<i>Jangan pasang record AAAA (IPv6) pada host dns-sgdo.</i>\n\n" +
			"<b>LANGKAH 2 — Cek IP Publik VPS Master (VPS Bot Ini)</b>\n" +
			"Jalankan di SSH VPS Master:\n" +
			"<code>curl -4 ifconfig.me</code>\n" +
			"Catat IPv4 publik VPS Master untuk dimasukkan ke whitelist firewall Node.\n\n" +
			"<b>LANGKAH 3 — Instal Mode Node di VPS Baru (SSH VPS Baru)</b>\n" +
			"Jalankan 1 perintah ini sebagai root di VPS baru:\n" +
			"<pre>bash &lt;(curl -fsSL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh) --node</pre>\n" +
			"Saat diminta installer, isi:\n" +
			"1. <b>Domain utama</b> (contoh: <code>budistoremail.my.id</code>)\n" +
			"2. <b>Prefix subdomain</b> (contoh: <code>sgdo</code> / <code>sglw</code>)\n" +
			"3. <b>IPv4 VPS Master</b> (hasil Langkah 2)\n\n" +
			"<i>Installer otomatis memasang Server Utama, HTTP Custom v4.7 polos, vnStat, SSL, sertifikat HTTPS API, dan Firewall Whitelist IP Master tanpa bot ganda!</i>"
	} else {
		btn2 = "✅ Hal 2: Firewall & Join"
		text = "📖 <b>TUTORIAL TAMBAH SERVER BARU (2/2)</b>\n" +
			"━━━━━━━━━━━━━━━━━━━━\n" +
			"<b>LANGKAH 4 — Buka Port di Firewall Provider VPS Baru</b>\n" +
			"Di panel cloud provider (DigitalOcean / Tencent / Leaseweb / Vultr), buka port:\n" +
			"• <code>UDP 53</code> &amp; <code>TCP 53</code> (SlowDNS Utama + HC)\n" +
			"• <code>UDP 5300</code> &amp; <code>TCP 5300</code> (Alias SlowDNS)\n" +
			"• <code>TCP 80</code> (untuk SSL Let's Encrypt Port 443)\n" +
			"• <code>TCP 8089</code> (API HTTPS Master ↔ Node — di dalam OS VPS Node sudah <b>otomatis di-whitelist hanya untuk IP VPS Master</b> &amp; IP asing langsung di-DROP)\n\n" +
			"<b>LANGKAH 5 — Salin Join Code dari VPS Node</b>\n" +
			"Di akhir instalasi akan muncul 1 baris Join Code:\n" +
			"<code>DNSVLESS-NODE:eyJ1IjoiaHR0cHM6Ly8...</code>\n" +
			"• Cetak ulang kapan saja di VPS Node: <code>sudo dns-vlessctl join-code</code>\n" +
			"• Punya VPS lama yg sudah terpasang? Ubah jadi Node dengan:\n" +
			"  <code>sudo dns-vlessctl node-enable IP_VPS_MASTER</code>\n" +
			"• Jika IP VPS Master berubah, update whitelist di Node:\n" +
			"  <code>sudo dns-vlessctl node-allow IP_MASTER_BARU</code>\n\n" +
			"<b>LANGKAH 6 — Tempel Join Code di Bot Master Ini</b>\n" +
			"1. Tekan <b>➕ Tambah Server Sekarang</b> di bawah.\n" +
			"2. Ketik nama server (contoh: <code>🇸🇬 SG DigitalOcean</code>).\n" +
			"3. Tempel 1 baris <code>DNSVLESS-NODE:...</code> lalu kirim.\n" +
			"4. Bot langsung tes koneksi <b>HTTPS + SHA-256 Pin</b>. Begitu sukses, server langsung tampil di menu User &amp; seluruh fitur Admin (Status, Tuning, HC, Kernel, My VPS, Restart) langsung aktif!"
	}

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: btn1, CallbackData: "a:srv:tut:1"},
				{Text: btn2, CallbackData: "a:srv:tut:2"},
			},
			{
				{Text: "➕ Tambah Server Sekarang", CallbackData: "a:srv:add"},
			},
			{
				{Text: "🔙 Kelola Server", CallbackData: "a:srvs"},
				{Text: "🏠 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}
