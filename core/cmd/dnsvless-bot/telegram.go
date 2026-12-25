package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var wibZone = time.FixedZone("WIB", 7*3600)

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

type tgDocument struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
	MimeType string `json:"mime_type"`
	FileSize int64  `json:"file_size"`
}

type tgPhotoSize struct {
	FileID   string `json:"file_id"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	FileSize int64  `json:"file_size,omitempty"`
}

type tgMessage struct {
	MessageID int64         `json:"message_id"`
	From      *tgUser       `json:"from"`
	Chat      tgChat        `json:"chat"`
	Text      string        `json:"text"`
	Caption   string        `json:"caption,omitempty"`
	Photo     []tgPhotoSize `json:"photo,omitempty"`
	Document  *tgDocument   `json:"document,omitempty"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
}

type tgChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

// isPrivateChat returns true only for 1-on-1 private chats with the bot,
// ignoring group, supergroup, and channel messages while keeping Force Join checks intact.
func isPrivateChat(c tgChat) bool {
	if c.Type != "" {
		return strings.EqualFold(c.Type, "private")
	}
	return c.ID > 0
}

type tgChatInfo struct {
	ID         int64  `json:"id"`
	Type       string `json:"type"`
	Title      string `json:"title"`
	Username   string `json:"username"`
	InviteLink string `json:"invite_link"`
}

type tgButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

type tgInlineKeyboard struct {
	InlineKeyboard [][]tgButton `json:"inline_keyboard"`
}

func (b *Bot) deleteWebhook() {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/deleteWebhook", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader([]byte(`{"drop_pending_updates":false}`)))
	if err != nil {
		log.Printf("deleteWebhook warning: %v", err)
		return
	}
	_ = resp.Body.Close()
}

func (b *Bot) getUpdates(ctx context.Context, offset int64) ([]tgUpdate, error) {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?timeout=30&offset=%d", b.cfg.BotToken, offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.tgClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out struct {
		OK          bool       `json:"ok"`
		Description string     `json:"description"`
		Result      []tgUpdate `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if !out.OK {
		return nil, fmt.Errorf("telegram error (HTTP %d): %s", resp.StatusCode, out.Description)
	}
	return out.Result, nil
}

func (b *Bot) getChat(chatID string) (*tgChatInfo, error) {
	q := url.Values{}
	q.Set("chat_id", chatID)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/getChat?%s", b.cfg.BotToken, q.Encode())
	resp, err := b.tgClient.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out struct {
		OK          bool       `json:"ok"`
		Description string     `json:"description"`
		Result      tgChatInfo `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if !out.OK {
		return nil, fmt.Errorf("%s", out.Description)
	}
	return &out.Result, nil
}

func (b *Bot) isUserMember(chatID string, userID int64) (bool, error) {
	q := url.Values{}
	q.Set("chat_id", chatID)
	q.Set("user_id", fmt.Sprintf("%d", userID))
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/getChatMember?%s", b.cfg.BotToken, q.Encode())
	resp, err := b.tgClient.Get(endpoint)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			Status   string `json:"status"`
			IsMember bool   `json:"is_member"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	if !out.OK {
		return false, fmt.Errorf("%s", out.Description)
	}
	switch out.Result.Status {
	case "creator", "administrator", "member":
		return true, nil
	case "restricted":
		return out.Result.IsMember, nil
	default:
		return false, nil
	}
}

type forceJoinStatus struct {
	Channel ForceJoinChannel
	Joined  bool
	Err     string
}

func (b *Bot) checkUserForceJoin(userID int64) (allJoined bool, statuses []forceJoinStatus) {
	cfg := b.store.Settings()
	if !cfg.IsForceJoinEffective() {
		return true, nil
	}
	allJoined = true
	statuses = make([]forceJoinStatus, 0, len(cfg.ForceJoinChannels))
	for _, ch := range cfg.ForceJoinChannels {
		ok, err := b.isUserMember(ch.ChatID, userID)
		st := forceJoinStatus{
			Channel: ch,
			Joined:  ok,
		}
		if err != nil {
			log.Printf("getChatMember(%s, %d) error: %v", ch.ChatID, userID, err)
			st.Err = err.Error()
			st.Joined = false
		}
		if !st.Joined {
			allJoined = false
		}
		statuses = append(statuses, st)
	}
	return allJoined, statuses
}

func (b *Bot) registerCommands() {
	// Clear global & group command menus so /start and /menu never appear inside groups.
	delEndpoint := fmt.Sprintf("https://api.telegram.org/bot%s/deleteMyCommands", b.cfg.BotToken)
	for _, scopeType := range []string{"default", "all_group_chats"} {
		delData, _ := json.Marshal(map[string]any{"scope": map[string]string{"type": scopeType}})
		if resp, err := b.tgClient.Post(delEndpoint, "application/json", bytes.NewReader(delData)); err == nil {
			_ = resp.Body.Close()
		}
	}
	payload := map[string]any{
		"scope": map[string]string{"type": "all_private_chats"},
		"commands": []map[string]string{
			{"command": "start", "description": "Buka menu utama"},
			{"command": "menu", "description": "Tampilkan panel tombol"},
		},
	}
	data, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/setMyCommands", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader(data))
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (b *Bot) sendMessageErr(chatID int64, text string, kb *tgInlineKeyboard) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if kb != nil {
		payload["reply_markup"] = kb
	}
	data, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(raw, &out) == nil && !out.OK {
		return fmt.Errorf("%s", out.Description)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (b *Bot) sendMessage(chatID int64, text string, kb *tgInlineKeyboard) {
	if err := b.sendMessageErr(chatID, text, kb); err != nil {
		log.Printf("sendMessage(%d) error: %v", chatID, err)
	}
}

func (b *Bot) sendPhotoErr(chatID int64, photoFileID, caption string, kb *tgInlineKeyboard) error {
	payload := map[string]any{
		"chat_id": chatID,
		"photo":   photoFileID,
	}
	if strings.TrimSpace(caption) != "" {
		payload["caption"] = caption
		payload["parse_mode"] = "HTML"
	}
	if kb != nil {
		payload["reply_markup"] = kb
	}
	data, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendPhoto", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(raw, &out) == nil && !out.OK {
		return fmt.Errorf("%s", out.Description)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (b *Bot) sendPhoto(chatID int64, photoFileID, caption string, kb *tgInlineKeyboard) {
	if err := b.sendPhotoErr(chatID, photoFileID, caption, kb); err != nil {
		log.Printf("sendPhoto(%d) error: %v", chatID, err)
	}
}

func (b *Bot) editMessage(chatID, msgID int64, text string, kb *tgInlineKeyboard) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"message_id":               msgID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if kb != nil {
		payload["reply_markup"] = kb
	}
	data, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/editMessageText", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(raw, &out) == nil && !out.OK {
		if strings.Contains(strings.ToLower(out.Description), "message is not modified") {
			return nil
		}
		return fmt.Errorf("%s", out.Description)
	}
	return nil
}

func (b *Bot) renderScreen(chatID, msgID int64, text string, kb *tgInlineKeyboard) {
	if msgID > 0 {
		if err := b.editMessage(chatID, msgID, text, kb); err == nil {
			return
		}
	}
	b.sendMessage(chatID, text, kb)
}

func (b *Bot) answerCallback(callbackID, text string) {
	payload := map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
	}
	data, _ := json.Marshal(payload)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/answerCallbackQuery", b.cfg.BotToken)
	resp, err := b.tgClient.Post(endpoint, "application/json", bytes.NewReader(data))
	if err == nil {
		_ = resp.Body.Close()
	}
}

func (b *Bot) callAPI(method, path string, body any, dst any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, b.cfg.APIURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.cfg.APIToken != "" {
		req.Header.Set("X-API-Token", b.cfg.APIToken)
	}
	resp, err := b.api.Do(req)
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

func (b *Bot) buildProfileURI(a AccountView, domain, ns, qtype string) string {
	kind := strings.ToUpper(strings.TrimSpace(qtype))
	if kind == "" {
		kind = b.cfg.DefaultQType
	}
	u := url.URL{
		Scheme:   "dnstt",
		User:     url.User(a.UUID),
		Host:     net.JoinHostPort(ns, "53"),
		Fragment: a.Name,
	}
	values := url.Values{
		"protocol":  {"vless"},
		"domain":    {domain},
		"dns":       {b.cfg.DefaultResolver},
		"qtype":     {kind},
		"transport": {"udp"},
		"utls":      {"none"},
	}
	u.RawQuery = strings.ReplaceAll(values.Encode(), "%3A", ":")
	return u.String()
}


func (b *Bot) buildMaxDNSURI(a AccountView, domain, ns, pubKey string) string {
	return b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "", 0, nil)
}

func (b *Bot) buildMaxDNSURIWithPort(a AccountView, domain, ns, pubKey string, overridePort int, overrideTLS *bool) string {
	return b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "", overridePort, overrideTLS)
}

func stripResolverPort(raw string) string {
	res := strings.TrimSpace(raw)
	if res == "" {
		return "112.215.198.248"
	}
	if h, _, err := net.SplitHostPort(res); err == nil && h != "" {
		return h
	}
	return res
}

func (b *Bot) maxdnsResolverHost() string {
	if strings.TrimSpace(b.cfg.MaxDNSResolver) != "" {
		return stripResolverPort(b.cfg.MaxDNSResolver)
	}
	return stripResolverPort(b.cfg.DefaultResolver)
}

func (b *Bot) buildMaxDNSURIWithOptions(a AccountView, domain, ns, pubKey, overrideMode string, overridePort int, overrideTLS *bool) string {
	mode := strings.TrimSpace(b.cfg.MaxDNSMode)
	if mode == "" {
		mode = "max"
	}
	if strings.TrimSpace(overrideMode) != "" {
		mode = strings.TrimSpace(overrideMode)
	}
	resolver := b.maxdnsResolverHost()
	addr := strings.TrimSpace(b.cfg.MaxDNSAddr)
	if addr == "" {
		addr = ns
	}
	port := b.cfg.MaxDNSPort
	if port <= 0 {
		port = 80
	}
	if overridePort > 0 {
		port = overridePort
	}
	sni := strings.TrimSpace(b.cfg.MaxDNSSNI)
	if sni == "" {
		sni = addr
	}
	path := strings.TrimSpace(b.cfg.MaxDNSPath)
	if path == "" {
		path = "/vless"
	}
	netType := strings.TrimSpace(b.cfg.MaxDNSNet)
	if netType == "" {
		netType = "ws"
	}
	tlsVal := 0
	if port == 443 {
		tlsVal = 1
	}
	if overrideTLS != nil {
		if *overrideTLS {
			tlsVal = 1
		} else {
			tlsVal = 0
		}
	} else if b.cfg.MaxDNSTLS != nil {
		if *b.cfg.MaxDNSTLS {
			tlsVal = 1
		} else {
			tlsVal = 0
		}
	}
	frag := strings.TrimSpace(a.Name)
	if frag == "" {
		frag = "MaxDNS"
	}
	rawQuery := fmt.Sprintf(
		"domain=%s&mode=%s&resolver=%s&proto=vless&uuid=%s&addr=%s&port=%d&sni=%s&path=%s&net=%s&tls=%d",
		url.QueryEscape(domain),
		url.QueryEscape(mode),
		url.QueryEscape(resolver),
		url.QueryEscape(a.UUID),
		url.QueryEscape(addr),
		port,
		url.QueryEscape(sni),
		url.QueryEscape(path),
		url.QueryEscape(netType),
		tlsVal,
	)
	u := url.URL{
		Scheme:   "maxdns",
		User:     url.User(pubKey),
		Host:     net.JoinHostPort(ns, "53"),
		RawQuery: rawQuery,
		Fragment: frag,
	}
	return u.String()
}

// build1FTunnelURI builds the 1FTunnel-compatible VLESS SlowDNS WS import URI.
// Port 80 and Port 443 share the exact same query format (only the port changes),
// with default WebSocket Early Data path /vless?ed=2048:
// vless://UUID@ns:80?type=ws&path=%2Fvless%3Fed%3D2048&security=none&host=ns&encryption=none&slowdns=domain&slowdnskey=pubKey#name-slowdns
func (b *Bot) build1FTunnelURI(a AccountView, domain, ns, pubKey string, port int) string {
	addr := strings.TrimSpace(b.cfg.MaxDNSAddr)
	if addr == "" {
		addr = ns
	}
	path := strings.TrimSpace(b.cfg.MaxDNSPath)
	if path == "" || path == "/vless" {
		path = "/vless?ed=2048"
	}
	if port <= 0 {
		port = 80
	}
	frag := strings.TrimSpace(a.Name)
	if frag == "" {
		frag = "1ftunnel"
	}
	rawQuery := fmt.Sprintf(
		"type=ws&path=%s&security=none&host=%s&encryption=none&slowdns=%s&slowdnskey=%s",
		url.QueryEscape(path),
		url.QueryEscape(addr),
		url.QueryEscape(domain),
		url.QueryEscape(pubKey),
	)
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(a.UUID),
		Host:     fmt.Sprintf("%s:%d", addr, port),
		RawQuery: rawQuery,
		Fragment: frag + "-slowdns",
	}
	return u.String()
}

// buildHCVlessURI builds the HTTP Custom VLESS WS import URI.
// Port 80 and Port 443 share the exact same query format (only the port changes),
// with default WebSocket Early Data path /vless?ed=2048:
// vless://UUID@ns:80?type=ws&path=%2Fvless%3Fed%3D2048&security=none&host=ns&encryption=none#name-hc
func (b *Bot) buildHCVlessURI(a AccountView, ns string, port int) string {
	addr := strings.TrimSpace(b.cfg.MaxDNSAddr)
	if addr == "" {
		addr = ns
	}
	path := strings.TrimSpace(b.cfg.MaxDNSPath)
	if path == "" || path == "/vless" {
		path = "/vless?ed=2048"
	}
	if port <= 0 {
		port = 80
	}
	frag := strings.TrimSpace(a.Name)
	if frag == "" {
		frag = "hc"
	}
	rawQuery := fmt.Sprintf(
		"type=ws&path=%s&security=none&host=%s&encryption=none",
		url.QueryEscape(path),
		url.QueryEscape(addr),
	)
	u := url.URL{
		Scheme:   "vless",
		User:     url.User(a.UUID),
		Host:     fmt.Sprintf("%s:%d", addr, port),
		RawQuery: rawQuery,
		Fragment: frag + "-hc",
	}
	return u.String()
}

func formatStatusBadge(status string) string {
	switch status {
	case "active":
		return "🟢 AKTIF"
	case "expired":
		return "🔴 EXPIRED"
	case "quota_exceeded":
		return "🟠 KUOTA HABIS"
	case "paused":
		return "⏸ DI-PAUSE"
	case "disabled":
		return "⚪ NONAKTIF"
	default:
		return "⚪ " + strings.ToUpper(status)
	}
}

func formatShortStatusIcon(status string) string {
	switch status {
	case "active":
		return "🟢"
	case "expired":
		return "🔴"
	case "quota_exceeded":
		return "🟠"
	case "paused":
		return "⏸"
	default:
		return "⚪"
	}
}

func formatLimitIPText(maxIP int) string {
	if maxIP <= 0 {
		return "Unlimited"
	}
	return fmt.Sprintf("%d Perangkat", maxIP)
}

func formatQuotaGBText(quotaGB float64) string {
	if quotaGB <= 0 {
		return "Unlimited"
	}
	return fmt.Sprintf("%.2f GB", quotaGB)
}

func formatDaysText(days int) string {
	if days <= 0 {
		return "Unlimited"
	}
	return fmt.Sprintf("%d Hari", days)
}

func formatExpiryWIB(t time.Time, daysLeft float64) string {
	if t.IsZero() {
		return "Unlimited"
	}
	return fmt.Sprintf("%s WIB (sisa %.1f hari)", t.In(wibZone).Format("02 Jan 2006 15:04"), daysLeft)
}

func formatAccountExpiryWIB(a AccountView) string {
	if a.Paused {
		if a.ExpiresAt.IsZero() && a.PausedRemainingSec <= 0 {
			return "⏸ Di-pause (Unlimited)"
		}
		return fmt.Sprintf("⏸ Di-pause (sisa %.1f hari dibekukan)", a.DaysLeft)
	}
	return formatExpiryWIB(a.ExpiresAt, a.DaysLeft)
}

func quotaProgressBar(usedGB, quotaGB float64) string {
	if quotaGB <= 0 {
		return "♾️ Unlimited"
	}
	pct := (usedGB / quotaGB) * 100.0
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(math.Round(pct / 10.0))
	if filled > 10 {
		filled = 10
	}
	bar := strings.Repeat("█", filled) + strings.Repeat("░", 10-filled)
	return fmt.Sprintf("[%s] %.1f%%", bar, pct)
}

func formatUserHandle(username, firstName string, id int64) string {
	u := strings.TrimPrefix(strings.TrimSpace(username), "@")
	if u != "" {
		return "@" + html.EscapeString(u)
	}
	f := strings.TrimSpace(firstName)
	if f != "" {
		return html.EscapeString(f)
	}
	return fmt.Sprintf("User %d", id)
}

func formatOwnerLabelPlain(username, firstName string, id int64) string {
	u := strings.TrimPrefix(strings.TrimSpace(username), "@")
	if u != "" {
		return "@" + u
	}
	f := strings.TrimSpace(firstName)
	if f != "" {
		return f
	}
	return fmt.Sprintf("ID:%d", id)
}

func sanitizeAccountName(raw string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
		if sb.Len() >= 20 {
			break
		}
	}
	return sb.String()
}

func formatPublicAccessBadge(cfg GlobalSettings) string {
	if cfg.IsPublicAccess() {
		return "🟢 ON (Semua User)"
	}
	return "🔴 OFF (Khusus Admin)"
}

func formatAdminContactBadge(cfg GlobalSettings) string {
	u := strings.TrimSpace(cfg.AdminContactURL)
	if u == "" {
		return "⚪ Belum diatur"
	}
	if strings.HasPrefix(u, "https://t.me/") {
		rest := strings.TrimPrefix(u, "https://t.me/")
		if rest != "" && !strings.HasPrefix(rest, "+") && !strings.ContainsAny(rest, "/?") {
			return "@" + html.EscapeString(rest)
		}
	}
	return html.EscapeString(u)
}

func formatForceJoinBadge(cfg GlobalSettings) string {
	n := len(cfg.ForceJoinChannels)
	if !cfg.ForceJoinEnabled {
		return fmt.Sprintf("⚪ OFF (%d channel/grup)", n)
	}
	if n == 0 {
		return "🟡 ON tapi 0 channel (dianggap OFF)"
	}
	return fmt.Sprintf("🟢 ON (%d channel/grup)", n)
}

func (b *Bot) sendDocument(chatID int64, filename string, data []byte, caption string, kb *tgInlineKeyboard) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	_ = mw.WriteField("chat_id", fmt.Sprintf("%d", chatID))
	if caption != "" {
		_ = mw.WriteField("caption", caption)
		_ = mw.WriteField("parse_mode", "HTML")
	}
	if kb != nil {
		if kbJSON, err := json.Marshal(kb); err == nil {
			_ = mw.WriteField("reply_markup", string(kbJSON))
		}
	}
	part, err := mw.CreateFormFile("document", filename)
	if err != nil {
		return err
	}
	if _, err := part.Write(data); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendDocument", b.cfg.BotToken)
	req, err := http.NewRequest(http.MethodPost, endpoint, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := b.tgClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if json.Unmarshal(raw, &out) == nil && !out.OK {
		return fmt.Errorf("%s", out.Description)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func (b *Bot) downloadFile(fileID string, maxBytes int64) ([]byte, error) {
	q := url.Values{}
	q.Set("file_id", fileID)
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/getFile?%s", b.cfg.BotToken, q.Encode())
	resp, err := b.tgClient.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var info struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		Result      struct {
			FilePath string `json:"file_path"`
			FileSize int64  `json:"file_size"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, err
	}
	if !info.OK || info.Result.FilePath == "" {
		return nil, fmt.Errorf("getFile gagal: %s", info.Description)
	}
	if maxBytes > 0 && info.Result.FileSize > maxBytes {
		return nil, fmt.Errorf("ukuran file terlalu besar (maks %d KB)", maxBytes/1024)
	}

	dlURL := fmt.Sprintf("https://api.telegram.org/file/bot%s/%s", b.cfg.BotToken, info.Result.FilePath)
	dlResp, err := b.tgClient.Get(dlURL)
	if err != nil {
		return nil, err
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode >= 300 {
		return nil, fmt.Errorf("gagal unduh file (HTTP %d)", dlResp.StatusCode)
	}
	if maxBytes <= 0 {
		maxBytes = 5 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(dlResp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("ukuran file melebihi batas %d MB", maxBytes/(1<<20))
	}
	return raw, nil
}
