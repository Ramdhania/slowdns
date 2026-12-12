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

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgUser `json:"from"`
	Chat      tgChat  `json:"chat"`
	Text      string  `json:"text"`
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
	ID int64 `json:"id"`
}

type tgButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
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

func (b *Bot) registerCommands() {
	payload := map[string]any{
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
	u.RawQuery = values.Encode()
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
