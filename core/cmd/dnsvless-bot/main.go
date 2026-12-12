package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type BotConfig struct {
	BotToken        string  `json:"botToken"`
	AdminIDs        []int64 `json:"adminIds"`
	APIURL          string  `json:"apiUrl"`
	APIToken        string  `json:"apiToken"`
	StateFile       string  `json:"stateFile"`
	DefaultQType    string  `json:"defaultQtype"`
	DefaultResolver string  `json:"defaultResolver"`
}

type AccountView struct {
	UUID           string    `json:"uuid"`
	Name           string    `json:"name"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
	Expired        bool      `json:"expired"`
	DaysLeft       float64   `json:"daysLeft"`
	MaxIP          int       `json:"maxIP"`
	ActiveSessions int       `json:"activeSessions"`
	QuotaBytes     int64     `json:"quotaBytes"`
	QuotaGB        float64   `json:"quotaGB"`
	UsedBytes      int64     `json:"usedBytes"`
	UsedGB         float64   `json:"usedGB"`
	QuotaExceeded  bool      `json:"quotaExceeded"`
	Enabled        bool      `json:"enabled"`
	Status         string    `json:"status"`
}

type PendingAction struct {
	Kind       string
	TargetID   int64
	TargetUUID string
	DraftText  string
}

type Bot struct {
	cfg      BotConfig
	admins   map[int64]bool
	store    *BotStore
	tgClient *http.Client
	api      *http.Client

	pendMu       sync.Mutex
	pending      map[int64]PendingAction
	broadcasting atomic.Bool
}

func main() {
	cfgPath := flag.String("config", "/etc/dns-vless-server/bot.json", "path ke file konfigurasi bot")
	flag.Parse()

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("gagal baca config bot: %v", err)
	}
	var cfg BotConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("gagal parse config bot: %v", err)
	}
	if cfg.BotToken == "" || len(cfg.AdminIDs) == 0 {
		log.Fatal("botToken dan adminIds wajib diisi di bot.json")
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "http://127.0.0.1:8089"
	}
	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	if cfg.StateFile == "" {
		cfg.StateFile = filepath.Join(filepath.Dir(*cfgPath), "bot_state.json")
	}
	if cfg.DefaultQType == "" {
		cfg.DefaultQType = "SPF"
	}
	cfg.DefaultQType = strings.ToUpper(cfg.DefaultQType)
	if cfg.DefaultResolver == "" {
		cfg.DefaultResolver = "1.1.1.1:53"
	}

	store, err := NewBotStore(cfg.StateFile)
	if err != nil {
		log.Fatalf("gagal inisialisasi bot store: %v", err)
	}

	admins := make(map[int64]bool, len(cfg.AdminIDs))
	for _, id := range cfg.AdminIDs {
		admins[id] = true
	}

	bot := &Bot{
		cfg:      cfg,
		admins:   admins,
		store:    store,
		tgClient: &http.Client{Timeout: 45 * time.Second},
		api:      &http.Client{Timeout: 10 * time.Second},
		pending:  make(map[int64]PendingAction),
	}

	bot.deleteWebhook()
	bot.registerCommands()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("DNS-VLESS Telegram Bot v2.1 aktif (API: %s, State: %s, Admin: %d)", cfg.APIURL, cfg.StateFile, len(admins))
	bot.pollLoop(ctx)
}

func (b *Bot) isAdmin(userID int64) bool {
	return b.admins[userID]
}

func (b *Bot) setPending(userID int64, act PendingAction) {
	b.pendMu.Lock()
	b.pending[userID] = act
	b.pendMu.Unlock()
}

func (b *Bot) getPending(userID int64) (PendingAction, bool) {
	b.pendMu.Lock()
	defer b.pendMu.Unlock()
	act, ok := b.pending[userID]
	return act, ok
}

func (b *Bot) clearPending(userID int64) {
	b.pendMu.Lock()
	delete(b.pending, userID)
	b.pendMu.Unlock()
}

func (b *Bot) pollLoop(ctx context.Context) {
	var offset int64
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		updates, err := b.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("poll error: %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.Message != nil {
				b.handleMessage(upd.Message)
			} else if upd.CallbackQuery != nil {
				b.handleCallback(upd.CallbackQuery)
			}
		}
	}
}

func (b *Bot) handleMessage(msg *tgMessage) {
	if msg.From == nil {
		return
	}
	user := b.store.TouchUser(msg.From.ID, msg.From.Username, msg.From.FirstName)
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}

	if strings.HasPrefix(text, "/") {
		fields := strings.Fields(text)
		cmd := strings.ToLower(strings.Split(fields[0], "@")[0])
		switch cmd {
		case "/start", "/menu", "/admin", "/cancel":
			b.clearPending(user.ID)
			if b.isAdmin(user.ID) {
				b.showAdminHome(msg.Chat.ID, 0, user.ID)
			} else {
				b.showUserHome(msg.Chat.ID, 0, user)
			}
			return
		}
	}

	if act, ok := b.getPending(user.ID); ok && act.Kind != "admin_broadcast_confirm" {
		b.handlePendingInput(msg, user, act)
		return
	}

	if b.isAdmin(user.ID) {
		b.showAdminHome(msg.Chat.ID, 0, user.ID)
	} else {
		b.showUserHome(msg.Chat.ID, 0, user)
	}
}

func (b *Bot) handleCallback(cb *tgCallbackQuery) {
	if cb.Message == nil {
		b.answerCallback(cb.ID, "Pesan tidak tersedia")
		return
	}
	user := b.store.TouchUser(cb.From.ID, cb.From.Username, cb.From.FirstName)
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID
	data := cb.Data

	if strings.HasPrefix(data, "a:") {
		if !b.isAdmin(user.ID) {
			b.answerCallback(cb.ID, "Akses khusus Admin")
			return
		}
		b.handleAdminCallback(cb.ID, chatID, msgID, user, data)
		return
	}

	b.handleUserCallback(cb.ID, chatID, msgID, user, data)
}

func (b *Bot) handleUserCallback(cbID string, chatID, msgID int64, user BotUser, data string) {
	switch {
	case data == "u:home":
		b.answerCallback(cbID, "")
		b.showUserHome(chatID, msgID, user)

	case data == "u:create":
		b.answerCallback(cbID, "")
		b.showUserCreateScreen(chatID, msgID, user)

	case data == "u:create:auto":
		b.answerCallback(cbID, "Membuat akun...")
		b.executeUserCreateAccount(chatID, msgID, user, "")

	case data == "u:create:custom":
		b.answerCallback(cbID, "")
		b.promptUserCustomName(chatID, msgID, user)

	case data == "u:detail":
		b.answerCallback(cbID, "Memuat detail akun...")
		b.showUserDetailList(chatID, msgID, user)

	case data == "u:tutorial":
		b.answerCallback(cbID, "")
		b.showUserTutorial(chatID, msgID)

	case strings.HasPrefix(data, "u:acc:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "u:acc:"), ":", 2)
		uuid := parts[0]
		qt := b.cfg.DefaultQType
		if len(parts) == 2 && parts[1] != "" {
			qt = parts[1]
		}
		b.answerCallback(cbID, "Memuat...")
		b.showUserAccountByUUID(chatID, msgID, user, uuid, qt)

	default:
		b.answerCallback(cbID, "Menu diperbarui")
		b.showUserHome(chatID, msgID, user)
	}
}

func (b *Bot) handleAdminCallback(cbID string, chatID, msgID int64, admin BotUser, data string) {
	switch {
	case data == "a:home":
		b.answerCallback(cbID, "")
		b.showAdminHome(chatID, msgID, admin.ID)

	case data == "a:status":
		b.answerCallback(cbID, "Memuat status...")
		b.showAdminStatus(chatID, msgID)

	case data == "a:global":
		b.answerCallback(cbID, "")
		b.showAdminGlobalSettings(chatID, msgID, admin.ID)

	case strings.HasPrefix(data, "a:gset:"):
		field := strings.TrimPrefix(data, "a:gset:")
		b.answerCallback(cbID, "")
		b.promptGlobalSetting(chatID, msgID, admin.ID, field)

	case data == "a:gapply":
		b.answerCallback(cbID, "")
		b.confirmApplyGlobalToAll(chatID, msgID)

	case data == "a:gapply:yes":
		b.answerCallback(cbID, "Menerapkan...")
		b.executeApplyGlobalToAll(chatID, msgID)

	case strings.HasPrefix(data, "a:accs:"):
		parts := strings.Split(strings.TrimPrefix(data, "a:accs:"), ":")
		filter := "active"
		page := 0
		if len(parts) >= 1 && parts[0] != "" {
			filter = parts[0]
		}
		if len(parts) >= 2 {
			page, _ = strconv.Atoi(parts[1])
		}
		b.answerCallback(cbID, "")
		b.showAdminAccountsList(chatID, msgID, filter, page)

	case strings.HasPrefix(data, "a:acc:"):
		uuid := strings.TrimPrefix(data, "a:acc:")
		b.answerCallback(cbID, "")
		b.showAdminAccountDetail(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:accgb:"):
		uuid := strings.TrimPrefix(data, "a:accgb:")
		b.answerCallback(cbID, "")
		b.promptAdminAddAccountGB(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:accrst:"):
		uuid := strings.TrimPrefix(data, "a:accrst:")
		if err := b.callAPI(http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/reset", nil, nil); err != nil {
			b.answerCallback(cbID, "Gagal reset kuota")
		} else {
			b.answerCallback(cbID, "Kuota GB direset ke 0")
		}
		b.showAdminAccountDetail(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:accrenew:"):
		uuid := strings.TrimPrefix(data, "a:accrenew:")
		if err := b.callAPI(http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/renew", map[string]any{"days": 30}, nil); err != nil {
			b.answerCallback(cbID, "Gagal perpanjang")
		} else {
			b.answerCallback(cbID, "Diperpanjang +30 hari")
		}
		b.showAdminAccountDetail(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:acckick:"):
		uuid := strings.TrimPrefix(data, "a:acckick:")
		var res struct {
			SessionsClosed int `json:"sessionsClosed"`
		}
		if err := b.callAPI(http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/kick", nil, &res); err != nil {
			b.answerCallback(cbID, "Gagal kick sesi")
		} else {
			b.answerCallback(cbID, fmt.Sprintf("%d sesi diputus", res.SessionsClosed))
		}
		b.showAdminAccountDetail(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:acctog:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "a:acctog:"), ":", 2)
		if len(parts) == 2 {
			enable := parts[0] == "1"
			uuid := parts[1]
			if err := b.callAPI(http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/toggle", map[string]any{"enabled": enable}, nil); err != nil {
				b.answerCallback(cbID, "Gagal ubah status")
			} else if enable {
				b.answerCallback(cbID, "Akun diaktifkan")
			} else {
				b.answerCallback(cbID, "Akun dinonaktifkan")
			}
			b.showAdminAccountDetail(chatID, msgID, admin.ID, uuid)
		}

	case strings.HasPrefix(data, "a:accdel:"):
		uuid := strings.TrimPrefix(data, "a:accdel:")
		b.answerCallback(cbID, "")
		b.confirmDeleteOneAccount(chatID, msgID, uuid)

	case strings.HasPrefix(data, "a:accdelok:"):
		uuid := strings.TrimPrefix(data, "a:accdelok:")
		b.answerCallback(cbID, "Menghapus akun...")
		b.executeDeleteOneAccount(chatID, msgID, uuid)

	case data == "a:delall":
		b.answerCallback(cbID, "")
		b.confirmDeleteAllAccounts(chatID, msgID)

	case data == "a:delall:yes":
		b.answerCallback(cbID, "Menghapus semua akun...")
		b.executeDeleteAllAccounts(chatID, msgID)

	case strings.HasPrefix(data, "a:users:"):
		page, _ := strconv.Atoi(strings.TrimPrefix(data, "a:users:"))
		b.answerCallback(cbID, "")
		b.showAdminUsersList(chatID, msgID, page)

	case strings.HasPrefix(data, "a:user:"):
		uid, err := strconv.ParseInt(strings.TrimPrefix(data, "a:user:"), 10, 64)
		if err != nil {
			b.answerCallback(cbID, "ID tidak valid")
			return
		}
		b.answerCallback(cbID, "")
		b.showAdminUserDetail(chatID, msgID, admin.ID, uid)

	case strings.HasPrefix(data, "a:urst:"):
		uid, err := strconv.ParseInt(strings.TrimPrefix(data, "a:urst:"), 10, 64)
		if err != nil {
			b.answerCallback(cbID, "ID tidak valid")
			return
		}
		u, err := b.store.ResetUserQuota(uid)
		if err != nil {
			b.answerCallback(cbID, "Gagal reset kuota")
		} else {
			b.answerCallback(cbID, "Kuota buat akun direset!")
			_ = b.sendMessageErr(u.ID, fmt.Sprintf(
				"🔄 <b>Kuota Buat Akun Direset!</b>\nAdmin telah mereset limit kuota buat akun Anda.\nSisa kuota buat akun sekarang: <b>%d</b>.",
				u.RemainingSlots(),
			), &tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "➕ Buat Akun Sekarang", CallbackData: "u:create"}}}})
		}
		b.showAdminUserDetail(chatID, msgID, admin.ID, uid)

	case strings.HasPrefix(data, "a:uadd:"):
		uid, err := strconv.ParseInt(strings.TrimPrefix(data, "a:uadd:"), 10, 64)
		if err != nil {
			b.answerCallback(cbID, "ID tidak valid")
			return
		}
		b.answerCallback(cbID, "")
		b.promptAddUserQuota(chatID, msgID, admin.ID, uid)

	case data == "a:uaddall":
		b.answerCallback(cbID, "")
		b.promptAddAllUsersQuota(chatID, msgID, admin.ID)

	case data == "a:bc":
		b.answerCallback(cbID, "")
		b.promptAdminBroadcast(chatID, msgID, admin.ID)

	case data == "a:bc:send":
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_broadcast_confirm" || act.DraftText == "" {
			b.answerCallback(cbID, "Sesi broadcast kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Mengirim broadcast...")
		go b.executeAdminBroadcast(chatID, msgID, act.DraftText)

	default:
		b.answerCallback(cbID, "")
		b.showAdminHome(chatID, msgID, admin.ID)
	}
}
