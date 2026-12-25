package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"html"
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
	MaxDNSMode      string  `json:"maxdnsMode,omitempty"`
	MaxDNSResolver  string  `json:"maxdnsResolver,omitempty"`
	MaxDNSAddr      string  `json:"maxdnsAddr,omitempty"`
	MaxDNSPort      int     `json:"maxdnsPort,omitempty"`
	MaxDNSSNI       string  `json:"maxdnsSni,omitempty"`
	MaxDNSPath      string  `json:"maxdnsPath,omitempty"`
	MaxDNSNet       string  `json:"maxdnsNet,omitempty"`
	MaxDNSTLS       *bool   `json:"maxdnsTls,omitempty"`
}

type AccountView struct {
	UUID               string    `json:"uuid"`
	Name               string    `json:"name"`
	CreatedAt          time.Time `json:"createdAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	Expired            bool      `json:"expired"`
	Paused             bool      `json:"paused,omitempty"`
	PausedRemainingSec int64     `json:"pausedRemainingSec,omitempty"`
	DaysLeft           float64   `json:"daysLeft"`
	MaxIP              int       `json:"maxIP"`
	ActiveSessions     int       `json:"activeSessions"`
	QuotaBytes         int64     `json:"quotaBytes"`
	QuotaGB            float64   `json:"quotaGB"`
	UsedBytes          int64     `json:"usedBytes"`
	UsedGB             float64   `json:"usedGB"`
	QuotaExceeded      bool      `json:"quotaExceeded"`
	Enabled            bool      `json:"enabled"`
	Status             string    `json:"status"`
}

type TrafficBucketView struct {
	Label      string `json:"label"`
	SubLabel   string `json:"subLabel,omitempty"`
	RXBytes    uint64 `json:"rxBytes"`
	TXBytes    uint64 `json:"txBytes"`
	TotalBytes uint64 `json:"totalBytes"`
}

type VPSTrafficView struct {
	Interface       string              `json:"interface"`
	VnstatAvailable bool                `json:"vnstatAvailable"`
	VnstatVersion   string              `json:"vnstatVersion,omitempty"`
	VnstatNote      string              `json:"vnstatNote,omitempty"`
	CreatedDate     string              `json:"createdDate,omitempty"`
	UpdatedAt       string              `json:"updatedAt,omitempty"`
	Today           TrafficBucketView   `json:"today"`
	Week7Days       TrafficBucketView   `json:"week7Days"`
	ThisMonth       TrafficBucketView   `json:"thisMonth"`
	AllTime         TrafficBucketView   `json:"allTime"`
	Daily           []TrafficBucketView `json:"daily"`
	Weekly          []TrafficBucketView `json:"weekly"`
	Monthly         []TrafficBucketView `json:"monthly"`
	Yearly          []TrafficBucketView `json:"yearly"`
	BootRXBytes     uint64              `json:"bootRxBytes"`
	BootTXBytes     uint64              `json:"bootTxBytes"`
	LiveRXBps       float64             `json:"liveRxBps"`
	LiveTXBps       float64             `json:"liveTxBps"`
}

type VPSProcessView struct {
	PID        int     `json:"pid"`
	User       string  `json:"user"`
	State      string  `json:"state"`
	CPUPercent float64 `json:"cpuPercent"`
	MemPercent float64 `json:"memPercent"`
	RSSBytes   uint64  `json:"rssBytes"`
	Threads    int     `json:"threads"`
	Command    string  `json:"command"`
}

type VPSStatsView struct {
	Hostname        string           `json:"hostname"`
	OS              string           `json:"os"`
	Kernel          string           `json:"kernel"`
	UptimeSec       uint64           `json:"uptimeSec"`
	Load1           float64          `json:"load1"`
	Load5           float64          `json:"load5"`
	Load15          float64          `json:"load15"`
	TasksTotal      int              `json:"tasksTotal"`
	ThreadsTotal    int              `json:"threadsTotal"`
	TasksRunning    int              `json:"tasksRunning"`
	CPUCores        int              `json:"cpuCores"`
	CPUTotalPercent float64          `json:"cpuTotalPercent"`
	CoreCPUPercents []float64        `json:"coreCpuPercents"`
	MemTotalBytes   uint64           `json:"memTotalBytes"`
	MemUsedBytes    uint64           `json:"memUsedBytes"`
	MemAvailBytes   uint64           `json:"memAvailBytes"`
	MemPercent      float64          `json:"memPercent"`
	SwapTotalBytes  uint64           `json:"swapTotalBytes"`
	SwapUsedBytes   uint64           `json:"swapUsedBytes"`
	SwapPercent     float64          `json:"swapPercent"`
	DiskTotalBytes  uint64           `json:"diskTotalBytes"`
	DiskUsedBytes   uint64           `json:"diskUsedBytes"`
	DiskAvailBytes  uint64           `json:"diskAvailBytes"`
	DiskPercent     float64          `json:"diskPercent"`
	TopProcesses    []VPSProcessView `json:"topProcesses"`
	TopMemProcesses []VPSProcessView `json:"topMemProcesses"`
	Traffic         VPSTrafficView   `json:"traffic"`
	SampledAt       string           `json:"sampledAt"`
}

type KernelStatusView struct {
	Profile         string `json:"profile"`
	DesiredProfile  string `json:"desiredProfile,omitempty"`
	TCPCC           string `json:"tcpCC"`
	Qdisc           string `json:"qdisc"`
	RmemDefault     int64  `json:"rmemDefault"`
	RmemMax         int64  `json:"rmemMax"`
	WmemDefault     int64  `json:"wmemDefault"`
	WmemMax         int64  `json:"wmemMax"`
	SysctlFileFound bool   `json:"sysctlFileFound"`
}

type RuntimeTuningView struct {
	Preset          string `json:"preset"`
	UDPCap          int    `json:"udpCap"`
	KCPWindow       int    `json:"kcpWindow"`
	PiggybackAckMs  int    `json:"piggybackAckMs"`
	KCPIntervalMs   int    `json:"kcpIntervalMs"`
	KCPNoCongestion bool   `json:"kcpNoCongestion"`
	SmuxFrameSize   int    `json:"smuxFrameSize"`
	HCMTUMode       string `json:"hcMTUMode"`
	HCMTU           int    `json:"hcMTU"`
}

type OneFTTuningView struct {
	Preset        string `json:"preset"`
	MTU           int    `json:"mtu"`
	RecordQueue   int    `json:"recordQueue"`
	KCPWindow     int    `json:"kcpWindow"`
	KCPInterval   int    `json:"kcpInterval"`
	KCPAckNoDelay bool   `json:"kcpAckNoDelay"`
	UDPRcvBuf     int    `json:"udpRcvBuf"`
	AppLock       bool   `json:"appLock"`
}

type ResourceStatusView struct {
	Profile         string `json:"profile"`
	SrvGoMemLimitMB int    `json:"srvGoMemLimitMB"`
	SrvMemoryMaxMB  int    `json:"srvMemoryMaxMB"`
	FTGoMemLimitMB  int    `json:"ftGoMemLimitMB"`
	MaxSessions     int    `json:"maxSessions"`
	MaxStreams      int    `json:"maxStreams"`
	MaxQPS          int    `json:"maxQPS"`
	VPSCores        int    `json:"vpsCores"`
	VPSMemTotalMB   int64  `json:"vpsMemTotalMB"`
	DropInFound     bool   `json:"dropInFound"`
}

type PendingAction struct {
	Kind         string
	TargetID     int64
	TargetUUID     string
	TargetServerID string
	DraftText    string
	DraftPhotoID string
	DraftName    string
	DraftMaxIP   int
	DraftQuotaGB float64
	RestoreData  *BackupBundle
	RestoreFile  string
}

type Bot struct {
	cfg      BotConfig
	admins   map[int64]bool
	store    *BotStore
	tgClient *http.Client
	api      *http.Client

	srvMu          sync.RWMutex
	selectedServer map[int64]string
	tlsMu          sync.RWMutex
	tlsTransports  map[string]*http.Transport

	genDraftMu     sync.Mutex
	genDraft       map[int64]nodeGenDraft
	pendMu         sync.Mutex
	pending        map[int64]PendingAction
	broadcasting      atomic.Bool
	autoBackupRunning atomic.Bool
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
		cfg.DefaultResolver = "112.215.198.248:53"
	}

	store, err := NewBotStore(cfg.StateFile)
	if err != nil {
		log.Fatalf("gagal inisialisasi bot store: %v", err)
	}
	store.EnsureLocalServer(cfg.APIURL, cfg.APIToken)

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
		selectedServer: make(map[int64]string),
		tlsTransports:  make(map[string]*http.Transport),
		genDraft:       make(map[int64]nodeGenDraft),
		pending:        make(map[int64]PendingAction),
	}

	bot.deleteWebhook()
	bot.registerCommands()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("DNS-VLESS Telegram Bot v6.12-hybrid (v4.1 Stable Core + HC v4.7 + 1FTunnel v2 ENGINE2-XQ UploadFix 14-QTYPE + DeemXray v2 42-QTYPE + Short Subdomains + Node Generator + RAM&CPU + Multi-Server HTTPS) aktif (API: %s, State: %s, Admin: %d)", cfg.APIURL, cfg.StateFile, len(admins))
	go bot.autoBackupLoop(ctx)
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

// checkUserAccessGate memeriksa 2 gerbang akses untuk non-admin:
// 1. Akses Bot ON/OFF (jika OFF -> hanya Admin).
// 2. Wajib Join Multi Channel/Grup (jika ON & ada minimal 1 channel/grup -> wajib join semua).
// Mengembalikan true jika user diizinkan lanjut.
func (b *Bot) checkUserAccessGate(user BotUser, chatID, msgID int64, cbID string, isRecheck bool) bool {
	if b.isAdmin(user.ID) {
		return true
	}

	cfg := b.store.Settings()
	if !cfg.IsPublicAccess() {
		b.clearPending(user.ID)
		if cbID != "" {
			b.answerCallback(cbID, "🔒 Bot sedang mode privat (khusus Admin)")
		}
		b.showUserBotClosed(chatID, msgID)
		return false
	}

	if cfg.IsForceJoinEffective() {
		joined, statuses := b.checkUserForceJoin(user.ID)
		if !joined {
			b.clearPending(user.ID)
			if cbID != "" {
				if isRecheck {
					b.answerCallback(cbID, "❌ Anda belum join semua channel/grup!")
				} else {
					b.answerCallback(cbID, "📣 Wajib join channel/grup terlebih dahulu")
				}
			}
			b.showUserForceJoinScreen(chatID, msgID, statuses)
			return false
		}
	}

	return true
}

func (b *Bot) handleMessage(msg *tgMessage) {
	if msg.From == nil || !isPrivateChat(msg.Chat) {
		return
	}
	user := b.store.TouchUser(msg.From.ID, msg.From.Username, msg.From.FirstName)
	if b.isAdmin(user.ID) {
		if act, ok := b.getPending(user.ID); ok {
			if msg.Document != nil && act.Kind == "admin_restore_file" {
				b.handleAdminRestoreUpload(msg, user)
				return
			}
			if len(msg.Photo) > 0 && (act.Kind == "admin_broadcast" || act.Kind == "admin_broadcast_addphoto") {
				b.handlePendingInput(msg, user, act)
				return
			}
			if len(msg.Photo) > 0 && act.Kind == "admin_broadcast_addtext" {
				b.sendMessage(msg.Chat.ID, "⚠️ Silakan kirim <b>pesan teks</b> untuk caption gambar, bukan foto.",
					&tgInlineKeyboard{InlineKeyboard: [][]tgButton{
						{{Text: "🗑 Hapus Teks (Gambar Saja)", CallbackData: "a:bc:cleartext"}},
						{{Text: "❌ Batal", CallbackData: "a:home"}},
					}})
				return
			}
			if msg.Document != nil && strings.HasPrefix(strings.ToLower(msg.Document.MimeType), "image/") && (act.Kind == "admin_broadcast" || act.Kind == "admin_broadcast_addphoto") {
				b.sendMessage(msg.Chat.ID, "⚠️ Kirim gambar sebagai <b>Foto (Photo)</b>, bukan File/Document, agar tampil langsung sebagai gambar.",
					&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:home"}}}})
				return
			}
		}
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}

	if !b.checkUserAccessGate(user, msg.Chat.ID, 0, "", false) {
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

	if act, ok := b.getPending(user.ID); ok && act.Kind != "admin_broadcast_confirm" && act.Kind != "admin_restore_confirm" {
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
	if !isPrivateChat(cb.Message.Chat) {
		b.answerCallback(cb.ID, "Bot hanya dapat digunakan melalui chat pribadi.")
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

	isRecheck := data == "u:fsub:check"
	if !b.checkUserAccessGate(user, chatID, msgID, cb.ID, isRecheck) {
		return
	}
	if isRecheck {
		b.answerCallback(cb.ID, "✅ Verifikasi join berhasil!")
		b.showUserHome(chatID, msgID, user)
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
		b.showUserCreateScreen(chatID, msgID, user, "")

	case strings.HasPrefix(data, "u:create:full:"):
		srvID := strings.TrimPrefix(data, "u:create:full:")
		if srv, ok := b.store.GetServer(srvID); ok && srv.Enabled {
			b.answerCallback(cbID, "")
			b.showUserCreateScreen(chatID, msgID, user, srv.ID)
			return
		}
		b.answerCallbackAlert(cbID, "🔴 Server Full!\n\nServer ini sedang penuh / ditutup sementara untuk pembuatan akun baru. Silakan pilih server lain yang berwarna hijau (🟢).")

	case strings.HasPrefix(data, "u:create:srv:"):
		srvID := strings.TrimPrefix(data, "u:create:srv:")
		if srv, ok := b.store.GetServer(srvID); ok && !srv.Enabled {
			b.answerCallbackAlert(cbID, "🔴 Server Full!\n\nServer ini sedang penuh / ditutup sementara untuk pembuatan akun baru. Silakan pilih server lain.")
			b.showUserCreateScreen(chatID, msgID, user, "")
			return
		}
		b.answerCallback(cbID, "")
		b.showUserCreateScreen(chatID, msgID, user, srvID)

	case data == "u:create:auto":
		firstSrv := b.serverByID(LocalServerID)
		if srvs := b.store.ListServers(); len(srvs) > 0 {
			firstSrv = srvs[0]
		}
		if !firstSrv.Enabled {
			b.answerCallbackAlert(cbID, "🔴 Server Full!\n\nServer ini sedang penuh / ditutup sementara untuk pembuatan akun baru.")
			b.showUserCreateScreen(chatID, msgID, user, "")
			return
		}
		b.answerCallback(cbID, "Membuat akun...")
		b.executeUserCreateAccount(chatID, msgID, user, firstSrv.ID, "")

	case strings.HasPrefix(data, "u:create:auto:"):
		srvID := strings.TrimPrefix(data, "u:create:auto:")
		if srv, ok := b.store.GetServer(srvID); ok && !srv.Enabled {
			b.answerCallbackAlert(cbID, "🔴 Server Full!\n\nServer ini sedang penuh / ditutup sementara untuk pembuatan akun baru.")
			b.showUserCreateScreen(chatID, msgID, user, "")
			return
		}
		b.answerCallback(cbID, "Membuat akun...")
		b.executeUserCreateAccount(chatID, msgID, user, srvID, "")

	case data == "u:create:custom":
		firstSrv := b.serverByID(LocalServerID)
		if srvs := b.store.ListServers(); len(srvs) > 0 {
			firstSrv = srvs[0]
		}
		if !firstSrv.Enabled {
			b.answerCallbackAlert(cbID, "🔴 Server Full!\n\nServer ini sedang penuh / ditutup sementara untuk pembuatan akun baru.")
			b.showUserCreateScreen(chatID, msgID, user, "")
			return
		}
		b.answerCallback(cbID, "")
		b.promptUserCustomName(chatID, msgID, user, firstSrv.ID)

	case strings.HasPrefix(data, "u:create:custom:"):
		srvID := strings.TrimPrefix(data, "u:create:custom:")
		if srv, ok := b.store.GetServer(srvID); ok && !srv.Enabled {
			b.answerCallbackAlert(cbID, "🔴 Server Full!\n\nServer ini sedang penuh / ditutup sementara untuk pembuatan akun baru.")
			b.showUserCreateScreen(chatID, msgID, user, "")
			return
		}
		b.answerCallback(cbID, "")
		b.promptUserCustomName(chatID, msgID, user, srvID)

	case data == "u:detail":
		b.answerCallback(cbID, "Memuat detail akun...")
		b.showUserDetailList(chatID, msgID, user)

	case data == "u:tutorial":
		b.answerCallback(cbID, "")
		b.showUserTutorial(chatID, msgID)

	case data == "u:chatadmin":
		b.answerCallback(cbID, "ℹ️ Kontak Admin belum diatur oleh Admin.")

	case strings.HasPrefix(data, "u:accqt:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "u:accqt:"), ":", 2)
		uuid := parts[0]
		page := 0
		if len(parts) == 2 {
			page, _ = strconv.Atoi(parts[1])
		}
		b.answerCallback(cbID, "")
		b.showUserDeemQTypePicker(chatID, msgID, user, uuid, page)

	case strings.HasPrefix(data, "u:acc:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "u:acc:"), ":", 2)
		uuid := parts[0]
		qt := "MAX80"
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

	case data == "a:togglepub":
		cur := b.store.Settings().IsPublicAccess()
		next := !cur
		if err := b.store.SetPublicAccess(next); err != nil {
			b.answerCallback(cbID, "Gagal menyimpan pengaturan")
		} else if next {
			b.answerCallback(cbID, "🟢 Akses Bot ON (Semua orang bisa akses)")
		} else {
			b.answerCallback(cbID, "🔴 Akses Bot OFF (Hanya Admin)")
		}
		b.showAdminHome(chatID, msgID, admin.ID)

	case data == "a:fsub:tog":
		cfg := b.store.Settings()
		next := !cfg.ForceJoinEnabled
		if err := b.store.SetForceJoinEnabled(next); err != nil {
			b.answerCallback(cbID, "Gagal menyimpan pengaturan")
		} else if next && len(cfg.ForceJoinChannels) == 0 {
			b.answerCallback(cbID, "🟡 ON, tapi 0 channel (dianggap OFF sampai tambah channel)")
		} else if next {
			b.answerCallback(cbID, "🟢 Wajib Join AKTIF")
		} else {
			b.answerCallback(cbID, "⚪ Wajib Join NONAKTIF")
		}
		b.showAdminForceJoin(chatID, msgID, admin.ID, 0)

	case data == "a:fsub:add":
		b.answerCallback(cbID, "")
		b.promptAdminAddForceJoin(chatID, msgID, admin.ID)

	case data == "a:fsub:clear":
		b.answerCallback(cbID, "")
		b.confirmClearForceJoin(chatID, msgID)

	case data == "a:fsub:clearok":
		n, err := b.store.ClearForceJoinChannels()
		if err != nil {
			b.answerCallback(cbID, "Gagal menghapus daftar")
		} else {
			b.answerCallback(cbID, fmt.Sprintf("🧹 %d channel/grup dihapus", n))
		}
		b.showAdminForceJoin(chatID, msgID, admin.ID, 0)

	case strings.HasPrefix(data, "a:fsub:del:"):
		id := strings.TrimPrefix(data, "a:fsub:del:")
		if err := b.store.RemoveForceJoinChannel(id); err != nil {
			b.answerCallback(cbID, "Channel tidak ditemukan")
		} else {
			b.answerCallback(cbID, "🗑 Channel/grup dihapus")
		}
		b.showAdminForceJoin(chatID, msgID, admin.ID, 0)

	case strings.HasPrefix(data, "a:fsub:"):
		page, _ := strconv.Atoi(strings.TrimPrefix(data, "a:fsub:"))
		b.answerCallback(cbID, "")
		b.showAdminForceJoin(chatID, msgID, admin.ID, page)

	case data == "a:srvs":
		b.answerCallback(cbID, "Memuat daftar server...")
		b.showAdminServers(chatID, msgID, admin.ID, "")

	case strings.HasPrefix(data, "a:srvs:pick:"):
		target := strings.TrimPrefix(data, "a:srvs:pick:")
		b.answerCallback(cbID, "Memuat daftar server...")
		b.showAdminServerPicker(chatID, msgID, admin.ID, target)

	case data == "a:srv:gen":
		b.answerCallback(cbID, "")
		b.promptAdminNodeGenDomain(chatID, msgID, admin.ID)

	case data == "a:srv:gen:nsdef":
		b.answerCallback(cbID, "Memakai Host A default (dns)...")
		b.applyAdminNodeGenDefaultNS(chatID, msgID, admin.ID)

	case data == "a:srv:gen:slot":
		b.answerCallback(cbID, "")
		b.promptAdminNodeGenSlot(chatID, msgID, admin.ID)

	case data == "a:srv:gen:nsedit":
		b.answerCallback(cbID, "")
		b.promptAdminNodeGenNS(chatID, msgID, admin.ID)

	case strings.HasPrefix(data, "a:srv:gen:dom:"):
		rootDom := strings.TrimPrefix(data, "a:srv:gen:dom:")
		b.answerCallback(cbID, "Menghitung slot subdomain...")
		b.selectAdminNodeGenDomain(chatID, msgID, admin.ID, rootDom)

	case data == "a:srv:add":
		b.answerCallback(cbID, "")
		b.promptAdminAddServerName(chatID, msgID, admin.ID)

	case data == "a:srv:tut:1":
		b.answerCallback(cbID, "")
		b.showAdminAddServerTutorial(chatID, msgID, admin.ID, 1)

	case data == "a:srv:tut:2":
		b.answerCallback(cbID, "")
		b.showAdminAddServerTutorial(chatID, msgID, admin.ID, 2)

	case strings.HasPrefix(data, "a:srv:pick:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "a:srv:pick:"), ":", 2)
		srvID := parts[0]
		target := "home"
		if len(parts) == 2 && parts[1] != "" {
			target = parts[1]
		}
		if srv, ok := b.setAdminServer(admin.ID, srvID); ok {
			b.answerCallback(cbID, "Target: "+srv.Name)
		} else {
			b.answerCallback(cbID, "Server tidak ditemukan")
		}
		b.navigateAdminTarget(chatID, msgID, admin, target)

	case strings.HasPrefix(data, "a:srv:go:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "a:srv:go:"), ":", 2)
		srvID := parts[0]
		target := "home"
		if len(parts) == 2 && parts[1] != "" {
			target = parts[1]
		}
		b.setAdminServer(admin.ID, srvID)
		b.answerCallback(cbID, "Membuka...")
		b.navigateAdminTarget(chatID, msgID, admin, target)

	case strings.HasPrefix(data, "a:srv:use:"):
		srvID := strings.TrimPrefix(data, "a:srv:use:")
		if srv, ok := b.setAdminServer(admin.ID, srvID); ok {
			b.answerCallback(cbID, "✅ Server aktif: "+srv.Name)
		} else {
			b.answerCallback(cbID, "Server tidak ditemukan")
		}
		b.showAdminHome(chatID, msgID, admin.ID)

	case strings.HasPrefix(data, "a:srv:ren:"):
		srvID := strings.TrimPrefix(data, "a:srv:ren:")
		b.answerCallback(cbID, "")
		b.promptAdminRenameServer(chatID, msgID, admin.ID, srvID)

	case strings.HasPrefix(data, "a:srv:qtog:"):
		srvID := strings.TrimPrefix(data, "a:srv:qtog:")
		srv, ok := b.store.GetServer(srvID)
		if !ok {
			b.answerCallback(cbID, "Server tidak ditemukan")
			b.showAdminServers(chatID, msgID, admin.ID, "")
			return
		}
		next := !srv.Enabled
		var notice string
		if err := b.store.SetServerEnabled(srvID, next); err != nil {
			b.answerCallback(cbID, "Gagal mengubah status server")
			notice = "❌ Gagal mengubah status server."
		} else if next {
			b.answerCallback(cbID, "🟢 Server ON di Bot Telegram")
			notice = fmt.Sprintf("🟢 <b>%s</b> diaktifkan kembali di Bot Telegram.", html.EscapeString(srv.Name))
		} else {
			b.answerCallback(cbID, "🔴 Server OFF di Bot (User lihat: Server Full)")
			notice = fmt.Sprintf("🔴 <b>%s</b> dinonaktifkan di Bot Telegram (tampil merah &amp; <b>Server Full</b> ke user • layanan VPN tetap berjalan normal).", html.EscapeString(srv.Name))
		}
		b.showAdminServers(chatID, msgID, admin.ID, notice)

	case strings.HasPrefix(data, "a:srv:tog:"):
		srvID := strings.TrimPrefix(data, "a:srv:tog:")
		srv, ok := b.store.GetServer(srvID)
		if !ok {
			b.answerCallback(cbID, "Server tidak ditemukan")
			b.showAdminServers(chatID, msgID, admin.ID, "")
			return
		}
		next := !srv.Enabled
		var notice string
		if err := b.store.SetServerEnabled(srvID, next); err != nil {
			b.answerCallback(cbID, "Gagal mengubah status server")
		} else if next {
			b.answerCallback(cbID, "🟢 Server ON di Bot Telegram")
			notice = "🟢 <b>Server diaktifkan di Bot Telegram!</b> User dapat membuat akun baru di server ini."
		} else {
			b.answerCallback(cbID, "🔴 Server OFF di Bot (User lihat: Server Full)")
			notice = "🔴 <b>Server dinonaktifkan di Bot Telegram!</b> Pada menu user server berwarna merah &amp; muncul notif <b>Server Full</b>, sedangkan layanan VPN di server ini tetap berjalan seperti biasa."
		}
		b.showAdminServerDetail(chatID, msgID, admin.ID, srvID, notice)

	case strings.HasPrefix(data, "a:srv:test:"):
		srvID := strings.TrimPrefix(data, "a:srv:test:")
		b.answerCallback(cbID, "Menguji koneksi HTTPS...")
		srv, ok := b.store.GetServer(srvID)
		if !ok {
			b.showAdminServers(chatID, msgID, admin.ID, "❌ Server tidak ditemukan.")
			return
		}
		p := b.probeNode(srv)
		notice := fmt.Sprintf("✅ <b>Tes Koneksi Sukses!</b> Respon: <b>%d ms</b> (Sesi: %d/%d)", p.LatencyMs, p.OnlineSessions, p.MaxSessions)
		if !p.Online {
			notice = "❌ <b>Tes Koneksi Gagal:</b> <code>" + html.EscapeString(trimRunes(p.ErrMsg, 120)) + "</code>"
		}
		b.showAdminServerDetail(chatID, msgID, admin.ID, srvID, notice)

	case strings.HasPrefix(data, "a:srv:del:"):
		srvID := strings.TrimPrefix(data, "a:srv:del:")
		b.answerCallback(cbID, "")
		b.confirmAdminDeleteServer(chatID, msgID, admin.ID, srvID)

	case strings.HasPrefix(data, "a:srv:delok:"):
		srvID := strings.TrimPrefix(data, "a:srv:delok:")
		if err := b.store.RemoveServer(srvID); err != nil {
			b.answerCallback(cbID, "Gagal menghapus server")
			b.showAdminServers(chatID, msgID, admin.ID, "❌ "+html.EscapeString(err.Error()))
			return
		}
		if b.adminServer(admin.ID).ID == srvID {
			b.setAdminServer(admin.ID, LocalServerID)
		}
		b.answerCallback(cbID, "🗑 Server dihapus dari bot")
		b.showAdminServers(chatID, msgID, admin.ID, "✅ <b>Server berhasil dihapus dari daftar Bot Master.</b>")

	case strings.HasPrefix(data, "a:srv:"):
		srvID := strings.TrimPrefix(data, "a:srv:")
		b.answerCallback(cbID, "Memuat detail server...")
		b.showAdminServerDetail(chatID, msgID, admin.ID, srvID, "")

	case data == "a:status":
		b.answerCallback(cbID, "Memuat status...")
		b.showAdminStatus(chatID, msgID, admin.ID, "")

	case data == "a:status:reset":
		b.answerCallback(cbID, "")
		b.confirmAdminResetStats(chatID, msgID, admin.ID)

	case data == "a:status:reset:yes":
		b.answerCallback(cbID, "Mereset statistik server...")
		b.executeAdminResetStats(chatID, msgID, admin.ID)

	case data == "a:tune":
		b.answerCallback(cbID, "")
		b.showAdminTuning(chatID, msgID, admin.ID, "")

	case data == "a:tune:hc":
		b.answerCallback(cbID, "")
		b.showAdminHCTuning(chatID, msgID, admin.ID, "")

	case data == "a:tune:hc:plain":
		b.answerCallback(cbID, "Mengaktifkan Mode Polos v4.7...")
		b.applyAdminHCTuning(chatID, msgID, admin.ID, map[string]any{"hcMTUMode": "plain"})

	case strings.HasPrefix(data, "a:tune:hc:set:"):
		val, err := strconv.Atoi(strings.TrimPrefix(data, "a:tune:hc:set:"))
		if err != nil || val < 1 {
			b.answerCallback(cbID, "Nilai MTU HC harus angka bulat >= 1")
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Menyimpan Custom MTU HC...")
		b.applyAdminHCTuning(chatID, msgID, admin.ID, map[string]any{"hcMTUMode": "custom", "hcMTU": val})

	case data == "a:tune:1ft":
		b.answerCallback(cbID, "")
		b.showAdmin1FTTuning(chatID, msgID, admin.ID, "")

	case data == "a:tune:1ft:reset":
		b.answerCallback(cbID, "")
		b.confirmAdmin1FTTuningReset(chatID, msgID, admin.ID)

	case data == "a:tune:1ft:reset:yes":
		b.answerCallback(cbID, "Mereset 1FTunnel ke default sc-fast22...")
		b.applyAdmin1FTTuning(chatID, msgID, admin.ID, map[string]any{"reset": true})

	case strings.HasPrefix(data, "a:tune:1ft:ack:"):
		en := strings.TrimPrefix(data, "a:tune:1ft:ack:") == "1"
		b.answerCallback(cbID, "Mengubah ACK NoDelay 1FTunnel...")
		b.applyAdmin1FTTuning(chatID, msgID, admin.ID, map[string]any{"kcpAckNoDelay": en})

	case strings.HasPrefix(data, "a:tune:1ft:p:"):
		preset := strings.TrimPrefix(data, "a:tune:1ft:p:")
		b.answerCallback(cbID, "Menerapkan preset 1FTunnel...")
		b.applyAdmin1FTTuning(chatID, msgID, admin.ID, map[string]any{"preset": preset})

	case strings.HasPrefix(data, "a:tune:1ft:applock:"):
		en := strings.TrimPrefix(data, "a:tune:1ft:applock:") == "1"
		b.answerCallback(cbID, "Mengubah App Lock 1FTunnel...")
		b.applyAdmin1FTTuning(chatID, msgID, admin.ID, map[string]any{"appLock": en})

	case strings.HasPrefix(data, "a:tune:1ft:e:"):
		field := strings.TrimPrefix(data, "a:tune:1ft:e:")
		b.answerCallback(cbID, "")
		b.promptAdmin1FTTuningField(chatID, msgID, admin.ID, field)

	case strings.HasPrefix(data, "a:tune:1ft:set:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "a:tune:1ft:set:"), ":", 2)
		if len(parts) != 2 {
			b.answerCallback(cbID, "Parameter 1FTunnel tidak valid")
			return
		}
		val, err := strconv.Atoi(parts[1])
		if err != nil {
			b.answerCallback(cbID, "Nilai tidak valid")
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Menyimpan setelan 1FTunnel...")
		b.applyAdmin1FTTuning(chatID, msgID, admin.ID, map[string]any{parts[0]: val})

	case data == "a:tune:kernel":
		b.answerCallback(cbID, "Membaca setelan kernel live...")
		b.showAdminKernelTuning(chatID, msgID, admin.ID, "")

	case strings.HasPrefix(data, "a:tune:kernel:set:"):
		prof := strings.TrimPrefix(data, "a:tune:kernel:set:")
		b.answerCallback(cbID, "Menerapkan profil kernel...")
		b.applyAdminKernelTuning(chatID, msgID, admin.ID, prof)

	case data == "a:tune:restart":
		b.answerCallback(cbID, "")
		b.confirmAdminRestartServices(chatID, msgID, admin.ID)

	case data == "a:tune:restart:yes":
		b.answerCallback(cbID, "Merestart server & HC...")
		b.executeAdminRestartServices(chatID, msgID, admin.ID)

	case data == "a:tune:guide":
		b.answerCallback(cbID, "")
		b.showAdminTuningGuide(chatID, msgID, admin.ID)

	case data == "a:tune:reset":
		b.answerCallback(cbID, "")
		b.confirmAdminTuningReset(chatID, msgID, admin.ID)

	case data == "a:tune:reset:yes":
		b.answerCallback(cbID, "Mereset ke default v4.1...")
		b.applyAdminTuning(chatID, msgID, admin.ID, map[string]any{"reset": true})

	case strings.HasPrefix(data, "a:tune:p:"):
		preset := strings.TrimPrefix(data, "a:tune:p:")
		b.answerCallback(cbID, "Menerapkan preset...")
		b.applyAdminTuning(chatID, msgID, admin.ID, map[string]any{"preset": preset})

	case strings.HasPrefix(data, "a:tune:nc:"):
		enableNC := strings.TrimPrefix(data, "a:tune:nc:") == "1"
		b.answerCallback(cbID, "Mengubah Congestion Control...")
		b.applyAdminTuning(chatID, msgID, admin.ID, map[string]any{"kcpNoCongestion": enableNC})

	case strings.HasPrefix(data, "a:tune:e:"):
		field := strings.TrimPrefix(data, "a:tune:e:")
		b.answerCallback(cbID, "")
		b.promptAdminTuningField(chatID, msgID, admin.ID, field)

	case strings.HasPrefix(data, "a:tune:set:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "a:tune:set:"), ":", 2)
		if len(parts) != 2 {
			b.answerCallback(cbID, "Parameter tidak valid")
			return
		}
		val, err := strconv.Atoi(parts[1])
		if err != nil {
			b.answerCallback(cbID, "Nilai tidak valid")
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Menyimpan tuning...")
		b.applyAdminTuning(chatID, msgID, admin.ID, map[string]any{parts[0]: val})

	case data == "a:vps":
		b.answerCallback(cbID, "Membaca sensor VPS real-time...")
		b.showAdminMyVPS(chatID, msgID, admin.ID)

	case data == "a:vps:htop":
		b.answerCallback(cbID, "Memuat htop real-time...")
		b.showAdminVPSHtop(chatID, msgID, admin.ID, "cpu")

	case data == "a:vps:htop:mem":
		b.answerCallback(cbID, "Memuat htop (Sort RAM)...")
		b.showAdminVPSHtop(chatID, msgID, admin.ID, "mem")

	case strings.HasPrefix(data, "a:vps:tr:"):
		tab := strings.TrimPrefix(data, "a:vps:tr:")
		b.answerCallback(cbID, "Memuat trafik vnStat...")
		b.showAdminVPSTraffic(chatID, msgID, admin.ID, tab)

	case data == "a:vps:res":
		b.answerCallback(cbID, "Memuat setelan RAM & CPU...")
		b.showAdminVPSResources(chatID, msgID, admin.ID, "")

	case data == "a:vps:res:custom":
		b.answerCallback(cbID, "")
		b.showAdminVPSResourcesCustom(chatID, msgID, admin.ID, "")

	case strings.HasPrefix(data, "a:vps:res:set:"):
		prof := strings.TrimPrefix(data, "a:vps:res:set:")
		b.answerCallback(cbID, "Menerapkan profil RAM & CPU...")
		b.applyAdminResources(chatID, msgID, admin.ID, map[string]any{"profile": prof}, false)

	case strings.HasPrefix(data, "a:vps:res:e:"):
		field := strings.TrimPrefix(data, "a:vps:res:e:")
		b.answerCallback(cbID, "")
		b.promptAdminResourceField(chatID, msgID, admin.ID, field)

	case strings.HasPrefix(data, "a:vps:res:v:"):
		parts := strings.SplitN(strings.TrimPrefix(data, "a:vps:res:v:"), ":", 2)
		if len(parts) != 2 {
			b.answerCallback(cbID, "Parameter tidak valid")
			return
		}
		val, err := strconv.Atoi(parts[1])
		if err != nil {
			b.answerCallback(cbID, "Nilai tidak valid")
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Menyimpan setelan Custom RAM & CPU...")
		b.applyAdminResources(chatID, msgID, admin.ID, map[string]any{parts[0]: val}, true)

	case data == "a:reboot":
		b.answerCallback(cbID, "")
		b.confirmAdminRebootVPS(chatID, msgID, admin.ID)

	case data == "a:reboot:yes":
		b.answerCallback(cbID, "Mengirim perintah restart VPS...")
		b.executeAdminRebootVPS(chatID, msgID, admin.ID)

	case data == "a:global":
		b.answerCallback(cbID, "")
		b.showAdminGlobalSettings(chatID, msgID, admin.ID)

	case data == "a:gset:contact:clear":
		if err := b.store.UpdateAdminContactURL(""); err != nil {
			b.answerCallback(cbID, "Gagal menghapus kontak admin")
		} else {
			b.answerCallback(cbID, "🗑 Kontak Chat Admin dihapus")
		}
		b.showAdminGlobalSettings(chatID, msgID, admin.ID)

	case strings.HasPrefix(data, "a:gset:"):
		field := strings.TrimPrefix(data, "a:gset:")
		b.answerCallback(cbID, "")
		b.promptGlobalSetting(chatID, msgID, admin.ID, field)

	case data == "a:gapply":
		b.answerCallback(cbID, "")
		b.confirmApplyGlobalToAll(chatID, msgID, admin.ID)

	case data == "a:gapply:yes":
		b.answerCallback(cbID, "Menerapkan...")
		b.executeApplyGlobalToAll(chatID, msgID, admin.ID)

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
		b.showAdminAccountsList(chatID, msgID, admin.ID, filter, page)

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
		if err := b.callNodeAPI(b.findAccountServer(admin.ID, uuid), http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/reset", nil, nil); err != nil {
			b.answerCallback(cbID, "Gagal reset kuota")
		} else {
			b.answerCallback(cbID, "Kuota GB direset ke 0")
		}
		b.showAdminAccountDetail(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:accrenew:"):
		uuid := strings.TrimPrefix(data, "a:accrenew:")
		if err := b.callNodeAPI(b.findAccountServer(admin.ID, uuid), http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/renew", map[string]any{"days": 30}, nil); err != nil {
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
		if err := b.callNodeAPI(b.findAccountServer(admin.ID, uuid), http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/kick", nil, &res); err != nil {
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
			if err := b.callNodeAPI(b.findAccountServer(admin.ID, uuid), http.MethodPost, "/api/accounts/"+url.PathEscape(uuid)+"/toggle", map[string]any{"enabled": enable}, nil); err != nil {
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
		b.confirmDeleteOneAccount(chatID, msgID, admin.ID, uuid)

	case strings.HasPrefix(data, "a:accdelok:"):
		uuid := strings.TrimPrefix(data, "a:accdelok:")
		b.answerCallback(cbID, "Menghapus akun...")
		b.executeDeleteOneAccount(chatID, msgID, admin.ID, uuid)

	case data == "a:accall:off":
		b.answerCallback(cbID, "")
		b.confirmBulkToggleAccounts(chatID, msgID, admin.ID, false)

	case data == "a:accall:on":
		b.answerCallback(cbID, "")
		b.confirmBulkToggleAccounts(chatID, msgID, admin.ID, true)

	case data == "a:accall:off:yes":
		b.answerCallback(cbID, "Menonaktifkan & mem-pause semua akun...")
		b.executeBulkToggleAccounts(chatID, msgID, admin.ID, false)

	case data == "a:accall:on:yes":
		b.answerCallback(cbID, "Mengaktifkan kembali semua akun...")
		b.executeBulkToggleAccounts(chatID, msgID, admin.ID, true)

	case data == "a:create":
		b.answerCallback(cbID, "")
		b.promptAdminCreateName(chatID, msgID, admin.ID)

	case data == "a:create:auto":
		b.answerCallback(cbID, "")
		b.promptAdminCreateMaxIP(chatID, msgID, admin.ID, "")

	case strings.HasPrefix(data, "a:create:ip:"):
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_create_ip" {
			b.answerCallback(cbID, "Sesi buat akun kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		val, err := strconv.Atoi(strings.TrimPrefix(data, "a:create:ip:"))
		if err != nil || val < 0 || val > 1024 {
			b.answerCallback(cbID, "Nilai tidak valid")
			return
		}
		b.answerCallback(cbID, "")
		b.promptAdminCreateQuota(chatID, msgID, admin.ID, act.DraftName, val)

	case strings.HasPrefix(data, "a:create:gb:"):
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_create_quota" {
			b.answerCallback(cbID, "Sesi buat akun kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		val, err := strconv.ParseFloat(strings.TrimPrefix(data, "a:create:gb:"), 64)
		if err != nil || val < 0 || val > 1048576 {
			b.answerCallback(cbID, "Nilai tidak valid")
			return
		}
		b.answerCallback(cbID, "")
		b.promptAdminCreateDays(chatID, msgID, admin.ID, act.DraftName, act.DraftMaxIP, val)

	case strings.HasPrefix(data, "a:create:days:"):
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_create_days" {
			b.answerCallback(cbID, "Sesi buat akun kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		val, err := strconv.Atoi(strings.TrimPrefix(data, "a:create:days:"))
		if err != nil || val < 0 || val > 3650 {
			b.answerCallback(cbID, "Nilai tidak valid")
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Membuat akun khusus admin...")
		b.executeAdminCreateAccount(chatID, msgID, admin, act.DraftName, act.DraftMaxIP, act.DraftQuotaGB, val)

	case data == "a:delall":
		b.answerCallback(cbID, "")
		b.confirmDeleteAllAccounts(chatID, msgID, admin.ID)

	case data == "a:delall:yes":
		b.answerCallback(cbID, "Menghapus semua akun...")
		b.executeDeleteAllAccounts(chatID, msgID, admin.ID)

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

	case data == "a:urstall":
		b.answerCallback(cbID, "")
		b.confirmResetAllUsersQuota(chatID, msgID, admin.ID)

	case data == "a:urstall:yes":
		b.answerCallback(cbID, "Mereset limit kuota semua user...")
		b.executeResetAllUsersQuota(chatID, msgID)

	case data == "a:bc":
		b.answerCallback(cbID, "")
		b.promptAdminBroadcast(chatID, msgID, admin.ID)

	case data == "a:bc:send":
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_broadcast_confirm" || (act.DraftText == "" && act.DraftPhotoID == "") {
			b.answerCallback(cbID, "Sesi broadcast kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Mengirim broadcast...")
		go b.executeAdminBroadcast(chatID, msgID, act.DraftText, act.DraftPhotoID)

	case data == "a:bc:addtext":
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_broadcast_confirm" || act.DraftPhotoID == "" {
			b.answerCallback(cbID, "Sesi broadcast kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		b.answerCallback(cbID, "")
		b.promptAdminBroadcastAddText(chatID, msgID, admin.ID, act.DraftPhotoID, act.DraftText)

	case data == "a:bc:cleartext":
		act, ok := b.getPending(admin.ID)
		if !ok || act.DraftPhotoID == "" {
			b.answerCallback(cbID, "Sesi broadcast kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		b.answerCallback(cbID, "Teks dihapus (mode gambar saja)")
		b.showAdminBroadcastPreview(chatID, admin.ID, "", act.DraftPhotoID)

	case data == "a:bc:addphoto":
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_broadcast_confirm" || (act.DraftText == "" && act.DraftPhotoID == "") {
			b.answerCallback(cbID, "Sesi broadcast kedaluwarsa")
			b.showAdminHome(chatID, msgID, admin.ID)
			return
		}
		b.answerCallback(cbID, "")
		b.promptAdminBroadcastAddPhoto(chatID, msgID, admin.ID, act.DraftText)

	case data == "a:backup":
		b.answerCallback(cbID, "")
		b.showAdminBackupMenu(chatID, msgID, admin.ID)

	case data == "a:backup:run":
		b.answerCallback(cbID, "Membuat file backup JSON...")
		go b.executeAdminBackup(chatID, msgID, admin.ID)

	case data == "a:backup:auto":
		b.answerCallback(cbID, "")
		b.showAdminAutoBackupMenu(chatID, msgID, admin.ID, "")

	case data == "a:backup:auto:tog":
		cur := b.store.Settings().AutoBackupEnabled
		next := !cur
		var notice string
		if err := b.store.SetAutoBackupEnabled(next); err != nil {
			b.answerCallback(cbID, "Gagal mengubah backup otomatis")
			notice = "❌ Gagal menyimpan pengaturan backup otomatis."
		} else if next {
			iv := formatAutoBackupInterval(b.store.Settings().EffectiveAutoBackupHours())
			b.answerCallback(cbID, "🟢 Backup Otomatis AKTIF")
			notice = fmt.Sprintf("🟢 <b>Backup Otomatis AKTIF!</b> Jadwal: <b>%s</b>.", html.EscapeString(iv))
		} else {
			b.answerCallback(cbID, "⚪ Backup Otomatis NONAKTIF")
			notice = "⚪ <b>Backup Otomatis dimatikan.</b>"
		}
		b.showAdminAutoBackupMenu(chatID, msgID, admin.ID, notice)

	case strings.HasPrefix(data, "a:backup:auto:h:"):
		h, err := strconv.Atoi(strings.TrimPrefix(data, "a:backup:auto:h:"))
		if err != nil || h < 1 || h > 720 {
			b.answerCallback(cbID, "Interval tidak valid")
			return
		}
		if err := b.store.UpdateAutoBackupIntervalHours(h); err != nil {
			b.answerCallback(cbID, "Gagal menyimpan interval")
			b.showAdminAutoBackupMenu(chatID, msgID, admin.ID, "❌ "+html.EscapeString(err.Error()))
			return
		}
		b.answerCallback(cbID, "✅ Interval: "+formatAutoBackupShort(h))
		b.showAdminAutoBackupMenu(chatID, msgID, admin.ID, "✅ <b>Interval backup otomatis diubah menjadi:</b> "+html.EscapeString(formatAutoBackupInterval(h)))

	case data == "a:backup:auto:ch":
		b.answerCallback(cbID, "")
		b.promptAdminAutoBackupCustom(chatID, msgID, admin.ID, "hours")

	case data == "a:backup:auto:cd":
		b.answerCallback(cbID, "")
		b.promptAdminAutoBackupCustom(chatID, msgID, admin.ID, "days")

	case data == "a:backup:auto:now":
		b.answerCallback(cbID, "Mengirim backup otomatis sekarang...")
		go b.runAutoBackupJob(chatID, true)

	case data == "a:restore:prompt":
		b.answerCallback(cbID, "")
		b.promptAdminRestore(chatID, msgID, admin.ID)

	case data == "a:restore:confirm":
		act, ok := b.getPending(admin.ID)
		if !ok || act.Kind != "admin_restore_confirm" || act.RestoreData == nil {
			b.answerCallback(cbID, "Sesi restore kedaluwarsa")
			b.showAdminBackupMenu(chatID, msgID, admin.ID)
			return
		}
		b.clearPending(admin.ID)
		b.answerCallback(cbID, "Memulihkan data backup...")
		b.executeAdminRestore(chatID, msgID, admin.ID, act.RestoreData, act.RestoreFile)

	default:
		b.answerCallback(cbID, "")
		b.showAdminHome(chatID, msgID, admin.ID)
	}
}

// writeRebootTriggerFallback writes the timestamped .reboot-request trigger file
// directly when the local dns-vless-server API is temporarily unreachable.
func (b *Bot) writeRebootTriggerFallback() error {
	dir := "/etc/dns-vless-server"
	if strings.TrimSpace(b.cfg.StateFile) != "" {
		dir = filepath.Dir(strings.TrimSpace(b.cfg.StateFile))
	}
	target := filepath.Join(dir, ".reboot-request")
	tmp, err := os.CreateTemp(dir, ".reboot-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := fmt.Fprintf(tmp, "%d\n", time.Now().Unix()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// writeServiceRestartTriggerFallback writes the timestamped .restart-services-request
// trigger file directly when the local dns-vless-server API is temporarily unreachable.
func (b *Bot) writeServiceRestartTriggerFallback() error {
	dir := "/etc/dns-vless-server"
	if strings.TrimSpace(b.cfg.StateFile) != "" {
		dir = filepath.Dir(strings.TrimSpace(b.cfg.StateFile))
	}
	target := filepath.Join(dir, ".restart-services-request")
	tmp, err := os.CreateTemp(dir, ".restart-srv-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := fmt.Fprintf(tmp, "%d\n", time.Now().Unix()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
