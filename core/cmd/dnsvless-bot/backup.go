package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"strings"
	"time"
)

const maxRestoreFileBytes = 5 << 20 // 5 MB

type BackupAccountRecord struct {
	UUID       string    `json:"uuid"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"createdAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
	PausedRemainingSec int64     `json:"pausedRemainingSec,omitempty"`
	MaxIP              int       `json:"maxIP"`
	QuotaBytes int64     `json:"quotaBytes"`
	UsedBytes  int64     `json:"usedBytes"`
	Enabled    bool      `json:"enabled"`
}

type BackupBundle struct {
	Format     string                `json:"format"`
	Version    int                   `json:"version"`
	ExportedAt time.Time             `json:"exportedAt"`
	ServerID   string                `json:"serverId,omitempty"`
	ServerName string                `json:"serverName,omitempty"`
	Domain     string                `json:"domain,omitempty"`
	Nameserver string                `json:"nameserver,omitempty"`
	Accounts   []BackupAccountRecord `json:"accounts"`
	BotState   *BotState             `json:"botState,omitempty"`
}

func (b *Bot) showAdminBackupMenu(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	totalUsers := b.store.TotalUsers(b.admins)
	cfg := b.store.Settings()

	accCount := "-"
	var st struct {
		TotalAccounts int64 `json:"totalAccounts"`
	}
	srv := b.adminServer(adminID)
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/status", nil, &st); err == nil {
		accCount = fmt.Sprintf("%d akun", st.TotalAccounts)
	}

	autoLine := "⚪ OFF"
	autoBtnLabel := "⏰ Set Backup Otomatis (OFF)"
	if cfg.AutoBackupEnabled {
		iv := formatAutoBackupInterval(cfg.EffectiveAutoBackupHours())
		autoLine = fmt.Sprintf("🟢 ON (<b>%s</b>)", html.EscapeString(iv))
		autoBtnLabel = fmt.Sprintf("⏰ Set Backup Otomatis (ON • %s)", formatAutoBackupShort(cfg.EffectiveAutoBackupHours()))
	}

	text := fmt.Sprintf(
		"💾 <b>BACKUP &amp; RESTORE DATA (JSON)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌐 Server Target : <b>%s</b>\n"+
			"• 🔑 Total Akun VPN : <b>%s</b>\n"+
			"• 👥 Total User Bot : <b>%d user</b>\n"+
			"• 📣 Channel Wajib Join : <b>%d</b>\n"+
			"• ⏰ Backup Otomatis : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• <b>Backup:</b> Bot akan mengirim file <code>.json</code> berisi seluruh akun VPN + data &amp; pengaturan bot agar bisa langsung diunduh.\n"+
			"• <b>Backup Otomatis:</b> Kirim file backup seluruh server secara terjadwal (per beberapa jam atau per hari) langsung ke chat Admin.\n"+
			"• <b>Restore:</b> Upload file backup <code>.json</code> langsung ke chat bot ini untuk memulihkan akun &amp; pengaturan (termasuk ke VPS baru).",
		html.EscapeString(srv.Name),
		accCount,
		totalUsers,
		len(cfg.ForceJoinChannels),
		autoLine,
	)

	rows := [][]tgButton{
		{{Text: "📤 Backup Sekarang (JSON)", CallbackData: "a:backup:run"}},
		{{Text: "📥 Restore dari File JSON", CallbackData: "a:restore:prompt"}},
		{{Text: autoBtnLabel, CallbackData: "a:backup:auto"}},
	}
	if sw := b.serverSwitchRow("backup"); sw != nil {
		rows = append(rows, sw)
	}
	rows = append(rows, []tgButton{{Text: "🔙 Panel Admin", CallbackData: "a:home"}})
	kb := &tgInlineKeyboard{InlineKeyboard: rows}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminBackup(chatID, msgID int64, adminID int64) {
	var srvBackup struct {
		Domain     string                `json:"domain"`
		Nameserver string                `json:"nameserver"`
		ExportedAt time.Time             `json:"exportedAt"`
		Accounts   []BackupAccountRecord `json:"accounts"`
	}
	srv := b.adminServer(adminID)
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/backup", nil, &srvBackup); err != nil {
		b.sendMessage(chatID, "❌ Gagal mengambil data backup dari server: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Backup & Restore", CallbackData: "a:backup"}}}})
		return
	}
	if srvBackup.Accounts == nil {
		srvBackup.Accounts = []BackupAccountRecord{}
	}

	botState := b.store.ExportState()
	now := time.Now().In(wibZone)
	bundle := BackupBundle{
		Format:     "dns-vless-backup",
		Version:    1,
		ExportedAt: now.UTC(),
		ServerID:   srv.ID,
		ServerName: srv.Name,
		Domain:     srvBackup.Domain,
		Nameserver: srvBackup.Nameserver,
		Accounts:   srvBackup.Accounts,
		BotState:   &botState,
	}

	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		b.sendMessage(chatID, "❌ Gagal membuat file JSON backup: <code>"+html.EscapeString(err.Error())+"</code>", nil)
		return
	}
	data = append(data, '\n')

	filename := fmt.Sprintf("slowdns-backup-%s.json", now.Format("20060102-150405"))
	caption := fmt.Sprintf(
		"💾 <b>BACKUP SLOWDNS BERHASIL</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📅 Waktu : <b>%s WIB</b>\n"+
			"• 🌍 Domain : <code>%s</code>\n"+
			"• 🔑 Akun VPN : <b>%d akun</b>\n"+
			"• 👥 User Bot : <b>%d user</b>\n"+
			"• 📣 Channel Wajib Join : <b>%d</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Simpan file ini dengan aman. Untuk memulihkan, buka menu <b>Backup &amp; Restore → Restore dari File JSON</b> lalu kirim file ini kembali ke bot.",
		now.Format("02 Jan 2006 15:04"),
		html.EscapeString(srvBackup.Domain),
		len(bundle.Accounts),
		len(botState.Users),
		len(botState.Settings.ForceJoinChannels),
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "💾 Menu Backup & Restore", CallbackData: "a:backup"},
				{Text: "🔙 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	if err := b.sendDocument(chatID, filename, data, caption, kb); err != nil {
		log.Printf("sendDocument backup error: %v", err)
		b.sendMessage(chatID, "❌ Gagal mengirim file backup ke Telegram: <code>"+html.EscapeString(err.Error())+"</code>", kb)
	}
}

func (b *Bot) promptAdminRestore(chatID, msgID int64, adminID int64) {
	b.setPending(adminID, PendingAction{Kind: "admin_restore_file"})
	text := "📥 <b>RESTORE DATA DARI FILE JSON</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Silakan <b>upload / kirim file backup</b> berformat <code>.json</code> langsung ke chat bot ini.\n\n" +
		"• Mendukung file backup penuh dari bot (<code>slowdns-backup-*.json</code>) maupun file <code>accounts.json</code>.\n" +
		"• Ukuran maksimal: <b>5 MB</b>.\n" +
		"• Anda akan melihat pratinjau &amp; konfirmasi sebelum data lama ditimpa.\n\n" +
		"<i>Kirim file JSON sekarang, atau tekan Batal.</i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:backup"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func parseBackupJSON(raw []byte) (*BackupBundle, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) // strip UTF-8 BOM if any
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, fmt.Errorf("file JSON kosong")
	}

	var bundle BackupBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("format JSON tidak valid: %w", err)
	}
	if bundle.Accounts == nil && bundle.BotState == nil {
		return nil, fmt.Errorf("file JSON tidak berisi data 'accounts' maupun 'botState'")
	}
	if bundle.Format == "" {
		if bundle.BotState != nil {
			bundle.Format = "dns-vless-backup"
		} else {
			bundle.Format = "accounts-only"
		}
	}
	return &bundle, nil
}

func (b *Bot) handleAdminRestoreUpload(msg *tgMessage, admin BotUser) {
	chatID := msg.Chat.ID
	doc := msg.Document
	if doc == nil {
		b.sendMessage(chatID, "⚠️ Kirimkan sebagai <b>File / Document (.json)</b>, bukan pesan teks.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup"}}}})
		return
	}
	if doc.FileName != "" && !strings.HasSuffix(strings.ToLower(doc.FileName), ".json") {
		b.sendMessage(chatID, "⚠️ Format file harus <code>.json</code> (file Anda: <code>"+html.EscapeString(doc.FileName)+"</code>).",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup"}}}})
		return
	}
	if doc.FileSize > maxRestoreFileBytes {
		b.sendMessage(chatID, "⚠️ Ukuran file melebihi batas maksimal <b>5 MB</b>.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup"}}}})
		return
	}

	raw, err := b.downloadFile(doc.FileID, maxRestoreFileBytes)
	if err != nil {
		b.sendMessage(chatID, "❌ Gagal mengunduh file dari Telegram: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Backup & Restore", CallbackData: "a:backup"}}}})
		return
	}

	bundle, err := parseBackupJSON(raw)
	if err != nil {
		b.sendMessage(chatID, "❌ File backup ditolak:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup"}}}})
		return
	}

	b.setPending(admin.ID, PendingAction{
		Kind:        "admin_restore_confirm",
		RestoreData: bundle,
		RestoreFile: doc.FileName,
	})

	exportedLine := "-"
	if !bundle.ExportedAt.IsZero() {
		exportedLine = bundle.ExportedAt.In(wibZone).Format("02 Jan 2006 15:04 WIB")
	}
	botStateInfo := "Tidak disertakan (hanya akun VPN)"
	if bundle.BotState != nil {
		botStateInfo = fmt.Sprintf("Disertakan (<b>%d user</b>, <b>%d pemilik akun</b>, <b>%d channel wajib join</b>)",
			len(bundle.BotState.Users), len(bundle.BotState.Owners), len(bundle.BotState.Settings.ForceJoinChannels))
	}
	accInfo := "Tidak diubah"
	if bundle.Accounts != nil {
		accInfo = fmt.Sprintf("<b>%d akun VPN</b>", len(bundle.Accounts))
	}

	preview := fmt.Sprintf(
		"⚠️ <b>KONFIRMASI RESTORE BACKUP</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📄 Nama File : <code>%s</code>\n"+
			"• 📅 Tanggal Backup : <b>%s</b>\n"+
			"• 🔑 Akun VPN : %s\n"+
			"• 🤖 Data &amp; Setting Bot : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"<i>Perhatian: Data akun &amp; pengaturan saat ini akan diganti dengan isi file backup ini, dan sesi lama yang sedang aktif akan diputus sementara.</i>\n\n"+
			"Lanjutkan proses restore?",
		html.EscapeString(doc.FileName),
		html.EscapeString(exportedLine),
		accInfo,
		botStateInfo,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Konfirmasi Restore", CallbackData: "a:restore:confirm"},
				{Text: "❌ Batal", CallbackData: "a:backup"},
			},
		},
	}
	b.sendMessage(chatID, preview, kb)
}

func (b *Bot) executeAdminRestore(chatID, msgID int64, adminID int64, bundle *BackupBundle, fileName string) {
	var restoredAccounts int
	if bundle.Accounts != nil {
		var res struct {
			Restored int `json:"restored"`
		}
		if err := b.callAdminAPI(adminID, http.MethodPost, "/api/restore", map[string]any{"accounts": bundle.Accounts}, &res); err != nil {
			b.renderScreen(chatID, msgID,
				"❌ <b>Restore Akun Gagal!</b>\nData server tidak diubah.\n<code>"+html.EscapeString(err.Error())+"</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Backup & Restore", CallbackData: "a:backup"}}}})
			return
		}
		restoredAccounts = res.Restored
	}

	botRestored := false
	if bundle.BotState != nil {
		if err := b.store.RestoreState(*bundle.BotState); err != nil {
			b.renderScreen(chatID, msgID,
				"⚠️ Akun VPN berhasil direstore (<b>"+fmt.Sprintf("%d", restoredAccounts)+" akun</b>), tetapi restore data bot gagal:\n<code>"+html.EscapeString(err.Error())+"</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Panel Admin", CallbackData: "a:home"}}}})
			return
		}
		b.store.EnsureLocalServer(b.cfg.APIURL, b.cfg.APIToken)
		botRestored = true
	}

	botLine := "Tidak diubah"
	if botRestored {
		botLine = fmt.Sprintf("Berhasil (<b>%d user</b>, <b>%d channel</b>)",
			len(bundle.BotState.Users), len(bundle.BotState.Settings.ForceJoinChannels))
	}

	msgText := fmt.Sprintf(
		"✅ <b>RESTORE BACKUP BERHASIL!</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📄 Sumber File : <code>%s</code>\n"+
			"• 🔑 Akun VPN Dipulihkan : <b>%d akun</b>\n"+
			"• 🤖 Data &amp; Setting Bot : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Semua akun dan pengaturan sudah langsung aktif tanpa perlu restart server.",
		html.EscapeString(fileName),
		restoredAccounts,
		botLine,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "📋 Lihat List Akun", CallbackData: "a:accs:active:0"},
				{Text: "🔙 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, msgText, kb)
}

// ==============================================================================
// Auto-Backup Terjadwal (ON/OFF • Per Beberapa Jam atau Per Hari • Multi-Server)
// ==============================================================================

func formatAutoBackupInterval(hours int) string {
	if hours <= 0 {
		hours = 24
	}
	if hours%24 == 0 {
		days := hours / 24
		return fmt.Sprintf("Setiap %d Hari (%d jam)", days, hours)
	}
	return fmt.Sprintf("Setiap %d Jam", hours)
}

func formatAutoBackupShort(hours int) string {
	if hours <= 0 {
		hours = 24
	}
	if hours%24 == 0 {
		return fmt.Sprintf("%d Hari", hours/24)
	}
	return fmt.Sprintf("%d Jam", hours)
}

func sanitizeBackupSlug(raw string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
		} else if (r == '-' || r == '_' || r == ' ') && sb.Len() > 0 {
			s := sb.String()
			if s[len(s)-1] != '-' {
				sb.WriteByte('-')
			}
		}
		if sb.Len() >= 20 {
			break
		}
	}
	out := strings.Trim(sb.String(), "-")
	if out == "" {
		return "server"
	}
	return out
}

func (b *Bot) showAdminAutoBackupMenu(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	cfg := b.store.Settings()
	hours := cfg.EffectiveAutoBackupHours()
	srvs := b.store.ListServers()
	srvCount := len(srvs)
	if srvCount == 0 {
		srvCount = 1
	}

	statusBadge := "⚪ <b>NONAKTIF (OFF)</b>"
	togBtnText := "🟢 Aktifkan Backup Otomatis"
	nextLine := "<i>Nonaktif</i>"
	if cfg.AutoBackupEnabled {
		statusBadge = "🟢 <b>AKTIF (ON)</b>"
		togBtnText = "🔴 Matikan Backup Otomatis"
		base := cfg.AutoBackupLastRun
		if base.IsZero() {
			base = time.Now().UTC()
		}
		nextAt := base.Add(time.Duration(hours) * time.Hour)
		nextLine = fmt.Sprintf("<code>%s WIB</code>", nextAt.In(wibZone).Format("02 Jan 2006 15:04"))
	}

	lastLine := "<i>Belum pernah</i>"
	if !cfg.AutoBackupLastRun.IsZero() {
		lastLine = fmt.Sprintf("<code>%s WIB</code>", cfg.AutoBackupLastRun.In(wibZone).Format("02 Jan 2006 15:04"))
	}

	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	text := fmt.Sprintf(
		"%s⏰ <b>SET BACKUP OTOMATIS</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🔘 Status : %s\n"+
			"• ⏱ Interval : <b>%s</b>\n"+
			"• 🌐 Cakupan : <b>Semua Server Terdaftar (%d server) + Data Bot</b>\n"+
			"• 👑 Penerima : <b>%d Admin Telegram</b>\n"+
			"• 🕒 Backup Terakhir : %s\n"+
			"• ⏭ Backup Berikutnya : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Pilih interval otomatis <b>per beberapa jam</b> atau <b>per hari</b> di bawah ini:",
		noticeBlock,
		statusBadge,
		html.EscapeString(formatAutoBackupInterval(hours)),
		srvCount,
		len(b.cfg.AdminIDs),
		lastLine,
		nextLine,
	)

	hBtn := func(h int, label string) tgButton {
		if hours == h {
			label = "✅ " + label
		}
		return tgButton{Text: label, CallbackData: fmt.Sprintf("a:backup:auto:h:%d", h)}
	}

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: togBtnText, CallbackData: "a:backup:auto:tog"},
			},
			{
				hBtn(1, "1 Jam"),
				hBtn(3, "3 Jam"),
				hBtn(6, "6 Jam"),
				hBtn(12, "12 Jam"),
			},
			{
				hBtn(24, "1 Hari"),
				hBtn(48, "2 Hari"),
				hBtn(72, "3 Hari"),
				hBtn(168, "7 Hari"),
			},
			{
				{Text: "✏️ Custom Jam (1–720)", CallbackData: "a:backup:auto:ch"},
				{Text: "✏️ Custom Hari (1–30)", CallbackData: "a:backup:auto:cd"},
			},
			{
				{Text: "📤 Tes Kirim Backup Sekarang", CallbackData: "a:backup:auto:now"},
			},
			{
				{Text: "🔙 Backup & Restore", CallbackData: "a:backup"},
				{Text: "🏠 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminAutoBackupCustom(chatID, msgID int64, adminID int64, unit string) {
	var text string
	if unit == "days" {
		b.setPending(adminID, PendingAction{Kind: "admin_autobackup_days"})
		text = "📅 <b>ATUR INTERVAL BACKUP OTOMATIS (PER HARI)</b>\n" +
			"━━━━━━━━━━━━━━━━━━━━\n" +
			"Ketik jumlah <b>hari</b> antar backup otomatis (angka bulat <b>1 – 30</b>).\n\n" +
			"Contoh: <code>1</code> (tiap hari), <code>2</code> (tiap 2 hari), <code>7</code> (tiap minggu)."
	} else {
		b.setPending(adminID, PendingAction{Kind: "admin_autobackup_hours"})
		text = "⏱ <b>ATUR INTERVAL BACKUP OTOMATIS (PER JAM)</b>\n" +
			"━━━━━━━━━━━━━━━━━━━━\n" +
			"Ketik jumlah <b>jam</b> antar backup otomatis (angka bulat <b>1 – 720</b>).\n\n" +
			"Contoh: <code>1</code> (tiap 1 jam), <code>4</code> (tiap 4 jam), <code>8</code> (tiap 8 jam)."
	}
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:backup:auto"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) autoBackupLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg := b.store.Settings()
			if !cfg.AutoBackupEnabled {
				continue
			}
			interval := time.Duration(cfg.EffectiveAutoBackupHours()) * time.Hour
			if cfg.AutoBackupLastRun.IsZero() || time.Since(cfg.AutoBackupLastRun) >= interval {
				b.runAutoBackupJob(0, false)
			}
		}
	}
}

func (b *Bot) runAutoBackupJob(triggerChatID int64, isManualTest bool) {
	if !b.autoBackupRunning.CompareAndSwap(false, true) {
		if isManualTest && triggerChatID != 0 {
			b.sendMessage(triggerChatID, "⏳ Proses backup otomatis lainnya sedang berjalan. Tunggu beberapa detik lalu coba lagi.", nil)
		}
		return
	}
	defer b.autoBackupRunning.Store(false)

	cfg := b.store.Settings()
	hours := cfg.EffectiveAutoBackupHours()
	srvs := b.store.ListServers()
	if len(srvs) == 0 {
		srvs = []ServerNode{b.serverByID(LocalServerID)}
	}

	var recipients []int64
	if isManualTest && triggerChatID != 0 {
		recipients = []int64{triggerChatID}
	} else {
		recipients = append(recipients, b.cfg.AdminIDs...)
	}
	if len(recipients) == 0 {
		return
	}

	nowUTC := time.Now().UTC()
	nowWIB := nowUTC.In(wibZone)
	botState := b.store.ExportState()
	nextWIB := nowUTC.Add(time.Duration(hours) * time.Hour).In(wibZone)

	headerTitle := "🤖 <b>BACKUP OTOMATIS BERHASIL</b>"
	if isManualTest {
		headerTitle = "🧪 <b>TES BACKUP OTOMATIS BERHASIL</b>"
	}

	var failedLines []string
	sentFiles := 0

	for _, srv := range srvs {
		var srvBackup struct {
			Domain     string                `json:"domain"`
			Nameserver string                `json:"nameserver"`
			ExportedAt time.Time             `json:"exportedAt"`
			Accounts   []BackupAccountRecord `json:"accounts"`
		}
		if err := b.callNodeAPIWithTimeout(srv, 15*time.Second, http.MethodGet, "/api/backup", nil, &srvBackup); err != nil {
			failedLines = append(failedLines, fmt.Sprintf("• 🔴 <b>%s</b>: <code>%s</code>",
				html.EscapeString(srv.Name), html.EscapeString(trimRunes(err.Error(), 90))))
			continue
		}
		if srvBackup.Accounts == nil {
			srvBackup.Accounts = []BackupAccountRecord{}
		}

		bundle := BackupBundle{
			Format:     "dns-vless-backup",
			Version:    1,
			ExportedAt: nowUTC,
			ServerID:   srv.ID,
			ServerName: srv.Name,
			Domain:     srvBackup.Domain,
			Nameserver: srvBackup.Nameserver,
			Accounts:   srvBackup.Accounts,
			BotState:   &botState,
		}
		data, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			failedLines = append(failedLines, fmt.Sprintf("• 🔴 <b>%s</b>: <code>%s</code>",
				html.EscapeString(srv.Name), html.EscapeString(err.Error())))
			continue
		}
		data = append(data, '\n')

		filename := fmt.Sprintf("slowdns-autobackup-%s.json", nowWIB.Format("20060102-150405"))
		if len(srvs) > 1 {
			filename = fmt.Sprintf("slowdns-autobackup-%s-%s.json", sanitizeBackupSlug(srv.Name), nowWIB.Format("20060102-150405"))
		}

		nextInfo := ""
		if cfg.AutoBackupEnabled {
			nextInfo = fmt.Sprintf("\n• ⏭ Berikutnya : <code>%s WIB</code>", nextWIB.Format("02 Jan 2006 15:04"))
		}
		caption := fmt.Sprintf(
			"%s\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"• 🌐 Server : <b>%s</b>\n"+
				"• 🌍 Domain : <code>%s</code>\n"+
				"• 📅 Waktu : <b>%s WIB</b>\n"+
				"• 🔑 Akun VPN : <b>%d akun</b>\n"+
				"• 👥 User Bot : <b>%d user</b>\n"+
				"• ⏰ Jadwal : <b>%s</b>%s",
			headerTitle,
			html.EscapeString(srv.Name),
			html.EscapeString(srvBackup.Domain),
			nowWIB.Format("02 Jan 2006 15:04"),
			len(bundle.Accounts),
			len(botState.Users),
			html.EscapeString(formatAutoBackupInterval(hours)),
			nextInfo,
		)

		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{
					{Text: "⏰ Set Backup Otomatis", CallbackData: "a:backup:auto"},
					{Text: "💾 Backup & Restore", CallbackData: "a:backup"},
				},
			},
		}

		anySentForSrv := false
		for _, cid := range recipients {
			if err := b.sendDocument(cid, filename, data, caption, kb); err != nil {
				log.Printf("autoBackup sendDocument(%d, %s) error: %v", cid, srv.Name, err)
			} else {
				anySentForSrv = true
			}
			time.Sleep(50 * time.Millisecond)
		}
		if anySentForSrv {
			sentFiles++
		}
	}

	if len(failedLines) > 0 {
		warnText := fmt.Sprintf(
			"⚠️ <b>PERINGATAN BACKUP OTOMATIS</b>\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"Berhasil: <b>%d/%d server</b>.\nServer gagal diambil:\n%s",
			sentFiles, len(srvs), strings.Join(failedLines, "\n"),
		)
		for _, cid := range recipients {
			b.sendMessage(cid, warnText, &tgInlineKeyboard{
				InlineKeyboard: [][]tgButton{{{Text: "⏰ Set Backup Otomatis", CallbackData: "a:backup:auto"}}},
			})
			time.Sleep(50 * time.Millisecond)
		}
	}

	// Update AutoBackupLastRun setelah siklus selesai (menghindari spam ulang tiap menit)
	if !isManualTest || sentFiles > 0 {
		if err := b.store.MarkAutoBackupRun(nowUTC); err != nil {
			log.Printf("MarkAutoBackupRun error: %v", err)
		}
	}
}
