package main

import (
	"bytes"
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
	if err := b.callAPI(http.MethodGet, "/api/status", nil, &st); err == nil {
		accCount = fmt.Sprintf("%d akun", st.TotalAccounts)
	}

	text := fmt.Sprintf(
		"💾 <b>BACKUP &amp; RESTORE DATA (JSON)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🔑 Total Akun VPN : <b>%s</b>\n"+
			"• 👥 Total User Bot : <b>%d user</b>\n"+
			"• 📣 Channel Wajib Join : <b>%d</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• <b>Backup:</b> Bot akan mengirim file <code>.json</code> berisi seluruh akun VPN + data &amp; pengaturan bot agar bisa langsung diunduh.\n"+
			"• <b>Restore:</b> Upload file backup <code>.json</code> langsung ke chat bot ini untuk memulihkan akun &amp; pengaturan (termasuk ke VPS baru).",
		accCount,
		totalUsers,
		len(cfg.ForceJoinChannels),
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "📤 Backup Sekarang (JSON)", CallbackData: "a:backup:run"},
			},
			{
				{Text: "📥 Restore dari File JSON", CallbackData: "a:restore:prompt"},
			},
			{
				{Text: "🔙 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminBackup(chatID, msgID int64, adminID int64) {
	var srvBackup struct {
		Domain     string                `json:"domain"`
		Nameserver string                `json:"nameserver"`
		ExportedAt time.Time             `json:"exportedAt"`
		Accounts   []BackupAccountRecord `json:"accounts"`
	}
	if err := b.callAPI(http.MethodGet, "/api/backup", nil, &srvBackup); err != nil {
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
		if err := b.callAPI(http.MethodPost, "/api/restore", map[string]any{"accounts": bundle.Accounts}, &res); err != nil {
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
