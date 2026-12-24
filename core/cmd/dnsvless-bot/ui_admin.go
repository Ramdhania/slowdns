package main

import (
	"fmt"
	"html"
	"log"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const pageSize = 6

func (b *Bot) showAdminHome(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	cfg := b.store.Settings()
	totalUsers := b.store.TotalUsers(b.admins)

	var st struct {
		Domain         string           `json:"domain"`
		Nameserver     string           `json:"nameserver"`
		MaxSessions    int              `json:"maxSessions"`
		TotalAccounts  int64            `json:"totalAccounts"`
		ActiveAccounts int64            `json:"activeAccounts"`
		OnlineSessions int64            `json:"onlineSessions"`
		AllPaused      bool             `json:"allPaused"`
		Stats          map[string]int64 `json:"stats"`
	}
	srv := b.adminServer(adminID)
	totalSrvs := len(b.store.ListServers())
	serverLine := fmt.Sprintf("🔴 %s (Offline)", html.EscapeString(srv.Name))
	accLine := "-"
	sessLine := "-"
	if err := b.callNodeAPIWithTimeout(srv, 5*time.Second, http.MethodGet, "/api/status", nil, &st); err == nil {
		serverLine = fmt.Sprintf("🟢 <b>%s</b> (<code>%s</code>)", html.EscapeString(srv.Name), html.EscapeString(st.Domain))
		accLine = fmt.Sprintf("<b>%d aktif</b> / %d total", st.ActiveAccounts, st.TotalAccounts)
		if st.AllPaused {
			accLine += " <i>(⏸ DI-PAUSE)</i>"
		}
		sessLine = fmt.Sprintf("<b>%d</b> / %d", st.OnlineSessions, st.MaxSessions)
	}

	text := fmt.Sprintf(
		"🛠 <b>ADMIN PANEL DNS-VLESS</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📡 Server : %s\n"+
			"• 👥 Total User Bot : <b>%d user</b>\n"+
			"• 🔑 Akun VPN : %s\n"+
			"• ⚡ Sesi Online : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"🔐 <b>Kontrol Akses Bot</b>\n"+
			"• Akses Publik : <b>%s</b>\n"+
			"• Wajib Join : <b>%s</b>\n"+
			"• 💬 Chat Admin : <b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"⚙️ <b>Setting Global Aktif</b>\n"+
			"• 🌐 Limit IP : <b>%s</b>\n"+
			"• 💾 Limit Kuota : <b>%s</b>\n"+
			"• 📅 Masa Aktif : <b>%s</b>\n"+
			"• 🎟 Default Slot User : <b>%d akun / ID</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Pilih menu pengelolaan di bawah:",
		serverLine,
		totalUsers,
		accLine,
		sessLine,
		formatPublicAccessBadge(cfg),
		formatForceJoinBadge(cfg),
		formatAdminContactBadge(cfg),
		formatLimitIPText(cfg.MaxIP),
		formatQuotaGBText(cfg.QuotaGB),
		formatDaysText(cfg.Days),
		cfg.DefaultUserSlots,
	)

	accessBtnLabel := "🟢 Akses Bot: ON"
	if !cfg.IsPublicAccess() {
		accessBtnLabel = "🔴 Akses Bot: OFF"
	}
	fsubBtnLabel := fmt.Sprintf("📣 Wajib Join (%d)", len(cfg.ForceJoinChannels))
	if cfg.IsForceJoinEffective() {
		fsubBtnLabel = fmt.Sprintf("📣 Wajib Join: ON (%d)", len(cfg.ForceJoinChannels))
	}

	srvBtnLabel := fmt.Sprintf("🌐 Kelola Server (%d)", totalSrvs)
	rows := [][]tgButton{
		{
			{Text: srvBtnLabel, CallbackData: "a:srvs"},
			{Text: "📖 Tutorial +Server", CallbackData: "a:srv:tut:1"},
		},
		{
			{Text: accessBtnLabel, CallbackData: "a:togglepub"},
			{Text: fsubBtnLabel, CallbackData: "a:fsub:0"},
		},
			{
				{Text: "📋 List Akun", CallbackData: "a:accs:active:0"},
				{Text: "👥 Kelola User", CallbackData: "a:users:0"},
			},
			{
				{Text: "⚙️ Setting Global", CallbackData: "a:global"},
				{Text: "🛠 Tuning Performa", CallbackData: "a:tune"},
			},
			{
				{Text: "📢 Broadcast", CallbackData: "a:bc"},
				{Text: "🎁 +Kuota Semua User", CallbackData: "a:uaddall"},
			},
			{
				{Text: "📊 Status Server", CallbackData: "a:status"},
				{Text: "💾 Backup & Restore", CallbackData: "a:backup"},
			},
			{
				{Text: "➕ Buat Akun (Admin)", CallbackData: "a:create"},
				{Text: "💬 Set Chat Admin", CallbackData: "a:gset:contact"},
			},
			{
				{Text: "🗑 Hapus Semua Akun", CallbackData: "a:delall"},
				{Text: "🖥 My VPS", CallbackData: "a:vps"},
			},
		{
			{Text: "👤 Preview Menu User", CallbackData: "u:home"},
			{Text: "🔄 Refresh", CallbackData: "a:home"},
		},
	}
	kb := &tgInlineKeyboard{InlineKeyboard: rows}
	b.renderScreen(chatID, msgID, text, kb)
}

// ==============================================================================
// Force Join (Wajib Join Multi Channel / Grup)
// ==============================================================================

func (b *Bot) showAdminForceJoin(chatID, msgID int64, adminID int64, page int) {
	b.clearPending(adminID)
	cfg := b.store.Settings()
	channels := cfg.ForceJoinChannels

	totalPages := (len(channels) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}

	toggleState := "🔴 OFF"
	if cfg.ForceJoinEnabled {
		toggleState = "🟢 ON"
	}
	effectiveState := "⚪ NONAKTIF"
	if cfg.IsForceJoinEffective() {
		effectiveState = fmt.Sprintf("🟢 AKTIF (%d wajib join)", len(channels))
	} else if cfg.ForceJoinEnabled && len(channels) == 0 {
		effectiveState = "🟡 DIANGGAP OFF (belum ada channel/grup)"
	}

	var sb strings.Builder
	sb.WriteString("📣 <b>PENGATURAN WAJIB JOIN CHANNEL / GRUP</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("• 🔘 Saklar Admin : <b>%s</b>\n", toggleState))
	sb.WriteString(fmt.Sprintf("• 📡 Status Efektif : <b>%s</b>\n", effectiveState))
	sb.WriteString(fmt.Sprintf("• 📋 Total Channel/Grup : <b>%d</b>\n", len(channels)))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")

	if len(channels) == 0 {
		sb.WriteString("<i>Belum ada channel/grup yang ditambahkan.</i>\n")
		sb.WriteString("<i>Catatan: Jika status ON namun daftar kosong, fitur otomatis dianggap OFF.</i>\n")
	} else {
		start := page * pageSize
		end := start + pageSize
		if end > len(channels) {
			end = len(channels)
		}
		for i := start; i < end; i++ {
			ch := channels[i]
			sb.WriteString(fmt.Sprintf("%d. <b>%s</b>\n   🆔 <code>%s</code>\n   🔗 %s\n",
				i+1, html.EscapeString(ch.Title), html.EscapeString(ch.ChatID), html.EscapeString(ch.URL)))
		}
	}

	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString("<i>Tips: Pastikan bot sudah dijadikan <b>Admin</b> di setiap channel/grup agar pengecekan join berjalan akurat.</i>")

	toggleBtnText := "🟢 Aktifkan Wajib Join"
	if cfg.ForceJoinEnabled {
		toggleBtnText = "🔴 Matikan Wajib Join"
	}

	rows := [][]tgButton{
		{
			{Text: toggleBtnText, CallbackData: "a:fsub:tog"},
			{Text: "➕ Tambah Channel/Grup", CallbackData: "a:fsub:add"},
		},
	}

	if len(channels) > 0 {
		start := page * pageSize
		end := start + pageSize
		if end > len(channels) {
			end = len(channels)
		}
		for i := start; i < end; i++ {
			ch := channels[i]
			title := ch.Title
			if len([]rune(title)) > 24 {
				title = string([]rune(title)[:24]) + "…"
			}
			rows = append(rows, []tgButton{
				{Text: "🗑 Hapus: " + title, CallbackData: "a:fsub:del:" + ch.ID},
			})
		}
	}

	if totalPages > 1 {
		var nav []tgButton
		if page > 0 {
			nav = append(nav, tgButton{Text: "⬅️ Prev", CallbackData: fmt.Sprintf("a:fsub:%d", page-1)})
		}
		if page+1 < totalPages {
			nav = append(nav, tgButton{Text: "Next ➡️", CallbackData: fmt.Sprintf("a:fsub:%d", page+1)})
		}
		rows = append(rows, nav)
	}

	if len(channels) > 0 {
		rows = append(rows, []tgButton{
			{Text: "🧹 Hapus Semua Channel/Grup", CallbackData: "a:fsub:clear"},
		})
	}
	rows = append(rows, []tgButton{
		{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("a:fsub:%d", page)},
		{Text: "🔙 Panel Admin", CallbackData: "a:home"},
	})

	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) promptAdminAddForceJoin(chatID, msgID int64, adminID int64) {
	b.setPending(adminID, PendingAction{Kind: "admin_fsub_add"})
	text := "➕ <b>TAMBAH CHANNEL / GRUP WAJIB JOIN</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Kirim salah satu format berikut:\n\n" +
		"<b>1. Channel/Grup Publik:</b>\n" +
		"• <code>@namachannel</code>\n" +
		"• <code>https://t.me/namachannel</code>\n\n" +
		"<b>2. Channel/Grup Privat:</b>\n" +
		"• <code>-1001234567890 https://t.me/+LinkInvite</code>\n" +
		"• atau cukup <code>-1001234567890</code> (jika bot sudah jadi admin &amp; punya invite link)\n\n" +
		"<i>Pastikan bot sudah masuk sebagai <b>Admin</b> di channel/grup tersebut.</i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:fsub:0"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) confirmClearForceJoin(chatID, msgID int64) {
	text := "🧹 <b>HAPUS SEMUA CHANNEL / GRUP WAJIB JOIN?</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Seluruh daftar channel/grup wajib join akan dikosongkan dan fitur wajib join akan otomatis dianggap OFF.\n\n" +
		"Lanjutkan?"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Hapus Semua", CallbackData: "a:fsub:clearok"},
				{Text: "❌ Batal", CallbackData: "a:fsub:0"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func parseForceJoinInput(raw string) (chatID string, explicitURL string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("input kosong")
	}

	// Dukungan pemisah "|" atau spasi untuk format privat: "-100123456 https://t.me/+xxx"
	var parts []string
	if strings.Contains(raw, "|") {
		for _, p := range strings.Split(raw, "|") {
			if t := strings.TrimSpace(p); t != "" {
				parts = append(parts, t)
			}
		}
	} else {
		parts = strings.Fields(raw)
	}
	if len(parts) == 0 {
		return "", "", fmt.Errorf("format tidak dikenali")
	}

	first := parts[0]
	if len(parts) >= 2 {
		explicitURL = strings.TrimSpace(parts[1])
		if !strings.HasPrefix(explicitURL, "https://") && !strings.HasPrefix(explicitURL, "http://") {
			if strings.HasPrefix(explicitURL, "t.me/") {
				explicitURL = "https://" + explicitURL
			} else {
				return "", "", fmt.Errorf("link invite harus diawali https://t.me/...")
			}
		}
	}

	// Kasus 1: numeric chat ID (-100xxxxxxxxxx)
	if _, errNum := strconv.ParseInt(first, 10, 64); errNum == nil {
		return first, explicitURL, nil
	}

	// Kasus 2: @username
	if strings.HasPrefix(first, "@") {
		uname := strings.TrimPrefix(first, "@")
		if uname == "" || strings.ContainsAny(uname, " /?") {
			return "", "", fmt.Errorf("username channel/grup tidak valid")
		}
		if explicitURL == "" {
			explicitURL = "https://t.me/" + uname
		}
		return "@" + uname, explicitURL, nil
	}

	// Kasus 3: https://t.me/username atau t.me/username
	lower := strings.ToLower(first)
	if strings.HasPrefix(lower, "https://t.me/") || strings.HasPrefix(lower, "http://t.me/") || strings.HasPrefix(lower, "t.me/") {
		trimmed := first
		trimmed = strings.TrimPrefix(trimmed, "https://")
		trimmed = strings.TrimPrefix(trimmed, "http://")
		trimmed = strings.TrimPrefix(trimmed, "t.me/")
		trimmed = strings.TrimPrefix(trimmed, "T.ME/")
		trimmed = strings.SplitN(trimmed, "?", 2)[0]
		trimmed = strings.Trim(trimmed, "/")
		if trimmed == "" || strings.HasPrefix(trimmed, "+") || strings.HasPrefix(strings.ToLower(trimmed), "joinchat/") {
			return "", "", fmt.Errorf("untuk channel/grup privat, kirim format: <code>-100ID_CHAT https://t.me/+LinkInvite</code>")
		}
		return "@" + trimmed, "https://t.me/" + trimmed, nil
	}

	return "", "", fmt.Errorf("format tidak valid. Gunakan <code>@username</code>, <code>https://t.me/username</code>, atau <code>-100ID https://t.me/+invite</code>")
}


// ==============================================================================
// My VPS — Real-Time htop Monitor + vnStat Traffic (Harian/Mingguan/Bulanan/All)
// ==============================================================================

func formatBytesHuman(b uint64) string {
	const (
		kib = 1024.0
		mib = 1024.0 * 1024.0
		gib = 1024.0 * 1024.0 * 1024.0
		tib = 1024.0 * 1024.0 * 1024.0 * 1024.0
	)
	v := float64(b)
	switch {
	case v >= tib:
		return fmt.Sprintf("%.2f TB", v/tib)
	case v >= gib:
		return fmt.Sprintf("%.2f GB", v/gib)
	case v >= mib:
		return fmt.Sprintf("%.1f MB", v/mib)
	case v >= kib:
		return fmt.Sprintf("%.1f KB", v/kib)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatBytesShort(b uint64) string {
	const (
		kib = 1024.0
		mib = 1024.0 * 1024.0
		gib = 1024.0 * 1024.0 * 1024.0
		tib = 1024.0 * 1024.0 * 1024.0 * 1024.0
	)
	v := float64(b)
	switch {
	case v >= tib:
		return fmt.Sprintf("%.2fT", v/tib)
	case v >= gib:
		return fmt.Sprintf("%.2fG", v/gib)
	case v >= mib:
		return fmt.Sprintf("%.0fM", v/mib)
	case v >= kib:
		return fmt.Sprintf("%.0fK", v/kib)
	default:
		return fmt.Sprintf("%dB", b)
	}
}

func formatRateHuman(bps float64) string {
	if bps < 0 {
		bps = 0
	}
	const (
		kib = 1024.0
		mib = 1024.0 * 1024.0
	)
	switch {
	case bps >= mib:
		return fmt.Sprintf("%.2f MB/s", bps/mib)
	case bps >= kib:
		return fmt.Sprintf("%.1f KB/s", bps/kib)
	default:
		return fmt.Sprintf("%.0f B/s", bps)
	}
}

func formatUptimeID(sec uint64) string {
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dh %02dj %02dm", days, hours, mins)
	}
	return fmt.Sprintf("%02dj %02dm", hours, mins)
}

func renderMeterBar(pct float64, width int) string {
	if width <= 0 {
		width = 12
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(math.Round(pct * float64(width) / 100.0))
	if filled > width {
		filled = width
	}
	return strings.Repeat("|", filled) + strings.Repeat(".", width-filled)
}

func trimRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-1]) + "…"
}

func buildHtopMeterLines(st VPSStatsView, maxCores int) string {
	var sb strings.Builder
	cores := st.CoreCPUPercents
	if len(cores) > maxCores {
		cores = cores[:maxCores]
	}
	for i, c := range cores {
		sb.WriteString(fmt.Sprintf("CPU%-2d [%s] %5.1f%%\n", i, renderMeterBar(c, 12), c))
	}
	if len(st.CoreCPUPercents) > maxCores {
		sb.WriteString(fmt.Sprintf("TOTAL [%s] %5.1f%% (%d cores)\n", renderMeterBar(st.CPUTotalPercent, 12), st.CPUTotalPercent, st.CPUCores))
	}
	sb.WriteString(fmt.Sprintf("RAM   [%s] %s/%s (%.0f%%)\n",
		renderMeterBar(st.MemPercent, 12),
		formatBytesShort(st.MemUsedBytes),
		formatBytesShort(st.MemTotalBytes),
		st.MemPercent))
	if st.SwapTotalBytes > 0 {
		sb.WriteString(fmt.Sprintf("SWAP  [%s] %s/%s (%.0f%%)\n",
			renderMeterBar(st.SwapPercent, 12),
			formatBytesShort(st.SwapUsedBytes),
			formatBytesShort(st.SwapTotalBytes),
			st.SwapPercent))
	}
	sb.WriteString(fmt.Sprintf("DISK  [%s] %s/%s (%.0f%%)",
		renderMeterBar(st.DiskPercent, 12),
		formatBytesShort(st.DiskUsedBytes),
		formatBytesShort(st.DiskTotalBytes),
		st.DiskPercent))
	return sb.String()
}

func buildHtopProcTable(procs []VPSProcessView, limit int, cmdWidth int) string {
	if len(procs) == 0 {
		return "(tidak ada proses)"
	}
	if limit > 0 && len(procs) > limit {
		procs = procs[:limit]
	}
	var sb strings.Builder
	sb.WriteString("  PID USER       CPU%  MEM% CMD")
	for _, p := range procs {
		userStr := trimRunes(p.User, 8)
		cmdStr := trimRunes(p.Command, cmdWidth)
		sb.WriteString(fmt.Sprintf("\n%5d %-8s %5.1f %5.1f %s",
			p.PID, userStr, p.CPUPercent, p.MemPercent, cmdStr))
	}
	return sb.String()
}

func (b *Bot) showAdminMyVPS(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	var st VPSStatsView
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/system/vps", nil, &st); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat monitor My VPS:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: func() [][]tgButton {
				r := [][]tgButton{
					{
						{Text: "🔌 Restart VPS", CallbackData: "a:reboot"},
						{Text: "🔄 Coba Lagi", CallbackData: "a:vps"},
					},
				}
				if sw := b.serverSwitchRow("vps"); sw != nil {
					r = append(r, sw)
				}
				r = append(r, []tgButton{{Text: "🔙 Panel Admin", CallbackData: "a:home"}})
				return r
			}()},
		)
		return
	}

	cpuStatus := "🟢"
	if st.CPUTotalPercent >= 85 {
		cpuStatus = "🔴"
	} else if st.CPUTotalPercent >= 60 {
		cpuStatus = "🟡"
	}

	meterBlock := buildHtopMeterLines(st, 4)
	procBlock := buildHtopProcTable(st.TopProcesses, 5, 18)

	iface := st.Traffic.Interface
	if iface == "" {
		iface = "-"
	}
	var trafficBlock string
	if st.Traffic.VnstatAvailable {
		sinceNote := ""
		if st.Traffic.CreatedDate != "" {
			sinceNote = fmt.Sprintf(" <i>(sejak %s)</i>", html.EscapeString(st.Traffic.CreatedDate))
		}
		trafficBlock = fmt.Sprintf(
			"• 📅 Hari Ini : <b>%s</b> <i>(⬇️%s | ⬆️%s)</i>\n"+
				"• 📆 Mingguan (7h) : <b>%s</b> <i>(⬇️%s | ⬆️%s)</i>\n"+
				"• 🗓 Bulan Ini : <b>%s</b> <i>(⬇️%s | ⬆️%s)</i>\n"+
				"• 🌐 All Trafik : <b>%s</b>%s",
			formatBytesHuman(st.Traffic.Today.TotalBytes), formatBytesShort(st.Traffic.Today.RXBytes), formatBytesShort(st.Traffic.Today.TXBytes),
			formatBytesHuman(st.Traffic.Week7Days.TotalBytes), formatBytesShort(st.Traffic.Week7Days.RXBytes), formatBytesShort(st.Traffic.Week7Days.TXBytes),
			formatBytesHuman(st.Traffic.ThisMonth.TotalBytes), formatBytesShort(st.Traffic.ThisMonth.RXBytes), formatBytesShort(st.Traffic.ThisMonth.TXBytes),
			formatBytesHuman(st.Traffic.AllTime.TotalBytes), sinceNote,
		)
	} else {
		bootTot := st.Traffic.BootRXBytes + st.Traffic.BootTXBytes
		note := st.Traffic.VnstatNote
		if note == "" {
			note = "vnStat belum aktif"
		}
		trafficBlock = fmt.Sprintf(
			"• ⚠️ vnStat : <i>%s</i>\n"+
				"• 🔄 Sejak Reboot : <b>%s</b> <i>(⬇️%s | ⬆️%s)</i>",
			html.EscapeString(note),
			formatBytesHuman(bootTot), formatBytesShort(st.Traffic.BootRXBytes), formatBytesShort(st.Traffic.BootTXBytes),
		)
	}

	text := fmt.Sprintf(
		"🖥 <b>MY VPS — %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Host : <code>%s</code> (%s)\n"+
			"• ⏱ Uptime : <b>%s</b> | %s CPU <b>%.1f%%</b>\n"+
			"• 📈 Load : <code>%.2f  %.2f  %.2f</code> | Tasks <b>%d</b> (%d thr, %d run)\n"+
			"• ⚡ Live Net (<code>%s</code>) : ⬇️ <b>%s</b> | ⬆️ <b>%s</b>\n"+
			"<pre>%s</pre>\n"+
			"📊 <b>TRAFIK BANDWIDTH VPS (vnStat)</b>\n"+
			"%s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"📟 <b>TOP 5 PROSES REAL-TIME (htop)</b>\n"+
			"<pre>%s</pre>",
		html.EscapeString(srv.Name),
		html.EscapeString(st.Hostname),
		html.EscapeString(trimRunes(st.OS, 24)),
		formatUptimeID(st.UptimeSec),
		cpuStatus, st.CPUTotalPercent,
		st.Load1, st.Load5, st.Load15, st.TasksTotal, st.ThreadsTotal, st.TasksRunning,
		html.EscapeString(iface),
		formatRateHuman(st.Traffic.LiveRXBps), formatRateHuman(st.Traffic.LiveTXBps),
		html.EscapeString(meterBlock),
		trafficBlock,
		html.EscapeString(procBlock),
	)

	rows := [][]tgButton{
		{
			{Text: "📅 Harian", CallbackData: "a:vps:tr:day"},
			{Text: "📆 Mingguan", CallbackData: "a:vps:tr:week"},
		},
		{
			{Text: "🗓 Bulanan", CallbackData: "a:vps:tr:month"},
			{Text: "🌐 All Trafik", CallbackData: "a:vps:tr:all"},
		},
		{
			{Text: "⚡ RAM & CPU", CallbackData: "a:vps:res"},
			{Text: "📟 Live htop (Top 12)", CallbackData: "a:vps:htop"},
		},
		{
			{Text: "🔌 Restart VPS", CallbackData: "a:reboot"},
		},
	}
	if sw := b.serverSwitchRow("vps"); sw != nil {
		rows = append(rows, sw)
	}
	rows = append(rows, []tgButton{
		{Text: "🔄 Refresh Live", CallbackData: "a:vps"},
		{Text: "🔙 Panel Admin", CallbackData: "a:home"},
	})
	kb := &tgInlineKeyboard{InlineKeyboard: rows}
	b.renderScreen(chatID, msgID, text, kb)
}

func formatResourceProfileBadge(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "default":
		return "🛡️ <b>Default</b> <i>(Standar • VPS 1–2 GB)</i>"
	case "bal2g":
		return "⚖️ <b>5 App (2GB)</b> <i>(Seimbang 5 App • VPS 2 vCPU / 2 GB)</i>"
	case "hc1ft2g":
		return "🎯 <b>HC+1FT (2GB)</b> <i>(HC+1FT + 3x15 App Utama • VPS 2 GB)</i>"
	case "hc1ftmax2g":
		return "🔥 <b>HC+1FT Max (2GB)</b> <i>(Fokus Penuh HC+1FT • VPS 2 GB)</i>"
	case "max":
		return "🚀 <b>Max CpRm</b> <i>(150–250+ User • VPS 4 vCPU / 4 GB)</i>"
	default:
		return "🎛 <b>Custom</b> <i>(Diatur bebas oleh Admin)</i>"
	}
}

func formatMemLimitLabel(mb int) string {
	if mb <= 0 {
		return "♾️ Unlimited"
	}
	if mb >= 1024 && mb%1024 == 0 {
		return fmt.Sprintf("%d MB (%d GB)", mb, mb/1024)
	}
	return fmt.Sprintf("%d MB", mb)
}

func (b *Bot) showAdminVPSResources(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	var resp struct {
		Resources ResourceStatusView `json:"resources"`
	}
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/system/resources", nil, &resp); err != nil {
		rows := [][]tgButton{}
		if sw := b.serverSwitchRow("vps"); sw != nil {
			rows = append(rows, sw)
		}
		rows = append(rows, []tgButton{{Text: "🔙 My VPS", CallbackData: "a:vps"}})
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat setelan RAM &amp; CPU ("+html.EscapeString(srv.Name)+"):\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: rows},
		)
		return
	}

	r := resp.Resources
	defBtn := "🛡️ Default"
	bal2gBtn := "⚖️ 5 App (2GB)"
	hc1ft2gBtn := "🎯 HC+1FT (2GB)"
	hc1ftMax2gBtn := "🔥 HC+1FT Max (2GB)"
	maxBtn := "🚀 Max CpRm"
	custBtn := "🎛 Custom"
	switch strings.ToLower(strings.TrimSpace(r.Profile)) {
	case "default":
		defBtn = "✅ Default"
	case "bal2g":
		bal2gBtn = "✅ 5 App (2GB)"
	case "hc1ft2g":
		hc1ft2gBtn = "✅ HC+1FT (2GB)"
	case "hc1ftmax2g":
		hc1ftMax2gBtn = "✅ HC+1FT Max (2GB)"
	case "max":
		maxBtn = "✅ Max CpRm"
	default:
		custBtn = "✅ Custom"
	}

	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	hwLine := fmt.Sprintf("<b>%d vCPU</b> | <b>%d MB RAM</b>", r.VPSCores, r.VPSMemTotalMB)
	if r.VPSMemTotalMB >= 1024 {
		hwLine = fmt.Sprintf("<b>%d vCPU</b> | <b>%.1f GB RAM</b> (%d MB)", r.VPSCores, float64(r.VPSMemTotalMB)/1024.0, r.VPSMemTotalMB)
	}

	text := fmt.Sprintf(
		"%s⚡ <b>RAM &amp; CPU — %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🖥 Spek VPS : %s\n"+
			"• 📌 Profil Aktif : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"📊 <b>Batas Aktif Saat Ini:</b>\n"+
			"• 🧠 Server GOMEMLIMIT : <b>%s</b>\n"+
			"• 🧱 Server MemoryMax : <b>%s</b>\n"+
			"• 🚀 1FTunnel GOMEMLIMIT : <b>%s</b>\n"+
			"• 👥 Max Sessions (Utama) : <b>%d</b>\n"+
			"• 🔀 Max Streams / Jalur : <b>%d</b>\n"+
			"• ⚡ Max QPS / Jalur : <b>%d</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"💡 <b>Fungsi &amp; Kapasitas Aman Tiap Tombol (Harian):</b>\n"+
			"• 🛡️ <b>Default</b> <code>384/512/192 MB</code> (256 sesi, 2048 str, 50k QPS)\n"+
			"  <i>VPS 1 GB / ringan (~60–80 user): 1FT 25–35, HC 25–35, MaxDNS 10–15, DX 5–10, Lite 5.</i>\n"+
			"• ⚖️ <b>5 App (2GB)</b> <code>768/1024/448 MB</code> (384 sesi, 4096 str, 80k QPS)\n"+
			"  <i>Seimbang 5 app di 2 vCPU/2 GB (~100–125 user): 1FT 25–35, HC 20–30, MaxDNS 25–35, DX 15–20, Lite 10–15.</i>\n"+
			"• 🎯 <b>HC+1FT (2GB)</b> <code>704/960/448 MB</code> (320 sesi, 4096 str, 80k QPS)\n"+
			"  <i>Fokus HC+1FT + 3 app utama tetap lega (~115–125 user): 1FT 35–40, HC 35–40, MaxDNS 15, DX 15, Lite 15.</i>\n"+
			"• 🔥 <b>HC+1FT Max (2GB)</b> <code>640/896/512 MB</code> (256 sesi, 4096 str, 80k QPS)\n"+
			"  <i>Mayoritas penuh HC+1FT di 2 GB (~110–130 user): 1FT 45–60, HC 45–60, MaxDNS 10–15, DX 5–10, Lite 5.</i>\n"+
			"• 🚀 <b>Max CpRm</b> <code>1536/2048/768 MB</code> (512 sesi, 4096 str, 80k QPS)\n"+
			"  <i>Khusus VPS 4 vCPU/4 GB (~150–250+ user semua app). Jangan pakai di VPS 2 GB!</i>\n"+
			"• 🎛 <b>Custom</b>: Atur manual (saran GoMem 40–50%% RAM, MemMax +25–35%%, 1FT 20–25%%).\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"<i>Otomatis diterapkan ke systemd &amp; config.json (±2 dtk restart server &amp; 1FT • HC, Kernel &amp; speed v6.12/v6.13 tetap aman).</i>",
		noticeBlock,
		html.EscapeString(srv.Name),
		hwLine,
		formatResourceProfileBadge(r.Profile),
		formatMemLimitLabel(r.SrvGoMemLimitMB),
		formatMemLimitLabel(r.SrvMemoryMaxMB),
		formatMemLimitLabel(r.FTGoMemLimitMB),
		r.MaxSessions,
		r.MaxStreams,
		r.MaxQPS,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: defBtn, CallbackData: "a:vps:res:set:default"},
				{Text: maxBtn, CallbackData: "a:vps:res:set:max"},
			},
			{
				{Text: bal2gBtn, CallbackData: "a:vps:res:set:bal2g"},
				{Text: hc1ft2gBtn, CallbackData: "a:vps:res:set:hc1ft2g"},
			},
			{
				{Text: hc1ftMax2gBtn, CallbackData: "a:vps:res:set:hc1ftmax2g"},
				{Text: custBtn, CallbackData: "a:vps:res:custom"},
			},
			{
				{Text: "🔄 Refresh", CallbackData: "a:vps:res"},
				{Text: "🔙 My VPS", CallbackData: "a:vps"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminVPSResourcesCustom(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	var resp struct {
		Resources ResourceStatusView `json:"resources"`
	}
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/system/resources", nil, &resp); err != nil {
		b.showAdminVPSResources(chatID, msgID, adminID, "❌ Gagal memuat data Custom RAM &amp; CPU: <code>"+html.EscapeString(err.Error())+"</code>")
		return
	}
	r := resp.Resources
	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}
	memMaxShort := fmt.Sprintf("%dMB", r.SrvMemoryMaxMB)
	if r.SrvMemoryMaxMB <= 0 {
		memMaxShort = "Unlim"
	}

	text := fmt.Sprintf(
		"%s🎛 <b>CUSTOM RAM &amp; CPU — %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🖥 Spek VPS : <b>%d vCPU</b> | <b>%d MB RAM</b>\n"+
			"• 🧠 Server GOMEMLIMIT : <b>%s</b>\n"+
			"• 🧱 Server MemoryMax : <b>%s</b>\n"+
			"• 🚀 1FTunnel GOMEMLIMIT : <b>%s</b>\n"+
			"• 👥 Max Sessions : <b>%d</b>\n"+
			"• 🔀 Max Streams : <b>%d</b>\n"+
			"• ⚡ Max QPS : <b>%d</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Pilih parameter yang ingin Anda ubah (bebas memasukkan angka berapa saja sesuai kebutuhan VPS):",
		noticeBlock,
		html.EscapeString(srv.Name),
		r.VPSCores, r.VPSMemTotalMB,
		formatMemLimitLabel(r.SrvGoMemLimitMB),
		formatMemLimitLabel(r.SrvMemoryMaxMB),
		formatMemLimitLabel(r.FTGoMemLimitMB),
		r.MaxSessions,
		r.MaxStreams,
		r.MaxQPS,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: fmt.Sprintf("🧠 Srv GoMem (%dMB)", r.SrvGoMemLimitMB), CallbackData: "a:vps:res:e:srvGoMemLimitMB"},
				{Text: fmt.Sprintf("🧱 Srv MemMax (%s)", memMaxShort), CallbackData: "a:vps:res:e:srvMemoryMaxMB"},
			},
			{
				{Text: fmt.Sprintf("🚀 1FT GoMem (%dMB)", r.FTGoMemLimitMB), CallbackData: "a:vps:res:e:ftGoMemLimitMB"},
				{Text: fmt.Sprintf("👥 MaxSessions (%d)", r.MaxSessions), CallbackData: "a:vps:res:e:maxSessions"},
			},
			{
				{Text: fmt.Sprintf("🔀 MaxStreams (%d)", r.MaxStreams), CallbackData: "a:vps:res:e:maxStreams"},
				{Text: fmt.Sprintf("⚡ MaxQPS (%d)", r.MaxQPS), CallbackData: "a:vps:res:e:maxQPS"},
			},
			{
				{Text: "⚖️ 5 App (2GB)", CallbackData: "a:vps:res:set:bal2g"},
				{Text: "🎯 HC+1FT (2GB)", CallbackData: "a:vps:res:set:hc1ft2g"},
			},
			{
				{Text: "🔥 HC+1FT Max (2GB)", CallbackData: "a:vps:res:set:hc1ftmax2g"},
			},
			{
				{Text: "🛡️ Default", CallbackData: "a:vps:res:set:default"},
				{Text: "🚀 Max CpRm", CallbackData: "a:vps:res:set:max"},
			},
			{
				{Text: "🔙 RAM & CPU", CallbackData: "a:vps:res"},
				{Text: "🖥 My VPS", CallbackData: "a:vps"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminResourceField(chatID, msgID int64, adminID int64, field string) {
	var title, desc string
	var rows [][]tgButton
	switch field {
	case "srvGoMemLimitMB":
		b.setPending(adminID, PendingAction{Kind: "admin_res_srvGoMemLimitMB"})
		title = "🧠 UBAH SERVER GOMEMLIMIT (MB)"
		desc = "Rem lunak GC untuk <code>dns-vless-server</code> (bebas angka bulat <b>≥ 1 MB</b>).\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>384</code> : Default (VPS 1–2 GB RAM)\n" +
			"• <code>768</code> : VPS 2 GB RAM\n" +
			"• <code>1536</code> ⭐ : Max CpRm (VPS 4 GB RAM / 100+ user)\n" +
			"• <code>3072</code> : VPS 8 GB RAM\n\n" +
			"Pilih tombol cepat atau ketik angka MB bebas:"
		rows = [][]tgButton{
			{
				{Text: "384 MB (Default)", CallbackData: "a:vps:res:v:srvGoMemLimitMB:384"},
				{Text: "768 MB", CallbackData: "a:vps:res:v:srvGoMemLimitMB:768"},
			},
			{
				{Text: "1536 MB (Max CpRm)", CallbackData: "a:vps:res:v:srvGoMemLimitMB:1536"},
				{Text: "3072 MB", CallbackData: "a:vps:res:v:srvGoMemLimitMB:3072"},
			},
		}
	case "srvMemoryMaxMB":
		b.setPending(adminID, PendingAction{Kind: "admin_res_srvMemoryMaxMB"})
		title = "🧱 UBAH SERVER MEMORYMAX SYSTEMD (MB)"
		desc = "Batas keras RAM systemd untuk <code>dns-vless-server</code> (bebas angka bulat <b>≥ 0 MB</b>, <code>0</code> = Unlimited).\n\n" +
			"💡 <b>Saran Ideal:</b> 25–35% lebih besar dari <code>GOMEMLIMIT</code>.\n" +
			"• <code>512</code> : Default (VPS 1–2 GB RAM)\n" +
			"• <code>1024</code> : VPS 2 GB RAM\n" +
			"• <code>2048</code> ⭐ : Max CpRm (VPS 4 GB RAM / 2 GB)\n" +
			"• <code>0</code> : Unlimited (tanpa batas systemd)\n\n" +
			"Pilih tombol cepat atau ketik angka MB bebas:"
		rows = [][]tgButton{
			{
				{Text: "512 MB (Default)", CallbackData: "a:vps:res:v:srvMemoryMaxMB:512"},
				{Text: "1024 MB", CallbackData: "a:vps:res:v:srvMemoryMaxMB:1024"},
			},
			{
				{Text: "2048 MB (Max CpRm)", CallbackData: "a:vps:res:v:srvMemoryMaxMB:2048"},
				{Text: "♾️ 0 (Unlimited)", CallbackData: "a:vps:res:v:srvMemoryMaxMB:0"},
			},
		}
	case "ftGoMemLimitMB":
		b.setPending(adminID, PendingAction{Kind: "admin_res_ftGoMemLimitMB"})
		title = "🚀 UBAH 1FTUNNEL GOMEMLIMIT (MB)"
		desc = "Rem lunak memori untuk <code>dns-vless-1ft</code> (bebas angka bulat <b>≥ 1 MB</b>).\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>192</code> : Default (VPS 1–2 GB RAM)\n" +
			"• <code>384</code> : VPS 2 GB RAM\n" +
			"• <code>768</code> ⭐ : Max CpRm (VPS 4 GB RAM / 100+ user)\n" +
			"• <code>1536</code> : VPS 8 GB RAM\n\n" +
			"Pilih tombol cepat atau ketik angka MB bebas:"
		rows = [][]tgButton{
			{
				{Text: "192 MB (Default)", CallbackData: "a:vps:res:v:ftGoMemLimitMB:192"},
				{Text: "384 MB", CallbackData: "a:vps:res:v:ftGoMemLimitMB:384"},
			},
			{
				{Text: "768 MB (Max CpRm)", CallbackData: "a:vps:res:v:ftGoMemLimitMB:768"},
				{Text: "1536 MB", CallbackData: "a:vps:res:v:ftGoMemLimitMB:1536"},
			},
		}
	case "maxSessions":
		b.setPending(adminID, PendingAction{Kind: "admin_res_maxSessions"})
		title = "👥 UBAH MAX SESSIONS (CONFIG.JSON)"
		desc = "Batas sesi KCP/smux bersamaan pada Server Utama (bebas angka bulat <b>≥ 1</b>).\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>256</code> : Default (cukup hingga ~85 user MaxDNS MAX)\n" +
			"• <code>512</code> ⭐ : Max CpRm (target 100–150+ user bersamaan)\n" +
			"• <code>1024</code> : Skala besar (VPS 4–8 GB RAM)\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "256 (Default)", CallbackData: "a:vps:res:v:maxSessions:256"},
				{Text: "512 (Max CpRm)", CallbackData: "a:vps:res:v:maxSessions:512"},
				{Text: "1024", CallbackData: "a:vps:res:v:maxSessions:1024"},
			},
		}
	case "maxStreams":
		b.setPending(adminID, PendingAction{Kind: "admin_res_maxStreams"})
		title = "🔀 UBAH MAX STREAMS / JALUR (CONFIG.JSON)"
		desc = "Batas koneksi TCP/UDP paralel per jalur (Utama, HC, dan 1FT masing-masing mendapat pool sebesar ini; bebas angka bulat <b>≥ 1</b>).\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>2048</code> : Default (cukup ~100 user ringan)\n" +
			"• <code>4096</code> ⭐ : Max CpRm (target 100–250 user bersamaan)\n" +
			"• <code>8192</code> : Trafik sangat padat (VPS 8 GB RAM)\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "2048 (Default)", CallbackData: "a:vps:res:v:maxStreams:2048"},
				{Text: "4096 (Max CpRm)", CallbackData: "a:vps:res:v:maxStreams:4096"},
				{Text: "8192", CallbackData: "a:vps:res:v:maxStreams:8192"},
			},
		}
	case "maxQPS":
		b.setPending(adminID, PendingAction{Kind: "admin_res_maxQPS"})
		title = "⚡ UBAH MAX QPS / JALUR (CONFIG.JSON)"
		desc = "Batas query DNS per detik per jalur (bebas angka bulat <b>≥ 100</b>).\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>50000</code> : Default\n" +
			"• <code>80000</code> ⭐ : Max CpRm (100+ user)\n" +
			"• <code>150000</code> : Trafik super padat\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "50000 (Default)", CallbackData: "a:vps:res:v:maxQPS:50000"},
				{Text: "80000 (Max CpRm)", CallbackData: "a:vps:res:v:maxQPS:80000"},
				{Text: "150000", CallbackData: "a:vps:res:v:maxQPS:150000"},
			},
		}
	default:
		b.showAdminVPSResourcesCustom(chatID, msgID, adminID, "")
		return
	}
	rows = append(rows, []tgButton{{Text: "❌ Batal", CallbackData: "a:vps:res:custom"}})
	text := fmt.Sprintf("<b>%s</b>\n━━━━━━━━━━━━━━━━━━━━\n%s", title, desc)
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) applyAdminResources(chatID, msgID int64, adminID int64, payload map[string]any, stayCustom bool) {
	var res struct {
		Status    string             `json:"status"`
		Resources ResourceStatusView `json:"resources"`
	}
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/system/resources", payload, &res); err != nil {
		if stayCustom {
			b.showAdminVPSResourcesCustom(chatID, msgID, adminID, "❌ Gagal menyimpan RAM &amp; CPU: <code>"+html.EscapeString(err.Error())+"</code>")
		} else {
			b.showAdminVPSResources(chatID, msgID, adminID, "❌ Gagal menerapkan profil RAM &amp; CPU: <code>"+html.EscapeString(err.Error())+"</code>")
		}
		return
	}
	notice := "✅ <b>Setelan RAM &amp; CPU disimpan &amp; diterapkan otomatis!</b> Service server &amp; 1FT direstart (±2 detik) • HC &amp; Kernel tidak terganggu."
	if stayCustom {
		b.showAdminVPSResourcesCustom(chatID, msgID, adminID, notice)
	} else {
		b.showAdminVPSResources(chatID, msgID, adminID, notice)
	}
}

func (b *Bot) showAdminVPSHtop(chatID, msgID int64, adminID int64, sortBy string) {
	b.clearPending(adminID)
	var st VPSStatsView
	if err := b.callAdminAPI(adminID, http.MethodGet, "/api/system/vps", nil, &st); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat Live htop:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 My VPS", CallbackData: "a:vps"}}}},
		)
		return
	}

	procs := st.TopProcesses
	sortLabel := "CPU%"
	refreshCB := "a:vps:htop"
	cpuBtn := "✅ Sort CPU%"
	memBtn := "🧠 Sort RAM%"
	if sortBy == "mem" {
		procs = st.TopMemProcesses
		sortLabel = "RAM%"
		refreshCB = "a:vps:htop:mem"
		cpuBtn = "⚡ Sort CPU%"
		memBtn = "✅ Sort RAM%"
	}

	meterBlock := buildHtopMeterLines(st, 16)
	procBlock := buildHtopProcTable(procs, 12, 20)
	iface := st.Traffic.Interface
	if iface == "" {
		iface = "-"
	}

	text := fmt.Sprintf(
		"📟 <b>LIVE HTOP — %s</b> (Sort: <b>%s</b>)\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• ⏱ Uptime : <b>%s</b> | Load : <code>%.2f  %.2f  %.2f</code>\n"+
			"• 🧩 Tasks : <b>%d</b> total, <b>%d</b> thr, <b>%d</b> running\n"+
			"• ⚡ Net (<code>%s</code>) : ⬇️ <b>%s</b> | ⬆️ <b>%s</b>\n"+
			"<pre>%s</pre>\n"+
			"<pre>%s</pre>\n"+
			"<i>Ketuk 🔄 Refresh Live untuk membaca ulang CPU &amp; proses secara real-time.</i>",
		html.EscapeString(st.Hostname),
		sortLabel,
		formatUptimeID(st.UptimeSec), st.Load1, st.Load5, st.Load15,
		st.TasksTotal, st.ThreadsTotal, st.TasksRunning,
		html.EscapeString(iface),
		formatRateHuman(st.Traffic.LiveRXBps), formatRateHuman(st.Traffic.LiveTXBps),
		html.EscapeString(meterBlock),
		html.EscapeString(procBlock),
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: cpuBtn, CallbackData: "a:vps:htop"},
				{Text: memBtn, CallbackData: "a:vps:htop:mem"},
			},
			{
				{Text: "🔄 Refresh Live", CallbackData: refreshCB},
				{Text: "🔌 Restart VPS", CallbackData: "a:reboot"},
			},
			{
				{Text: "🔙 My VPS", CallbackData: "a:vps"},
				{Text: "🏠 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func formatTrafficTableRows(rows []TrafficBucketView, withSub bool) string {
	if len(rows) == 0 {
		return "(belum ada data — tunggu ±5 menit setelah vnStat aktif)"
	}
	var sb strings.Builder
	if withSub {
		sb.WriteString("PERIODE               RX      TX   TOTAL")
		for _, r := range rows {
			lbl := r.Label
			if r.SubLabel != "" {
				lbl = r.Label + " " + r.SubLabel
			}
			sb.WriteString(fmt.Sprintf("\n%-18s %6s %6s %7s",
				trimRunes(lbl, 18),
				formatBytesShort(r.RXBytes),
				formatBytesShort(r.TXBytes),
				formatBytesShort(r.TotalBytes)))
		}
	} else {
		sb.WriteString("TANGGAL            RX      TX    TOTAL")
		for _, r := range rows {
			sb.WriteString(fmt.Sprintf("\n%-14s %6s %6s %8s",
				trimRunes(r.Label, 14),
				formatBytesShort(r.RXBytes),
				formatBytesShort(r.TXBytes),
				formatBytesShort(r.TotalBytes)))
		}
	}
	return sb.String()
}

func (b *Bot) showAdminVPSTraffic(chatID, msgID int64, adminID int64, tab string) {
	b.clearPending(adminID)
	var st VPSStatsView
	if err := b.callAdminAPI(adminID, http.MethodGet, "/api/system/vps", nil, &st); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat data trafik VPS:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 My VPS", CallbackData: "a:vps"}}}},
		)
		return
	}

	tr := st.Traffic
	iface := tr.Interface
	if iface == "" {
		iface = "-"
	}
	vnInfo := "vnStat " + tr.VnstatVersion
	if !tr.VnstatAvailable {
		vnInfo = "vnStat belum siap"
	}

	var title, summary, tableBody string
	switch tab {
	case "day":
		title = "📅 TRAFIK HARIAN VPS (14 HARI TERAKHIR)"
		summary = fmt.Sprintf("• Hari Ini : <b>%s</b> (⬇️ %s | ⬆️ %s)",
			formatBytesHuman(tr.Today.TotalBytes), formatBytesHuman(tr.Today.RXBytes), formatBytesHuman(tr.Today.TXBytes))
		tableBody = formatTrafficTableRows(tr.Daily, false)
	case "week":
		title = "📆 TRAFIK MINGGUAN VPS"
		summary = fmt.Sprintf("• 7 Hari Terakhir : <b>%s</b> (⬇️ %s | ⬆️ %s)",
			formatBytesHuman(tr.Week7Days.TotalBytes), formatBytesHuman(tr.Week7Days.RXBytes), formatBytesHuman(tr.Week7Days.TXBytes))
		tableBody = formatTrafficTableRows(tr.Weekly, true)
	case "month":
		title = "🗓 TRAFIK BULANAN VPS (12 BULAN TERAKHIR)"
		summary = fmt.Sprintf("• Bulan Ini : <b>%s</b> (⬇️ %s | ⬆️ %s)",
			formatBytesHuman(tr.ThisMonth.TotalBytes), formatBytesHuman(tr.ThisMonth.RXBytes), formatBytesHuman(tr.ThisMonth.TXBytes))
		tableBody = formatTrafficTableRows(tr.Monthly, false)
	default:
		tab = "all"
		title = "🌐 ALL TRAFIK VPS (TOTAL KESELURUHAN)"
		since := "-"
		if tr.CreatedDate != "" {
			since = tr.CreatedDate
		}
		bootTot := tr.BootRXBytes + tr.BootTXBytes
		summary = fmt.Sprintf(
			"• 🌐 Total All-Time : <b>%s</b>\n"+
				"  ⬇️ Masuk (RX) : <b>%s</b>\n"+
				"  ⬆️ Keluar (TX) : <b>%s</b>\n"+
				"• 📆 Tercatat Sejak : <b>%s</b>\n"+
				"• 🔄 Sejak Reboot Terakhir : <b>%s</b> (⬇️ %s | ⬆️ %s)",
			formatBytesHuman(tr.AllTime.TotalBytes),
			formatBytesHuman(tr.AllTime.RXBytes),
			formatBytesHuman(tr.AllTime.TXBytes),
			html.EscapeString(since),
			formatBytesHuman(bootTot),
			formatBytesHuman(tr.BootRXBytes),
			formatBytesHuman(tr.BootTXBytes),
		)
		tableBody = formatTrafficTableRows(tr.Yearly, false)
	}

	warnLine := ""
	if !tr.VnstatAvailable && tr.VnstatNote != "" {
		warnLine = "\n⚠️ <i>" + html.EscapeString(tr.VnstatNote) + "</i>\n"
	}

	dayBtn := "📅 Harian"
	weekBtn := "📆 Mingguan"
	monthBtn := "🗓 Bulanan"
	allBtn := "🌐 All Trafik"
	switch tab {
	case "day":
		dayBtn = "✅ Harian"
	case "week":
		weekBtn = "✅ Mingguan"
	case "month":
		monthBtn = "✅ Bulanan"
	case "all":
		allBtn = "✅ All Trafik"
	}

	text := fmt.Sprintf(
		"<b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Host : <code>%s</code> | Interface : <code>%s</code> (%s)\n"+
			"• ⚡ Live Speed : ⬇️ <b>%s</b> | ⬆️ <b>%s</b>\n"+
			"%s%s\n"+
			"<pre>%s</pre>",
		title,
		html.EscapeString(st.Hostname),
		html.EscapeString(iface),
		html.EscapeString(vnInfo),
		formatRateHuman(tr.LiveRXBps), formatRateHuman(tr.LiveTXBps),
		summary,
		warnLine,
		html.EscapeString(tableBody),
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: dayBtn, CallbackData: "a:vps:tr:day"},
				{Text: weekBtn, CallbackData: "a:vps:tr:week"},
			},
			{
				{Text: monthBtn, CallbackData: "a:vps:tr:month"},
				{Text: allBtn, CallbackData: "a:vps:tr:all"},
			},
			{
				{Text: "🔄 Refresh", CallbackData: "a:vps:tr:" + tab},
				{Text: "🔙 My VPS", CallbackData: "a:vps"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminStatus(chatID, msgID int64, adminID int64, notice string) {
	srv := b.adminServer(adminID)
	var resp struct {
		Domain         string           `json:"domain"`
		DXDomain       string           `json:"dxDomain"`
		Nameserver     string           `json:"nameserver"`
		PublicKey      string           `json:"publicKey"`
		HCDomain       string           `json:"hcDomain"`
		HCPublicKey    string           `json:"hcPublicKey"`
		FTDomain       string           `json:"ftDomain"`
		FTPublicKey    string           `json:"ftPublicKey"`
		MaxSessions    int              `json:"maxSessions"`
		TotalAccounts  int64            `json:"totalAccounts"`
		ActiveAccounts int64            `json:"activeAccounts"`
		OnlineSessions int64            `json:"onlineSessions"`
		StatsPersisted bool             `json:"statsPersisted"`
		StatsResetAt   string           `json:"statsResetAt"`
		Stats          map[string]int64 `json:"stats"`
	}
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/status", nil, &resp); err != nil {
		rows := [][]tgButton{}
		if sw := b.serverSwitchRow("status"); sw != nil {
			rows = append(rows, sw)
		}
		rows = append(rows, []tgButton{{Text: "🔄 Coba Lagi", CallbackData: "a:status"}, {Text: "🔙 Panel Admin", CallbackData: "a:home"}})
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat status server ("+html.EscapeString(srv.Name)+"):\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: rows},
		)
		return
	}
	txGB := float64(resp.Stats["txBytes"]) / float64(1024*1024*1024)
	rxGB := float64(resp.Stats["rxBytes"]) / float64(1024*1024*1024)
	pubLine := "⚪ Nonaktif (Mode 2 saja)"
	if resp.PublicKey != "" {
		pubLine = "<code>" + html.EscapeString(resp.PublicKey) + "</code>"
	}
	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}
	persistLine := ""
	if resp.StatsPersisted {
		persistLine = "\n• 💾 Statistik : <b>Permanen</b> <i>(tahan update &amp; reboot)</i>"
		if strings.TrimSpace(resp.StatsResetAt) != "" {
			if ts, err := time.Parse(time.RFC3339, resp.StatsResetAt); err == nil {
				persistLine += fmt.Sprintf("\n• 🕒 Reset Terakhir : <code>%s WIB</code>", ts.In(wibZone).Format("02 Jan 2006 15:04"))
			}
		}
	}
	text := fmt.Sprintf(
		"%s📊 <b>STATISTIK SERVER — %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌍 Domain (MaxDNS) : <code>%s</code>%s\n"+
			"• 🧭 Host A (NS) : <code>%s</code>\n"+
			"• 🔐 Public Key : %s\n"+
			"• 🔑 Akun : <b>%d aktif</b> / %d total\n"+
			"• ⚡ Sesi Online : <b>%d</b> / %d\n"+
			"• 👥 User Telegram : <b>%d</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• ⬆️ Upload (TX) : <b>%.3f GB</b>\n"+
			"• ⬇️ Download (RX) : <b>%.3f GB</b>\n"+
			"• 📡 DNS Queries : <b>%d</b> (Answers: %d)\n"+
			"• 🔐 Noise Sesi : OK <b>%d</b> | Fail <b>%d</b>\n"+
			"• 🌐 TLS / WS : TLS <b>%d</b> (Fail %d) | WS <b>%d</b>\n"+
			"• ✅ Auth OK : <b>%d</b> | ❌ Fail : <b>%d</b>\n"+
			"• 🚫 Limit Reject : <b>%d</b> | 🟠 Kuota Habis : <b>%d</b>%s%s",
		noticeBlock,
		html.EscapeString(srv.Name),
		html.EscapeString(resp.Domain),
		func() string {
			if resp.DXDomain != "" && resp.DXDomain != "dx."+resp.Domain {
				return "\n• 🔗 DeemXray : <code>" + html.EscapeString(resp.DXDomain) + "</code>"
			}
			return ""
		}(),
		html.EscapeString(resp.Nameserver),
		pubLine,
		resp.ActiveAccounts, resp.TotalAccounts,
		resp.OnlineSessions, resp.MaxSessions,
		b.store.TotalUsers(b.admins),
		txGB, rxGB,
		resp.Stats["dnsQueries"], resp.Stats["dnsAnswers"],
		resp.Stats["noiseSessionsOK"], resp.Stats["noiseSessionsFailed"],
		resp.Stats["tlsStreams"], resp.Stats["tlsFailed"], resp.Stats["wsStreams"],
		resp.Stats["authenticatedStreams"], resp.Stats["authFailed"],
		resp.Stats["limitRejected"], resp.Stats["quotaExceeded"],
		func() string {
			var out strings.Builder
			if resp.HCDomain != "" {
				out.WriteString(fmt.Sprintf("\n• 📱 HC Relay (<code>%s</code>) : Q <b>%d</b> | Ans <b>%d</b> | Drop <b>%d</b>",
					html.EscapeString(resp.HCDomain), resp.Stats["hcRelayQueries"], resp.Stats["hcRelayAnswers"], resp.Stats["hcRelayDrops"]))
			}
			if resp.FTDomain != "" {
				out.WriteString(fmt.Sprintf("\n• 🚀 1FT Relay (<code>%s</code>) : Q <b>%d</b> | Ans <b>%d</b> | Drop <b>%d</b>",
					html.EscapeString(resp.FTDomain), resp.Stats["ftRelayQueries"], resp.Stats["ftRelayAnswers"], resp.Stats["ftRelayDrops"]))
			}
			return out.String()
		}(),
		persistLine,
	)
	rows := [][]tgButton{
		{
			{Text: "🛠 Tuning Performa", CallbackData: "a:tune"},
			{Text: "🖥 My VPS", CallbackData: "a:vps"},
		},
		{
			{Text: "♻️ Reset Statistik", CallbackData: "a:status:reset"},
			{Text: "🔄 Refresh", CallbackData: "a:status"},
		},
	}
	if sw := b.serverSwitchRow("status"); sw != nil {
		rows = append(rows, sw)
	}
	rows = append(rows, []tgButton{{Text: "🔙 Panel Admin", CallbackData: "a:home"}})
	kb := &tgInlineKeyboard{InlineKeyboard: rows}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) confirmAdminResetStats(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	text := "♻️ <b>KONFIRMASI RESET STATISTIK SERVER</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Tindakan ini akan mengosongkan seluruh penghitung pada layar <b>📊 Status Server</b> kembali ke <b>0</b>:\n\n" +
		"• ⬆️⬇️ Upload (TX) &amp; Download (RX)\n" +
		"• 📡 DNS Queries/Answers &amp; 📱 HC Relay\n" +
		"• 🔐 Noise, 🌐 TLS/WS, ✅ Auth, Limit &amp; Kuota Habis\n\n" +
		"<i>✅ Seluruh akun VPN, pemakaian kuota tiap akun, koneksi yang sedang aktif, user bot, dan riwayat trafik <code>vnStat</code> di My VPS <b>TIDAK terpengaruh</b>.</i>\n\n" +
		"Lanjutkan reset statistik ke 0?"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Reset ke 0", CallbackData: "a:status:reset:yes"},
				{Text: "❌ Batal", CallbackData: "a:status"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminResetStats(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/status/reset", nil, nil); err != nil {
		b.showAdminStatus(chatID, msgID, adminID, "❌ Gagal mereset statistik server: <code>"+html.EscapeString(err.Error())+"</code>")
		return
	}
	b.showAdminStatus(chatID, msgID, adminID, "♻️ <b>Statistik server berhasil direset ke 0!</b>")
}


// ==============================================================================
// Tuning Performa Live Server Utama + Dual-Mode HC (Polos v4.7 / Custom -mtu) & Restart VPS
// ==============================================================================

func formatTuningPresetLabel(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "lowping":
		return "⚡ Ultra Low Ping"
	case "balanced":
		return "⚖️ Balanced (Default v4.1)"
	case "maxspeed":
		return "🚀 Max Speed"
	default:
		return "🎛 Custom"
	}
}

func formatHCModeBadge(mode string, mtu int) string {
	if strings.EqualFold(strings.TrimSpace(mode), "custom") {
		return fmt.Sprintf("🔧 Custom (<code>-mtu %d</code>)", mtu)
	}
	return "🟢 Polos v4.7 <i>(Tanpa -mtu)</i>"
}

func (b *Bot) showAdminTuning(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	var resp struct {
		Tuning          RuntimeTuningView `json:"tuning"`
		HCEnabled       bool              `json:"hcEnabled"`
		FTEnabled       bool              `json:"ftEnabled"`
		FTTuning        OneFTTuningView   `json:"ftTuning"`
		LiveKCPSessions int               `json:"liveKCPSessions"`
		Kernel          KernelStatusView  `json:"kernel"`
	}
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/tuning", nil, &resp); err != nil {
		rows := [][]tgButton{
			{{Text: "🔄 Restart Server & HC", CallbackData: "a:tune:restart"}},
		}
		if sw := b.serverSwitchRow("tune"); sw != nil {
			rows = append(rows, sw)
		}
		rows = append(rows, []tgButton{{Text: "🔄 Coba Lagi", CallbackData: "a:tune"}, {Text: "🔙 Panel Admin", CallbackData: "a:home"}})
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat setelan Tuning Performa ("+html.EscapeString(srv.Name)+"):\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: rows},
		)
		return
	}

	t := resp.Tuning
	ncText := "Mati (nc=1 • Max Speed)"
	ncBtnText := "🚦 Congestion Ctrl: MATI (nc=1)"
	ncBtnCB := "a:tune:nc:0"
	if !t.KCPNoCongestion {
		ncText = "Aktif (nc=0 • Anti-Drop)"
		ncBtnText = "🚦 Congestion Ctrl: AKTIF (nc=0)"
		ncBtnCB = "a:tune:nc:1"
	}
	hcLine := "⚪ Nonaktif"
	hcBtnLabel := "📱 Mode & MTU HC (Polos v4.7)"
	if resp.HCEnabled {
		hcLine = formatHCModeBadge(t.HCMTUMode, t.HCMTU)
	}
	if strings.EqualFold(t.HCMTUMode, "custom") {
		hcBtnLabel = fmt.Sprintf("📱 Mode & MTU HC (-mtu %d)", t.HCMTU)
	}
	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	lowBtn := "⚡ Low Ping"
	balBtn := "⚖️ Balanced"
	maxBtn := "🚀 Max Speed"
	switch t.Preset {
	case "lowping":
		lowBtn = "✅ Low Ping"
	case "balanced":
		balBtn = "✅ Balanced"
	case "maxspeed":
		maxBtn = "✅ Max Speed"
	}

	ftLine := "⚪ Nonaktif"
	ftBtnLabel := "🚀 Tuning 1FTunnel (sc-fast22)"
	if resp.FTEnabled {
		ftLine = format1FTBadge(resp.FTTuning)
		lockTag := "Lock OFF"
		if resp.FTTuning.AppLock {
			lockTag = "Lock ON"
		}
		ftBtnLabel = fmt.Sprintf("🚀 Tuning 1FTunnel (MTU %d • %s)", resp.FTTuning.MTU, lockTag)
	}
	kernelLine := formatKernelBadge(resp.Kernel)
	kernelBtnLabel := formatKernelButtonLabel(resp.Kernel)

	text := fmt.Sprintf(
		"%s🛠 <b>TUNING PERFORMA — %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🎯 Preset Utama : <b>%s</b>\n"+
			"• ⚡ Sesi KCP Live : <b>%d sesi</b>\n"+
			"• 📱 HTTP Custom : %s\n"+
			"• 🚀 1FTunnel : %s\n"+
			"• 🧬 Kernel Sysctl : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"📡 <b>Server Utama (MaxDNS / DeemXray / DnsVlessL • Engine v4.1)</b>\n"+
			"• Batas UDP (Cap) : <b>%d B</b>\n"+
			"• KCP Window : <b>%d</b>\n"+
			"• Piggyback ACK : <b>%d ms</b>\n"+
			"• KCP Interval : <b>%d ms</b>\n"+
			"• Congestion Ctrl : <b>%s</b>\n"+
			"• smux Frame : <b>%d B</b>\n"+
			"<i>Perubahan Server Utama berlaku live tanpa restart &amp; tidak menyentuh HC maupun 1FTunnel.</i>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Pilih preset, ubah parameter Server Utama, atur <b>HC</b>, <b>1FTunnel</b>, atau <b>Kernel Sysctl</b>:",
		noticeBlock,
		html.EscapeString(srv.Name),
		formatTuningPresetLabel(t.Preset),
		resp.LiveKCPSessions,
		hcLine,
		ftLine,
		kernelLine,
		t.UDPCap,
		t.KCPWindow,
		t.PiggybackAckMs,
		t.KCPIntervalMs,
		ncText,
		t.SmuxFrameSize,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: lowBtn, CallbackData: "a:tune:p:lowping"},
				{Text: balBtn, CallbackData: "a:tune:p:balanced"},
				{Text: maxBtn, CallbackData: "a:tune:p:maxspeed"},
			},
			{
				{Text: hcBtnLabel, CallbackData: "a:tune:hc"},
			},
			{
				{Text: ftBtnLabel, CallbackData: "a:tune:1ft"},
			},
			{
				{Text: kernelBtnLabel, CallbackData: "a:tune:kernel"},
			},
			{
				{Text: fmt.Sprintf("📡 UDP Cap (%d)", t.UDPCap), CallbackData: "a:tune:e:udpCap"},
				{Text: fmt.Sprintf("🪟 Window (%d)", t.KCPWindow), CallbackData: "a:tune:e:kcpWindow"},
			},
			{
				{Text: fmt.Sprintf("⏱ ACK (%dms)", t.PiggybackAckMs), CallbackData: "a:tune:e:piggybackAckMs"},
				{Text: fmt.Sprintf("🔁 Interval (%dms)", t.KCPIntervalMs), CallbackData: "a:tune:e:kcpIntervalMs"},
			},
			{
				{Text: fmt.Sprintf("📦 smux (%dB)", t.SmuxFrameSize), CallbackData: "a:tune:e:smuxFrameSize"},
			},
			{
				{Text: ncBtnText, CallbackData: ncBtnCB},
			},
			{
				{Text: "🔄 Restart Server & HC", CallbackData: "a:tune:restart"},
			},
			{
				{Text: "📖 Panduan Parameter", CallbackData: "a:tune:guide"},
				{Text: "♻️ Reset Default", CallbackData: "a:tune:reset"},
			},
			{
				{Text: "🔄 Refresh", CallbackData: "a:tune"},
				{Text: "🔙 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	if sw := b.serverSwitchRow("tune"); sw != nil {
		kb.InlineKeyboard = append(kb.InlineKeyboard[:len(kb.InlineKeyboard)-1], sw, kb.InlineKeyboard[len(kb.InlineKeyboard)-1])
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminHCTuning(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	var resp struct {
		Tuning    RuntimeTuningView `json:"tuning"`
		HCEnabled bool              `json:"hcEnabled"`
	}
	if err := b.callAdminAPI(adminID, http.MethodGet, "/api/tuning", nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat setelan HTTP Custom:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Tuning", CallbackData: "a:tune"}}}},
		)
		return
	}

	t := resp.Tuning
	isCustom := strings.EqualFold(strings.TrimSpace(t.HCMTUMode), "custom")
	modeDetail := "🟢 <b>Mode Polos v4.7</b> <i>(berjalan tanpa flag -mtu, 100% identik v4.7)</i>"
	plainBtn := "✅ Mode Polos v4.7 (Aktif)"
	if isCustom {
		modeDetail = fmt.Sprintf("🔧 <b>Mode Custom</b> (<code>-mtu %d</code>)", t.HCMTU)
		plainBtn = "🟢 Kembali ke Mode Polos v4.7 (Tanpa -mtu)"
	}
	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	text := fmt.Sprintf(
		"%s📱 <b>MODE &amp; MTU HTTP CUSTOM (hc-slowdns)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📌 Mode Aktif : %s\n"+
			"• 📏 MTU Custom : <b>Bebas (≥ 1 B)</b> <i>(saran ideal: 950–1000 seluler / 1232 Wi-Fi)</i>\n"+
			"• 🔒 Isolasi : <i>Terpisah penuh dari Server Utama &amp; kernel tetap standar Ubuntu.</i>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"💡 <b>Saran Pemilihan MTU HC:</b>\n"+
			"• 🟢 <b>Mode Polos (v4.7)</b> ⭐ — Paling direkomendasikan bila HC sudah stabil (tanpa <code>-mtu</code>).\n"+
			"• 🔧 <b><code>950 – 1000</code></b> ⭐ — Saran terbaik untuk Custom di kartu seluler bila ping loncat / paket &gt;1050 B sering drop.\n"+
			"• 🛡️ <b><code>850 – 900</code></b> — Untuk resolver ketat / sinyal lemah (prioritas anti-putus).\n"+
			"• 🚀 <b><code>1100 – 1232</code></b> — Speed maksimal bila resolver mendukung penuh / Wi-Fi.\n"+
			"• ⚠️ <b><code>&lt;800</code> atau <code>&gt;1232</code></b> — Jarang disarankan (terlalu pelan / rawan drop).\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"<i>Catatan: Mengubah Mode/MTU HC me-restart <code>dns-vless-hc</code> ±1 detik saja (MaxDNS/DeemXray/DnsVlessL tidak putus).</i>",
		noticeBlock,
		modeDetail,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: plainBtn, CallbackData: "a:tune:hc:plain"},
			},
			{
				{Text: "850", CallbackData: "a:tune:hc:set:850"},
				{Text: "900", CallbackData: "a:tune:hc:set:900"},
				{Text: "950", CallbackData: "a:tune:hc:set:950"},
			},
			{
				{Text: "1000 ⭐", CallbackData: "a:tune:hc:set:1000"},
				{Text: "1100", CallbackData: "a:tune:hc:set:1100"},
				{Text: "1232", CallbackData: "a:tune:hc:set:1232"},
			},
			{
				{Text: "✏️ Ketik MTU Bebas (Tanpa Batas)", CallbackData: "a:tune:e:hcMTU"},
			},
			{
				{Text: "🔙 Kembali ke Tuning", CallbackData: "a:tune"},
				{Text: "🏠 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) applyAdminHCTuning(chatID, msgID int64, adminID int64, payload map[string]any) {
	var res struct {
		Tuning            RuntimeTuningView `json:"tuning"`
		HCReloadTriggered bool              `json:"hcReloadTriggered"`
		HCEnabled         bool              `json:"hcEnabled"`
	}
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/tuning", payload, &res); err != nil {
		b.showAdminHCTuning(chatID, msgID, adminID, "❌ Gagal mengubah setelan HC: <code>"+html.EscapeString(err.Error())+"</code>")
		return
	}
	var notice string
	if !res.HCReloadTriggered {
		notice = "ℹ️ <b>Setelan HC sudah pada nilai yang sama</b> (service tidak di-restart)."
	} else if strings.EqualFold(res.Tuning.HCMTUMode, "plain") {
		if res.HCEnabled {
			notice = "🟢 <b>HC kembali ke Mode Polos v4.7 (tanpa -mtu)!</b> Auto-reload ±1 detik."
		} else {
			notice = "🟢 <b>Mode Polos v4.7 disimpan</b> ke <code>hc.env</code>."
		}
	} else {
		if res.HCEnabled {
			notice = fmt.Sprintf("🔧 <b>HC Custom -mtu %d aktif!</b> Auto-reload <code>dns-vless-hc</code> ±1 detik.", res.Tuning.HCMTU)
		} else {
			notice = fmt.Sprintf("🔧 <b>HC Custom -mtu %d disimpan</b> ke <code>hc.env</code>.", res.Tuning.HCMTU)
		}
	}
	b.showAdminHCTuning(chatID, msgID, adminID, notice)
}

func format1FTBadge(t OneFTTuningView) string {
	lockTxt := "Lock OFF"
	if t.AppLock {
		lockTxt = "🔒 Lock ON"
	}
	mtu := t.MTU
	if mtu <= 0 {
		mtu = 1232
	}
	win := t.KCPWindow
	if win <= 0 {
		win = 2048
	}
	return fmt.Sprintf("🟢 sc-fast22 (<code>MTU %d • Win %d • %s</code>)", mtu, win, lockTxt)
}

func format1FTPresetLabel(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "stable":
		return "🛡️ Stabil Seluler (MTU 1000 / Win 1024)"
	case "balanced":
		return "⚖️ Balanced (Default sc-fast22)"
	case "maxspeed":
		return "🚀 Max Speed (Win 4096 / Q 4096)"
	default:
		return "🎛 Custom"
	}
}

func format1FTUDPRcvBufShort(b int) string {
	if b <= 0 {
		return "OS"
	}
	if b >= 1024*1024 {
		if b%(1024*1024) == 0 {
			return fmt.Sprintf("%dMB", b/(1024*1024))
		}
		return fmt.Sprintf("%.1fMB", float64(b)/(1024.0*1024.0))
	}
	if b >= 1024 && b%1024 == 0 {
		return fmt.Sprintf("%dKB", b/1024)
	}
	return fmt.Sprintf("%dB", b)
}

func format1FTUDPRcvBufDetail(b int) string {
	if b <= 0 {
		return "0 (Ikut Default OS)"
	}
	if b >= 1024*1024 {
		if b%(1024*1024) == 0 {
			return fmt.Sprintf("%d MB (%d B)", b/(1024*1024), b)
		}
		return fmt.Sprintf("%.1f MB (%d B)", float64(b)/(1024.0*1024.0), b)
	}
	if b >= 1024 && b%1024 == 0 {
		return fmt.Sprintf("%d KB (%d B)", b/1024, b)
	}
	return fmt.Sprintf("%d B", b)
}

func parse1FTUDPRcvBufInput(raw string) (int, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, ",", ".")
	if s == "" {
		return 0, fmt.Errorf("input kosong")
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "MB"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "KB"):
		mult = 1024
		s = strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "K"):
		mult = 1024
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	if mult == 1.0 {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("harus angka bulat >= 0")
		}
		return n, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, fmt.Errorf("nilai ukuran buffer tidak valid")
	}
	res := math.Round(f * mult)
	if res > float64(math.MaxInt32) {
		return 0, fmt.Errorf("nilai terlalu besar")
	}
	return int(res), nil
}

func (b *Bot) showAdmin1FTTuning(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	var resp struct {
		FTEnabled   bool            `json:"ftEnabled"`
		FTDomain    string          `json:"ftDomain"`
		FTPublicKey string          `json:"ftPublicKey"`
		Tuning      OneFTTuningView `json:"tuning"`
	}
	if err := b.callAdminAPI(adminID, http.MethodGet, "/api/system/1ft", nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat setelan 1FTunnel:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Tuning", CallbackData: "a:tune"}}}},
		)
		return
	}

	t := resp.Tuning
	statusLine := "⚪ Nonaktif (pasang dengan: <code>sudo dns-vlessctl 1ft-install</code>)"
	if resp.FTEnabled {
		statusLine = fmt.Sprintf("🟢 Aktif (<code>%s</code>)", html.EscapeString(resp.FTDomain))
	}
	ackText := "AKTIF (1 • Respons Cepat)"
	ackBtn := "⚡ ACK NoDelay: ON (1)"
	ackCB := "a:tune:1ft:ack:0"
	if !t.KCPAckNoDelay {
		ackText = "MATI (0 • Hemat Paket)"
		ackBtn = "⚡ ACK NoDelay: OFF (0)"
		ackCB = "a:tune:1ft:ack:1"
	}
	lockText := "⚪ MATI (Semua versi 1FTunnel)"
	lockBtn := "🔓 App Lock: MATI (Klik untuk ON)"
	lockCB := "a:tune:1ft:applock:1"
	if t.AppLock {
		lockText = "🔒 AKTIF (Khusus 1FTunnel 0.7.22+)"
		lockBtn = "🔒 App Lock: AKTIF (Klik untuk OFF)"
		lockCB = "a:tune:1ft:applock:0"
	}
	stBtn := "🛡️ Stabil"
	balBtn := "⚖️ Balanced"
	maxBtn := "🚀 Max Speed"
	switch strings.ToLower(strings.TrimSpace(t.Preset)) {
	case "stable":
		stBtn = "✅ Stabil"
	case "balanced":
		balBtn = "✅ Balanced"
	case "maxspeed":
		maxBtn = "✅ Max Speed"
	}
	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	text := fmt.Sprintf(
		"%s🚀 <b>TUNING 1FTUNNEL STANDALONE (sc-fast22)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📡 Status Relay : %s\n"+
			"• 🎯 Preset 1FT : <b>%s</b>\n"+
			"• 📏 MTU DNS : <b>%d B</b> <i>(saran ideal: 1000–1232)</i>\n"+
			"• 🪟 KCP Window : <b>%d</b> <i>(saran ideal: 2048–4096)</i>\n"+
			"• 📦 Record Queue : <b>%d</b> <i>(saran ideal: 2048–4096)</i>\n"+
			"• 🔁 KCP Interval : <b>%d ms</b> <i>(saran ideal: 10 ms)</i>\n"+
			"• ⚡ ACK NoDelay : <b>%s</b>\n"+
			"• 📶 UDP RcvBuf : <b>%s</b> <i>(saran ideal: 2–4 MB)</i>\n"+
			"• 🔒 App Lock : <b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"<i>🔒 Isolasi Penuh: Perubahan di sini hanya me-restart <code>dns-vless-1ft</code> (±1 detik) dan <b>tidak pernah mengganggu Server Utama maupun HTTP Custom</b>.</i>",
		noticeBlock,
		statusLine,
		format1FTPresetLabel(t.Preset),
		t.MTU,
		t.KCPWindow,
		t.RecordQueue,
		t.KCPInterval,
		ackText,
		format1FTUDPRcvBufDetail(t.UDPRcvBuf),
		lockText,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: stBtn, CallbackData: "a:tune:1ft:p:stable"},
				{Text: balBtn, CallbackData: "a:tune:1ft:p:balanced"},
				{Text: maxBtn, CallbackData: "a:tune:1ft:p:maxspeed"},
			},
			{
				{Text: fmt.Sprintf("📏 MTU (%d)", t.MTU), CallbackData: "a:tune:1ft:e:mtu"},
				{Text: fmt.Sprintf("🪟 Window (%d)", t.KCPWindow), CallbackData: "a:tune:1ft:e:kcpWindow"},
			},
			{
				{Text: fmt.Sprintf("📦 Queue (%d)", t.RecordQueue), CallbackData: "a:tune:1ft:e:recordQueue"},
				{Text: fmt.Sprintf("🔁 Interval (%dms)", t.KCPInterval), CallbackData: "a:tune:1ft:e:kcpInterval"},
			},
			{
				{Text: fmt.Sprintf("📶 RcvBuf (%s)", format1FTUDPRcvBufShort(t.UDPRcvBuf)), CallbackData: "a:tune:1ft:e:udpRcvBuf"},
				{Text: ackBtn, CallbackData: ackCB},
			},
			{
				{Text: lockBtn, CallbackData: lockCB},
			},
			{
				{Text: "♻️ Reset Default", CallbackData: "a:tune:1ft:reset"},
			},
			{
				{Text: "🔙 Kembali ke Tuning", CallbackData: "a:tune"},
				{Text: "🏠 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) confirmAdmin1FTTuningReset(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	text := "♻️ <b>KONFIRMASI RESET DEFAULT 1FTUNNEL</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Seluruh parameter <b>1FTunnel (sc-fast22)</b> akan dikembalikan ke <b>Default Resmi</b>:\n\n" +
		"• 📏 MTU DNS : <b>1232 B</b>\n" +
		"• 🪟 KCP Window : <b>2048</b>\n" +
		"• 📦 Record Queue : <b>2048</b>\n" +
		"• 🔁 KCP Interval : <b>10 ms</b>\n" +
		"• ⚡ ACK NoDelay : <b>AKTIF (1)</b>\n" +
		"• 📶 UDP RcvBuf : <b>2 MB (2097152 B)</b>\n" +
		"• 🔒 App Lock : <b>MATI (off)</b>\n\n" +
		"<i>Server Utama, HTTP Custom, Kernel Sysctl, dan RAM &amp; CPU tidak akan diubah atau di-restart.</i>\n" +
		"Lanjutkan reset 1FTunnel ke Default?"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Reset Default", CallbackData: "a:tune:1ft:reset:yes"},
				{Text: "❌ Batal", CallbackData: "a:tune:1ft"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) applyAdmin1FTTuning(chatID, msgID int64, adminID int64, payload map[string]any) {
	var res struct {
		Tuning          OneFTTuningView `json:"tuning"`
		ReloadTriggered bool            `json:"reloadTriggered"`
		FTEnabled       bool            `json:"ftEnabled"`
	}
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/system/1ft", payload, &res); err != nil {
		b.showAdmin1FTTuning(chatID, msgID, adminID, "❌ Gagal mengubah setelan 1FTunnel: <code>"+html.EscapeString(err.Error())+"</code>")
		return
	}
	_, isReset := payload["reset"]
	var notice string
	if !res.ReloadTriggered {
		if isReset {
			notice = "ℹ️ <b>Setelan 1FTunnel sudah pada nilai Default sc-fast22</b> (service tidak di-restart)."
		} else {
			notice = "ℹ️ <b>Setelan 1FTunnel sudah pada nilai yang sama</b> (service tidak di-restart)."
		}
	} else if isReset {
		if res.FTEnabled {
			notice = "♻️ <b>1FTunnel berhasil direset ke Default sc-fast22!</b> Auto-reload <code>dns-vless-1ft</code> ±1 detik (Utama &amp; HC tidak terganggu)."
		} else {
			notice = "♻️ <b>1FTunnel berhasil direset ke Default sc-fast22</b> di <code>1ft.env</code>."
		}
	} else if res.FTEnabled {
		notice = "✅ <b>Setelan 1FTunnel disimpan ke <code>1ft.env</code>!</b> Auto-reload <code>dns-vless-1ft</code> ±1 detik (Utama &amp; HC tidak terganggu)."
	} else {
		notice = "✅ <b>Setelan 1FTunnel disimpan ke <code>1ft.env</code>.</b>"
	}
	b.showAdmin1FTTuning(chatID, msgID, adminID, notice)
}

func (b *Bot) promptAdmin1FTTuningField(chatID, msgID int64, adminID int64, field string) {
	var title, desc string
	var rows [][]tgButton
	switch field {
	case "mtu":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_1ft_mtu"})
		title = "📏 UBAH MTU 1FTUNNEL"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1</b>) untuk flag <code>-mtu</code> pada <code>dns-vless-1ft-bin</code>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>1232</code> ⭐ : Default resmi sc-fast22 (speed &amp; stabilitas optimal).\n" +
			"• <code>950 – 1000</code> : Alternatif jika resolver seluler membuang paket &gt;1050 B."
		rows = [][]tgButton{
			{
				{Text: "950", CallbackData: "a:tune:1ft:set:mtu:950"},
				{Text: "1000", CallbackData: "a:tune:1ft:set:mtu:1000"},
				{Text: "1232 ⭐", CallbackData: "a:tune:1ft:set:mtu:1232"},
			},
		}
	case "kcpWindow":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_1ft_kcpWindow"})
		title = "🪟 UBAH KCP WINDOW 1FTUNNEL"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1</b>) untuk <code>SLOWDNS_KCP_WINDOW</code>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>1024</code> : Hemat RAM / anti-jitter.\n" +
			"• <code>2048</code> ⭐ : Default resmi VPS 1–2 Core.\n" +
			"• <code>3072 – 4096</code> : VPS 2–4 Core (100+ user / speed tinggi)."
		rows = [][]tgButton{
			{
				{Text: "1024", CallbackData: "a:tune:1ft:set:kcpWindow:1024"},
				{Text: "2048 ⭐", CallbackData: "a:tune:1ft:set:kcpWindow:2048"},
			},
			{
				{Text: "3072", CallbackData: "a:tune:1ft:set:kcpWindow:3072"},
				{Text: "4096", CallbackData: "a:tune:1ft:set:kcpWindow:4096"},
			},
		}
	case "recordQueue":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_1ft_recordQueue"})
		title = "📦 UBAH RECORD QUEUE 1FTUNNEL"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1</b>) untuk flag <code>-record-queue</code>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>1024</code> : Ringan.\n" +
			"• <code>2048</code> ⭐ : Default resmi sc-fast22.\n" +
			"• <code>4096</code> : Untuk trafik padat banyak user."
		rows = [][]tgButton{
			{
				{Text: "1024", CallbackData: "a:tune:1ft:set:recordQueue:1024"},
				{Text: "2048 ⭐", CallbackData: "a:tune:1ft:set:recordQueue:2048"},
				{Text: "4096", CallbackData: "a:tune:1ft:set:recordQueue:4096"},
			},
		}
	case "kcpInterval":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_1ft_kcpInterval"})
		title = "🔁 UBAH KCP INTERVAL 1FTUNNEL (MS)"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1 ms</b>) untuk <code>SLOWDNS_KCP_INTERVAL</code>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>10 ms</code> ⭐ : Default resmi sc-fast22 (respons cepat &amp; ping paling rendah).\n" +
			"• <code>15–20 ms</code> : Moderat.\n" +
			"• <code>30–50 ms</code> : Hemat CPU di VPS padat.\n" +
			"<i>(Catatan: rentang native binary sc-fast22 adalah 10–50 ms.)</i>"
		rows = [][]tgButton{
			{
				{Text: "10 ms ⭐", CallbackData: "a:tune:1ft:set:kcpInterval:10"},
				{Text: "15 ms", CallbackData: "a:tune:1ft:set:kcpInterval:15"},
				{Text: "20 ms", CallbackData: "a:tune:1ft:set:kcpInterval:20"},
			},
			{
				{Text: "30 ms", CallbackData: "a:tune:1ft:set:kcpInterval:30"},
				{Text: "40 ms", CallbackData: "a:tune:1ft:set:kcpInterval:40"},
				{Text: "50 ms", CallbackData: "a:tune:1ft:set:kcpInterval:50"},
			},
		}
	case "udpRcvBuf":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_1ft_udpRcvBuf"})
		title = "📶 UBAH UDP RCVBUF 1FTUNNEL"
		desc = "Bebas masukkan ukuran buffer <code>SLOWDNS_UDP_RCVBUF</code> dalam <b>byte</b> (<code>≥ 0</code>) atau satuan <code>KB</code>/<code>MB</code> (contoh: <code>2097152</code>, <code>4MB</code>, <code>512KB</code>, atau <code>0</code>).\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>2 MB</code> ⭐ : Default resmi sc-fast22 (ideal dengan Kernel <i>Setelan Ideal</i>).\n" +
			"• <code>4 MB</code> : Preset Max Speed / trafik 100+ user.\n" +
			"• <code>8 MB</code> : Plafon maksimal Kernel <i>Setelan Ideal</i>.\n" +
			"• <code>0</code> : Ikut <code>rmem_default</code> OS (208 KB di Default/Ideal).\n" +
			"<i>(Catatan: ukuran aktif dibatasi plafon <code>rmem_max</code> Kernel Sysctl.)</i>"
		rows = [][]tgButton{
			{
				{Text: "0 (Ikut OS)", CallbackData: "a:tune:1ft:set:udpRcvBuf:0"},
				{Text: "2 MB ⭐", CallbackData: "a:tune:1ft:set:udpRcvBuf:2097152"},
			},
			{
				{Text: "4 MB", CallbackData: "a:tune:1ft:set:udpRcvBuf:4194304"},
				{Text: "8 MB", CallbackData: "a:tune:1ft:set:udpRcvBuf:8388608"},
				{Text: "16 MB", CallbackData: "a:tune:1ft:set:udpRcvBuf:16777216"},
			},
		}
	default:
		b.showAdmin1FTTuning(chatID, msgID, adminID, "")
		return
	}
	rows = append(rows, []tgButton{{Text: "❌ Batal", CallbackData: "a:tune:1ft"}})
	text := fmt.Sprintf("<b>%s</b>\n━━━━━━━━━━━━━━━━━━━━\n%s", title, desc)
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func formatKernelBufferShort(b int64) string {
	if b <= 0 {
		return "-"
	}
	if b >= 1024*1024 {
		mb := float64(b) / (1024.0 * 1024.0)
		if mb == float64(int64(mb)) {
			return fmt.Sprintf("%d MB", int64(mb))
		}
		return fmt.Sprintf("%.1f MB", mb)
	}
	return fmt.Sprintf("%d KB", b/1024)
}

func formatKernelBadge(k KernelStatusView) string {
	switch k.Profile {
	case "default":
		return "🐧 <b>Default Ubuntu</b> <i>(cubic, fq_codel, 208 KB)</i>"
	case "ideal":
		return "⭐ <b>Setelan Ideal (Sweet Spot)</b> <i>(bbr, fq, 208 KB / 8 MB)</i>"
	case "hard":
		return "🔥 <b>Setelan Hard</b> <i>(bbr, fq, 4 MB / 16 MB)</i>"
	default:
		cc := k.TCPCC
		if cc == "" {
			cc = "-"
		}
		qd := k.Qdisc
		if qd == "" {
			qd = "-"
		}
		return fmt.Sprintf("🎛 <b>Custom</b> <i>(%s, %s, %s / %s)</i>",
			html.EscapeString(cc), html.EscapeString(qd),
			formatKernelBufferShort(k.RmemDefault), formatKernelBufferShort(k.RmemMax))
	}
}

func formatKernelButtonLabel(k KernelStatusView) string {
	switch k.Profile {
	case "default":
		return "🧬 Kernel Sysctl (Default Ubuntu)"
	case "ideal":
		return "🧬 Kernel Sysctl (Setelan Ideal ⭐)"
	case "hard":
		return "🧬 Kernel Sysctl (Setelan Hard)"
	default:
		return "🧬 Kernel Sysctl (Pilih Profil)"
	}
}

func (b *Bot) showAdminKernelTuning(chatID, msgID int64, adminID int64, notice string) {
	b.clearPending(adminID)
	var resp struct {
		Kernel KernelStatusView `json:"kernel"`
	}
	if err := b.callAdminAPI(adminID, http.MethodGet, "/api/system/kernel", nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat setelan Kernel Sysctl:\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali ke Tuning", CallbackData: "a:tune"}}}},
		)
		return
	}

	k := resp.Kernel
	cc := k.TCPCC
	if cc == "" {
		cc = "-"
	}
	qd := k.Qdisc
	if qd == "" {
		qd = "-"
	}
	fileLine := "🟢 Tidak ada file sysctl <i>(Bersih)</i>"
	if k.SysctlFileFound {
		fileLine = "📄 Aktif di <code>/etc/sysctl.d/99-slowdns-kernel.conf</code> <i>(tahan reboot)</i>"
	}
	noticeBlock := ""
	if strings.TrimSpace(notice) != "" {
		noticeBlock = notice + "\n━━━━━━━━━━━━━━━━━━━━\n"
	}

	defBtn := "🐧 Default Ubuntu"
	idealBtn := "⭐ Setelan Ideal (Sweet Spot)"
	hardBtn := "🔥 Setelan Hard"
	switch k.Profile {
	case "default":
		defBtn = "✅ Default Ubuntu"
	case "ideal":
		idealBtn = "✅ Setelan Ideal (Sweet Spot) ⭐"
	case "hard":
		hardBtn = "✅ Setelan Hard"
	}

	text := fmt.Sprintf(
		"%s🧬 <b>TUNING KERNEL SYSCTL VPS</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📌 Profil Aktif : %s\n"+
			"• 🔀 TCP / Qdisc : <code>%s</code> / <code>%s</code>\n"+
			"• 📦 Buffer Default : <code>%s</code> (rmem) | <code>%s</code> (wmem)\n"+
			"• 📦 Buffer Max : <code>%s</code> (rmem) | <code>%s</code> (wmem)\n"+
			"• 💾 File Sysctl : %s\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"📋 <b>Pilihan Profil Kernel:</b>\n\n"+
			"1️⃣ <b>Default Ubuntu (Tanpa File sysctl)</b>\n"+
			"   <code>cubic, fq_codel, buffer 208 KB</code>\n"+
			"   <i>Standar murni bawaan Ubuntu tanpa file sysctl tambahan, paling hemat RAM.</i>\n\n"+
			"2️⃣ <b>Setelan Ideal (Sweet Spot • Default) ⭐</b>\n"+
			"   <code>bbr, fq, default 208 KB / max 8 MB</code>\n"+
			"   <i>Default &amp; rekomendasi terbaik: TCP keluar hemat 208 KB bebas bufferbloat, UDP utama 1 MB (v4.1), relay HC tetap 4 MB.</i>\n\n"+
			"3️⃣ <b>Setelan Hard</b>\n"+
			"   <code>bbr, fq, default 4 MB / max 16 MB</code>\n"+
			"   <i>Profil agresif: buffer awal 4 MB &amp; max 16 MB untuk puncak speed tinggi.</i>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"<i>Berlaku live langsung di RAM &amp; permanen saat reboot tanpa restart VPN maupun mengganggu HTTP Custom.</i>",
		noticeBlock,
		formatKernelBadge(k),
		html.EscapeString(cc), html.EscapeString(qd),
		formatKernelBufferShort(k.RmemDefault), formatKernelBufferShort(k.WmemDefault),
		formatKernelBufferShort(k.RmemMax), formatKernelBufferShort(k.WmemMax),
		fileLine,
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: defBtn, CallbackData: "a:tune:kernel:set:default"},
			},
			{
				{Text: idealBtn, CallbackData: "a:tune:kernel:set:ideal"},
			},
			{
				{Text: hardBtn, CallbackData: "a:tune:kernel:set:hard"},
			},
			{
				{Text: "🔄 Restart Server & HC", CallbackData: "a:tune:restart"},
			},
			{
				{Text: "🔄 Refresh Live", CallbackData: "a:tune:kernel"},
				{Text: "🔙 Kembali ke Tuning", CallbackData: "a:tune"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) applyAdminKernelTuning(chatID, msgID int64, adminID int64, profile string) {
	var res struct {
		Status  string           `json:"status"`
		Profile string           `json:"profile"`
		Kernel  KernelStatusView `json:"kernel"`
	}
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/system/kernel", map[string]any{"profile": profile}, &res); err != nil {
		b.showAdminKernelTuning(chatID, msgID, adminID, "❌ Gagal mengubah profil kernel: <code>"+html.EscapeString(err.Error())+"</code>")
		return
	}
	var label string
	switch res.Profile {
	case "default":
		label = "🐧 Default Ubuntu (cubic, fq_codel, buffer 208 KB • tanpa file sysctl)"
	case "ideal":
		label = "⭐ Setelan Ideal / Sweet Spot (bbr, fq, default 208 KB / max 8 MB)"
	case "hard":
		label = "🔥 Setelan Hard (bbr, fq, default 4 MB / max 16 MB)"
	default:
		label = res.Profile
	}
	b.showAdminKernelTuning(chatID, msgID, adminID, "✅ <b>Profil Kernel diterapkan live:</b> "+label)
}

func (b *Bot) showAdminTuningGuide(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	text := "📖 <b>PANDUAN PARAMETER TUNING &amp; MTU</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"<i>Panduan mengatur <b>Ping Kecil (Browsing/Game)</b> vs <b>Speed Kencang (Download/Streaming)</b>.</i>\n\n" +
		"📡 <b>1. SERVER UTAMA (MaxDNS / DeemXray / DnsVlessL • Engine v4.1)</b>\n\n" +
		"📡 <b>Batas UDP (<code>UDP Cap</code>)</b> — Default <code>1232 B (v4.1)</code> | Rentang <code>512–1232</code>\n" +
		"• ⭐ <b>1232 (Default v4.1):</b> Budget penuh tanpa potong paket (2×480B muat utuh).\n" +
		"• ⬇️ <b>950–1024:</b> Hanya jika resolver operator ketat membuang paket &gt;1050 B.\n\n" +
		"🪟 <b>KCP Window (<code>window</code>)</b> — Default <code>8192 (v4.1)</code> | Rentang <code>32–8192</code>\n" +
		"• ⭐ <b>8192 (Default v4.1):</b> Plain (DeemXray/DnsVlessL) penuh 8192 &amp; Noise (MaxDNS) otomatis 4096.\n" +
		"• ⬇️ <b>512–1024:</b> Lebih hemat memori saat ratusan sesi aktif bersamaan.\n\n" +
		"⏱ <b>Piggyback ACK Wait</b> — Default <code>0 ms (200µs v4.1)</code> | Rentang <code>0–20 ms</code>\n" +
		"• ⭐ <b>0 ms (Default v4.1):</b> Worker langsung membalas (tunggu 0,2 ms saja) → <b>ping kecil &amp; bebas antre</b>.\n" +
		"• ⚠️ <b>&gt;0 ms:</b> Menahan worker lebih lama — hanya untuk uji coba khusus.\n\n" +
		"🔁 <b>KCP Interval</b> — Default <code>10 ms (v4.1)</code> | Rentang <code>10–40 ms</code>\n" +
		"• ⭐ <b>10 ms (Default v4.1):</b> Respons &amp; deteksi ACK paling cepat (ping rendah).\n" +
		"• ⬆️ <b>20–40 ms:</b> Lebih lambat, sedikit hemat CPU di VPS sangat padat.\n\n" +
		"🚦 <b>Congestion Ctrl (<code>nc</code>)</b> — Default <code>1 (Mati)</code>\n" +
		"• 🛡️ <b><code>nc=0</code> (Aktif):</b> Mengerem otomatis saat macet → ping terjaga.\n" +
		"• 🚀 <b><code>nc=1</code> (Mati):</b> Memompa penuh → speed lebih ngebut.\n\n" +
		"📦 <b>smux Frame</b> — Default <code>2048 B</code> | Rentang <code>1024–8192 B</code>\n" +
		"• ⬇️ <b>1–2 KB:</b> Ping &amp; buka web paling responsif.\n" +
		"• ⬆️ <b>4–8 KB:</b> Unduhan file besar sedikit lebih efisien.\n\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"📱 <b>2. HTTP CUSTOM (<code>hc-slowdns</code>) — DUAL MODE</b>\n" +
		"• 🟢 <b>Mode Polos v4.7 (Default ⭐):</b> Tanpa flag <code>-mtu</code>, kernel tetap standar Ubuntu (paling stabil).\n" +
		"• 🔧 <b>Mode Custom <code>-mtu</code> (<code>512–1400</code>):</b>\n" +
		"  – <b>950–1000 ⭐:</b> Saran terbaik untuk seluler anti-drop.\n" +
		"  – <b>850–900:</b> Resolver ketat / sinyal lemah.\n" +
		"  – <b>1100–1232:</b> Resolver longgar / Wi-Fi (speed max).\n" +
		"• ⚡ <b>Path Default Link Bot:</b> <code>/vless?ed=2048</code> (HC &amp; 1FTunnel).\n\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"🚀 <b>3. 1FTUNNEL STANDALONE (<code>dnstt sc-fast22</code>)</b>\n" +
		"• ⚖️ <b>Balanced (Default ⭐):</b> <code>MTU 1232, Window 2048, Queue 2048, Interval 10ms, ACK NoDelay ON, RcvBuf 2 MB</code>.\n" +
		"• 🛡️ <b>Stabil Seluler:</b> <code>MTU 1000, Window 1024</code> bila resolver memotong paket &gt;1050 B.\n" +
		"• 📶 <b>UDP RcvBuf:</b> Saran <code>2–4 MB</code> (mengikuti plafon <code>rmem_max</code> Kernel Sysctl).\n" +
		"• 🔒 <b>App Lock:</b> Aktifkan (ON) jika semua user memakai 1FTunnel <code>0.7.22+</code> agar menolak klien lain.\n\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"🧬 <b>4. KERNEL SYSCTL VPS (LIVE TANPA RESTART)</b>\n" +
		"• 🐧 <b>Default Ubuntu (Tanpa File sysctl):</b> <code>cubic, fq_codel, buffer 208 KB</code> — bawaan murni Ubuntu.\n" +
		"• ⭐ <b>Setelan Ideal (Sweet Spot • Default):</b> <code>bbr, fq, default 208 KB / max 8 MB</code> — aktif otomatis saat instal &amp; update (TCP ringan 208 KB, UDP utama 1 MB, HC relay 4 MB).\n" +
		"• 🔥 <b>Setelan Hard:</b> <code>bbr, fq, default 4 MB / max 16 MB</code> — profil agresif (bisa diganti kapan saja di Bot)."

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "📱 Atur Mode & MTU HC", CallbackData: "a:tune:hc"},
				{Text: "🛠 Kembali ke Tuning", CallbackData: "a:tune"},
			},
			{
				{Text: "🔙 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) confirmAdminTuningReset(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	text := "♻️ <b>KONFIRMASI RESET DEFAULT (SERVER UTAMA)</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Parameter <b>Server Utama</b> akan dikembalikan ke <b>Default v4.1-strict</b>:\n\n" +
		"• 📡 Batas UDP Utama : <b>1232 B</b>\n" +
		"• 🪟 KCP Window : <b>8192 (Plain 8192 / Noise 4096)</b>\n" +
		"• ⏱ Piggyback ACK : <b>0 ms (200µs v4.1)</b>\n" +
		"• 🔁 KCP Interval : <b>10 ms</b>\n" +
		"• 🚦 Congestion Ctrl : <b>Mati (nc=1)</b>\n" +
		"• 📦 smux Frame : <b>2048 B (2 KB)</b>\n\n" +
		"<i>HTTP Custom, 1FTunnel, Kernel Sysctl, dan RAM &amp; CPU tidak akan diubah atau di-restart.</i>\n" +
		"Lanjutkan Reset Default?"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Reset Default", CallbackData: "a:tune:reset:yes"},
				{Text: "❌ Batal", CallbackData: "a:tune"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) applyAdminTuning(chatID, msgID int64, adminID int64, payload map[string]any) {
	var res struct {
		Tuning          RuntimeTuningView `json:"tuning"`
		LiveKCPSessions int               `json:"liveKCPSessions"`
		HCEnabled       bool              `json:"hcEnabled"`
	}
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/tuning", payload, &res); err != nil {
		b.showAdminTuning(chatID, msgID, adminID, "❌ Gagal menyimpan tuning: <code>"+html.EscapeString(err.Error())+"</code>")
		return
	}
	_, isReset := payload["reset"]
	var notice string
	if isReset {
		notice = fmt.Sprintf("♻️ <b>Server Utama direset ke Default v4.1!</b> (%d sesi KCP diperbarui • HC &amp; 1FTunnel tidak terganggu)", res.LiveKCPSessions)
	} else {
		notice = fmt.Sprintf("✅ <b>Tuning Server Utama diterapkan live!</b> (%d sesi KCP diperbarui • HC &amp; 1FTunnel tidak terganggu)", res.LiveKCPSessions)
	}
	b.showAdminTuning(chatID, msgID, adminID, notice)
}

func (b *Bot) confirmAdminRestartServices(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	text := "🔄 <b>KONFIRMASI RESTART SERVER &amp; HC</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"• 🌐 Target VPS : <b>" + html.EscapeString(srv.Name) + "</b>\n\n" +
		"Perintah ini menjalankan hal yang sama persis dengan:\n" +
		"<code>sudo dns-vlessctl restart &amp;&amp; sudo systemctl restart dns-vless-hc</code>\n\n" +
		"• ⚡ Merestart layanan <code>dns-vless-server</code> (Server Utama), <code>dns-vless-hc</code> (HTTP Custom), dan <code>dns-vless-1ft</code> (1FTunnel) secara cepat (<b>±2–3 detik</b>).\n" +
		"• 🧬 Cocok dijalankan setelah mengganti profil <b>Kernel Sysctl</b> agar buffer UDP port <code>53/5300/5353/5354</code> langsung mengikuti ukuran baru.\n" +
		"• 🖥 <b>VPS tidak di-reboot</b> dan Bot Telegram tetap online.\n" +
		"• 💾 Seluruh akun, kuota, statistik permanen, dan setelan tuning/HC tetap aman.\n\n" +
		"Lanjutkan restart server &amp; HC sekarang?"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Restart Server & HC", CallbackData: "a:tune:restart:yes"},
				{Text: "❌ Batal", CallbackData: "a:tune"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminRestartServices(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	if err := b.callNodeAPI(srv, http.MethodPost, "/api/system/restart", nil, nil); err != nil {
		// Fallback lokal HANYA boleh dijalankan jika target adalah VPS lokal (Master).
		if !srv.IsLocal {
			b.renderScreen(chatID, msgID,
				"❌ <b>Gagal mengirim perintah Restart ke "+html.EscapeString(srv.Name)+"</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
					"• API Error: <code>"+html.EscapeString(err.Error())+"</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali ke Tuning", CallbackData: "a:tune"}}}},
			)
			return
		}
		if fbErr := b.writeServiceRestartTriggerFallback(); fbErr != nil {
			b.renderScreen(chatID, msgID,
				"❌ <b>Gagal mengirim perintah Restart Server &amp; HC</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
					"• API Error: <code>"+html.EscapeString(err.Error())+"</code>\n"+
					"• Fallback Error: <code>"+html.EscapeString(fbErr.Error())+"</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali ke Tuning", CallbackData: "a:tune"}}}},
			)
			return
		}
	}
	text := "🔄 <b>RESTART SERVER &amp; HC DIJALANKAN!</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"• 🌐 Target VPS : <b>" + html.EscapeString(srv.Name) + "</b>\n\n" +
		"Layanan <code>dns-vless-server</code>, <code>dns-vless-hc</code>, dan <code>dns-vless-1ft</code> sedang direstart (setara <code>sudo dns-vlessctl restart-all</code>).\n\n" +
		"<i>Tunggu sekitar 2–3 detik hingga layanan kembali aktif, lalu tekan tombol di bawah untuk memastikan statusnya normal.</i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "🛠 Kembali ke Tuning", CallbackData: "a:tune"},
				{Text: "📊 Cek Status Server", CallbackData: "a:status"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) confirmAdminRebootVPS(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	text := "⚠️ <b>KONFIRMASI RESTART VPS</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"• 🌐 Target VPS : <b>" + html.EscapeString(srv.Name) + "</b>\n\n" +
		"Tindakan ini akan melakukan <b>reboot penuh pada VPS tersebut</b>.\n\n" +
		"• ⚡ Seluruh koneksi VPN pada VPS ini akan terputus sementara selama <b>±30–60 detik</b>.\n" +
		"• 🔄 Semua layanan akan otomatis aktif kembali saat VPS menyala.\n" +
		"• 💾 Seluruh akun, kuota, dan pengaturan tuning/HC tetap aman tersimpan.\n\n" +
		"Yakin ingin me-restart VPS <b>" + html.EscapeString(srv.Name) + "</b> sekarang?"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "🔌 Ya, Restart VPS", CallbackData: "a:reboot:yes"},
				{Text: "❌ Batal", CallbackData: "a:vps"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminRebootVPS(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	srv := b.adminServer(adminID)
	if err := b.callNodeAPI(srv, http.MethodPost, "/api/system/reboot", nil, nil); err != nil {
		// Fallback lokal HANYA boleh dijalankan jika target adalah VPS lokal (Master).
		if !srv.IsLocal {
			b.renderScreen(chatID, msgID,
				"❌ <b>Gagal mengirim perintah Restart VPS ke "+html.EscapeString(srv.Name)+"</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
					"• API Error: <code>"+html.EscapeString(err.Error())+"</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 My VPS", CallbackData: "a:vps"}}}},
			)
			return
		}
		if fbErr := b.writeRebootTriggerFallback(); fbErr != nil {
			b.renderScreen(chatID, msgID,
				"❌ <b>Gagal mengirim perintah Restart VPS</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
					"• API Error: <code>"+html.EscapeString(err.Error())+"</code>\n"+
					"• Fallback Error: <code>"+html.EscapeString(fbErr.Error())+"</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Panel Admin", CallbackData: "a:home"}}}},
			)
			return
		}
	}
	text := "🔌 <b>PERINTAH RESTART VPS DIKIRIM!</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"• 🌐 Target VPS : <b>" + html.EscapeString(srv.Name) + "</b>\n\n" +
		"VPS sedang mulai restart dalam <b>2 detik</b>.\n\n" +
		"<i>Tunggu sekitar 30–60 detik hingga VPS selesai menyala, lalu tekan tombol di bawah untuk memastikan semua layanan sudah kembali online.</i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "🖥 Cek My VPS", CallbackData: "a:vps"},
				{Text: "🏠 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminTuningField(chatID, msgID int64, adminID int64, field string) {
	var title, desc string
	var rows [][]tgButton
	cancelCB := "a:tune"
	switch field {
	case "hcMTU":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_hcMTU"})
		cancelCB = "a:tune:hc"
		title = "✏️ KETIK CUSTOM MTU HTTP CUSTOM"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1</b>) untuk flag <code>-mtu</code> pada <code>dns-vless-hc-bin</code>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>950</code> atau <code>1000</code> ⭐ : Paling stabil di kartu seluler (anti-drop &gt;1050 B).\n" +
			"• <code>850–900</code> : Resolver ketat / sinyal lemah.\n" +
			"• <code>1100–1232</code> : Speed puncak tinggi bila resolver longgar.\n\n" +
			"Ketik angka bebas lalu kirim, atau pilih tombol cepat:"
		rows = [][]tgButton{
			{
				{Text: "🟢 Kembali ke Mode Polos v4.7", CallbackData: "a:tune:hc:plain"},
			},
			{
				{Text: "900", CallbackData: "a:tune:hc:set:900"},
				{Text: "950", CallbackData: "a:tune:hc:set:950"},
				{Text: "1000 ⭐", CallbackData: "a:tune:hc:set:1000"},
			},
		}
	case "udpCap":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_udpCap"})
		title = "📡 UBAH BATAS UDP SERVER UTAMA"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1</b>) untuk batas jawaban DNS UDP <b>MaxDNS, DeemXray &amp; DnsVlessL</b>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>1232</code> ⭐ : Default v4.1 (budget penuh tanpa potong paket).\n" +
			"• <code>1024</code> : Alternatif jika resolver operator memotong &gt;1050 B.\n" +
			"• <code>950</code> : Resolver sangat ketat.\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "950", CallbackData: "a:tune:set:udpCap:950"},
				{Text: "1024", CallbackData: "a:tune:set:udpCap:1024"},
				{Text: "1232 (Default v4.1)", CallbackData: "a:tune:set:udpCap:1232"},
			},
		}
	case "kcpWindow":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_kcpWindow"})
		title = "🪟 UBAH KCP WINDOW SERVER UTAMA"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1</b>) untuk ukuran jendela pengiriman KCP.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>1024</code> : Mode hemat memori / Low Ping.\n" +
			"• <code>4096</code> : Noise Cap (batas otomatis MaxDNS).\n" +
			"• <code>8192</code> ⭐ : Default v4.1 (Plain 8192 / Noise otomatis 4096).\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "512", CallbackData: "a:tune:set:kcpWindow:512"},
				{Text: "1024 (LowPing)", CallbackData: "a:tune:set:kcpWindow:1024"},
			},
			{
				{Text: "4096 (Noise Cap)", CallbackData: "a:tune:set:kcpWindow:4096"},
				{Text: "8192 (Default v4.1)", CallbackData: "a:tune:set:kcpWindow:8192"},
			},
		}
	case "piggybackAckMs":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_piggybackAckMs"})
		title = "⏱ UBAH PIGGYBACK ACK WAIT (MS)"
		desc = "Bebas masukkan angka bulat (<b>≥ 0 ms</b>) untuk waktu tunggu paket keluar worker DNS.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>0 ms</code> ⭐ : Default v4.1 (tunggu 200µs saja — ping paling kecil &amp; worker tidak macet).\n" +
			"• <code>2–10 ms</code> : Menahan worker lebih lama (hanya untuk tes khusus).\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "0 ms (Default v4.1)", CallbackData: "a:tune:set:piggybackAckMs:0"},
				{Text: "2 ms", CallbackData: "a:tune:set:piggybackAckMs:2"},
				{Text: "5 ms", CallbackData: "a:tune:set:piggybackAckMs:5"},
			},
			{
				{Text: "10 ms", CallbackData: "a:tune:set:piggybackAckMs:10"},
				{Text: "15 ms", CallbackData: "a:tune:set:piggybackAckMs:15"},
			},
		}
	case "kcpIntervalMs":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_kcpIntervalMs"})
		title = "🔁 UBAH KCP INTERVAL (MS)"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1 ms</b>) untuk interval tick internal KCP.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>10 ms</code> ⭐ : Default v4.1 (respons cepat &amp; ping rendah).\n" +
			"• <code>15–20 ms</code> : Moderat.\n" +
			"• <code>30–40 ms</code> : Hemat CPU di sinyal lemah.\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "10 ms (Default v4.1)", CallbackData: "a:tune:set:kcpIntervalMs:10"},
				{Text: "15 ms", CallbackData: "a:tune:set:kcpIntervalMs:15"},
				{Text: "20 ms", CallbackData: "a:tune:set:kcpIntervalMs:20"},
			},
			{
				{Text: "30 ms", CallbackData: "a:tune:set:kcpIntervalMs:30"},
				{Text: "40 ms", CallbackData: "a:tune:set:kcpIntervalMs:40"},
			},
		}
	case "smuxFrameSize":
		b.setPending(adminID, PendingAction{Kind: "admin_tune_smuxFrameSize"})
		title = "📦 UBAH SMUX FRAME SIZE (BYTE)"
		desc = "Bebas masukkan angka bulat positif (<b>≥ 1 B</b>) untuk ukuran chunk frame <code>smux</code>.\n\n" +
			"💡 <b>Saran Ideal:</b>\n" +
			"• <code>1024–2048 B</code> ⭐ : Ping &amp; buka web paling responsif (default: 2048).\n" +
			"• <code>4096–8192 B</code> : Unduhan file besar sedikit lebih efisien.\n\n" +
			"Pilih tombol cepat atau ketik angka bebas:"
		rows = [][]tgButton{
			{
				{Text: "1024 (1 KB)", CallbackData: "a:tune:set:smuxFrameSize:1024"},
				{Text: "2048 (2 KB Default)", CallbackData: "a:tune:set:smuxFrameSize:2048"},
			},
			{
				{Text: "4096 (4 KB)", CallbackData: "a:tune:set:smuxFrameSize:4096"},
				{Text: "8192 (8 KB)", CallbackData: "a:tune:set:smuxFrameSize:8192"},
			},
		}
	default:
		b.showAdminTuning(chatID, msgID, adminID, "")
		return
	}

	rows = append(rows, []tgButton{{Text: "❌ Batal", CallbackData: cancelCB}})
	text := fmt.Sprintf("<b>%s</b>\n━━━━━━━━━━━━━━━━━━━━\n%s", title, desc)
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showAdminGlobalSettings(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	cfg := b.store.Settings()
	text := fmt.Sprintf(
		"⚙️ <b>SETTING GLOBAL AKUN</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Pengaturan ini otomatis berlaku &amp; ditampilkan saat user membuat akun baru:\n\n"+
			"• 🌐 Limit IP Global : <b>%s</b>\n"+
			"• 💾 Kuota Global : <b>%s</b>\n"+
			"• 📅 Masa Aktif Global : <b>%s</b>\n"+
			"• 🎟 Default Kuota Buat Akun : <b>%d akun / ID Tele</b>\n"+
			"• 💬 Kontak Chat Admin : <b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"<i>Catatan: Anda juga bisa menerapkan Limit IP &amp; Kuota GB global ini ke seluruh akun yang sudah ada sekaligus.</i>",
		formatLimitIPText(cfg.MaxIP),
		formatQuotaGBText(cfg.QuotaGB),
		formatDaysText(cfg.Days),
		cfg.DefaultUserSlots,
		formatAdminContactBadge(cfg),
	)

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "🌐 Ubah Limit IP", CallbackData: "a:gset:ip"},
				{Text: "💾 Ubah Kuota GB", CallbackData: "a:gset:quota"},
			},
			{
				{Text: "📅 Ubah Masa Aktif", CallbackData: "a:gset:days"},
				{Text: "💬 Set Chat Admin", CallbackData: "a:gset:contact"},
			},
			{
				{Text: "🛠 Tuning Performa & MTU", CallbackData: "a:tune"},
			},
			{
				{Text: "🔄 Terapkan ke Semua Akun Aktif", CallbackData: "a:gapply"},
			},
			{
				{Text: "🔙 Panel Admin", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptGlobalSetting(chatID, msgID int64, adminID int64, field string) {
	var title, desc string
	switch field {
	case "ip":
		b.setPending(adminID, PendingAction{Kind: "admin_set_ip"})
		title = "🌐 UBAH LIMIT IP GLOBAL"
		desc = "Kirim angka maksimal perangkat/IP per akun.\nContoh: <code>2</code> (kirim <code>0</code> untuk Unlimited)"
	case "quota":
		b.setPending(adminID, PendingAction{Kind: "admin_set_quota"})
		title = "💾 UBAH KUOTA GLOBAL (GB)"
		desc = "Kirim jumlah kuota bandwidth dalam GB.\nContoh: <code>10</code> atau <code>25.5</code> (kirim <code>0</code> untuk Unlimited)"
	case "days":
		b.setPending(adminID, PendingAction{Kind: "admin_set_days"})
		title = "📅 UBAH MASA AKTIF GLOBAL (HARI)"
		desc = "Kirim masa aktif akun dalam hari.\nContoh: <code>30</code> (kirim <code>0</code> untuk Unlimited)"
	case "contact":
		cfg := b.store.Settings()
		b.setPending(adminID, PendingAction{Kind: "admin_set_contact"})
		title = "💬 SET KONTAK CHAT ADMIN"
		desc = fmt.Sprintf(
			"Kontak saat ini : <b>%s</b>\n\n"+
				"Kirim <b>username</b> atau <b>link Telegram</b> akun admin yang akan otomatis dibuka saat user menekan tombol <b>💬 Chat Admin</b>:\n"+
				"• Contoh username : <code>@Ramadhann121</code> atau <code>Ramadhann121</code>\n"+
				"• Contoh link : <code>https://t.me/Ramadhann121</code>",
			formatAdminContactBadge(cfg),
		)
	default:
		return
	}

	text := fmt.Sprintf("<b>%s</b>\n━━━━━━━━━━━━━━━━━━━━\n%s", title, desc)
	var rows [][]tgButton
	if field == "contact" && strings.TrimSpace(b.store.Settings().AdminContactURL) != "" {
		rows = append(rows, []tgButton{{Text: "🗑 Hapus Kontak Admin", CallbackData: "a:gset:contact:clear"}})
	}
	rows = append(rows, []tgButton{{Text: "❌ Batal", CallbackData: "a:global"}})
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) confirmApplyGlobalToAll(chatID, msgID int64, adminID int64) {
	cfg := b.store.Settings()
	srvs := b.store.ListServers()
	scopeText := "Semua akun yang sudah ada di server akan diubah menjadi:"
	if len(srvs) > 1 {
		scopeText = fmt.Sprintf("Semua akun pada seluruh <b>%d server terdaftar</b> akan diubah menjadi:", len(srvs))
	}
	text := fmt.Sprintf(
		"🔄 <b>TERAPKAN KE SEMUA AKUN?</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"%s\n"+
			"• 🌐 Limit IP : <b>%s</b>\n"+
			"• 💾 Limit Kuota : <b>%s</b>\n\n"+
			"Lanjutkan?",
		scopeText,
		formatLimitIPText(cfg.MaxIP),
		formatQuotaGBText(cfg.QuotaGB),
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Terapkan", CallbackData: "a:gapply:yes"},
				{Text: "❌ Batal", CallbackData: "a:global"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeApplyGlobalToAll(chatID, msgID int64, adminID int64) {
	cfg := b.store.Settings()
	srvs := b.store.ListServers()
	if len(srvs) == 0 {
		srvs = []ServerNode{b.adminServer(adminID)}
	}
	type applyRes struct {
		name    string
		updated int
		err     error
	}
	results := make([]applyRes, len(srvs))
	var wg sync.WaitGroup
	for i, srv := range srvs {
		wg.Add(1)
		go func(idx int, node ServerNode) {
			defer wg.Done()
			var res struct {
				Updated int `json:"updated"`
			}
			err := b.callNodeAPI(node, http.MethodPost, "/api/bulk/limit", map[string]any{
				"maxIP":   cfg.MaxIP,
				"quotaGB": cfg.QuotaGB,
			}, &res)
			results[idx] = applyRes{name: node.Name, updated: res.Updated, err: err}
		}(i, srv)
	}
	wg.Wait()

	totalUpdated := 0
	okCount := 0
	var lines strings.Builder
	for _, r := range results {
		if r.err != nil {
			lines.WriteString(fmt.Sprintf("• 🔴 %s : <code>%s</code>\n", html.EscapeString(r.name), html.EscapeString(trimRunes(r.err.Error(), 60))))
		} else {
			okCount++
			totalUpdated += r.updated
			lines.WriteString(fmt.Sprintf("• ✅ %s : <b>%d akun</b>\n", html.EscapeString(r.name), r.updated))
		}
	}
	if okCount == 0 {
		b.renderScreen(chatID, msgID,
			"❌ Gagal menerapkan ke semua akun:\n"+lines.String(),
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Setting Global", CallbackData: "a:global"}}}},
		)
		return
	}
	var text string
	if len(results) > 1 {
		text = fmt.Sprintf(
			"✅ <b>Berhasil Diterapkan (%d/%d server)!</b>\n━━━━━━━━━━━━━━━━━━━━\n%s━━━━━━━━━━━━━━━━━━━━\n"+
				"Total <b>%d akun</b> diperbarui ke Limit IP <b>%s</b> &amp; Kuota <b>%s</b>.",
			okCount, len(results), lines.String(), totalUpdated, formatLimitIPText(cfg.MaxIP), formatQuotaGBText(cfg.QuotaGB),
		)
	} else {
		text = fmt.Sprintf(
			"✅ <b>Berhasil Diterapkan!</b>\n━━━━━━━━━━━━━━━━━━━━\n"+
				"Sebanyak <b>%d akun</b> telah diperbarui ke Limit IP <b>%s</b> &amp; Kuota <b>%s</b>.",
			totalUpdated, formatLimitIPText(cfg.MaxIP), formatQuotaGBText(cfg.QuotaGB),
		)
	}
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "⚙️ Setting Global", CallbackData: "a:global"}},
			{{Text: "🔙 Panel Admin", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminAccountsList(chatID, msgID int64, adminID int64, filter string, page int) {
	srv := b.adminServer(adminID)
	var resp struct {
		Domain     string        `json:"domain"`
		Nameserver string        `json:"nameserver"`
		AllPaused  bool          `json:"allPaused"`
		Accounts   []AccountView `json:"accounts"`
	}
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/accounts", nil, &resp); err != nil {
		rows := [][]tgButton{}
		if sw := b.serverSwitchRow("accs"); sw != nil {
			rows = append(rows, sw)
		}
		rows = append(rows, []tgButton{{Text: "🔄 Coba Lagi", CallbackData: fmt.Sprintf("a:accs:%s:%d", filter, page)}, {Text: "🔙 Panel Admin", CallbackData: "a:home"}})
		b.renderScreen(chatID, msgID,
			"❌ Gagal memuat daftar akun ("+html.EscapeString(srv.Name)+"):\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: rows},
		)
		return
	}

	var filtered []AccountView
	activeCount := 0
	enabledCount := 0
	for _, a := range resp.Accounts {
		if a.Enabled {
			enabledCount++
		}
		if a.Status == "active" {
			activeCount++
		}
		if filter == "active" && a.Status != "active" {
			continue
		}
		filtered = append(filtered, a)
	}

	totalPages := (len(filtered) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}

	title := "📋 LIST AKUN AKTIF"
	if filter == "all" {
		title = "📋 LIST SEMUA AKUN"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("<b>%s (%d)</b>\n", title, len(filtered)))
	sb.WriteString(fmt.Sprintf("• 🌐 Server : <b>%s</b>\n", html.EscapeString(srv.Name)))
	sb.WriteString(fmt.Sprintf("<i>Aktif: %d | Total di Server: %d | Hal %d/%d</i>\n", activeCount, len(resp.Accounts), page+1, totalPages))
	if resp.AllPaused {
		sb.WriteString("⏸ <b>Status Massal:</b> Semua akun sedang <b>DI-PAUSE</b> <i>(masa aktif dibekukan)</i>\n")
	}
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")

	var rows [][]tgButton
	activeBtn := "🟢 Aktif"
	allBtn := "📋 Semua"
	if filter == "active" {
		activeBtn = "✅ Aktif"
	} else {
		allBtn = "✅ Semua"
	}
	rows = append(rows, []tgButton{
		{Text: activeBtn, CallbackData: "a:accs:active:0"},
		{Text: allBtn, CallbackData: "a:accs:all:0"},
	})

	if len(filtered) == 0 {
		sb.WriteString("Belum ada akun pada kategori ini.\n")
	} else {
		start := page * pageSize
		end := start + pageSize
		if end > len(filtered) {
			end = len(filtered)
		}
		for i := start; i < end; i++ {
			a := filtered[i]
			ownerInfo := "Admin/CLI"
			ownerPlain := "Admin"
			if ow, ok := b.store.GetOwner(a.UUID); ok {
				ownerInfo = fmt.Sprintf("%s (<code>%d</code>)", formatUserHandle(ow.OwnerUsername, ow.OwnerFirstName, ow.OwnerID), ow.OwnerID)
				ownerPlain = formatOwnerLabelPlain(ow.OwnerUsername, ow.OwnerFirstName, ow.OwnerID)
			}
			quotaStr := fmt.Sprintf("%.2f GB / Unlim", a.UsedGB)
			if a.QuotaBytes > 0 {
				quotaStr = fmt.Sprintf("%.2f / %.2f GB", a.UsedGB, a.QuotaGB)
			}
			ipStr := fmt.Sprintf("%d/Unlim", a.ActiveSessions)
			if a.MaxIP > 0 {
				ipStr = fmt.Sprintf("%d/%d", a.ActiveSessions, a.MaxIP)
			}
			sb.WriteString(fmt.Sprintf(
				"%d. %s <b>%s</b>\n   👤 %s\n   💾 %s | 🌐 IP: %s\n",
				i+1, formatShortStatusIcon(a.Status), html.EscapeString(a.Name),
				ownerInfo, quotaStr, ipStr,
			))
			rows = append(rows, []tgButton{
				{
					Text:         fmt.Sprintf("%s %s • %s (%.2fGB)", formatShortStatusIcon(a.Status), a.Name, ownerPlain, a.UsedGB),
					CallbackData: "a:acc:" + a.UUID,
				},
			})
		}
	}

	if totalPages > 1 {
		var nav []tgButton
		if page > 0 {
			nav = append(nav, tgButton{Text: "⬅️ Prev", CallbackData: fmt.Sprintf("a:accs:%s:%d", filter, page-1)})
		}
		if page+1 < totalPages {
			nav = append(nav, tgButton{Text: "Next ➡️", CallbackData: fmt.Sprintf("a:accs:%s:%d", filter, page+1)})
		}
		rows = append(rows, nav)
	}

	if len(resp.Accounts) > 0 {
		bulkToggleBtn := tgButton{Text: "⏸ Nonaktifkan Semua (Pause)", CallbackData: "a:accall:off"}
		if resp.AllPaused || enabledCount == 0 {
			bulkToggleBtn = tgButton{Text: "▶️ Aktifkan Semua (Resume)", CallbackData: "a:accall:on"}
		}
		rows = append(rows,
			[]tgButton{bulkToggleBtn},
			[]tgButton{
				{Text: "🗑 Hapus Semua Akun", CallbackData: "a:delall"},
			},
		)
	}
	if sw := b.serverSwitchRow("accs"); sw != nil {
		rows = append(rows, sw)
	}
	rows = append(rows, []tgButton{
		{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("a:accs:%s:%d", filter, page)},
		{Text: "🔙 Panel Admin", CallbackData: "a:home"},
	})

	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showAdminAccountDetail(chatID, msgID int64, adminID int64, uuid string) {
	b.clearPending(adminID)
	var resp struct {
		Domain      string      `json:"domain"`
		DXDomain    string      `json:"dxDomain"`
		Nameserver  string      `json:"nameserver"`
		PublicKey   string      `json:"publicKey"`
		HCDomain    string      `json:"hcDomain"`
		HCPublicKey string      `json:"hcPublicKey"`
		FTDomain    string      `json:"ftDomain"`
		FTPublicKey string      `json:"ftPublicKey"`
		Account     AccountView `json:"account"`
	}
	accSrv := b.findAccountServer(adminID, uuid)
	if err := b.callNodeAPI(accSrv, http.MethodGet, "/api/accounts/"+url.PathEscape(uuid), nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Akun tidak ditemukan: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 List Akun", CallbackData: "a:accs:active:0"}}}},
		)
		return
	}

	a := resp.Account
	ownerText := "Admin / CLI (tanpa owner Telegram)"
	var ownerID int64
	if ow, ok := b.store.GetOwner(a.UUID); ok {
		ownerID = ow.OwnerID
		uname := "<i>tidak ada username</i>"
		if ow.OwnerUsername != "" {
			uname = "@" + html.EscapeString(ow.OwnerUsername)
		}
		fname := strings.TrimSpace(ow.OwnerFirstName)
		if fname == "" {
			fname = "-"
		}
		ownerText = fmt.Sprintf("%s (%s)\n• 🆔 ID User : <code>%d</code>",
			html.EscapeString(fname), uname, ow.OwnerID)
	}

	ipText := fmt.Sprintf("%d / Unlimited", a.ActiveSessions)
	if a.MaxIP > 0 {
		ipText = fmt.Sprintf("%d / %d Perangkat", a.ActiveSessions, a.MaxIP)
	}

	quotaBlock := fmt.Sprintf("• 💾 Kuota Terpakai : <b>%.3f GB / Unlimited</b>\n", a.UsedGB)
	if a.QuotaBytes > 0 {
		quotaBlock = fmt.Sprintf(
			"• 💾 Kuota Terpakai : <b>%.3f GB / %.2f GB</b>\n"+
				"• 📈 Progress : <code>%s</code>\n",
			a.UsedGB, a.QuotaGB, quotaProgressBar(a.UsedGB, a.QuotaGB),
		)
	}

	deemDomain := strings.TrimSpace(resp.DXDomain)
	if deemDomain == "" {
		deemDomain = resp.Domain
		if deemDomain != "" && !strings.HasPrefix(strings.ToLower(deemDomain), "dx.") {
			deemDomain = "dx." + deemDomain
		}
	}
	dnsttURI := b.buildProfileURI(a, deemDomain, resp.Nameserver, b.cfg.DefaultQType)
	hcURI := b.buildHCVlessURI(a, resp.Nameserver, 80)
	linkSection := fmt.Sprintf("🔗 <b>Link DeemXray (%s):</b>\n<code>%s</code>",
		html.EscapeString(b.cfg.DefaultQType), html.EscapeString(dnsttURI))
	if resp.PublicKey != "" {
		noTLS := false
		maxURI := b.buildMaxDNSURIWithOptions(a, resp.Domain, resp.Nameserver, resp.PublicKey, "SPF", 80, &noTLS)
		hcExtra := ""
		if resp.HCDomain != "" {
			hcExtra = fmt.Sprintf("\n\n📱 <b>HTTP Custom (WS :80):</b>\n<code>%s</code>\n• NS HC: <code>%s</code>", html.EscapeString(hcURI), html.EscapeString(resp.HCDomain))
			if resp.HCPublicKey != "" {
				hcExtra += fmt.Sprintf("\n• PubKey HC: <code>%s</code>", html.EscapeString(resp.HCPublicKey))
			}
		}
		if resp.FTDomain != "" && resp.FTPublicKey != "" {
			ftURI := b.build1FTunnelURI(a, resp.FTDomain, resp.Nameserver, resp.FTPublicKey, 80)
			hcExtra += fmt.Sprintf("\n\n🚀 <b>1FTunnel (WS :80):</b>\n<code>%s</code>", html.EscapeString(ftURI))
		}
		linkSection = fmt.Sprintf(
			"⚡ <b>App MaxDNS (SPF :80):</b>\n<code>%s</code>%s\n\n"+
				"🔗 <b>DeemXray &amp; DnsVlessL (%s):</b>\n<code>%s</code>",
			html.EscapeString(maxURI),
			hcExtra,
			html.EscapeString(b.cfg.DefaultQType),
			html.EscapeString(dnsttURI),
		)
	}
	text := fmt.Sprintf(
		"🔎 <b>DETAIL AKUN (ADMIN)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌐 Server : <b>%s</b>\n"+
			"• 🏷 Nama : <b>%s</b>\n"+
			"• 📡 Status : <b>%s</b>\n"+
			"• 👤 Pemilik : %s\n"+
			"• 🔑 UUID : <code>%s</code>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌐 Limit IP / Sesi : <b>%s</b>\n"+
			"%s"+
			"• 📅 Expired : <b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"%s",
		html.EscapeString(accSrv.Name),
		html.EscapeString(a.Name),
		formatStatusBadge(a.Status),
		ownerText,
		html.EscapeString(a.UUID),
		ipText,
		quotaBlock,
		formatAccountExpiryWIB(a),
		linkSection,
	)

	toggleLabel := "🔒 Nonaktifkan"
	toggleVal := "0"
	if !a.Enabled {
		toggleLabel = "🔓 Aktifkan"
		toggleVal = "1"
	}

	rows := [][]tgButton{
		{
			{Text: "📱 Semua Mode Config (MaxDNS / HC / 1FT / Deem)", CallbackData: "u:acc:" + a.UUID + ":MAX80"},
		},
		{
			{Text: "➕ Tambah Kuota GB", CallbackData: "a:accgb:" + a.UUID},
			{Text: "🔄 Reset Kuota GB", CallbackData: "a:accrst:" + a.UUID},
		},
		{
			{Text: "📅 +30 Hari", CallbackData: "a:accrenew:" + a.UUID},
			{Text: "⚡ Kick Sesi", CallbackData: "a:acckick:" + a.UUID},
		},
		{
			{Text: toggleLabel, CallbackData: "a:acctog:" + toggleVal + ":" + a.UUID},
			{Text: "🗑 Hapus Akun", CallbackData: "a:accdel:" + a.UUID},
		},
	}
	if ownerID > 0 {
		rows = append(rows, []tgButton{
			{Text: "👤 Lihat Profil User Pemilik", CallbackData: fmt.Sprintf("a:user:%d", ownerID)},
		})
	}
	rows = append(rows, []tgButton{
		{Text: "🔄 Refresh", CallbackData: "a:acc:" + a.UUID},
		{Text: "🔙 List Akun", CallbackData: "a:accs:active:0"},
	})

	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) confirmDeleteOneAccount(chatID, msgID int64, adminID int64, uuid string) {
	text := "⚠️ <b>KONFIRMASI HAPUS AKUN</b>\n━━━━━━━━━━━━━━━━━━━━\n" +
		"Yakin ingin menghapus akun <code>" + html.EscapeString(uuid) + "</code>?\n" +
		"Semua sesi aktif milik akun ini akan langsung diputus."
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Hapus", CallbackData: "a:accdelok:" + uuid},
				{Text: "❌ Batal", CallbackData: "a:acc:" + uuid},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeDeleteOneAccount(chatID, msgID int64, adminID int64, uuid string) {
	if err := b.callNodeAPI(b.findAccountServer(adminID, uuid), http.MethodDelete, "/api/accounts/"+url.PathEscape(uuid), nil, nil); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal menghapus akun: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 List Akun", CallbackData: "a:accs:active:0"}}}},
		)
		return
	}
	if err := b.store.RemoveOwner(uuid); err != nil {
		log.Printf("RemoveOwner error: %v", err)
	}
	b.renderScreen(chatID, msgID,
		"✅ <b>Akun Berhasil Dihapus</b>\nSeluruh sesi aktif telah diputus.",
		&tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "📋 Kembali ke List Akun", CallbackData: "a:accs:active:0"}},
				{{Text: "🔙 Panel Admin", CallbackData: "a:home"}},
			},
		},
	)
}


// ==============================================================================
// Bulk Pause / Resume All Accounts (Freeze & Restore Remaining Expiry)
// ==============================================================================

func (b *Bot) confirmBulkToggleAccounts(chatID, msgID int64, adminID int64, enable bool) {
	var title, desc, btnLabel, cbOK string
	if !enable {
		title = "⏸ NONAKTIFKAN SEMUA AKUN (PAUSE)"
		desc = "Tindakan ini akan:\n" +
			"• Menonaktifkan <b>seluruh akun</b> di server dan memutus koneksi yang sedang aktif.\n" +
			"• <b>Membekukan (pause) sisa masa aktif</b> setiap akun sehingga tidak berkurang selama dinonaktifkan.\n\n" +
			"Saat nanti diaktifkan kembali, masa aktif akan dilanjutkan persis seperti sebelum di-pause. Lanjutkan?"
		btnLabel = "⏸ Ya, Nonaktifkan Semua"
		cbOK = "a:accall:off:yes"
	} else {
		title = "▶️ AKTIFKAN KEMBALI SEMUA AKUN (RESUME)"
		desc = "Tindakan ini akan:\n" +
			"• Mengaktifkan kembali <b>seluruh akun</b> di server.\n" +
			"• <b>Melanjutkan sisa masa aktif</b> setiap akun persis seperti sebelum di-pause (tidak berkurang).\n\n" +
			"Lanjutkan?"
		btnLabel = "▶️ Ya, Aktifkan Semua"
		cbOK = "a:accall:on:yes"
	}
	text := fmt.Sprintf("<b>%s</b>\n━━━━━━━━━━━━━━━━━━━━\n%s", title, desc)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: btnLabel, CallbackData: cbOK},
				{Text: "❌ Batal", CallbackData: "a:accs:all:0"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeBulkToggleAccounts(chatID, msgID int64, adminID int64, enable bool) {
	var res struct {
		Status    string `json:"status"`
		Enabled   bool   `json:"enabled"`
		Updated   int    `json:"updated"`
		Kicked    int    `json:"kicked"`
		AllPaused bool   `json:"allPaused"`
	}
	if err := b.callAdminAPI(adminID, http.MethodPost, "/api/bulk/toggle", map[string]any{"enabled": enable}, &res); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal mengubah status semua akun: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 List Akun", CallbackData: "a:accs:all:0"}}}},
		)
		return
	}
	var text string
	listCB := "a:accs:active:0"
	if !enable {
		listCB = "a:accs:all:0"
		text = fmt.Sprintf(
			"⏸ <b>SEMUA AKUN DINONAKTIFKAN (PAUSED)</b>\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"• 🔑 Akun Di-pause : <b>%d akun</b>\n"+
				"• ⚡ Sesi Diputus : <b>%d sesi</b>\n"+
				"• 📅 Masa Aktif : <b>Dibekukan (tidak berkurang)</b>\n\n"+
				"Tekan tombol <b>▶️ Aktifkan Semua (Resume)</b> di List Akun kapan saja untuk melanjutkan masa aktif.",
			res.Updated, res.Kicked,
		)
	} else {
		text = fmt.Sprintf(
			"▶️ <b>SEMUA AKUN AKTIF KEMBALI (RESUMED)</b>\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"• 🔑 Akun Diaktifkan : <b>%d akun</b>\n"+
				"• 📅 Masa Aktif : <b>Dilanjutkan utuh (tidak berkurang selama pause)</b>",
			res.Updated,
		)
	}
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "📋 Lihat List Akun", CallbackData: listCB}},
			{{Text: "🏠 Panel Admin", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

// ==============================================================================
// Buat Akun Khusus Admin (Custom Limit IP, Kuota GB & Masa Aktif — Tanpa Global)
// ==============================================================================

func (b *Bot) promptAdminCreateName(chatID, msgID int64, adminID int64) {
	srv := b.adminServer(adminID)
	b.setPending(adminID, PendingAction{Kind: "admin_create_name"})
	text := "➕ <b>BUAT AKUN KHUSUS ADMIN (1/4)</b>\n" +
		"• 🌐 Server Target : <b>" + html.EscapeString(srv.Name) + "</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Mode ini <b>tidak mengikuti Setting Global</b> — Anda bebas menentukan Limit IP, Kuota GB, dan Masa Aktif sendiri.\n\n" +
		"<b>Langkah 1/4: Nama Akun</b>\n" +
		"Ketik nama akun yang diinginkan lalu kirim, atau tekan <b>⚡ Nama Otomatis</b>.\n" +
		"<i>Hanya huruf, angka, tanda hubung (-), atau garis bawah (_) tanpa spasi. Contoh: <code>vip01</code></i>"
	rows := [][]tgButton{
		{{Text: "⚡ Nama Otomatis", CallbackData: "a:create:auto"}},
	}
	if sw := b.serverSwitchRow("create"); sw != nil {
		rows = append(rows, sw)
	}
	rows = append(rows, []tgButton{{Text: "❌ Batal", CallbackData: "a:home"}})
	kb := &tgInlineKeyboard{InlineKeyboard: rows}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminCreateMaxIP(chatID, msgID int64, adminID int64, draftName string) {
	b.setPending(adminID, PendingAction{
		Kind:      "admin_create_ip",
		DraftName: draftName,
	})
	nameShow := "<i>Otomatis</i>"
	if draftName != "" {
		nameShow = "<code>" + html.EscapeString(draftName) + "</code>"
	}
	text := fmt.Sprintf(
		"➕ <b>BUAT AKUN KHUSUS ADMIN (2/4)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Nama Akun : %s\n\n"+
			"<b>Langkah 2/4: Limit IP / Perangkat</b>\n"+
			"Ketik angka maksimal perangkat (<code>0</code> = Unlimited), atau pilih tombol cepat di bawah:",
		nameShow,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "1 IP", CallbackData: "a:create:ip:1"},
				{Text: "2 IP", CallbackData: "a:create:ip:2"},
			},
			{
				{Text: "3 IP", CallbackData: "a:create:ip:3"},
				{Text: "♾️ Unlimited", CallbackData: "a:create:ip:0"},
			},
			{{Text: "❌ Batal", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminCreateQuota(chatID, msgID int64, adminID int64, draftName string, maxIP int) {
	b.setPending(adminID, PendingAction{
		Kind:       "admin_create_quota",
		DraftName:  draftName,
		DraftMaxIP: maxIP,
	})
	nameShow := "<i>Otomatis</i>"
	if draftName != "" {
		nameShow = "<code>" + html.EscapeString(draftName) + "</code>"
	}
	text := fmt.Sprintf(
		"➕ <b>BUAT AKUN KHUSUS ADMIN (3/4)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Nama Akun : %s\n"+
			"• 🌐 Limit IP : <b>%s</b>\n\n"+
			"<b>Langkah 3/4: Limit Kuota Bandwidth (GB)</b>\n"+
			"Ketik angka kuota dalam GB (contoh: <code>15</code>, <code>25.5</code>, atau <code>0</code> = Unlimited), atau pilih tombol cepat:",
		nameShow, formatLimitIPText(maxIP),
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "10 GB", CallbackData: "a:create:gb:10"},
				{Text: "30 GB", CallbackData: "a:create:gb:30"},
			},
			{
				{Text: "50 GB", CallbackData: "a:create:gb:50"},
				{Text: "♾️ Unlimited", CallbackData: "a:create:gb:0"},
			},
			{{Text: "❌ Batal", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminCreateDays(chatID, msgID int64, adminID int64, draftName string, maxIP int, quotaGB float64) {
	b.setPending(adminID, PendingAction{
		Kind:         "admin_create_days",
		DraftName:    draftName,
		DraftMaxIP:   maxIP,
		DraftQuotaGB: quotaGB,
	})
	nameShow := "<i>Otomatis</i>"
	if draftName != "" {
		nameShow = "<code>" + html.EscapeString(draftName) + "</code>"
	}
	text := fmt.Sprintf(
		"➕ <b>BUAT AKUN KHUSUS ADMIN (4/4)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Nama Akun : %s\n"+
			"• 🌐 Limit IP : <b>%s</b>\n"+
			"• 💾 Limit Kuota : <b>%s</b>\n\n"+
			"<b>Langkah 4/4: Masa Aktif (Hari)</b>\n"+
			"Ketik jumlah hari (contoh: <code>30</code>, atau <code>0</code> = Unlimited), atau pilih tombol cepat:",
		nameShow, formatLimitIPText(maxIP), formatQuotaGBText(quotaGB),
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "7 Hari", CallbackData: "a:create:days:7"},
				{Text: "30 Hari", CallbackData: "a:create:days:30"},
			},
			{
				{Text: "60 Hari", CallbackData: "a:create:days:60"},
				{Text: "♾️ Unlimited", CallbackData: "a:create:days:0"},
			},
			{{Text: "❌ Batal", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeAdminCreateAccount(chatID, msgID int64, admin BotUser, requestedName string, maxIP int, quotaGB float64, days int) {
	name := sanitizeAccountName(requestedName)
	if name == "" {
		base := sanitizeAccountName(admin.Username)
		if base == "" {
			base = "adm"
		}
		if len(base) > 12 {
			base = base[:12]
		}
		name = fmt.Sprintf("%s-%d", base, time.Now().Unix()%10000)
	}

	var resp struct {
		Domain      string      `json:"domain"`
		DXDomain    string      `json:"dxDomain"`
		Nameserver  string      `json:"nameserver"`
		PublicKey   string      `json:"publicKey"`
		HCDomain    string      `json:"hcDomain"`
		HCPublicKey string      `json:"hcPublicKey"`
		FTDomain    string      `json:"ftDomain"`
		FTPublicKey string      `json:"ftPublicKey"`
		Account     AccountView `json:"account"`
	}
	srv := b.adminServer(admin.ID)
	err := b.callNodeAPI(srv, http.MethodPost, "/api/accounts", map[string]any{
		"name":    name,
		"days":    days,
		"maxIP":   maxIP,
		"quotaGB": quotaGB,
	}, &resp)
	if err != nil && requestedName == "" && strings.Contains(strings.ToLower(err.Error()), "exists") {
		name = fmt.Sprintf("%s-%d", name[:minInt(len(name), 12)], time.Now().UnixNano()%100000)
		err = b.callNodeAPI(srv, http.MethodPost, "/api/accounts", map[string]any{
			"name":    name,
			"days":    days,
			"maxIP":   maxIP,
			"quotaGB": quotaGB,
		}, &resp)
	}
	if err != nil {
		text := "❌ <b>Gagal Membuat Akun Khusus Admin</b>\n━━━━━━━━━━━━━━━━━━━━\n" +
			"Alasan: <code>" + html.EscapeString(err.Error()) + "</code>"
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "🔄 Coba Lagi", CallbackData: "a:create"}},
				{{Text: "🏠 Panel Admin", CallbackData: "a:home"}},
			},
		}
		b.renderScreen(chatID, msgID, text, kb)
		return
	}

	if err := b.store.RecordAccountCreatedOnServer(resp.Account.UUID, resp.Account.Name, srv.ID, srv.Name, admin, false); err != nil {
		log.Printf("RecordAccountCreated(admin) error: %v", err)
	}
	defaultMode := "MAX80"
	if resp.PublicKey == "" {
		defaultMode = b.cfg.DefaultQType
	}
	b.renderUserAccountDetail(chatID, msgID, resp.Account, resp.Domain, resp.DXDomain, resp.Nameserver, resp.PublicKey, resp.HCDomain, resp.HCPublicKey, resp.FTDomain, resp.FTPublicKey, defaultMode, "✅ AKUN KHUSUS ADMIN BERHASIL DIBUAT")
}

func (b *Bot) confirmDeleteAllAccounts(chatID, msgID int64, adminID int64) {
	srv := b.adminServer(adminID)
	text := "🚨 <b>HAPUS SEMUA AKUN?</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"• 🌐 Server Target : <b>" + html.EscapeString(srv.Name) + "</b>\n\n" +
		"Tindakan ini akan <b>menghapus seluruh akun VPN</b> pada server <b>" + html.EscapeString(srv.Name) + "</b> saja dan memutus koneksi aktifnya.\n\n" +
		"<i>Akun di server lain dan data user Telegram tetap aman. Tindakan ini tidak bisa dibatalkan.</i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "🚨 Ya, Hapus SEMUA", CallbackData: "a:delall:yes"},
				{Text: "❌ Batal", CallbackData: "a:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeDeleteAllAccounts(chatID, msgID int64, adminID int64) {
	srv := b.adminServer(adminID)
	var res struct {
		Deleted int `json:"deleted"`
	}
	if err := b.callNodeAPI(srv, http.MethodDelete, "/api/accounts", nil, &res); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal menghapus semua akun: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Panel Admin", CallbackData: "a:home"}}}},
		)
		return
	}
	if err := b.store.ClearOwnersForServer(srv.ID); err != nil {
		log.Printf("ClearOwnersForServer error: %v", err)
	}
	text := fmt.Sprintf(
		"✅ <b>Semua Akun Dihapus (%s)</b>\n━━━━━━━━━━━━━━━━━━━━\nTotal <b>%d akun</b> telah dihapus permanen dari server tersebut.",
		html.EscapeString(srv.Name), res.Deleted,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "🔙 Kembali ke Panel Admin", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminUsersList(chatID, msgID int64, page int) {
	users := b.store.ListUsers(b.admins)

	totalPages := (len(users) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("👥 <b>KELOLA USER TELEGRAM (%d)</b>\n", len(users)))
	sb.WriteString(fmt.Sprintf("<i>Halaman %d / %d</i>\n", page+1, totalPages))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")

	var rows [][]tgButton
	rows = append(rows,
		[]tgButton{
			{Text: "🎁 Tambah Kuota SEMUA User", CallbackData: "a:uaddall"},
		},
		[]tgButton{
			{Text: "🔄 Reset Limit Kuota All User", CallbackData: "a:urstall"},
		},
	)

	if len(users) == 0 {
		sb.WriteString("Belum ada user non-admin yang memulai bot.\n")
	} else {
		start := page * pageSize
		end := start + pageSize
		if end > len(users) {
			end = len(users)
		}
		for i := start; i < end; i++ {
			u := users[i]
			sb.WriteString(fmt.Sprintf(
				"%d. %s • <code>%d</code>\n   🎟 Kuota Buat Akun: <b>%d/%d</b> <i>(sisa %d)</i>\n",
				i+1, formatUserHandle(u.Username, u.FirstName, u.ID), u.ID,
				u.SlotUsed, u.SlotLimit, u.RemainingSlots(),
			))
			rows = append(rows, []tgButton{
				{
					Text:         fmt.Sprintf("👤 %s • Sisa %d (%d/%d)", formatOwnerLabelPlain(u.Username, u.FirstName, u.ID), u.RemainingSlots(), u.SlotUsed, u.SlotLimit),
					CallbackData: fmt.Sprintf("a:user:%d", u.ID),
				},
			})
		}
	}

	if totalPages > 1 {
		var nav []tgButton
		if page > 0 {
			nav = append(nav, tgButton{Text: "⬅️ Prev", CallbackData: fmt.Sprintf("a:users:%d", page-1)})
		}
		if page+1 < totalPages {
			nav = append(nav, tgButton{Text: "Next ➡️", CallbackData: fmt.Sprintf("a:users:%d", page+1)})
		}
		rows = append(rows, nav)
	}

	rows = append(rows, []tgButton{
		{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("a:users:%d", page)},
		{Text: "🔙 Panel Admin", CallbackData: "a:home"},
	})
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showAdminUserDetail(chatID, msgID int64, adminID, targetID int64) {
	b.clearPending(adminID)
	u, ok := b.store.GetUser(targetID)
	if !ok {
		b.renderScreen(chatID, msgID,
			"❌ User tidak ditemukan.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Daftar User", CallbackData: "a:users:0"}}}},
		)
		return
	}

	owned := b.store.OwnerUUIDSet(targetID)
	allSrvs := b.store.ListServers()
	if len(allSrvs) == 0 {
		allSrvs = []ServerNode{b.adminServer(adminID)}
	}
	perSrv := make([][]AccountView, len(allSrvs))
	var wg sync.WaitGroup
	for i, srv := range allSrvs {
		wg.Add(1)
		go func(idx int, node ServerNode) {
			defer wg.Done()
			var apiResp struct {
				Accounts []AccountView `json:"accounts"`
			}
			if err := b.callNodeAPIWithTimeout(node, 4*time.Second, http.MethodGet, "/api/accounts", nil, &apiResp); err == nil {
				for _, a := range apiResp.Accounts {
					if owned[strings.ToLower(a.UUID)] {
						perSrv[idx] = append(perSrv[idx], a)
					}
				}
			}
		}(i, srv)
	}
	wg.Wait()
	var userAccs []AccountView
	for _, list := range perSrv {
		userAccs = append(userAccs, list...)
	}

	uname := "<i>tidak ada username</i>"
	if u.Username != "" {
		uname = "@" + html.EscapeString(u.Username)
	}
	fname := strings.TrimSpace(u.FirstName)
	if fname == "" {
		fname = "-"
	}

	var sb strings.Builder
	sb.WriteString("👤 <b>DETAIL USER TELEGRAM</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("• 📛 Nama : <b>%s</b>\n", html.EscapeString(fname)))
	sb.WriteString(fmt.Sprintf("• 🔗 Username : %s\n", uname))
	sb.WriteString(fmt.Sprintf("• 🆔 ID User : <code>%d</code>\n", u.ID))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("• 🎟 Kuota Buat Akun : <b>%d terpakai / %d batas</b>\n", u.SlotUsed, u.SlotLimit))
	sb.WriteString(fmt.Sprintf("• ✅ Sisa Kuota Buat Akun : <b>%d akun</b>\n", u.RemainingSlots()))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("📋 <b>Akun Dimiliki (%d):</b>\n", len(userAccs)))

	var rows [][]tgButton
	rows = append(rows, []tgButton{
		{Text: "➕ Tambah Kuota User", CallbackData: fmt.Sprintf("a:uadd:%d", u.ID)},
		{Text: "🔄 Reset Limit Kuota", CallbackData: fmt.Sprintf("a:urst:%d", u.ID)},
	})

	if len(userAccs) == 0 {
		sb.WriteString("<i>Belum ada akun aktif di server.</i>\n")
	} else {
		const maxAccShow = 15
		show := userAccs
		if len(show) > maxAccShow {
			show = show[:maxAccShow]
		}
		for _, a := range show {
			qStr := fmt.Sprintf("%.2f GB / Unlim", a.UsedGB)
			if a.QuotaBytes > 0 {
				qStr = fmt.Sprintf("%.2f / %.2f GB", a.UsedGB, a.QuotaGB)
			}
			sb.WriteString(fmt.Sprintf("• %s <b>%s</b> — %s\n", formatShortStatusIcon(a.Status), html.EscapeString(a.Name), qStr))
			rows = append(rows, []tgButton{
				{
					Text:         fmt.Sprintf("🔎 Akun: %s (%s)", a.Name, qStr),
					CallbackData: "a:acc:" + a.UUID,
				},
			})
		}
		if len(userAccs) > maxAccShow {
			sb.WriteString(fmt.Sprintf("<i>...dan %d akun lainnya (lihat di List Akun).</i>\n", len(userAccs)-maxAccShow))
		}
	}

	rows = append(rows, []tgButton{
		{Text: "🔙 Daftar User", CallbackData: "a:users:0"},
		{Text: "🏠 Panel Admin", CallbackData: "a:home"},
	})
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) promptAddUserQuota(chatID, msgID int64, adminID, targetID int64) {
	u, ok := b.store.GetUser(targetID)
	if !ok {
		b.showAdminUsersList(chatID, msgID, 0)
		return
	}
	b.setPending(adminID, PendingAction{
		Kind:     "admin_add_slot_one",
		TargetID: targetID,
	})
	text := fmt.Sprintf(
		"➕ <b>TAMBAH KUOTA BUAT AKUN</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"User : %s (<code>%d</code>)\n"+
			"Kuota saat ini : <b>%d/%d</b> (sisa <b>%d</b>)\n\n"+
			"Ketik jumlah tambahan kuota buat akun yang diinginkan (angka &gt; 0).\n"+
			"Contoh: <code>1</code> atau <code>5</code>",
		formatUserHandle(u.Username, u.FirstName, u.ID), u.ID,
		u.SlotUsed, u.SlotLimit, u.RemainingSlots(),
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: fmt.Sprintf("a:user:%d", targetID)}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAddAllUsersQuota(chatID, msgID int64, adminID int64) {
	total := b.store.TotalUsers(b.admins)
	b.setPending(adminID, PendingAction{Kind: "admin_add_slot_all"})
	text := fmt.Sprintf(
		"🎁 <b>TAMBAH KUOTA SEMUA USER</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Total target user terdaftar : <b>%d user</b>\n\n"+
			"Ketik jumlah tambahan kuota buat akun yang akan diberikan ke <b>SEMUA user</b> (angka &gt; 0).\n"+
			"Contoh: <code>1</code> atau <code>3</code>",
		total,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:users:0"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) confirmResetAllUsersQuota(chatID, msgID int64, adminID int64) {
	b.clearPending(adminID)
	total := b.store.TotalUsers(b.admins)
	text := fmt.Sprintf(
		"🔄 <b>RESET LIMIT KUOTA ALL USER</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Total user terdaftar : <b>%d user</b>\n\n"+
			"Tindakan ini akan mereset pemakaian kuota buat akun (<code>SlotUsed</code>) seluruh user non-admin menjadi <b>0</b>.\n"+
			"Lanjutkan?",
		total,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Ya, Reset Semua", CallbackData: "a:urstall:yes"},
				{Text: "❌ Batal", CallbackData: "a:users:0"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeResetAllUsersQuota(chatID, msgID int64) {
	count, err := b.store.ResetAllUsersQuota(b.admins)
	if err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal mereset limit kuota semua user: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Daftar User", CallbackData: "a:users:0"}}}},
		)
		return
	}
	text := fmt.Sprintf(
		"✅ <b>LIMIT KUOTA ALL USER DIRESET</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Sebanyak <b>%d user</b> telah direset kuota buat akunnya ke <b>0 terpakai</b>.",
		count,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "👥 Lihat Daftar User", CallbackData: "a:users:0"}},
			{{Text: "🏠 Panel Admin", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminBroadcast(chatID, msgID int64, adminID int64) {
	total := b.store.TotalUsers(b.admins)
	b.setPending(adminID, PendingAction{Kind: "admin_broadcast"})
	text := fmt.Sprintf(
		"📢 <b>BROADCAST PESAN KE SEMUA USER</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Total penerima terdaftar : <b>%d user</b>\n\n"+
			"Kirim konten broadcast di chat ini:\n"+
			"• 📝 <b>Teks saja</b> — ketik &amp; kirim pesan\n"+
			"• 🖼 <b>Gambar saja</b> — kirim foto tanpa caption\n"+
			"• 🖼+📝 <b>Gambar + Teks</b> — kirim foto disertai caption (atau gabungkan di pratinjau)",
		total,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) promptAdminBroadcastAddText(chatID, msgID int64, adminID int64, photoID, currentText string) {
	b.setPending(adminID, PendingAction{
		Kind:         "admin_broadcast_addtext",
		DraftPhotoID: photoID,
		DraftText:    currentText,
	})
	text := "✏️ <b>TAMBAH / UBAH TEKS GAMBAR BROADCAST</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Ketik teks/caption yang ingin digabungkan dengan gambar broadcast, lalu kirim di chat ini."
	rows := [][]tgButton{
		{{Text: "🗑 Hapus Teks (Gambar Saja)", CallbackData: "a:bc:cleartext"}},
		{{Text: "❌ Batal", CallbackData: "a:home"}},
	}
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) promptAdminBroadcastAddPhoto(chatID, msgID int64, adminID int64, currentText string) {
	b.setPending(adminID, PendingAction{
		Kind:      "admin_broadcast_addphoto",
		DraftText: currentText,
	})
	text := "🖼 <b>TAMBAH / GANTI GAMBAR BROADCAST</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Kirim <b>foto (gambar)</b> di chat ini untuk digabungkan dengan teks broadcast Anda."
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showAdminBroadcastPreview(chatID, adminID int64, draftText, draftPhotoID string) {
	b.setPending(adminID, PendingAction{
		Kind:         "admin_broadcast_confirm",
		DraftText:    draftText,
		DraftPhotoID: draftPhotoID,
	})
	total := b.store.TotalUsers(b.admins)

	if draftPhotoID != "" && draftText != "" {
		rawRunes := []rune(draftText)
		note := ""
		previewSrc := draftText
		if len(rawRunes) > 650 {
			previewSrc = string(rawRunes[:650]) + "..."
			note = "\n<i>(Teks panjang &gt;1024 karakter akan dikirim otomatis sebagai foto + pesan teks penuh.)</i>"
		}
		previewText := html.EscapeString(previewSrc)
		capText := fmt.Sprintf(
			"📢 <b>PRATINJAU BROADCAST (GAMBAR + TEKS)</b>\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"%s%s\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"Kirim gambar + teks ini ke <b>%d user</b>?",
			previewText, note, total,
		)
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{
					{Text: "✅ Kirim Gambar + Teks", CallbackData: "a:bc:send"},
				},
				{
					{Text: "✏️ Ubah Teks", CallbackData: "a:bc:addtext"},
					{Text: "🖼 Ganti Gambar", CallbackData: "a:bc:addphoto"},
				},
				{
					{Text: "❌ Batal", CallbackData: "a:home"},
				},
			},
		}
		b.sendPhoto(chatID, draftPhotoID, capText, kb)
		return
	}

	if draftPhotoID != "" {
		capText := fmt.Sprintf(
			"🖼 <b>PRATINJAU BROADCAST (GAMBAR SAJA)</b>\n"+
				"━━━━━━━━━━━━━━━━━━━━\n"+
				"Kirim gambar ini (tanpa teks) ke <b>%d user</b>?",
			total,
		)
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{
					{Text: "✅ Kirim Gambar Saja", CallbackData: "a:bc:send"},
					{Text: "✏️ Tambah Teks", CallbackData: "a:bc:addtext"},
				},
				{
					{Text: "❌ Batal", CallbackData: "a:home"},
				},
			},
		}
		b.sendPhoto(chatID, draftPhotoID, capText, kb)
		return
	}

	preview := "📢 <b>PRATINJAU BROADCAST (TEKS SAJA)</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		html.EscapeString(draftText) + "\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		fmt.Sprintf("Kirim pesan teks ini ke <b>%d user</b>?", total)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "✅ Kirim Teks Saja", CallbackData: "a:bc:send"},
				{Text: "🖼 Tambah Gambar", CallbackData: "a:bc:addphoto"},
			},
			{
				{Text: "❌ Batal", CallbackData: "a:home"},
			},
		},
	}
	b.sendMessage(chatID, preview, kb)
}

func (b *Bot) executeAdminBroadcast(chatID, msgID int64, rawText, photoFileID string) {
	if !b.broadcasting.CompareAndSwap(false, true) {
		b.renderScreen(chatID, msgID,
			"⏳ Broadcast lain sedang berjalan. Tunggu hingga selesai.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Panel Admin", CallbackData: "a:home"}}}},
		)
		return
	}
	defer b.broadcasting.Store(false)

	users := b.store.ListUsers(b.admins)
	if len(users) == 0 {
		b.renderScreen(chatID, msgID,
			"ℹ️ Belum ada user terdaftar untuk dikirimi pesan.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Panel Admin", CallbackData: "a:home"}}}},
		)
		return
	}

	modeLabel := "Teks"
	if photoFileID != "" && rawText != "" {
		modeLabel = "Gambar + Teks"
	} else if photoFileID != "" {
		modeLabel = "Gambar"
	}
	b.renderScreen(chatID, msgID, fmt.Sprintf("⏳ Mengirim broadcast (<b>%s</b>) ke <b>%d user</b>...", modeLabel, len(users)), nil)

	var msgToSend string
	if rawText != "" {
		msgToSend = "📢 <b>PENGUMUMAN ADMIN</b>\n━━━━━━━━━━━━━━━━━━━━\n" + html.EscapeString(rawText)
	}
	sent, failed := 0, 0
	for _, u := range users {
		var err error
		switch {
		case photoFileID != "" && rawText == "":
			err = b.sendPhotoErr(u.ID, photoFileID, "", nil)
		case photoFileID != "" && rawText != "":
			if len([]rune(msgToSend)) <= 1024 {
				err = b.sendPhotoErr(u.ID, photoFileID, msgToSend, nil)
			} else {
				err = b.sendPhotoErr(u.ID, photoFileID, "", nil)
				if err == nil {
					err = b.sendMessageErr(u.ID, msgToSend, nil)
				}
			}
		default:
			err = b.sendMessageErr(u.ID, msgToSend, nil)
		}
		if err != nil {
			failed++
		} else {
			sent++
		}
		time.Sleep(35 * time.Millisecond)
	}

	report := fmt.Sprintf(
		"✅ <b>BROADCAST SELESAI</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 📦 Tipe : <b>%s</b>\n"+
			"• 📤 Terkirim : <b>%d user</b>\n"+
			"• ❌ Gagal / Blokir : <b>%d user</b>",
		modeLabel, sent, failed,
	)
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "🔙 Kembali ke Panel Admin", CallbackData: "a:home"}},
		},
	}
	b.sendMessage(chatID, report, kb)
}

func (b *Bot) promptAdminAddAccountGB(chatID, msgID int64, adminID int64, uuid string) {
	b.setPending(adminID, PendingAction{
		Kind:       "admin_acc_add_gb",
		TargetUUID: uuid,
	})
	text := "➕ <b>TAMBAH KUOTA BANDWIDTH AKUN (GB)</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Ketik jumlah GB yang ingin ditambahkan ke akun ini.\n" +
		"Contoh: <code>5</code> atau <code>10.5</code>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "a:acc:" + uuid}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) handlePendingInput(msg *tgMessage, user BotUser, act PendingAction) {
	text := strings.TrimSpace(msg.Text)
	chatID := msg.Chat.ID

	if strings.HasPrefix(act.Kind, "admin_") && !b.isAdmin(user.ID) {
		b.clearPending(user.ID)
		b.showUserHome(chatID, 0, user)
		return
	}

	switch act.Kind {
	case "user_create_name":
		clean := sanitizeAccountName(text)
		if len(clean) < 3 {
			b.sendMessage(chatID, "⚠️ Nama akun minimal 3 karakter (huruf, angka, <code>-</code>, atau <code>_</code>). Ketik ulang atau tekan Batal:",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "u:create"}}}})
			return
		}
		b.clearPending(user.ID)
		b.executeUserCreateAccount(chatID, 0, user, act.TargetServerID, clean)

	case "admin_srv_gen_domain":
		dom := sanitizeRootDomainInput(text)
		if dom == "" {
			b.sendMessage(chatID,
				"⚠️ Format domain utama tidak valid. Contoh: <code>budistoremail.my.id</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:srvs"}}}})
			return
		}
		b.clearPending(user.ID)
		b.selectAdminNodeGenDomain(chatID, 0, user.ID, dom)

	case "admin_srv_gen_ns":
		raw := strings.TrimSpace(text)
		b.handleAdminNodeGenNSInput(chatID, user.ID, raw)

	case "admin_srv_gen_slot":
		val, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || val < 0 || val > 999 {
			b.sendMessage(chatID,
				"⚠️ Nomor slot tidak valid. Masukkan angka bulat <b>0 – 999</b> (<code>0</code> = tanpa angka <code>mx/dx/hc/1ft</code>, <code>1</code> = <code>mx1/dx1/hc1/1ft1</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:srv:gen:nsedit"}}}})
			return
		}
		b.clearPending(user.ID)
		b.applyAdminNodeGenSlot(chatID, 0, user.ID, val)

	case "admin_srv_add_name":
		name := strings.TrimSpace(text)
		if len([]rune(name)) < 2 || len([]rune(name)) > 40 {
			b.sendMessage(chatID, "⚠️ Nama server harus antara <b>2–40 karakter</b>. Contoh: <code>🇸🇬 SG DigitalOcean</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:srvs"}}}})
			return
		}
		b.promptAdminAddServerJoinCode(chatID, 0, user.ID, name)

	case "admin_srv_add_join":
		b.executeAdminAddServer(chatID, user.ID, act.DraftName, text)

	case "admin_srv_rename":
		name := strings.TrimSpace(text)
		if len([]rune(name)) < 2 || len([]rune(name)) > 40 {
			b.sendMessage(chatID, "⚠️ Nama server harus antara <b>2–40 karakter</b>.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:srv:" + act.TargetServerID}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.store.UpdateServerName(act.TargetServerID, name); err != nil {
			b.showAdminServers(chatID, 0, user.ID, "❌ Gagal ganti nama: <code>"+html.EscapeString(err.Error())+"</code>")
			return
		}
		b.showAdminServerDetail(chatID, 0, user.ID, act.TargetServerID, "✅ <b>Nama server berhasil diperbarui!</b>")

	case "admin_res_srvGoMemLimitMB", "admin_res_srvMemoryMaxMB", "admin_res_ftGoMemLimitMB", "admin_res_maxSessions", "admin_res_maxStreams", "admin_res_maxQPS":
		field := strings.TrimPrefix(act.Kind, "admin_res_")
		val, err := strconv.Atoi(strings.TrimSpace(text))
		minV := 1
		if field == "srvMemoryMaxMB" {
			minV = 0
		} else if field == "maxQPS" {
			minV = 100
		}
		if err != nil || val < minV {
			b.sendMessage(chatID,
				fmt.Sprintf("⚠️ Nilai tidak valid. Masukkan angka bulat <b>≥ %d</b>.", minV),
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:vps:res:custom"}}}})
			return
		}
		b.clearPending(user.ID)
		b.applyAdminResources(chatID, 0, user.ID, map[string]any{field: val}, true)

	case "admin_tune_1ft_mtu", "admin_tune_1ft_kcpWindow", "admin_tune_1ft_recordQueue", "admin_tune_1ft_kcpInterval":
		field := strings.TrimPrefix(act.Kind, "admin_tune_1ft_")
		val, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || val < 1 {
			b.sendMessage(chatID,
				"⚠️ Nilai 1FTunnel tidak valid. Masukkan angka bulat positif (<b>≥ 1</b>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:tune:1ft"}}}})
			return
		}
		b.clearPending(user.ID)
		b.applyAdmin1FTTuning(chatID, 0, user.ID, map[string]any{field: val})

	case "admin_tune_1ft_udpRcvBuf":
		val, err := parse1FTUDPRcvBufInput(text)
		if err != nil {
			b.sendMessage(chatID,
				"⚠️ Nilai UDP RcvBuf tidak valid ("+html.EscapeString(err.Error())+"). Contoh: <code>0</code>, <code>2097152</code>, <code>4MB</code>, atau <code>512KB</code>.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:tune:1ft"}}}})
			return
		}
		b.clearPending(user.ID)
		b.applyAdmin1FTTuning(chatID, 0, user.ID, map[string]any{"udpRcvBuf": val})

	case "admin_tune_hcMTU":
		val, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || val < 1 {
			b.sendMessage(chatID,
				"⚠️ Nilai MTU HC tidak valid. Masukkan angka bulat positif (<b>≥ 1</b>; saran ideal: <code>950</code> atau <code>1000</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:tune:hc"}}}})
			return
		}
		b.clearPending(user.ID)
		b.applyAdminHCTuning(chatID, 0, user.ID, map[string]any{"hcMTUMode": "custom", "hcMTU": val})

	case "admin_tune_udpCap", "admin_tune_kcpWindow", "admin_tune_piggybackAckMs", "admin_tune_kcpIntervalMs", "admin_tune_smuxFrameSize":
		field := strings.TrimPrefix(act.Kind, "admin_tune_")
		val, err := strconv.Atoi(strings.TrimSpace(text))
		minV := 1
		if field == "piggybackAckMs" {
			minV = 0
		}
		if err != nil || val < minV {
			b.sendMessage(chatID,
				fmt.Sprintf("⚠️ Nilai tidak valid. Masukkan angka bulat <b>≥ %d</b>.", minV),
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:tune"}}}})
			return
		}
		b.clearPending(user.ID)
		b.applyAdminTuning(chatID, 0, user.ID, map[string]any{field: val})

	case "admin_create_name":
		clean := sanitizeAccountName(text)
		if len(clean) < 3 {
			b.sendMessage(chatID, "⚠️ Nama akun minimal 3 karakter (huruf, angka, <code>-</code>, atau <code>_</code>). Ketik ulang atau tekan Nama Otomatis:",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{
					{{Text: "⚡ Nama Otomatis", CallbackData: "a:create:auto"}},
					{{Text: "❌ Batal", CallbackData: "a:home"}},
				}})
			return
		}
		b.promptAdminCreateMaxIP(chatID, 0, user.ID, clean)

	case "admin_create_ip":
		val, err := strconv.Atoi(text)
		if err != nil || val < 0 || val > 1024 {
			b.sendMessage(chatID, "⚠️ Masukkan angka bulat 0–1024 untuk Limit IP (contoh: <code>2</code>, atau <code>0</code> untuk Unlimited).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:home"}}}})
			return
		}
		b.promptAdminCreateQuota(chatID, 0, user.ID, act.DraftName, val)

	case "admin_create_quota":
		val, err := strconv.ParseFloat(strings.ReplaceAll(text, ",", "."), 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 || val > 1048576 {
			b.sendMessage(chatID, "⚠️ Masukkan angka valid &gt;= 0 dalam GB (contoh: <code>10</code>, <code>25.5</code>, atau <code>0</code> untuk Unlimited).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:home"}}}})
			return
		}
		b.promptAdminCreateDays(chatID, 0, user.ID, act.DraftName, act.DraftMaxIP, val)

	case "admin_create_days":
		val, err := strconv.Atoi(text)
		if err != nil || val < 0 || val > 3650 {
			b.sendMessage(chatID, "⚠️ Masukkan angka hari 0–3650 (contoh: <code>30</code>, atau <code>0</code> untuk Unlimited).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:home"}}}})
			return
		}
		b.clearPending(user.ID)
		b.executeAdminCreateAccount(chatID, 0, user, act.DraftName, act.DraftMaxIP, act.DraftQuotaGB, val)

	case "admin_fsub_add":
		parsedChatID, explicitURL, err := parseForceJoinInput(text)
		if err != nil {
			b.sendMessage(chatID, "⚠️ "+err.Error(),
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:fsub:0"}}}})
			return
		}
		info, chatErr := b.getChat(parsedChatID)
		if chatErr != nil {
			b.sendMessage(chatID,
				"❌ <b>Gagal memverifikasi channel/grup:</b>\n"+
					"<code>"+html.EscapeString(chatErr.Error())+"</code>\n\n"+
					"Pastikan username/ID benar dan bot sudah dimasukkan sebagai <b>Admin</b> di channel/grup tersebut.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:fsub:0"}}}})
			return
		}
		if info.Type != "channel" && info.Type != "group" && info.Type != "supergroup" {
			b.sendMessage(chatID, "⚠️ Target harus berupa Channel atau Grup Telegram.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:fsub:0"}}}})
			return
		}

		finalChatID := strconv.FormatInt(info.ID, 10)
		finalURL := explicitURL
		if finalURL == "" {
			if info.Username != "" {
				finalURL = "https://t.me/" + info.Username
			} else if info.InviteLink != "" {
				finalURL = info.InviteLink
			}
		}
		if finalURL == "" {
			b.sendMessage(chatID,
				"⚠️ Channel/grup privat tidak memiliki link invite otomatis.\n"+
					"Kirim ulang dengan format:\n<code>"+html.EscapeString(finalChatID)+" https://t.me/+LinkInviteAnda</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:fsub:0"}}}})
			return
		}
		title := strings.TrimSpace(info.Title)
		if title == "" {
			if info.Username != "" {
				title = "@" + info.Username
			} else {
				title = finalChatID
			}
		}

		b.clearPending(user.ID)
		added, addErr := b.store.AddForceJoinChannel(ForceJoinChannel{
			ChatID: finalChatID,
			Title:  title,
			URL:    finalURL,
		})
		if addErr != nil {
			b.sendMessage(chatID, "⚠️ "+html.EscapeString(addErr.Error()), nil)
			b.showAdminForceJoin(chatID, 0, user.ID, 0)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf(
			"✅ <b>Channel/Grup Ditambahkan!</b>\n• 📛 Nama : <b>%s</b>\n• 🆔 ID : <code>%s</code>\n• 🔗 Link : %s",
			html.EscapeString(added.Title), html.EscapeString(added.ChatID), html.EscapeString(added.URL),
		), nil)
		b.showAdminForceJoin(chatID, 0, user.ID, 0)

	case "admin_set_ip":
		val, err := strconv.Atoi(text)
		if err != nil || val < 0 || val > 1024 {
			b.sendMessage(chatID, "⚠️ Masukkan angka bulat 0–1024 (contoh: <code>2</code>, atau <code>0</code> untuk Unlimited).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:global"}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.store.UpdateGlobalMaxIP(val); err != nil {
			log.Printf("UpdateGlobalMaxIP error: %v", err)
			b.sendMessage(chatID, "❌ Gagal menyimpan setting: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf("✅ Limit IP Global diubah menjadi <b>%s</b>.", formatLimitIPText(val)), nil)
		b.showAdminGlobalSettings(chatID, 0, user.ID)

	case "admin_set_quota":
		val, err := strconv.ParseFloat(strings.ReplaceAll(text, ",", "."), 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 || val > 1048576 {
			b.sendMessage(chatID, "⚠️ Masukkan angka valid &gt;= 0 dalam GB (contoh: <code>10</code> atau <code>15.5</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:global"}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.store.UpdateGlobalQuotaGB(val); err != nil {
			log.Printf("UpdateGlobalQuotaGB error: %v", err)
			b.sendMessage(chatID, "❌ Gagal menyimpan setting: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf("✅ Kuota Global diubah menjadi <b>%s</b>.", formatQuotaGBText(val)), nil)
		b.showAdminGlobalSettings(chatID, 0, user.ID)

	case "admin_set_days":
		val, err := strconv.Atoi(text)
		if err != nil || val < 0 || val > 3650 {
			b.sendMessage(chatID, "⚠️ Masukkan angka hari 0–3650 (contoh: <code>30</code>, atau <code>0</code> untuk Unlimited).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:global"}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.store.UpdateGlobalDays(val); err != nil {
			log.Printf("UpdateGlobalDays error: %v", err)
			b.sendMessage(chatID, "❌ Gagal menyimpan setting: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf("✅ Masa Aktif Global diubah menjadi <b>%s</b>.", formatDaysText(val)), nil)
		b.showAdminGlobalSettings(chatID, 0, user.ID)

	case "admin_set_contact":
		parsedURL, err := parseAdminContactInput(text)
		if err != nil {
			b.sendMessage(chatID, "⚠️ "+html.EscapeString(err.Error())+"\n\nContoh: <code>@usernameadmin</code> atau <code>https://t.me/usernameadmin</code>",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:global"}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.store.UpdateAdminContactURL(parsedURL); err != nil {
			log.Printf("UpdateAdminContactURL error: %v", err)
			b.sendMessage(chatID, "❌ Gagal menyimpan kontak admin: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf("✅ Kontak <b>💬 Chat Admin</b> berhasil disimpan:\n<code>%s</code>", html.EscapeString(parsedURL)),
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "💬 Tes Buka Chat Admin", URL: parsedURL}}}})
		b.showAdminGlobalSettings(chatID, 0, user.ID)

	case "admin_add_slot_one":
		val, err := strconv.Atoi(text)
		if err != nil || val <= 0 || val > 1000 {
			b.sendMessage(chatID, "⚠️ Masukkan angka bulat 1–1000 (contoh: <code>1</code> atau <code>5</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: fmt.Sprintf("a:user:%d", act.TargetID)}}}})
			return
		}
		b.clearPending(user.ID)
		updated, err := b.store.AddUserQuota(act.TargetID, val)
		if err != nil {
			b.sendMessage(chatID, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf(
			"✅ Kuota buat akun untuk %s (<code>%d</code>) ditambah <b>+%d</b>.\nTotal batas sekarang: <b>%d</b> (sisa <b>%d</b>).",
			formatUserHandle(updated.Username, updated.FirstName, updated.ID), updated.ID,
			val, updated.SlotLimit, updated.RemainingSlots(),
		), nil)
		_ = b.sendMessageErr(updated.ID, fmt.Sprintf(
			"🎉 <b>Kuota Buat Akun Ditambah!</b>\nAdmin menambahkan <b>+%d kuota buat akun</b> ke akun Anda.\nSisa kuota buat akun sekarang: <b>%d</b>.",
			val, updated.RemainingSlots(),
		), &tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "➕ Buat Akun Sekarang", CallbackData: "u:create"}}}})
		b.showAdminUserDetail(chatID, 0, user.ID, act.TargetID)

	case "admin_add_slot_all":
		val, err := strconv.Atoi(text)
		if err != nil || val <= 0 || val > 1000 {
			b.sendMessage(chatID, "⚠️ Masukkan angka bulat 1–1000 (contoh: <code>1</code> atau <code>3</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:users:0"}}}})
			return
		}
		b.clearPending(user.ID)
		count, err := b.store.AddAllUsersQuota(val, b.admins)
		if err != nil {
			b.sendMessage(chatID, "❌ "+html.EscapeString(err.Error()), nil)
			return
		}
		if count == 0 {
			b.sendMessage(chatID, "ℹ️ Belum ada user non-admin yang terdaftar di bot.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Panel Admin", CallbackData: "a:home"}}}})
			return
		}
		b.sendMessage(chatID, fmt.Sprintf(
			"🎉 <b>Berhasil!</b>\nSebanyak <b>%d user</b> masing-masing mendapat tambahan <b>+%d kuota buat akun</b>.",
			count, val,
		), &tgInlineKeyboard{InlineKeyboard: [][]tgButton{
			{{Text: "👥 Lihat Daftar User", CallbackData: "a:users:0"}},
			{{Text: "🔙 Panel Admin", CallbackData: "a:home"}},
		}})
		users := b.store.ListUsers(b.admins)
		go func(list []BotUser, add int) {
			kb := &tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "➕ Buat Akun Sekarang", CallbackData: "u:create"}}}}
			for _, u := range list {
				_ = b.sendMessageErr(u.ID, fmt.Sprintf(
					"🎁 <b>Bonus Kuota Buat Akun!</b>\nAdmin menambahkan <b>+%d kuota buat akun</b> untuk semua user.\nSisa kuota Anda sekarang: <b>%d</b>.",
					add, u.RemainingSlots(),
				), kb)
				time.Sleep(35 * time.Millisecond)
			}
		}(users, val)

	case "admin_broadcast":
		var photoID string
		if len(msg.Photo) > 0 {
			photoID = msg.Photo[len(msg.Photo)-1].FileID
		}
		caption := strings.TrimSpace(msg.Caption)
		draftText := text
		if photoID != "" {
			draftText = caption
		}
		if photoID == "" && draftText == "" {
			b.sendMessage(chatID, "⚠️ Kirim pesan teks, foto, atau foto beserta caption untuk broadcast.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:home"}}}})
			return
		}
		b.showAdminBroadcastPreview(chatID, user.ID, draftText, photoID)

	case "admin_broadcast_addtext":
		if text == "" {
			b.sendMessage(chatID, "⚠️ Ketik teks/caption untuk gambar broadcast, atau tekan Hapus Teks.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{
					{{Text: "🗑 Hapus Teks (Gambar Saja)", CallbackData: "a:bc:cleartext"}},
					{{Text: "❌ Batal", CallbackData: "a:home"}},
				}})
			return
		}
		b.showAdminBroadcastPreview(chatID, user.ID, text, act.DraftPhotoID)

	case "admin_broadcast_addphoto":
		if len(msg.Photo) == 0 {
			b.sendMessage(chatID, "⚠️ Silakan kirim <b>foto (gambar)</b>, bukan pesan teks.",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:home"}}}})
			return
		}
		photoID := msg.Photo[len(msg.Photo)-1].FileID
		draftText := act.DraftText
		if draftText == "" {
			draftText = strings.TrimSpace(msg.Caption)
		}
		b.showAdminBroadcastPreview(chatID, user.ID, draftText, photoID)

	case "admin_restore_file":
		b.sendMessage(chatID, "⚠️ Silakan <b>upload / kirim file backup .json</b> sebagai Document, bukan pesan teks.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup"}}}})

	case "admin_autobackup_hours":
		val, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || val < 1 || val > 720 {
			b.sendMessage(chatID, "⚠️ Masukkan angka bulat antara <b>1</b> sampai <b>720</b> jam (contoh: <code>4</code> atau <code>6</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup:auto"}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.store.UpdateAutoBackupIntervalHours(val); err != nil {
			b.showAdminAutoBackupMenu(chatID, 0, user.ID, "❌ "+html.EscapeString(err.Error()))
			return
		}
		b.showAdminAutoBackupMenu(chatID, 0, user.ID, "✅ <b>Interval backup otomatis disimpan:</b> "+html.EscapeString(formatAutoBackupInterval(val)))

	case "admin_autobackup_days":
		val, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || val < 1 || val > 30 {
			b.sendMessage(chatID, "⚠️ Masukkan angka bulat antara <b>1</b> sampai <b>30</b> hari (contoh: <code>1</code> atau <code>3</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:backup:auto"}}}})
			return
		}
		b.clearPending(user.ID)
		hours := val * 24
		if err := b.store.UpdateAutoBackupIntervalHours(hours); err != nil {
			b.showAdminAutoBackupMenu(chatID, 0, user.ID, "❌ "+html.EscapeString(err.Error()))
			return
		}
		b.showAdminAutoBackupMenu(chatID, 0, user.ID, "✅ <b>Interval backup otomatis disimpan:</b> "+html.EscapeString(formatAutoBackupInterval(hours)))

	case "admin_acc_add_gb":
		val, err := strconv.ParseFloat(strings.ReplaceAll(text, ",", "."), 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 || val > 1048576 {
			b.sendMessage(chatID, "⚠️ Masukkan angka GB valid &gt; 0 (contoh: <code>5</code> atau <code>10.5</code>).",
				&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "❌ Batal", CallbackData: "a:acc:" + act.TargetUUID}}}})
			return
		}
		b.clearPending(user.ID)
		if err := b.callNodeAPI(b.findAccountServer(user.ID, act.TargetUUID), http.MethodPost, "/api/accounts/"+url.PathEscape(act.TargetUUID)+"/add-quota", map[string]any{"addGB": val}, nil); err != nil {
			b.sendMessage(chatID, "❌ Gagal tambah kuota GB: <code>"+html.EscapeString(err.Error())+"</code>", nil)
			b.showAdminAccountDetail(chatID, 0, user.ID, act.TargetUUID)
			return
		}
		b.sendMessage(chatID, fmt.Sprintf("✅ Berhasil menambahkan <b>+%.2f GB</b> ke akun.", val), nil)
		b.showAdminAccountDetail(chatID, 0, user.ID, act.TargetUUID)
	}
}

// parseAdminContactInput memvalidasi dan menormalkan username atau link Telegram admin
// menjadi URL https://t.me/... yang valid untuk tombol inline URL Telegram.
func parseAdminContactInput(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("Username atau link Telegram admin tidak boleh kosong.")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("Username atau link tidak boleh mengandung spasi.")
	}

	// Bentuk link: https://t.me/..., http://t.me/..., t.me/..., telegram.me/...
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "t.me/") || strings.HasPrefix(lower, "telegram.me/") ||
		strings.HasPrefix(lower, "www.t.me/") || strings.HasPrefix(lower, "www.telegram.me/") {
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			s = "https://" + s
		}
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("Format link Telegram tidak valid.")
		}
		host := strings.ToLower(u.Host)
		if host != "t.me" && host != "www.t.me" && host != "telegram.me" && host != "www.telegram.me" {
			return "", fmt.Errorf("Gunakan link resmi Telegram (https://t.me/username).")
		}
		path := strings.TrimPrefix(strings.Trim(u.Path, "/"), "@")
		if path == "" {
			return "", fmt.Errorf("Link t.me harus menyertakan username admin (contoh: https://t.me/namaadmin).")
		}
		// Normalisasi ke https://t.me/<path>
		norm := "https://t.me/" + path
		if u.RawQuery != "" {
			norm += "?" + u.RawQuery
		}
		return norm, nil
	}

	// Bentuk username: @username atau username
	uname := strings.TrimPrefix(s, "@")
	if len(uname) < 5 || len(uname) > 32 {
		return "", fmt.Errorf("Username Telegram harus 5–32 karakter (huruf, angka, atau garis bawah).")
	}
	for i, r := range uname {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		if i == 0 && !isLetter {
			return "", fmt.Errorf("Username Telegram harus diawali huruf.")
		}
		if !isLetter && !isDigit && r != '_' {
			return "", fmt.Errorf("Username Telegram hanya boleh berisi huruf, angka, dan garis bawah (_).")
		}
	}
	return "https://t.me/" + uname, nil
}
