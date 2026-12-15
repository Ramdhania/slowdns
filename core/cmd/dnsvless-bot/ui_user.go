package main

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (b *Bot) showUserBotClosed(chatID, msgID int64) {
	text := "🔒 <b>BOT SEDANG MODE PRIVAT</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Saat ini akses publik bot sedang <b>dinonaktifkan</b> oleh Admin.\n" +
		"Hanya Admin yang dapat menggunakan bot untuk sementara waktu.\n\n" +
		"Silakan coba kembali nanti."
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "🔄 Cek Status Akses", CallbackData: "u:home"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) showUserForceJoinScreen(chatID, msgID int64, statuses []forceJoinStatus) {
	var sb strings.Builder
	sb.WriteString("📣 <b>WAJIB JOIN CHANNEL / GRUP</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString("Sebelum menggunakan bot, silakan bergabung terlebih dahulu ke seluruh channel/grup berikut:\n\n")

	var rows [][]tgButton
	for i, st := range statuses {
		icon := "❌"
		label := "Belum Join"
		if st.Joined {
			icon = "✅"
			label = "Sudah Join"
		}
		sb.WriteString(fmt.Sprintf("%d. %s <b>%s</b> <i>(%s)</i>\n",
			i+1, icon, html.EscapeString(st.Channel.Title), label))
		if !st.Joined && st.Channel.URL != "" {
			rows = append(rows, []tgButton{
				{
					Text: "📢 Join " + st.Channel.Title,
					URL:  st.Channel.URL,
				},
			})
		}
	}

	sb.WriteString("\n━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString("Setelah bergabung semua, tekan tombol <b>Cek Ulang</b> di bawah ini:")

	rows = append(rows, []tgButton{
		{Text: "✅ Saya Sudah Join (Cek Ulang)", CallbackData: "u:fsub:check"},
	})
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showUserHome(chatID, msgID int64, user BotUser) {
	b.clearPending(user.ID)
	cfg := b.store.Settings()

	var sb strings.Builder
	sb.WriteString("⚡ <b>DNS-VLESS PANEL</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString(fmt.Sprintf("👋 Halo, <b>%s</b>\n", formatUserHandle(user.Username, user.FirstName, user.ID)))
	sb.WriteString(fmt.Sprintf("🆔 ID Telegram : <code>%d</code>\n", user.ID))
	if b.isAdmin(user.ID) {
		sb.WriteString("🎟 Kuota Buat Akun : <b>Unlimited (Mode Admin)</b>\n")
		if !cfg.IsPublicAccess() {
			sb.WriteString("⚠️ <i>Info: Akses Bot sedang OFF (hanya Admin).</i>\n")
		}
	} else {
		sb.WriteString(fmt.Sprintf("🎟 Kuota Buat Akun : <b>%d</b> tersisa <i>(%d/%d terpakai)</i>\n",
			user.RemainingSlots(), user.SlotUsed, user.SlotLimit))
	}
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString("📌 <b>Ketentuan Akun Aktif</b>\n")
	sb.WriteString(fmt.Sprintf("• 🌐 Limit IP : <b>%s</b>\n", formatLimitIPText(cfg.MaxIP)))
	sb.WriteString(fmt.Sprintf("• 💾 Limit Kuota : <b>%s</b>\n", formatQuotaGBText(cfg.QuotaGB)))
	sb.WriteString(fmt.Sprintf("• 📅 Masa Aktif : <b>%s</b>\n", formatDaysText(cfg.Days)))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString("Silakan pilih menu di bawah:")

	rows := [][]tgButton{
		{
			{Text: "➕ Buat Akun", CallbackData: "u:create"},
			{Text: "📋 Detail Akun", CallbackData: "u:detail"},
		},
		{
			{Text: "📖 Tutorial", CallbackData: "u:tutorial"},
		},
	}
	if b.isAdmin(user.ID) {
		rows = append(rows, []tgButton{
			{Text: "🛠 Kembali ke Panel Admin", CallbackData: "a:home"},
		})
	}
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showUserCreateScreen(chatID, msgID int64, user BotUser) {
	b.clearPending(user.ID)
	cfg := b.store.Settings()
	isAdm := b.isAdmin(user.ID)
	rem := user.RemainingSlots()

	var sb strings.Builder
	sb.WriteString("➕ <b>BUAT AKUN DNS-VLESS</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	sb.WriteString("Berikut batas akun yang berlaku saat ini:\n")
	sb.WriteString(fmt.Sprintf("• 🌐 Limit IP / Perangkat : <b>%s</b>\n", formatLimitIPText(cfg.MaxIP)))
	sb.WriteString(fmt.Sprintf("• 💾 Limit Kuota Bandwidth : <b>%s</b>\n", formatQuotaGBText(cfg.QuotaGB)))
	sb.WriteString(fmt.Sprintf("• 📅 Masa Aktif : <b>%s</b>\n", formatDaysText(cfg.Days)))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")

	if !isAdm && rem <= 0 {
		sb.WriteString("🚫 <b>Kuota buat akun Anda sudah habis.</b>\n")
		sb.WriteString(fmt.Sprintf("Setiap ID Telegram dibatasi <b>%d akun</b> <i>(terpakai %d/%d)</i>.\n\n",
			user.SlotLimit, user.SlotUsed, user.SlotLimit))
		sb.WriteString("Hubungi admin jika ingin reset atau menambah kuota buat akun.")
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "📋 Lihat Detail Akun", CallbackData: "u:detail"}},
				{{Text: "🔙 Kembali ke Menu", CallbackData: "u:home"}},
			},
		}
		b.renderScreen(chatID, msgID, sb.String(), kb)
		return
	}

	if isAdm {
		sb.WriteString("🎟 Mode Admin : <b>Tanpa Batas Slot</b>\n\n")
	} else {
		sb.WriteString(fmt.Sprintf("🎟 Sisa Kuota Buat Akun : <b>%d</b> <i>(%d/%d terpakai)</i>\n\n",
			rem, user.SlotUsed, user.SlotLimit))
	}
	sb.WriteString("Pilih cara pembuatan akun:")

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "⚡ Buat Otomatis", CallbackData: "u:create:auto"},
				{Text: "✏️ Tulis Nama Akun", CallbackData: "u:create:custom"},
			},
			{
				{Text: "🔙 Kembali", CallbackData: "u:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, sb.String(), kb)
}

func (b *Bot) promptUserCustomName(chatID, msgID int64, user BotUser) {
	if !b.isAdmin(user.ID) && user.RemainingSlots() <= 0 {
		b.showUserCreateScreen(chatID, msgID, user)
		return
	}
	b.setPending(user.ID, PendingAction{Kind: "user_create_name"})
	text := "✏️ <b>NAMA AKUN BARU</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Ketik nama akun yang diinginkan lalu kirim pesan.\n" +
		"<i>Hanya huruf, angka, tanda hubung (-), atau garis bawah (_) tanpa spasi. Contoh: <code>budi01</code></i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "u:create"}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeUserCreateAccount(chatID, msgID int64, user BotUser, requestedName string) {
	isAdm := b.isAdmin(user.ID)
	if !isAdm {
		can, fresh := b.store.CanUserCreate(user.ID)
		user = fresh
		if !can {
			b.showUserCreateScreen(chatID, msgID, user)
			return
		}
	}

	cfg := b.store.Settings()
	name := sanitizeAccountName(requestedName)
	if name == "" {
		base := sanitizeAccountName(user.Username)
		if base == "" {
			base = fmt.Sprintf("u%d", user.ID%100000)
		}
		if len(base) > 12 {
			base = base[:12]
		}
		name = fmt.Sprintf("%s-%d", base, time.Now().Unix()%10000)
	}

	var resp struct {
		Domain      string      `json:"domain"`
		Nameserver  string      `json:"nameserver"`
		PublicKey   string      `json:"publicKey"`
		HCDomain    string      `json:"hcDomain"`
		HCPublicKey string      `json:"hcPublicKey"`
		Account     AccountView `json:"account"`
	}
	err := b.callAPI(http.MethodPost, "/api/accounts", map[string]any{
		"name":    name,
		"days":    cfg.Days,
		"maxIP":   cfg.MaxIP,
		"quotaGB": cfg.QuotaGB,
	}, &resp)
	if err != nil {
		if requestedName == "" && strings.Contains(strings.ToLower(err.Error()), "exists") {
			name = fmt.Sprintf("%s-%d", name[:minInt(len(name), 12)], time.Now().UnixNano()%100000)
			err = b.callAPI(http.MethodPost, "/api/accounts", map[string]any{
				"name":    name,
				"days":    cfg.Days,
				"maxIP":   cfg.MaxIP,
				"quotaGB": cfg.QuotaGB,
			}, &resp)
		}
	}
	if err != nil {
		text := "❌ <b>Gagal Membuat Akun</b>\n━━━━━━━━━━━━━━━━━━━━\n" +
			"Alasan: <code>" + html.EscapeString(err.Error()) + "</code>"
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "🔄 Coba Lagi", CallbackData: "u:create"}},
				{{Text: "🔙 Menu Utama", CallbackData: "u:home"}},
			},
		}
		b.renderScreen(chatID, msgID, text, kb)
		return
	}

	if err := b.store.RecordAccountCreated(resp.Account.UUID, resp.Account.Name, user, !isAdm); err != nil {
		log.Printf("RecordAccountCreated error: %v", err)
	}
	defaultMode := "MAXMULTI_80"
	if resp.PublicKey == "" {
		defaultMode = b.cfg.DefaultQType
	}
	b.renderUserAccountDetail(chatID, msgID, resp.Account, resp.Domain, resp.Nameserver, resp.PublicKey, resp.HCDomain, resp.HCPublicKey, defaultMode, "✅ AKUN BERHASIL DIBUAT")
}

func (b *Bot) showUserDetailList(chatID, msgID int64, user BotUser) {
	b.clearPending(user.ID)
	var resp struct {
		Domain      string        `json:"domain"`
		Nameserver  string        `json:"nameserver"`
		PublicKey   string        `json:"publicKey"`
		HCDomain    string        `json:"hcDomain"`
		HCPublicKey string        `json:"hcPublicKey"`
		Accounts    []AccountView `json:"accounts"`
	}
	if err := b.callAPI(http.MethodGet, "/api/accounts", nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal terhubung ke server: <code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali", CallbackData: "u:home"}}}},
		)
		return
	}

	ownedSet := b.store.OwnerUUIDSet(user.ID)
	var mine []AccountView
	for _, a := range resp.Accounts {
		if ownedSet[strings.ToLower(a.UUID)] {
			mine = append(mine, a)
		}
	}

	if len(mine) == 0 {
		text := "📋 <b>DETAIL AKUN SAYA</b>\n" +
			"━━━━━━━━━━━━━━━━━━━━\n" +
			"Anda belum memiliki akun aktif.\n\n" +
			fmt.Sprintf("🎟 Sisa kuota buat akun: <b>%d</b>", user.RemainingSlots())
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "➕ Buat Akun Sekarang", CallbackData: "u:create"}},
				{{Text: "🔙 Kembali ke Menu", CallbackData: "u:home"}},
			},
		}
		b.renderScreen(chatID, msgID, text, kb)
		return
	}

	defaultMode := "MAXMULTI_80"
	if resp.PublicKey == "" {
		defaultMode = b.cfg.DefaultQType
	}
	if len(mine) == 1 {
		b.renderUserAccountDetail(chatID, msgID, mine[0], resp.Domain, resp.Nameserver, resp.PublicKey, resp.HCDomain, resp.HCPublicKey, defaultMode, "📋 DETAIL AKUN SAYA")
		return
	}

	const maxShow = 20
	show := mine
	if len(show) > maxShow {
		show = show[:maxShow]
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("📋 <b>DAFTAR AKUN SAYA (%d)</b>\n", len(mine)))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	var rows [][]tgButton
	for _, a := range show {
		quotaStr := fmt.Sprintf("%.2f GB / Unlim", a.UsedGB)
		if a.QuotaBytes > 0 {
			quotaStr = fmt.Sprintf("%.2f / %.2f GB", a.UsedGB, a.QuotaGB)
		}
		sb.WriteString(fmt.Sprintf("%s <b>%s</b> — %s\n", formatShortStatusIcon(a.Status), html.EscapeString(a.Name), quotaStr))
		rows = append(rows, []tgButton{
			{
				Text:         fmt.Sprintf("%s %s (%s)", formatShortStatusIcon(a.Status), a.Name, quotaStr),
				CallbackData: "u:acc:" + a.UUID + ":" + defaultMode,
			},
		})
	}
	if len(mine) > maxShow {
		sb.WriteString(fmt.Sprintf("<i>...dan %d akun lainnya.</i>\n", len(mine)-maxShow))
	}
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\nPilih akun untuk melihat detail &amp; link config:")
	rows = append(rows, []tgButton{
		{Text: "🔄 Refresh", CallbackData: "u:detail"},
		{Text: "🔙 Menu Utama", CallbackData: "u:home"},
	})
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showUserAccountByUUID(chatID, msgID int64, user BotUser, uuid, modeOrQType string) {
	ow, ok := b.store.GetOwner(uuid)
	if !b.isAdmin(user.ID) && (!ok || ow.OwnerID != user.ID) {
		b.renderScreen(chatID, msgID,
			"🚫 Akun tidak ditemukan atau bukan milik Anda.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali", CallbackData: "u:detail"}}}},
		)
		return
	}

	var resp struct {
		Domain      string      `json:"domain"`
		Nameserver  string      `json:"nameserver"`
		PublicKey   string      `json:"publicKey"`
		HCDomain    string      `json:"hcDomain"`
		HCPublicKey string      `json:"hcPublicKey"`
		Account     AccountView `json:"account"`
	}
	if err := b.callAPI(http.MethodGet, "/api/accounts/"+url.PathEscape(uuid), nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Akun sudah dihapus atau server tidak terjangkau.\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali", CallbackData: "u:detail"}}}},
		)
		return
	}
	b.renderUserAccountDetail(chatID, msgID, resp.Account, resp.Domain, resp.Nameserver, resp.PublicKey, resp.HCDomain, resp.HCPublicKey, modeOrQType, "📋 DETAIL AKUN SAYA")
}

func (b *Bot) renderUserAccountDetail(chatID, msgID int64, a AccountView, domain, ns, pubKey, hcDomain, hcPubKey, modeOrQType, title string) {
	mode := strings.ToUpper(strings.TrimSpace(modeOrQType))
	if mode == "" {
		if pubKey != "" {
			mode = "MAXMULTI_80"
		} else {
			mode = b.cfg.DefaultQType
		}
	}

	isMaxMode := mode == "MAXDNS" || mode == "MAX80" || mode == "MAX1FT2" || mode == "MAX1FT2_80" || mode == "MAXCAA" || mode == "MAXCAA_80" || mode == "MAXMULTI" || mode == "MAXMULTI_80"
	is1FTMode := mode == "1FT_WS80" || mode == "1FT_WS443" || mode == "1FT_RAW80" || mode == "1FT_RAW443"
	isHCMode := mode == "HC_WS80" || mode == "HC_WS443" || mode == "HC_RAW80" || mode == "HC_RAW443"
	if (isMaxMode || is1FTMode) && pubKey == "" {
		mode = b.cfg.DefaultQType
		isMaxMode = false
		is1FTMode = false
	}

	ipText := fmt.Sprintf("%d / Unlimited", a.ActiveSessions)
	if a.MaxIP > 0 {
		ipText = fmt.Sprintf("%d / %d Perangkat", a.ActiveSessions, a.MaxIP)
	}

	var quotaDetail string
	if a.QuotaBytes > 0 {
		remGB := a.QuotaGB - a.UsedGB
		if remGB < 0 {
			remGB = 0
		}
		quotaDetail = fmt.Sprintf(
			"• 💾 Limit Kuota : <b>%.2f GB</b>\n"+
				"• 📊 Kuota Terpakai : <b>%.3f GB</b> <i>(sisa %.3f GB)</i>\n"+
				"• 📈 Progress : <code>%s</code>\n",
			a.QuotaGB, a.UsedGB, remGB, quotaProgressBar(a.UsedGB, a.QuotaGB),
		)
	} else {
		quotaDetail = fmt.Sprintf(
			"• 💾 Limit Kuota : <b>Unlimited</b>\n"+
				"• 📊 Kuota Terpakai : <b>%.3f GB</b>\n",
			a.UsedGB,
		)
	}

	displayDomain := domain
	var extraInfo, linkTitle, uri string
	resHost := b.maxdnsResolverHost()

	switch {
	case isMaxMode:
		if pubKey != "" {
			extraInfo = fmt.Sprintf("• 🔐 Public Key : <code>%s</code>\n• 📡 DNS Resolver : <code>%s</code>\n", html.EscapeString(pubKey), html.EscapeString(resHost))
		}
		switch mode {
		case "MAXMULTI_80":
			noTLS := false
			linkTitle = "Link App MaxDNS MAX (3 Sesi) / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "max", 80, &noTLS)
		case "MAXMULTI":
			yesTLS := true
			linkTitle = "Link App MaxDNS MAX (3 Sesi) / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "max", 443, &yesTLS)
		case "MAXCAA_80":
			noTLS := false
			linkTitle = "Link App MaxDNS CAA / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "caa", 80, &noTLS)
		case "MAXCAA":
			yesTLS := true
			linkTitle = "Link App MaxDNS CAA / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "caa", 443, &yesTLS)
		case "MAX1FT2_80":
			noTLS := false
			linkTitle = "Link App MaxDNS 1FT2 / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "1ft2", 80, &noTLS)
		case "MAX1FT2":
			yesTLS := true
			linkTitle = "Link App MaxDNS 1FT2 / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "1ft2", 443, &yesTLS)
		case "MAX80":
			noTLS := false
			linkTitle = "Link App MaxDNS SPF / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "SPF", 80, &noTLS)
		default: // MAXDNS
			yesTLS := true
			linkTitle = "Link App MaxDNS SPF / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "SPF", 443, &yesTLS)
		}

	case is1FTMode:
		extraInfo = fmt.Sprintf(
			"• 🔐 Public Key : <code>%s</code>\n"+
				"• 📡 DNS Resolver : <code>%s</code>\n"+
				"• ⚙️ Mode DNS : <b>1FT2</b> (Rekomendasi) • TXT • NULL • AAAA • A\n",
			html.EscapeString(pubKey), html.EscapeString(resHost),
		)
		switch mode {
		case "1FT_WS443":
			linkTitle = "Link App 1FTunnel WS / Port 443 TLS (tap untuk salin):"
			uri = b.build1FTunnelURI(a, domain, ns, pubKey, "ws", 443, true)
		case "1FT_RAW80":
			linkTitle = "Link App 1FTunnel RAW / Port 80 No-TLS (tap untuk salin):"
			uri = b.build1FTunnelURI(a, domain, ns, pubKey, "tcp", 80, false)
		case "1FT_RAW443":
			linkTitle = "Link App 1FTunnel RAW / Port 443 TLS (tap untuk salin):"
			uri = b.build1FTunnelURI(a, domain, ns, pubKey, "tcp", 443, true)
		default: // 1FT_WS80
			linkTitle = "Link App 1FTunnel WS / Port 80 No-TLS (tap untuk salin):"
			uri = b.build1FTunnelURI(a, domain, ns, pubKey, "ws", 80, false)
		}

	case isHCMode:
		if hcDomain != "" {
			displayDomain = hcDomain
		} else if domain != "" {
			displayDomain = "hc." + domain
		}
		hcKeyLine := "• 🔐 Public Key HC : <i>(HC Relay belum aktif di server)</i>\n"
		if hcPubKey != "" {
			hcKeyLine = fmt.Sprintf("• 🔐 Public Key HC : <code>%s</code>\n", html.EscapeString(hcPubKey))
		}
		extraInfo = hcKeyLine +
			fmt.Sprintf("• 📡 DNS Resolver : <code>%s</code>\n", html.EscapeString(resHost)) +
			"• ⚙️ Mode HC : <b>RX / VX</b> (Rekomendasi) • TXT • NULL • ST • FT\n"
		switch mode {
		case "HC_WS443":
			linkTitle = "Link VLESS HTTP Custom WS / Port 443 TLS (impor + isi SlowDNS HC di atas):"
			uri = b.buildHCVlessURI(a, ns, "ws", 443, true)
		case "HC_RAW80":
			linkTitle = "Link VLESS HTTP Custom RAW / Port 80 No-TLS (impor + isi SlowDNS HC di atas):"
			uri = b.buildHCVlessURI(a, ns, "tcp", 80, false)
		case "HC_RAW443":
			linkTitle = "Link VLESS HTTP Custom RAW / Port 443 TLS (impor + isi SlowDNS HC di atas):"
			uri = b.buildHCVlessURI(a, ns, "tcp", 443, true)
		default: // HC_WS80
			linkTitle = "Link VLESS HTTP Custom WS / Port 80 No-TLS (impor + isi SlowDNS HC di atas):"
			uri = b.buildHCVlessURI(a, ns, "ws", 80, false)
		}

	default: // DeemXray & DnsVlessL
		deemDomain := domain
		if deemDomain != "" && !strings.HasPrefix(strings.ToLower(deemDomain), "dx.") {
			deemDomain = "dx." + deemDomain
		}
		displayDomain = deemDomain
		if pubKey != "" {
			extraInfo = fmt.Sprintf("• 🔐 Public Key : <code>%s</code>\n", html.EscapeString(pubKey))
		}
		linkTitle = fmt.Sprintf("Link App DeemXray&amp;DnsVlessL / %s (tap untuk salin):", html.EscapeString(mode))
		uri = b.buildProfileURI(a, deemDomain, ns, mode)
	}

	text := fmt.Sprintf(
		"<b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🏷 Nama Akun : <b>%s</b>\n"+
			"• 📡 Status : <b>%s</b>\n"+
			"• 🔑 UUID : <code>%s</code>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌐 Limit IP / Sesi : <b>%s</b>\n"+
			"%s"+
			"• 📅 Masa Aktif : <b>%s</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"• 🌍 NS / Domain Tunnel : <code>%s</code>\n"+
			"• 🧭 Server / Host : <code>%s</code>\n"+
			"%s\n"+
			"🔗 <b>%s</b>\n"+
			"<code>%s</code>",
		title,
		html.EscapeString(a.Name),
		formatStatusBadge(a.Status),
		html.EscapeString(a.UUID),
		ipText,
		quotaDetail,
		formatExpiryWIB(a.ExpiresAt, a.DaysLeft),
		html.EscapeString(displayDomain),
		html.EscapeString(ns),
		extraInfo,
		linkTitle,
		html.EscapeString(uri),
	)

	var rows [][]tgButton
	if pubKey != "" {
		maxLabel := "⚡ App MaxDNS"
		oneFTLabel := "🚀 1FTunnel"
		hcLabel := "📱 HTTP Custom"
		dnsttLabel := "🔗 DeemXray"
		switch {
		case isMaxMode:
			maxLabel = "✅ App MaxDNS"
		case is1FTMode:
			oneFTLabel = "✅ 1FTunnel"
		case isHCMode:
			hcLabel = "✅ HTTP Custom"
		default:
			dnsttLabel = "✅ DeemXray"
		}
		rows = append(rows,
			[]tgButton{
				{Text: maxLabel, CallbackData: "u:acc:" + a.UUID + ":MAXMULTI_80"},
				{Text: oneFTLabel, CallbackData: "u:acc:" + a.UUID + ":1FT_WS80"},
			},
			[]tgButton{
				{Text: hcLabel, CallbackData: "u:acc:" + a.UUID + ":HC_WS80"},
				{Text: dnsttLabel, CallbackData: "u:acc:" + a.UUID + ":" + b.cfg.DefaultQType},
			},
		)
	} else {
		hcLabel := "📱 HTTP Custom"
		dnsttLabel := "🔗 DeemXray"
		if isHCMode {
			hcLabel = "✅ HTTP Custom"
		} else {
			dnsttLabel = "✅ DeemXray"
		}
		rows = append(rows, []tgButton{
			{Text: hcLabel, CallbackData: "u:acc:" + a.UUID + ":HC_WS80"},
			{Text: dnsttLabel, CallbackData: "u:acc:" + a.UUID + ":" + b.cfg.DefaultQType},
		})
	}

	switch {
	case isMaxMode:
		max80 := "🚀 MAX :80"
		max443 := "🔒 MAX :443"
		ft80 := "⚡ 1FT2 :80"
		ft443 := "🔒 1FT2 :443"
		spf80 := "⚡ SPF :80"
		spf443 := "🔒 SPF :443"
		caa80 := "⚙️ CAA :80"
		caa443 := "🔒 CAA :443"
		switch mode {
		case "MAXMULTI_80":
			max80 = "✅ MAX :80"
		case "MAXMULTI":
			max443 = "✅ MAX :443"
		case "MAX80":
			spf80 = "✅ SPF :80"
		case "MAXDNS":
			spf443 = "✅ SPF :443"
		case "MAX1FT2_80":
			ft80 = "✅ 1FT2 :80"
		case "MAX1FT2":
			ft443 = "✅ 1FT2 :443"
		case "MAXCAA_80":
			caa80 = "✅ CAA :80"
		case "MAXCAA":
			caa443 = "✅ CAA :443"
		}
		rows = append(rows,
			[]tgButton{
				{Text: max80, CallbackData: "u:acc:" + a.UUID + ":MAXMULTI_80"},
				{Text: max443, CallbackData: "u:acc:" + a.UUID + ":MAXMULTI"},
			},
			[]tgButton{
				{Text: ft80, CallbackData: "u:acc:" + a.UUID + ":MAX1FT2_80"},
				{Text: ft443, CallbackData: "u:acc:" + a.UUID + ":MAX1FT2"},
			},
			[]tgButton{
				{Text: spf80, CallbackData: "u:acc:" + a.UUID + ":MAX80"},
				{Text: spf443, CallbackData: "u:acc:" + a.UUID + ":MAXDNS"},
			},
			[]tgButton{
				{Text: caa80, CallbackData: "u:acc:" + a.UUID + ":MAXCAA_80"},
				{Text: caa443, CallbackData: "u:acc:" + a.UUID + ":MAXCAA"},
			},
		)

	case is1FTMode:
		ws80 := "🚀 WS :80"
		ws443 := "🔒 WS :443"
		raw80 := "⚡ RAW :80"
		raw443 := "🔒 RAW :443"
		switch mode {
		case "1FT_WS80":
			ws80 = "✅ WS :80"
		case "1FT_WS443":
			ws443 = "✅ WS :443"
		case "1FT_RAW80":
			raw80 = "✅ RAW :80"
		case "1FT_RAW443":
			raw443 = "✅ RAW :443"
		}
		rows = append(rows,
			[]tgButton{
				{Text: ws80, CallbackData: "u:acc:" + a.UUID + ":1FT_WS80"},
				{Text: ws443, CallbackData: "u:acc:" + a.UUID + ":1FT_WS443"},
			},
			[]tgButton{
				{Text: raw80, CallbackData: "u:acc:" + a.UUID + ":1FT_RAW80"},
				{Text: raw443, CallbackData: "u:acc:" + a.UUID + ":1FT_RAW443"},
			},
		)

	case isHCMode:
		ws80 := "🚀 WS :80"
		ws443 := "🔒 WS :443"
		raw80 := "⚡ RAW :80"
		raw443 := "🔒 RAW :443"
		switch mode {
		case "HC_WS80":
			ws80 = "✅ WS :80"
		case "HC_WS443":
			ws443 = "✅ WS :443"
		case "HC_RAW80":
			raw80 = "✅ RAW :80"
		case "HC_RAW443":
			raw443 = "✅ RAW :443"
		}
		rows = append(rows,
			[]tgButton{
				{Text: ws80, CallbackData: "u:acc:" + a.UUID + ":HC_WS80"},
				{Text: ws443, CallbackData: "u:acc:" + a.UUID + ":HC_WS443"},
			},
			[]tgButton{
				{Text: raw80, CallbackData: "u:acc:" + a.UUID + ":HC_RAW80"},
				{Text: raw443, CallbackData: "u:acc:" + a.UUID + ":HC_RAW443"},
			},
		)

	default:
		rows = append(rows,
			[]tgButton{
				{Text: qtypeBtnLabel("SPF", mode), CallbackData: "u:acc:" + a.UUID + ":SPF"},
				{Text: qtypeBtnLabel("TXT", mode), CallbackData: "u:acc:" + a.UUID + ":TXT"},
				{Text: qtypeBtnLabel("NULL", mode), CallbackData: "u:acc:" + a.UUID + ":NULL"},
			},
			[]tgButton{
				{Text: qtypeBtnLabel("URI", mode), CallbackData: "u:acc:" + a.UUID + ":URI"},
				{Text: qtypeBtnLabel("CAA", mode), CallbackData: "u:acc:" + a.UUID + ":CAA"},
				{Text: qtypeBtnLabel("DNSKEY", mode), CallbackData: "u:acc:" + a.UUID + ":DNSKEY"},
			},
		)
	}

	rows = append(rows,
		[]tgButton{
			{Text: "🔄 Refresh Kuota", CallbackData: "u:acc:" + a.UUID + ":" + mode},
			{Text: "📖 Tutorial", CallbackData: "u:tutorial"},
		},
		[]tgButton{
			{Text: "📋 Daftar Akun", CallbackData: "u:detail"},
			{Text: "🔙 Menu Utama", CallbackData: "u:home"},
		},
	)
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}

func qtypeBtnLabel(item, active string) string {
	if item == active {
		return "✅ " + item
	}
	return item
}

func (b *Bot) showUserTutorial(chatID, msgID int64) {
	cfg := b.store.Settings()
	text := "📖 <b>TUTORIAL PENGGUNAAN DNS-VLESS</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"<b>1. Buat &amp; Pilih Format Aplikasi</b>\n" +
		"• Buka menu <b>➕ Buat Akun</b> atau <b>📋 Detail Akun</b>.\n" +
		"• <b>⚡ App MaxDNS:</b> Default <b>MAX :80</b> (<code>maxdns://...</code>), tinggal salin &amp; impor.\n" +
		"• <b>🚀 1FTunnel:</b> Default <b>WS :80</b> (<code>vless://...&amp;slowdns=...&amp;slowdnskey=...</code>). Tap <b>Impor</b> di 1FTunnel, lalu pilih mode <b>1FT2</b> (rekomendasi) / TXT / NULL / AAAA.\n" +
		"• <b>📱 HTTP Custom:</b> Impor link <code>vless://</code> (WS/RAW :80 atau :443), lalu aktifkan metode <b>SlowDNS</b> dengan NS <code>hc....</code>, Kunci Publik HC, dan Type <b>RX / VX</b>.\n" +
		"• <b>🔗 DeemXray:</b> Impor link <code>dnstt://...</code> (tersedia SPF / TXT / NULL / URI / CAA / DNSKEY).\n\n" +
		"<b>2. Optimasi Koneksi</b>\n" +
		"• Port <b>80 (No-TLS)</b> umumnya lebih cepat &amp; ringan; gunakan Port <b>443 (TLS)</b> jika operator membatasi port 80.\n" +
		"• Resolver default seluler: <code>112.215.198.248</code> (alternatif: <code>1.1.1.1</code> / <code>8.8.8.8</code>).\n\n" +
		"<b>3. Ketentuan Pemakaian</b>\n" +
		fmt.Sprintf("• 🌐 Limit IP aktif: <b>%s</b>\n", formatLimitIPText(cfg.MaxIP)) +
		fmt.Sprintf("• 💾 Limit Kuota: <b>%s</b>\n", formatQuotaGBText(cfg.QuotaGB)) +
		"• Koneksi otomatis terputus jika melebihi limit perangkat, kuota habis, atau masa aktif berakhir."

	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{
				{Text: "➕ Buat Akun", CallbackData: "u:create"},
				{Text: "📋 Detail Akun", CallbackData: "u:detail"},
			},
			{
				{Text: "🔙 Kembali ke Menu", CallbackData: "u:home"},
			},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
