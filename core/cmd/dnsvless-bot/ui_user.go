package main

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

func (b *Bot) chatAdminButton(cfg GlobalSettings) tgButton {
	u := strings.TrimSpace(cfg.AdminContactURL)
	if u != "" {
		return tgButton{Text: "💬 Chat Admin", URL: u}
	}
	return tgButton{Text: "💬 Chat Admin", CallbackData: "u:chatadmin"}
}

func (b *Bot) showUserBotClosed(chatID, msgID int64) {
	cfg := b.store.Settings()
	text := "🔒 <b>BOT SEDANG MODE PRIVAT</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		"Saat ini akses publik bot sedang <b>dinonaktifkan</b> oleh Admin.\n" +
		"Hanya Admin yang dapat menggunakan bot untuk sementara waktu.\n\n" +
		"Silakan coba kembali nanti."
	rows := [][]tgButton{
		{{Text: "🔄 Cek Status Akses", CallbackData: "u:home"}},
	}
	if strings.TrimSpace(cfg.AdminContactURL) != "" {
		rows = append(rows, []tgButton{b.chatAdminButton(cfg)})
	}
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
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
			b.chatAdminButton(cfg),
		},
	}
	if b.isAdmin(user.ID) {
		rows = append(rows, []tgButton{
			{Text: "🛠 Kembali ke Panel Admin", CallbackData: "a:home"},
		})
	}
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) showUserCreateScreen(chatID, msgID int64, user BotUser, serverID string) {
	b.clearPending(user.ID)
	cfg := b.store.Settings()
	isAdm := b.isAdmin(user.ID)
	rem := user.RemainingSlots()

	if !isAdm && rem <= 0 {
		var sb strings.Builder
		sb.WriteString("➕ <b>BUAT AKUN DNS-VLESS</b>\n")
		sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
		sb.WriteString("🚫 <b>Kuota buat akun Anda sudah habis.</b>\n")
		sb.WriteString(fmt.Sprintf("Setiap ID Telegram dibatasi <b>%d akun</b> <i>(terpakai %d/%d)</i>.\n\n",
			user.SlotLimit, user.SlotUsed, user.SlotLimit))
		sb.WriteString("Hubungi admin jika ingin reset atau menambah kuota buat akun.")
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "📋 Lihat Detail Akun", CallbackData: "u:detail"}, b.chatAdminButton(cfg)},
				{{Text: "🔙 Kembali ke Menu", CallbackData: "u:home"}},
			},
		}
		b.renderScreen(chatID, msgID, sb.String(), kb)
		return
	}

	allSrvs := b.store.ListServers()
	if len(allSrvs) == 0 {
		allSrvs = []ServerNode{b.serverByID(LocalServerID)}
	}

	// Tampilkan daftar server bila ada >=2 server ATAU server tunggal sedang OFF (tampil merah Server Full)
	needPicker := strings.TrimSpace(serverID) == "" && (len(allSrvs) > 1 || !allSrvs[0].Enabled)
	if needPicker {
		var activeToProbe []ServerNode
		for _, s := range allSrvs {
			if s.Enabled {
				activeToProbe = append(activeToProbe, s)
			}
		}
		probeMap := make(map[string]nodeProbeResult, len(activeToProbe))
		for _, p := range b.probeAllNodes(activeToProbe) {
			probeMap[p.Node.ID] = p
		}

		var sb strings.Builder
		sb.WriteString("🌐 <b>PILIH SERVER VPN</b>\n")
		sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
		sb.WriteString(fmt.Sprintf("• 🌐 Limit IP : <b>%s</b> | 💾 Kuota : <b>%s</b> | 📅 Aktif : <b>%s</b>\n",
			formatLimitIPText(cfg.MaxIP), formatQuotaGBText(cfg.QuotaGB), formatDaysText(cfg.Days)))
		if isAdm {
			sb.WriteString("• 🎟 Mode Admin : <b>Tanpa Batas Slot</b>\n")
		} else {
			sb.WriteString(fmt.Sprintf("• 🎟 Sisa Kuota Buat Akun : <b>%d</b> <i>(%d/%d)</i>\n", rem, user.SlotUsed, user.SlotLimit))
		}
		sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
		sb.WriteString("Pilih server VPS untuk akun baru Anda (🟢 Tersedia • 🔴 Server Full):\n")

		var rows [][]tgButton
		for i, srv := range allSrvs {
			if !srv.Enabled {
				sb.WriteString(fmt.Sprintf("%d. 🔴 <b>%s</b> — <i>Server Full</i>\n", i+1, html.EscapeString(srv.Name)))
				rows = append(rows, []tgButton{
					{
						Text:         fmt.Sprintf("🔴 %s (Server Full)", trimRunes(srv.Name, 20)),
						CallbackData: "u:create:full:" + srv.ID,
					},
				})
				continue
			}
			p := probeMap[srv.ID]
			if !p.Online {
				sb.WriteString(fmt.Sprintf("%d. ⚪ <b>%s</b> — <i>Offline</i>\n", i+1, html.EscapeString(srv.Name)))
				rows = append(rows, []tgButton{
					{
						Text:         fmt.Sprintf("⚪ %s (Offline)", trimRunes(srv.Name, 24)),
						CallbackData: "u:create:srv:" + srv.ID,
					},
				})
				continue
			}
			sb.WriteString(fmt.Sprintf("%d. 🟢 <b>%s</b>\n", i+1, html.EscapeString(srv.Name)))
			rows = append(rows, []tgButton{
				{
					Text:         fmt.Sprintf("🟢 %s", trimRunes(srv.Name, 30)),
					CallbackData: "u:create:srv:" + srv.ID,
				},
			})
		}
		rows = append(rows, []tgButton{
			{Text: "🔄 Refresh Server", CallbackData: "u:create"},
			{Text: "🔙 Menu Utama", CallbackData: "u:home"},
		})
		b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
		return
	}

	var selected ServerNode
	if strings.TrimSpace(serverID) != "" {
		found := false
		for _, s := range allSrvs {
			if s.ID == serverID {
				selected = s
				found = true
				break
			}
		}
		if !found || !selected.Enabled {
			b.showUserCreateScreen(chatID, msgID, user, "")
			return
		}
	} else {
		selected = allSrvs[0]
	}

	var sb strings.Builder
	sb.WriteString("➕ <b>BUAT AKUN DNS-VLESS</b>\n")
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")
	if len(b.store.ListServers()) > 1 {
		sb.WriteString(fmt.Sprintf("• 🌐 Server Dipilih : <b>%s</b>\n", html.EscapeString(selected.Name)))
	}
	sb.WriteString("Berikut batas akun yang berlaku saat ini:\n")
	sb.WriteString(fmt.Sprintf("• 🌐 Limit IP / Perangkat : <b>%s</b>\n", formatLimitIPText(cfg.MaxIP)))
	sb.WriteString(fmt.Sprintf("• 💾 Limit Kuota Bandwidth : <b>%s</b>\n", formatQuotaGBText(cfg.QuotaGB)))
	sb.WriteString(fmt.Sprintf("• 📅 Masa Aktif : <b>%s</b>\n", formatDaysText(cfg.Days)))
	sb.WriteString("━━━━━━━━━━━━━━━━━━━━\n")

	if isAdm {
		sb.WriteString("🎟 Mode Admin : <b>Tanpa Batas Slot</b>\n\n")
	} else {
		sb.WriteString(fmt.Sprintf("🎟 Sisa Kuota Buat Akun : <b>%d</b> <i>(%d/%d terpakai)</i>\n\n",
			rem, user.SlotUsed, user.SlotLimit))
	}
	sb.WriteString("Pilih cara pembuatan akun:")

	rows := [][]tgButton{
		{
			{Text: "⚡ Buat Otomatis", CallbackData: "u:create:auto:" + selected.ID},
			{Text: "✏️ Tulis Nama Akun", CallbackData: "u:create:custom:" + selected.ID},
		},
	}
	if len(allSrvs) > 1 {
		rows = append(rows, []tgButton{
			{Text: "🌐 Ganti Server", CallbackData: "u:create"},
			{Text: "🔙 Menu Utama", CallbackData: "u:home"},
		})
	} else {
		rows = append(rows, []tgButton{
			{Text: "🔙 Kembali", CallbackData: "u:home"},
		})
	}
	b.renderScreen(chatID, msgID, sb.String(), &tgInlineKeyboard{InlineKeyboard: rows})
}

func (b *Bot) promptUserCustomName(chatID, msgID int64, user BotUser, serverID string) {
	if !b.isAdmin(user.ID) && user.RemainingSlots() <= 0 {
		b.showUserCreateScreen(chatID, msgID, user, serverID)
		return
	}
	if strings.TrimSpace(serverID) == "" {
		allSrvs := b.store.ListServers()
		if len(allSrvs) > 0 {
			serverID = allSrvs[0].ID
		}
	}
	srv := b.serverByID(serverID)
	if !srv.Enabled {
		b.showUserCreateScreen(chatID, msgID, user, "")
		return
	}
	b.setPending(user.ID, PendingAction{Kind: "user_create_name", TargetServerID: srv.ID})
	srvNote := ""
	if len(b.store.ListServers()) > 1 {
		srvNote = fmt.Sprintf("• 🌐 Server : <b>%s</b>\n\n", html.EscapeString(srv.Name))
	}
	text := "✏️ <b>NAMA AKUN BARU</b>\n" +
		"━━━━━━━━━━━━━━━━━━━━\n" +
		srvNote +
		"Ketik nama akun yang diinginkan lalu kirim pesan.\n" +
		"<i>Hanya huruf, angka, tanda hubung (-), atau garis bawah (_) tanpa spasi. Contoh: <code>budi01</code></i>"
	kb := &tgInlineKeyboard{
		InlineKeyboard: [][]tgButton{
			{{Text: "❌ Batal", CallbackData: "u:create:srv:" + srv.ID}},
		},
	}
	b.renderScreen(chatID, msgID, text, kb)
}

func (b *Bot) executeUserCreateAccount(chatID, msgID int64, user BotUser, serverID, requestedName string) {
	isAdm := b.isAdmin(user.ID)
	if !isAdm {
		can, fresh := b.store.CanUserCreate(user.ID)
		user = fresh
		if !can {
			b.showUserCreateScreen(chatID, msgID, user, serverID)
			return
		}
	}

	srv, okSrv := b.store.GetServer(serverID)
	if !okSrv {
		allSrvs := b.store.ListServers()
		if len(allSrvs) > 0 {
			srv = allSrvs[0]
		} else {
			srv = b.serverByID(LocalServerID)
		}
	}
	if !srv.Enabled {
		text := "🔴 <b>SERVER FULL</b>\n" +
			"━━━━━━━━━━━━━━━━━━━━\n" +
			"Server <b>" + html.EscapeString(srv.Name) + "</b> saat ini penuh / ditutup sementara untuk pembuatan akun baru.\n\n" +
			"Silakan pilih server lain yang berwarna hijau (🟢)."
		b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "🌐 Pilih Server Lain", CallbackData: "u:create"}},
				{{Text: "🔙 Menu Utama", CallbackData: "u:home"}},
			},
		})
		return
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
		DXDomain    string      `json:"dxDomain"`
		Nameserver  string      `json:"nameserver"`
		PublicKey   string      `json:"publicKey"`
		HCDomain    string      `json:"hcDomain"`
		HCPublicKey string      `json:"hcPublicKey"`
		FTDomain    string      `json:"ftDomain"`
		FTPublicKey string      `json:"ftPublicKey"`
		Account     AccountView `json:"account"`
	}
	err := b.callNodeAPI(srv, http.MethodPost, "/api/accounts", map[string]any{
		"name":    name,
		"days":    cfg.Days,
		"maxIP":   cfg.MaxIP,
		"quotaGB": cfg.QuotaGB,
	}, &resp)
	if err != nil {
		if requestedName == "" && strings.Contains(strings.ToLower(err.Error()), "exists") {
			name = fmt.Sprintf("%s-%d", name[:minInt(len(name), 12)], time.Now().UnixNano()%100000)
			err = b.callNodeAPI(srv, http.MethodPost, "/api/accounts", map[string]any{
				"name":    name,
				"days":    cfg.Days,
				"maxIP":   cfg.MaxIP,
				"quotaGB": cfg.QuotaGB,
			}, &resp)
		}
	}
	if err != nil {
		text := "❌ <b>Gagal Membuat Akun</b>\n━━━━━━━━━━━━━━━━━━━━\n" +
			"• 🌐 Server : <b>" + html.EscapeString(srv.Name) + "</b>\n" +
			"• Alasan : <code>" + html.EscapeString(err.Error()) + "</code>"
		kb := &tgInlineKeyboard{
			InlineKeyboard: [][]tgButton{
				{{Text: "🔄 Coba Lagi", CallbackData: "u:create"}},
				{{Text: "🔙 Menu Utama", CallbackData: "u:home"}},
			},
		}
		b.renderScreen(chatID, msgID, text, kb)
		return
	}

	if err := b.store.RecordAccountCreatedOnServer(resp.Account.UUID, resp.Account.Name, srv.ID, srv.Name, user, !isAdm); err != nil {
		log.Printf("RecordAccountCreatedOnServer error: %v", err)
	}
	defaultMode := "MAX80"
	if resp.PublicKey == "" {
		defaultMode = b.cfg.DefaultQType
	}
	title := "✅ AKUN BERHASIL DIBUAT"
	if len(b.store.ListServers()) > 1 {
		title = "✅ AKUN DIBUAT — " + srv.Name
	}
	b.renderUserAccountDetail(chatID, msgID, resp.Account, resp.Domain, resp.DXDomain, resp.Nameserver, resp.PublicKey, resp.HCDomain, resp.HCPublicKey, resp.FTDomain, resp.FTPublicKey, defaultMode, title)
}

type userAccountItem struct {
	Server      ServerNode
	Domain      string
	DXDomain    string
	Nameserver  string
	PublicKey   string
	HCDomain    string
	HCPublicKey string
	FTDomain    string
	FTPublicKey string
	Account     AccountView
}

func (b *Bot) showUserDetailList(chatID, msgID int64, user BotUser) {
	b.clearPending(user.ID)
	ownedSet := b.store.OwnerUUIDSet(user.ID)
	allSrvs := b.store.ListServers()
	if len(allSrvs) == 0 {
		allSrvs = []ServerNode{b.serverByID(LocalServerID)}
	}

	type srvFetch struct {
		items []userAccountItem
		err   error
	}
	fetches := make([]srvFetch, len(allSrvs))
	var wg sync.WaitGroup
	for i, srv := range allSrvs {
		wg.Add(1)
		go func(idx int, node ServerNode) {
			defer wg.Done()
			var resp struct {
				Domain      string        `json:"domain"`
				DXDomain    string        `json:"dxDomain"`
				Nameserver  string        `json:"nameserver"`
				PublicKey   string        `json:"publicKey"`
				HCDomain    string        `json:"hcDomain"`
				HCPublicKey string        `json:"hcPublicKey"`
				FTDomain    string        `json:"ftDomain"`
				FTPublicKey string        `json:"ftPublicKey"`
				Accounts    []AccountView `json:"accounts"`
			}
			if err := b.callNodeAPIWithTimeout(node, 5*time.Second, http.MethodGet, "/api/accounts", nil, &resp); err != nil {
				fetches[idx].err = err
				return
			}
			for _, a := range resp.Accounts {
				if ownedSet[strings.ToLower(a.UUID)] {
					fetches[idx].items = append(fetches[idx].items, userAccountItem{
						Server:      node,
						Domain:      resp.Domain,
						DXDomain:    resp.DXDomain,
						Nameserver:  resp.Nameserver,
						PublicKey:   resp.PublicKey,
						HCDomain:    resp.HCDomain,
						HCPublicKey: resp.HCPublicKey,
						FTDomain:    resp.FTDomain,
						FTPublicKey: resp.FTPublicKey,
						Account:     a,
					})
				}
			}
		}(i, srv)
	}
	wg.Wait()

	var mine []userAccountItem
	anyOK := false
	var lastErr error
	for _, f := range fetches {
		if f.err == nil {
			anyOK = true
			mine = append(mine, f.items...)
		} else {
			lastErr = f.err
		}
	}
	if !anyOK && lastErr != nil {
		b.renderScreen(chatID, msgID,
			"❌ Gagal terhubung ke server: <code>"+html.EscapeString(lastErr.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali", CallbackData: "u:home"}}}},
		)
		return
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

	multi := len(allSrvs) > 1
	if len(mine) == 1 {
		it := mine[0]
		defaultMode := "MAX80"
		if it.PublicKey == "" {
			defaultMode = b.cfg.DefaultQType
		}
		title := "📋 DETAIL AKUN SAYA"
		if multi {
			title = "📋 DETAIL AKUN — " + it.Server.Name
		}
		b.renderUserAccountDetail(chatID, msgID, it.Account, it.Domain, it.DXDomain, it.Nameserver, it.PublicKey, it.HCDomain, it.HCPublicKey, it.FTDomain, it.FTPublicKey, defaultMode, title)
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
	for _, it := range show {
		a := it.Account
		defMode := "MAX80"
		if it.PublicKey == "" {
			defMode = b.cfg.DefaultQType
		}
		quotaStr := fmt.Sprintf("%.2f GB / Unlim", a.UsedGB)
		if a.QuotaBytes > 0 {
			quotaStr = fmt.Sprintf("%.2f / %.2f GB", a.UsedGB, a.QuotaGB)
		}
		if multi {
			sb.WriteString(fmt.Sprintf("%s <b>%s</b> <i>[%s]</i> — %s\n",
				formatShortStatusIcon(a.Status), html.EscapeString(a.Name), html.EscapeString(it.Server.Name), quotaStr))
			rows = append(rows, []tgButton{
				{
					Text:         fmt.Sprintf("%s %s [%s]", formatShortStatusIcon(a.Status), a.Name, trimRunes(it.Server.Name, 14)),
					CallbackData: "u:acc:" + a.UUID + ":" + defMode,
				},
			})
		} else {
			sb.WriteString(fmt.Sprintf("%s <b>%s</b> — %s\n", formatShortStatusIcon(a.Status), html.EscapeString(a.Name), quotaStr))
			rows = append(rows, []tgButton{
				{
					Text:         fmt.Sprintf("%s %s (%s)", formatShortStatusIcon(a.Status), a.Name, quotaStr),
					CallbackData: "u:acc:" + a.UUID + ":" + defMode,
				},
			})
		}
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

	srv := b.serverByID(ow.ServerID)
	if !ok && b.isAdmin(user.ID) {
		srv = b.adminServer(user.ID)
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
	if err := b.callNodeAPI(srv, http.MethodGet, "/api/accounts/"+url.PathEscape(uuid), nil, &resp); err != nil {
		b.renderScreen(chatID, msgID,
			"❌ Akun sudah dihapus atau server tidak terjangkau.\n<code>"+html.EscapeString(err.Error())+"</code>",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali", CallbackData: "u:detail"}}}},
		)
		return
	}
	title := "📋 DETAIL AKUN SAYA"
	if len(b.store.ListServers()) > 1 {
		title = "📋 DETAIL AKUN — " + srv.Name
	}
	b.renderUserAccountDetail(chatID, msgID, resp.Account, resp.Domain, resp.DXDomain, resp.Nameserver, resp.PublicKey, resp.HCDomain, resp.HCPublicKey, resp.FTDomain, resp.FTPublicKey, modeOrQType, title)
}

func (b *Bot) renderUserAccountDetail(chatID, msgID int64, a AccountView, domain, dxDomain, ns, pubKey, hcDomain, hcPubKey, ftDomain, ftPubKey, modeOrQType, title string) {
	mode := strings.ToUpper(strings.TrimSpace(modeOrQType))
	if mode == "" {
		if pubKey != "" {
			mode = "MAX80"
		} else {
			mode = b.cfg.DefaultQType
		}
	}

	isMaxMode := mode == "MAXDNS" || mode == "MAX80" || mode == "MAX1FT2" || mode == "MAX1FT2_80" || mode == "MAXCAA" || mode == "MAXCAA_80" || mode == "MAXMULTI" || mode == "MAXMULTI_80" || mode == "MAXAUTO" || mode == "MAXAUTO_80" || mode == "MAXDK" || mode == "MAXDK_80" || mode == "MAXT1" || mode == "MAXT1_80" || mode == "MAXT2" || mode == "MAXT2_80" || mode == "MAXT3" || mode == "MAXT3_80"
	isHCMode := mode == "HC_WS80" || mode == "HC_WS443" || mode == "HC_RAW80" || mode == "HC_RAW443"
	is1FTMode := mode == "1FT_WS80" || mode == "1FT_WS443" || mode == "1FT_RAW80" || mode == "1FT_RAW443"
	if isMaxMode && pubKey == "" {
		mode = b.cfg.DefaultQType
		isMaxMode = false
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
		case "MAXAUTO_80":
			noTLS := false
			linkTitle = "Link App MaxDNS AUTO (Uji 8 Mode) / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "auto", 80, &noTLS)
		case "MAXAUTO":
			yesTLS := true
			linkTitle = "Link App MaxDNS AUTO (Uji 8 Mode) / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "auto", 443, &yesTLS)
		case "MAXMULTI_80":
			noTLS := false
			linkTitle = "Link App MaxDNS MAX (6 Sesi) / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "max", 80, &noTLS)
		case "MAXMULTI":
			yesTLS := true
			linkTitle = "Link App MaxDNS MAX (6 Sesi) / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "max", 443, &yesTLS)
		case "MAXDK_80":
			noTLS := false
			linkTitle = "Link App MaxDNS DNSKEY / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "dnskey", 80, &noTLS)
		case "MAXDK":
			yesTLS := true
			linkTitle = "Link App MaxDNS DNSKEY / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "dnskey", 443, &yesTLS)
		case "MAXT1_80":
			noTLS := false
			linkTitle = "Link App MaxDNS TECH 1 (DS) / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "tech1", 80, &noTLS)
		case "MAXT1":
			yesTLS := true
			linkTitle = "Link App MaxDNS TECH 1 (DS) / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "tech1", 443, &yesTLS)
		case "MAXT2_80":
			noTLS := false
			linkTitle = "Link App MaxDNS TECH 2 (SSHFP) / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "tech2", 80, &noTLS)
		case "MAXT2":
			yesTLS := true
			linkTitle = "Link App MaxDNS TECH 2 (SSHFP) / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "tech2", 443, &yesTLS)
		case "MAXT3_80":
			noTLS := false
			linkTitle = "Link App MaxDNS TECH 3 (TLSA) / Port 80 No-TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "tech3", 80, &noTLS)
		case "MAXT3":
			yesTLS := true
			linkTitle = "Link App MaxDNS TECH 3 (TLSA) / Port 443 TLS (tap untuk salin):"
			uri = b.buildMaxDNSURIWithOptions(a, domain, ns, pubKey, "tech3", 443, &yesTLS)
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
		if mode == "HC_RAW443" {
			mode = "HC_WS443"
		} else if mode != "HC_WS443" {
			mode = "HC_WS80"
		}
		if mode == "HC_WS443" {
			linkTitle = "Link VLESS HTTP Custom WS / Port 443 (impor + isi SlowDNS HC di atas):"
			uri = b.buildHCVlessURI(a, ns, 443)
		} else {
			linkTitle = "Link VLESS HTTP Custom WS / Port 80 (impor + isi SlowDNS HC di atas):"
			uri = b.buildHCVlessURI(a, ns, 80)
		}

	case is1FTMode:
		if ftDomain != "" {
			displayDomain = ftDomain
		} else if domain != "" {
			displayDomain = "1ft." + domain
		}
		useKey := ftPubKey
		ftKeyLine := "• 🔐 Public Key 1FT : <i>(1FTunnel Relay belum aktif di server)</i>\n"
		if useKey != "" {
			ftKeyLine = fmt.Sprintf("• 🔐 Public Key 1FT : <code>%s</code>\n", html.EscapeString(useKey))
		} else if pubKey != "" {
			useKey = pubKey
			displayDomain = domain
		}
		extraInfo = ftKeyLine +
			fmt.Sprintf("• 📡 DNS Resolver : <code>%s</code>\n", html.EscapeString(resHost)) +
			"• ⚙️ Mode 1FTunnel : <b>1FT4 / 1FT3 / FORCR / AMY / 1FT6</b> (ENGINE 2 XQ) • Suport semua 14 QTYPE (<code>1FT2</code>–<code>1FT12</code>, <code>1F</code>)\n"
		if mode == "1FT_RAW443" {
			mode = "1FT_WS443"
		} else if mode != "1FT_WS443" {
			mode = "1FT_WS80"
		}
		if mode == "1FT_WS443" {
			linkTitle = "Link VLESS 1FTunnel WS / Port 443 (tap untuk salin &amp; impor):"
			uri = b.build1FTunnelURI(a, displayDomain, ns, useKey, 443)
		} else {
			linkTitle = "Link VLESS 1FTunnel WS / Port 80 (tap untuk salin &amp; impor):"
			uri = b.build1FTunnelURI(a, displayDomain, ns, useKey, 80)
		}

	default: // DeemXray & DnsVlessL
		deemDomain := strings.TrimSpace(dxDomain)
		if deemDomain == "" {
			deemDomain = domain
			if deemDomain != "" && !strings.HasPrefix(strings.ToLower(deemDomain), "dx.") {
				deemDomain = "dx." + deemDomain
			}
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
		formatAccountExpiryWIB(a),
		html.EscapeString(displayDomain),
		html.EscapeString(ns),
		extraInfo,
		linkTitle,
		html.EscapeString(uri),
	)

	var rows [][]tgButton
	if pubKey != "" {
		maxLabel := "⚡ App MaxDNS"
		hcLabel := "📱 HTTP Custom"
		ftLabel := "🚀 1FTunnel"
		dnsttLabel := "🔗 DeemXray & DnsVlessL"
		switch {
		case isMaxMode:
			maxLabel = "✅ App MaxDNS"
		case isHCMode:
			hcLabel = "✅ HTTP Custom"
		case is1FTMode:
			ftLabel = "✅ 1FTunnel"
		default:
			dnsttLabel = "✅ DeemXray & DnsVlessL"
		}
		rows = append(rows,
			[]tgButton{
				{Text: maxLabel, CallbackData: "u:acc:" + a.UUID + ":MAX80"},
				{Text: hcLabel, CallbackData: "u:acc:" + a.UUID + ":HC_WS80"},
			},
			[]tgButton{
				{Text: ftLabel, CallbackData: "u:acc:" + a.UUID + ":1FT_WS80"},
				{Text: dnsttLabel, CallbackData: "u:acc:" + a.UUID + ":" + b.cfg.DefaultQType},
			},
		)
	} else {
		hcLabel := "📱 HTTP Custom"
		ftLabel := "🚀 1FTunnel"
		dnsttLabel := "🔗 DeemXray"
		switch {
		case isHCMode:
			hcLabel = "✅ HTTP Custom"
		case is1FTMode:
			ftLabel = "✅ 1FTunnel"
		default:
			dnsttLabel = "✅ DeemXray"
		}
		rows = append(rows,
			[]tgButton{
				{Text: hcLabel, CallbackData: "u:acc:" + a.UUID + ":HC_WS80"},
				{Text: ftLabel, CallbackData: "u:acc:" + a.UUID + ":1FT_WS80"},
			},
			[]tgButton{
				{Text: dnsttLabel, CallbackData: "u:acc:" + a.UUID + ":" + b.cfg.DefaultQType},
			},
		)
	}

	switch {
	case isMaxMode:
		auto80 := "🤖 AUTO :80"
		auto443 := "🔒 AUTO :443"
		max80 := "🚀 MAX :80"
		max443 := "🔒 MAX :443"
		ft80 := "⚡ 1FT2 :80"
		ft443 := "🔒 1FT2 :443"
		spf80 := "⚡ SPF :80"
		spf443 := "🔒 SPF :443"
		caa80 := "⚙️ CAA :80"
		caa443 := "🔒 CAA :443"
		dk80 := "🔑 DNSKEY :80"
		dk443 := "🔒 DNSKEY :443"
		t180 := "⚡ TECH1 :80"
		t1443 := "🔒 TECH1 :443"
		t280 := "⚡ TECH2 :80"
		t2443 := "🔒 TECH2 :443"
		t380 := "⚡ TECH3 :80"
		t3443 := "🔒 TECH3 :443"
		switch mode {
		case "MAXAUTO_80":
			auto80 = "✅ AUTO :80"
		case "MAXAUTO":
			auto443 = "✅ AUTO :443"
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
		case "MAXDK_80":
			dk80 = "✅ DNSKEY :80"
		case "MAXDK":
			dk443 = "✅ DNSKEY :443"
		case "MAXT1_80":
			t180 = "✅ TECH1 :80"
		case "MAXT1":
			t1443 = "✅ TECH1 :443"
		case "MAXT2_80":
			t280 = "✅ TECH2 :80"
		case "MAXT2":
			t2443 = "✅ TECH2 :443"
		case "MAXT3_80":
			t380 = "✅ TECH3 :80"
		case "MAXT3":
			t3443 = "✅ TECH3 :443"
		}
		rows = append(rows,
			[]tgButton{
				{Text: spf80, CallbackData: "u:acc:" + a.UUID + ":MAX80"},
				{Text: spf443, CallbackData: "u:acc:" + a.UUID + ":MAXDNS"},
			},
			[]tgButton{
				{Text: max80, CallbackData: "u:acc:" + a.UUID + ":MAXMULTI_80"},
				{Text: max443, CallbackData: "u:acc:" + a.UUID + ":MAXMULTI"},
			},
			[]tgButton{
				{Text: auto80, CallbackData: "u:acc:" + a.UUID + ":MAXAUTO_80"},
				{Text: auto443, CallbackData: "u:acc:" + a.UUID + ":MAXAUTO"},
			},
			[]tgButton{
				{Text: ft80, CallbackData: "u:acc:" + a.UUID + ":MAX1FT2_80"},
				{Text: ft443, CallbackData: "u:acc:" + a.UUID + ":MAX1FT2"},
			},
			[]tgButton{
				{Text: caa80, CallbackData: "u:acc:" + a.UUID + ":MAXCAA_80"},
				{Text: caa443, CallbackData: "u:acc:" + a.UUID + ":MAXCAA"},
			},
			[]tgButton{
				{Text: dk80, CallbackData: "u:acc:" + a.UUID + ":MAXDK_80"},
				{Text: dk443, CallbackData: "u:acc:" + a.UUID + ":MAXDK"},
			},
			[]tgButton{
				{Text: t180, CallbackData: "u:acc:" + a.UUID + ":MAXT1_80"},
				{Text: t1443, CallbackData: "u:acc:" + a.UUID + ":MAXT1"},
			},
			[]tgButton{
				{Text: t280, CallbackData: "u:acc:" + a.UUID + ":MAXT2_80"},
				{Text: t2443, CallbackData: "u:acc:" + a.UUID + ":MAXT2"},
			},
			[]tgButton{
				{Text: t380, CallbackData: "u:acc:" + a.UUID + ":MAXT3_80"},
				{Text: t3443, CallbackData: "u:acc:" + a.UUID + ":MAXT3"},
			},
		)

	case isHCMode:
		ws80 := "🚀 WS :80"
		ws443 := "⚡ WS :443"
		if mode == "HC_WS443" {
			ws443 = "✅ WS :443"
		} else {
			ws80 = "✅ WS :80"
		}
		rows = append(rows, []tgButton{
			{Text: ws80, CallbackData: "u:acc:" + a.UUID + ":HC_WS80"},
			{Text: ws443, CallbackData: "u:acc:" + a.UUID + ":HC_WS443"},
		})

	case is1FTMode:
		ws80 := "🚀 WS :80"
		ws443 := "⚡ WS :443"
		if mode == "1FT_WS443" {
			ws443 = "✅ WS :443"
		} else {
			ws80 = "✅ WS :80"
		}
		rows = append(rows, []tgButton{
			{Text: ws80, CallbackData: "u:acc:" + a.UUID + ":1FT_WS80"},
			{Text: ws443, CallbackData: "u:acc:" + a.UUID + ":1FT_WS443"},
		})

	default:
		moreLabel := "📋 Semua 42 QTYPE DeemXray"
		if mode != "SPF" && mode != "TXT" && mode != "NULL" && mode != "URI" && mode != "CAA" && mode != "DNSKEY" {
			moreLabel = fmt.Sprintf("✅ %s • Semua 42 QTYPE", mode)
		}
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
			[]tgButton{
				{Text: moreLabel, CallbackData: "u:accqt:" + a.UUID + ":0"},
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
		"• <b>⚡ App MaxDNS:</b> Default <b>SPF :80</b> (<code>maxdns://...</code>), tinggal salin &amp; impor (tersedia juga SPF :443, MAX, 1FT2, CAA).\n" +
		"• <b>📱 HTTP Custom:</b> Impor link <code>vless://</code> (WS :80 atau :443), lalu aktifkan metode <b>SlowDNS</b> dengan NS <code>hc....</code>, Kunci Publik HC, dan Type <b>RX / VX</b>.\n" +
		"• <b>🚀 1FTunnel:</b> Impor link <code>vless://</code> khusus 1FTunnel (WS :80 / :443, sudah berisi NS <code>1ft....</code> &amp; Public Key 1FT otomatis, mendukung <b>1FTunnel versi terbaru &amp; lama</b>, ENGINE 2 XQ + semua 14 QTYPE: <code>1FT4</code>, <code>1FT3</code>, <code>FORCR</code>, <code>AMY</code>, <code>1FT2</code>–<code>1FT12</code>, <code>1F</code>).\n" +
		"• <b>🔗 DeemXray:</b> Impor link <code>dnstt://...</code> (mendukung versi lama &amp; terbaru <code>probe 02</code> + semua <b>42 QTYPE</b>: SPF, TXT, NULL, URI, CAA, DNSKEY, CNAME, MX, SRV, SOA, NSEC, RRSIG, dll.).\n\n" +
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

var deemAllQTypes = []string{
	"SPF", "TXT", "NULL", "URI", "CAA", "DNSKEY",
	"CNAME", "MX", "SRV", "SOA", "NS", "PTR",
	"DNAME", "NSEC", "RRSIG", "DS", "TLSA", "CERT",
	"SSHFP", "DHCID", "OPENPGPKEY", "HINFO", "NAPTR", "AFSDB",
	"RT", "KX", "MINFO", "RP", "PX", "WKS",
	"IPSECKEY", "SMIMEA", "HIP", "CDS", "CDNSKEY", "MD",
	"MF", "MB", "MG", "MR", "A", "AAAA",
}

func (b *Bot) showUserDeemQTypePicker(chatID, msgID int64, user BotUser, uuid string, page int) {
	ow, ok := b.store.GetOwner(uuid)
	if !b.isAdmin(user.ID) && (!ok || ow.OwnerID != user.ID) {
		b.renderScreen(chatID, msgID,
			"🚫 Akun tidak ditemukan atau bukan milik Anda.",
			&tgInlineKeyboard{InlineKeyboard: [][]tgButton{{{Text: "🔙 Kembali", CallbackData: "u:detail"}}}},
		)
		return
	}
	const perPage = 21
	totalPages := (len(deemAllQTypes) + perPage - 1) / perPage
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * perPage
	end := start + perPage
	if end > len(deemAllQTypes) {
		end = len(deemAllQTypes)
	}
	slice := deemAllQTypes[start:end]

	var rows [][]tgButton
	for i := 0; i < len(slice); i += 3 {
		var row []tgButton
		for j := i; j < i+3 && j < len(slice); j++ {
			qt := slice[j]
			row = append(row, tgButton{
				Text:         qt,
				CallbackData: "u:acc:" + uuid + ":" + qt,
			})
		}
		rows = append(rows, row)
	}

	var nav []tgButton
	if page > 0 {
		nav = append(nav, tgButton{
			Text:         "⬅️ Halaman Sebelumnya",
			CallbackData: fmt.Sprintf("u:accqt:%s:%d", uuid, page-1),
		})
	}
	if page+1 < totalPages {
		nav = append(nav, tgButton{
			Text:         "Halaman Berikutnya ➡️",
			CallbackData: fmt.Sprintf("u:accqt:%s:%d", uuid, page+1),
		})
	}
	if len(nav) > 0 {
		rows = append(rows, nav)
	}
	rows = append(rows, []tgButton{
		{Text: "🔙 Kembali ke Detail Akun", CallbackData: "u:acc:" + uuid + ":" + b.cfg.DefaultQType},
	})

	text := fmt.Sprintf(
		"🔗 <b>PILIH QTYPE DEEMXRAY &amp; DNSVLESSL (%d/%d)</b>\n"+
			"━━━━━━━━━━━━━━━━━━━━\n"+
			"Mendukung penuh <b>42 QTYPE</b> serta <b>DeemXray Versi Terbaru (<code>probe 02</code>)</b> &amp; versi lama.\n\n"+
			"• ⚡ <b>Speed Terkencang (MTU Penuh):</b> <code>SPF</code>, <code>TXT</code>, <code>NULL</code>, <code>DNSKEY</code>, <code>CAA</code>, <code>DS</code>, <code>TLSA</code>, <code>CERT</code>, <code>RRSIG</code>, <code>DHCID</code>, <code>OPENPGPKEY</code>\n"+
			"• 🛡️ <b>Alternatif Bypass Resolver:</b> <code>URI</code>, <code>CNAME</code>, <code>MX</code>, <code>SRV</code>, <code>SOA</code>, <code>NSEC</code>, <code>HINFO</code>, <code>NAPTR</code>, dll.\n\n"+
			"Ketuk salah satu QTYPE di bawah untuk langsung membuat link <code>dnstt://</code>:",
		page+1, totalPages,
	)
	b.renderScreen(chatID, msgID, text, &tgInlineKeyboard{InlineKeyboard: rows})
}
