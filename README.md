# SlowDNS Multi-Account & Multi-Server (DNS-VLESS + HTTP Custom v4.7 + 1FTunnel sc-fast22 + Bot Telegram)

Server **SlowDNS / DNSTT Multi-Akun & Multi-Server** berbasis Go dengan **3 jalur terisolasi penuh** dalam satu port (`UDP/TCP 53` & `5300`):
1. **Server Utama (`v4.1-strict`):** App **MaxDNS** (`mx.`) + App **DeemXray & DnsVlessL** (`dx.`, mendukung versi lama `probe 01` & terbaru `probe 02` serta penuh **42 QTYPE**).
2. **HTTP Custom Standalone (`v4.7` murni):** Relay loopback `127.0.0.1:5353 -> 127.0.0.1:10080` (`hc.`).
3. **1FTunnel v2 Native (`dns-vless-1ft-bin`):** Server Go native terisolasi di loopback `127.0.0.1:5354 -> 127.0.0.1:10081` (`1ft.`), mendukung penuh **1FTunnel terbaru & lama (`Noise_KK`)**, **ENGINE 2 (`XQ`)** + **ENGINE 1 (`KCP`)**, serta seluruh **14 QTYPE** (`1FT4`, `1FT3`, `FORCR`, `AMY`, `1FT6`, `1FT5`, `1F`, `1FT2`, `1FT7`–`1FT12`).

Dilengkapi **Bot Telegram Controller (1 Master + Banyak VPS Node)**, **Generator Perintah Node Otomatis**, **Subdomain Pendek (`mx`/`dx`/`hc`/`1ft`) + Host `A` Bebas**, **HTTPS + SHA-256 Pinning + Firewall Whitelist IP Master**, **`My VPS` (`htop` real-time + `vnStat` + `RAM & CPU` Default/Max CpRm/Custom)**, **`Tuning Performa` bebas angka + saran ideal + 3 Profil Kernel Sysctl**, serta **Statistik Permanen**.

---

## Fitur Utama

* **Skema Subdomain Pendek & Otomatis (`v6.6` — 100% Kompatibel Mundur):**
  * **Host `A` (Nameserver) Bebas:** Saat instalasi baru (Master maupun Node), Anda bebas memilih nama subdomain Host `A` apa saja (misal `sg`, `id`, `do`, `vip`) — atau cukup tekan **Enter** untuk memakai bawaan `dns` / `dns1`.
  * **4 Subdomain Tunnel Pendek Sejajar:** `mx.` (MaxDNS), `dx.` (DeemXray/DnsVlessL), `hc.` (HTTP Custom), dan `1ft.` (1FTunnel). Lebih pendek, lebih rapi, dan menambah kapasitas payload upload (*upstream MTU*).
  * **Penomoran Otomatis untuk Multi-Server:**
    * **Domain utama sama** → otomatis naik menjadi `mx1`/`dx1`/`hc1`/`1ft1`, lalu `mx2`/`dx2`/`hc2`/`1ft2`, dst. (bekerja lewat **⚡ Generator Perintah Node** di Bot Master **dan** deteksi DNS otomatis di `install.sh`).
    * **Domain utama berbeda** → otomatis tetap tanpa angka (`mx`/`dx`/`hc`/`1ft`).
  * **VPS Lama Tetap Aman 100%:** Menjalankan `sudo dns-vlessctl update` di VPS lama (`dnstt.<domain>`) **tidak akan mengubah domain lama** agar user yang sudah konek tidak putus. Jika ingin pindah ke domain pendek kapan saja, tersedia perintah migrasi opsional `sudo dns-vlessctl set-domain`.
* **Multi-Server Mode Per-Server (1 Master + N Node Bebas):**
  * Kelola banyak VPS cukup dari **1 Bot Telegram** di VPS Master.
  * Koneksi Master ↔ Node dienkripsi **HTTPS (TLS 1.2+ ECDSA)** dengan **SHA-256 Certificate Pinning** dan **Firewall Whitelist otomatis (`iptables` chain `DNS_VLESS_API` + `apiAllowedIps`)** khusus port TCP `8089`.
  * **Kontrol ON/OFF Server di Bot Telegram:** Admin bisa meng-OFF-kan server tertentu di menu `🌐 Kelola Server` (tampil merah `🔴 Server Full` ke user sementara layanan VPN & akun aktif tetap jalan).
* **Panel Monitoring & Tuning Terpusat (Master & Semua Node):**
  * **🖥 My VPS:** `htop` real-time, `vnStat` (**Harian / Mingguan / Bulanan / All Trafik**), **`⚡ RAM & CPU`** (**Default** / **Max CpRm** untuk 100+ user / **Custom** bebas + saran ideal), dan **`🔌 Restart VPS`**.
  * **🛠 Tuning Performa:** Input angka bebas tanpa plafon + saran ideal untuk **Server Utama** (`v4.1-strict`), **HTTP Custom** (Polos `v4.7` / Custom `-mtu`), **1FTunnel** (`MTU`, `KCP Window`, `Record Queue`, `KCP Interval`, `ACK NoDelay`, `UDP RcvBuf`, `App Lock`, `♻️ Reset Default`), dan **`🧬 Kernel Sysctl`** (Default `Setelan Ideal`: `bbr, fq, 208 KB / 8 MB`).
  * **💾 Backup & Restore + Backup Otomatis:** Manual JSON & jadwal otomatis per jam/hari ke chat Admin.

---

## Panduan Lengkap Cara Set Subdomain di Cloudflare (Mudah Dipahami)

Setiap **1 VPS** membutuhkan **5 record DNS** di Cloudflare: **1 record `A`** (Host Nameserver, bebas nama) + **4 record `NS`** (`mx`, `dx`, `hc`, `1ft` yang semuanya diarahkan ke Host `A` tersebut).

### Aturan Dasar yang Wajib Diingat
1. **Record `A` (Host Nameserver):**
   * Namanya **bebas** (contoh: `sg`, `id`, `do1`, `vip`, atau default `dns`).
   * **WAJIB Proxy OFF / DNS Only (awan abu-abu)** — jangan pernah pakai awan oranye!
   * **JANGAN pasang record `AAAA` (IPv6)** pada Host `A` ini.
   * Tidak boleh sama dengan nama tunnel (`mx`, `dx`, `hc`, `1ft`).
2. **4 Record `NS` (`mx`, `dx`, `hc`, `1ft`):**
   * Semua field **Nameserver / Target** diisi dengan alamat lengkap Host `A` milik VPS tersebut.
   * **Setiap VPS wajib punya nomor slot unik** jika memakai domain utama yang sama (jangan pernah memakai nama `NS` yang sama untuk 2 VPS berbeda, karena paket DNS akan teracak dan tunnel pasti putus-putus).

---

### Skenario 1 — VPS Pertama / VPS Master (Domain A: `domainkamu.com`)
Misalnya Anda memilih nama Host `A` = **`sg`** *(atau biarkan default **`dns`**)* untuk IP `1.1.1.1`:

| Tipe | Name / Host *(isi di Cloudflare)* | Target / Content | Proxy Status | Untuk Aplikasi |
| :--- | :--- | :--- | :---: | :--- |
| **`A`** | `sg` *(menjadi `sg.domainkamu.com`)* | `1.1.1.1` *(IP VPS 1)* | **DNS Only (abu-abu)** | Host Server & SSL :443 |
| **`NS`** | `mx` *(menjadi `mx.domainkamu.com`)* | `sg.domainkamu.com` | — | **App MaxDNS** |
| **`NS`** | `dx` *(menjadi `dx.domainkamu.com`)* | `sg.domainkamu.com` | — | **App DeemXray & DnsVlessL** |
| **`NS`** | `hc` *(menjadi `hc.domainkamu.com`)* | `sg.domainkamu.com` | — | **App HTTP Custom (`v4.7`)** |
| **`NS`** | `1ft` *(menjadi `1ft.domainkamu.com`)* | `sg.domainkamu.com` | — | **App 1FTunnel (`sc-fast22`)** |

*(Jika saat instal Anda langsung menekan **Enter** pada pertanyaan Host `A`, cukup ganti `sg` di tabel atas menjadi `dns`.)*

---

### Skenario 2 — Tambah VPS Node dengan Domain Utama SAMA (`domainkamu.com`)
Karena `domainkamu.com` sudah dipakai VPS 1, script & Bot Generator **otomatis menambah angka `1`** untuk VPS 2, **`2`** untuk VPS 3, dst.:

* **Contoh VPS Node 1 (Slot `1`, Host `A` bebas misal `id`, IP `2.2.2.2`):**

| Tipe | Name / Host | Target / Content | Proxy Status | Untuk Aplikasi |
| :--- | :--- | :--- | :---: | :--- |
| **`A`** | `id` *(atau default `dns1`)* | `2.2.2.2` *(IP VPS 2)* | **DNS Only (abu-abu)** | Host Server & SSL :443 |
| **`NS`** | `mx1` | `id.domainkamu.com` | — | **App MaxDNS** |
| **`NS`** | `dx1` | `id.domainkamu.com` | — | **App DeemXray & DnsVlessL** |
| **`NS`** | `hc1` | `id.domainkamu.com` | — | **App HTTP Custom** |
| **`NS`** | `1ft1` | `id.domainkamu.com` | — | **App 1FTunnel** |

* **Contoh VPS Node 2 (Slot `2`, Host `A` bebas misal `jp`, IP `3.3.3.3`):**
  * `A` `jp` → `3.3.3.3` (**DNS Only**)
  * `NS` `mx2`, `dx2`, `hc2`, `1ft2` → `jp.domainkamu.com`

---

### Skenario 3 — Tambah VPS Node dengan Domain Utama BERBEDA (`domainbaru.my.id`)
Karena domain utamanya **berbeda**, slot kembali otomatis **tanpa angka** (`mx`/`dx`/`hc`/`1ft`):

| Tipe | Name / Host | Target / Content | Proxy Status |
| :--- | :--- | :--- | :---: |
| **`A`** | `do` *(atau default `dns`)* | `4.4.4.4` *(IP VPS Node)* | **DNS Only (abu-abu)** |
| **`NS`** | `mx`, `dx`, `hc`, `1ft` | `do.domainbaru.my.id` | — |

> **Tips Anti-Salah:** Tunggu 1–2 menit setelah menambah record di Cloudflare lalu cek dari VPS dengan `getent ahostsv4 sg.domainkamu.com`. Jika sudah muncul IP VPS yang benar, Auto-SSL Port 443 akan langsung aktif otomatis saat instalasi.

---

## Prasyarat Sebelum Instalasi

1. **VPS Ubuntu 22.04/24.04** atau **Debian 11/12** (`amd64` / `arm64`).
2. **Bot Telegram (Khusus VPS Master):**
   * Buat bot lewat `@BotFather` (`/newbot`) → simpan **Token Bot**.
   * Cek **ID Telegram Admin** (angka) lewat `@userinfobot`.
3. **Firewall Panel Provider VPS** (DigitalOcean / Tencent / Leaseweb / Vultr / AWS / GCP):
   * **VPS Master:** buka `UDP 53`, `TCP 53`, `UDP 5300`, `TCP 5300`, dan `TCP 80`.
   * **VPS Node Tambahan:** buka `UDP 53`, `TCP 53`, `UDP 5300`, `TCP 5300`, `TCP 80`, dan **`TCP 8089`** *(di dalam OS Node otomatis di-whitelist hanya untuk IP VPS Master)*.

---

## Panduan 1: Deploy / Update di VPS Master

### A. Instalasi Baru di VPS Master Kosong

1. **Pasang 5 record DNS** di Cloudflare sesuai Skenario 1 di atas.
2. **Jalankan installer 1 perintah:**
   ```bash
   curl -fL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh -o install-dns-vless.sh && sudo bash install-dns-vless.sh
   ```
3. **Isi prompt interaktif yang muncul:**
   * **Domain utama:** contoh `domainkamu.com`
   * **Nomor slot subdomain:** installer otomatis mengecek DNS publik — tekan **Enter** untuk menerima saran otomatis (`0` = tanpa angka `mx/dx/hc/1ft`, atau ketik angka lain jika perlu).
   * **Subdomain Host `A` / Nameserver:** bebas ketik nama apa saja (contoh `sg` / `id` / `vip`), atau tekan **Enter** untuk memakai bawaan `dns`.
   * **IPv4 publik**, **Token Bot `@BotFather`**, dan **ID Telegram Admin**.
4. **Verifikasi seluruh layanan VPS Master:**
   ```bash
   /usr/local/bin/dns-vless-server -version
   systemctl is-active dns-vless-server dns-vless-hc dns-vless-1ft dns-vless-bot vnstat \
     dns-vless-hc-reload.path dns-vless-1ft-reload.path dns-vless-vps-reboot.path \
     dns-vless-kernel-apply.path dns-vless-resources-apply.path dns-vless-service-restart.path
   ```

### B. Update VPS Master / Node yang Sudah Terpasang Sebelumnya (`v4.7` – `v6.5`)

```bash
sudo dns-vlessctl update
```

* Seluruh data lama (`accounts.json`, `bot_state.json`, `server_stats.json`, `tuning.json`, kunci Noise/HC/1FT, SSL, dan **domain lama `dnstt.<domain>`**) **tetap aman 100% dan tidak berubah**.

### C. (Opsional) Migrasi VPS Lama dari `dnstt.<domain>` ke Domain Pendek (`mx`/`dx`/`hc`/`1ft`)

Jika VPS lama Anda ingin dipindahkan ke subdomain pendek **tanpa menghapus akun, kunci publik, bot, maupun statistik**:

1. **Pasang dulu 4 record `NS` baru di Cloudflare** (`mx`, `dx`, `hc`, `1ft` → arahkan ke Host `A` Anda, misal `dns.domainkamu.com` atau Host `A` baru misal `sg.domainkamu.com`).
2. **Jalankan perintah migrasi di SSH VPS:**
   ```bash
   # Cara 1: Interaktif (paling gampang)
   sudo dns-vlessctl set-domain

   # Cara 2: Langsung 1 baris — pertahankan Host A lama (tanda '-') agar SSL lama tetap aktif!
   sudo dns-vlessctl set-domain domainkamu.com - 0

   # Cara 3: Langsung 1 baris — sekalian ganti Host A baru (misal 'sg') untuk slot 0
   sudo dns-vlessctl set-domain domainkamu.com sg 0

   # Cara 4: Untuk VPS Node slot 1 dengan Host A 'id'
   sudo dns-vlessctl set-domain domainkamu.com id 1
   ```
3. Jika Host `A` ikut diganti (bukan `-`), terbitkan ulang SSL Port 443 untuk Host `A` baru:
   ```bash
   sudo dns-vlessctl ssl --force
   ```
4. Minta user mengambil link baru di menu **`📋 Detail Akun`** Bot Telegram (UUID dan masa aktif akun tetap sama persis).

---

## Panduan 2: Tambah VPS Node Baru (Multi-Server)

### Cara Paling Mudah & Direkomendasikan — Pakai **⚡ Generator Perintah Node** di Bot Master

1. Buka **Bot Telegram Master** → **Panel Admin** → **`🌐 Kelola Server`** → tekan **`⚡ Generator Perintah Node`**.
2. **Pilih domain yang sudah dipakai** (otomatis diberi angka `1`, `2`, dst.) atau **ketik domain baru yang berbeda** (otomatis tanpa angka).
3. **Ketik nama Host `A` bebas** (misal `id`, `do1`, `jp`) atau tekan **`⚡ Pakai Default (dns / dns1)`**.
4. Bot langsung menampilkan:
   * **Daftar 5 record Cloudflare** → salin & pasang di Cloudflare.
   * **1 baris perintah install siap tempel** (sudah terisi `--node --domain ... --ns ... --slot ... --master-ip ...`) → jalankan di SSH VPS Node baru sebagai `root`.
5. Pastikan port `UDP/TCP 53`, `UDP/TCP 5300`, `TCP 80`, dan **`TCP 8089`** terbuka di firewall panel provider VPS Node.
6. Di akhir instalasi VPS Node, salin 1 baris **`DNSVLESS-NODE:...`** → tekan **`➕ Tempel Join Code`** di Bot Master → selesai!

### Cara Manual Interaktif (Tanpa Generator Bot)
Jika langsung menjalankan installer di SSH VPS Node baru:
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh) --node
```
Installer akan otomatis mengecek DNS publik (Opsi A) untuk menyarankan nomor slot kosong berikutnya, menanyakan Host `A` bebas (Enter = `dns`/`dns1`), dan menanyakan IPv4 publik VPS Master (`curl -4 ifconfig.me` di Master).

### Mengubah VPS Lama Jadi Node / Update Whitelist IP Master
* **Gabungkan VPS lama sebagai Node:**
  ```bash
  sudo dns-vlessctl update
  sudo dns-vlessctl node-enable <IP_VPS_MASTER>
  ```
* **IP VPS Master berubah?**
  ```bash
  sudo dns-vlessctl node-allow <IP_MASTER_BARU>
  ```

---

## Daftar Perintah CLI (`dns-vlessctl`)

| Perintah | Fungsi |
| :--- | :--- |
| `sudo dns-vlessctl status` / `log` | Cek status service atau 60 baris log terbaru |
| `sudo dns-vlessctl restart` / `restart-all` | Validasi config lalu restart Server Utama (atau Utama + HC + 1FT sekaligus) |
| `sudo dns-vlessctl set-domain [domain] [host_a\|-] [slot]` | Migrasi / ubah subdomain pendek (`mx`/`dx`/`hc`/`1ft`) & Host `A` bebas tanpa hapus data |
| `sudo dns-vlessctl ssl [--force]` | Pasang / perbarui SSL Let's Encrypt Port 443 sesuai Host `A` aktif |
| `sudo dns-vlessctl stats` / `stats-reset` | Cek atau reset statistik permanen (`server_stats.json`) |
| `sudo dns-vlessctl vps` | Cek data JSON real-time `htop` & `vnStat` |
| `sudo dns-vlessctl resources [default\|max]` | Cek atau ubah profil RAM & CPU (`default` / `max` CpRm 100+ user) |
| `sudo dns-vlessctl kernel [default\|ideal\|hard]` | Cek atau ubah profil Kernel Sysctl secara live |
| `sudo dns-vlessctl tuning` / `tune <preset>` | Cek atau ubah preset live tuning Server Utama (`lowping` / `balanced` / `maxspeed` / `reset`) |
| `sudo dns-vlessctl hc-status` / `hc-pubkey` | Cek status & Public Key HTTP Custom Relay (`v4.7`) |
| `sudo dns-vlessctl 1ft-status` / `1ft-pubkey` / `1ft-tuning` | Cek status, Public Key, atau setelan tuning 1FTunnel standalone (`sc-fast22`) |
| `sudo dns-vlessctl pubkey` | Tampilkan Public Key Server Utama (Noise/MaxDNS) |
| `sudo dns-vlessctl join-code` | Cetak 1 baris Join Code HTTPS Node (`DNSVLESS-NODE:...`) |
| `sudo dns-vlessctl node-enable <ip_master>` / `node-allow <ip>` | Aktifkan mode Node HTTPS atau tambah IP Master ke whitelist firewall `8089` |
| `sudo dns-vlessctl user-list` / `user-add <nama> <hari> <maxIP> <gb>` | Kelola akun manual lewat CLI |
| `sudo dns-vlessctl bot-status` / `bot-restart` / `bot-log` | Cek status, restart, atau lihat log Bot Telegram |
| `sudo dns-vlessctl update` | Update otomatis dari GitHub tanpa menghapus akun, bot, statistik, domain lama, maupun SSL |

---

## Mengisi Token Bot Telegram Belakangan (VPS Master)

Jika saat instalasi awal VPS Master Anda melewati pengisian Token Bot Telegram:

```bash
sudo nano /etc/dns-vless-server/bot.json
```

Isi `botToken` dan `adminIds`, simpan, lalu aktifkan:

```bash
sudo systemctl enable --now dns-vless-bot
sudo dns-vlessctl bot-status
```
