# SlowDNS Multi-Account & Multi-Server (DNS-VLESS + HTTP Custom v4.7 + Bot Telegram)

Server **SlowDNS / DNSTT Multi-Akun & Multi-Server** berbasis Go dengan dukungan **Dual-Mode + HTTP Custom Relay (`v4.7` murni)** dalam satu port (`UDP/TCP 53` & `5300`), dilengkapi manajemen akun otomatis (limit IP, kuota GB, masa aktif), **Bot Telegram Controller (1 Master + Banyak VPS Node)**, **HTTPS + SHA-256 Pinning + Firewall Whitelist IP Master**, monitor **`My VPS` (`htop` real-time + `vnStat`)**, **`Tuning Performa` + 3 Profil Kernel Sysctl**, serta **Statistik Server Permanen**.

---

## Fitur Utama

* **Multi-Server Mode Per-Server (1 Master + N Node Bebas):**
  * Kelola banyak VPS (misal SG Tencent, SG DigitalOcean, SG Leaseweb, ID, JP) cukup dari **1 Bot Telegram** di VPS Master.
  * Koneksi Master ↔ Node dienkripsi **HTTPS (TLS 1.2+ ECDSA)** dengan verifikasi **SHA-256 Certificate Pinning** (anti-MITM) dan **Firewall Whitelist otomatis (`iptables` chain `DNS_VLESS_API` + `apiAllowedIps`)** sehingga port TCP `8089` hanya bisa diakses oleh IP VPS Master.
  * **Kontrol ON/OFF Server Khusus Bot Telegram:** Admin dapat menonaktifkan/mengaktifkan server mana saja (termasuk Server Utama) langsung dari menu **`🌐 Kelola Server`**. Saat OFF, tombol server di sisi User berubah menjadi **merah (`🔴`)** dan memunculkan notifikasi popup **`🔴 Server Full`** saat ditekan — sementara layanan VPN & akun yang sudah aktif di server tersebut **tetap berjalan normal seperti biasa**.
* **Multi-Client Lengkap & Jalur HTTP Custom `v4.7` Murni:**
  * **App MaxDNS (Noise Public Key):** Port 80 (No-TLS) & Port 443 (TLS + WebSocket).
  * **App 1FTunnel Standalone (`1ft.<domain>` — `dnstt sc-fast22`):** Relay loopback terisolasi penuh (`127.0.0.1:5354 -> 127.0.0.1:10081`, mendukung `amd64` & `arm64`, path `/vless?ed=2048`, dengan menu Tuning & App Lock terpisah di Bot tanpa menyentuh Server Utama maupun HC).
  * **App HTTP Custom (`hc.<domain>`):** Relay loopback terisolasi penuh (`v4.7` polos tanpa `-mtu` secara default, dengan opsi Dual-Mode Custom `-mtu` di menu Bot).
  * **App DeemXray & DnsVlessL (Mode 2):** Mendukung QTYPE `SPF`, `TXT`, `NULL`, `URI`, `CAA`, `DNSKEY`.
* **Panel Monitoring & Tuning Terpusat (Bekerja di Master & Semua Node):**
  * **🖥 My VPS:** Bar meter real-time ala **`htop`** (CPU per-core, RAM, Swap, Disk, Top 12 proses Sort CPU%/RAM%), kecepatan jaringan live, trafik **`vnStat`** otomatis (**Harian / Mingguan / Bulanan / All Trafik**), menu **`⚡ RAM & CPU`** (**Default** / **Max CpRm** 100+ user / **Custom** bebas + saran ideal), serta tombol **`🔌 Restart VPS`**.
  * **🛠 Tuning Performa:** Engine utama **v4.1-strict** (stabil untuk MaxDNS, DeemXray & DnsVlessL; buffer UDP utama `1 MB` terpisah dari HC relay `4 MB`), preset live KCP (`Low Ping`, `Balanced`, `Max Speed`), **`📱 Mode & MTU HC`** (v4.7 polos), **`🧬 Kernel Sysctl`** (default **`Setelan Ideal`** `bbr/fq, 208 KB / 8 MB` otomatis aktif saat instal/update, dan tetap bisa diganti kapan saja di Bot ke *Default Ubuntu* / *Setelan Ideal* / *Setelan Hard*), serta **`🔄 Restart Server & HC`** (`dns-vless-server` + `dns-vless-hc` tanpa reboot VPS).
  * **💾 Backup & Restore + Backup Otomatis:** Backup & restore file JSON manual, ditambah **`⏰ Set Backup Otomatis`** (ON/OFF, atur jadwal per beberapa jam `1–720 jam` atau per hari `1–30 hari`, otomatis mengirim backup seluruh server ke chat Admin).
  * **📊 Status Server Permanen:** Counter trafik, DNS, Noise, TLS/WS, Auth, dan HC Relay disimpan otomatis ke `server_stats.json` (tahan `update`, restart, maupun reboot) + tombol **`♻️ Reset Statistik`** manual.
* **Stabil & Siap Produksi:**
  * Bypass `conntrack` otomatis (`iptables -t raw ... CT --notrack`) pada port `53` & `5300`.
  * Auto-install `vnStat` & **Auto-SSL Let's Encrypt (ECDSA)** tanpa perlu Xray atau membuka port `443` ke publik.

---

## Prasyarat Sebelum Instalasi

Siapkan 3 hal berikut sebelum masuk ke VPS (**Ubuntu 22.04/24.04** atau **Debian 11/12**, arsitektur `amd64`/`arm64`):

1. **Bot Telegram (Khusus VPS Master):**
   * Buat bot melalui `@BotFather` (`/newbot`) dan simpan **Token Bot**.
   * Cek **ID Telegram Admin** (angka, contoh: `123456789`) melalui `@userinfobot`.
2. **Firewall Panel Provider VPS** (Tencent Cloud / DigitalOcean / Leaseweb / Vultr / AWS / GCP):
   * **VPS Master:** buka `UDP 53`, `TCP 53`, `UDP 5300`, `TCP 5300`, dan `TCP 80` *(port `443` & `8089` tidak perlu dibuka ke publik)*.
   * **VPS Node Tambahan:** buka `UDP 53`, `TCP 53`, `UDP 5300`, `TCP 5300`, `TCP 80`, dan **`TCP 8089`** *(di dalam OS Node, port `8089` otomatis di-whitelist hanya untuk IP VPS Master dan IP asing langsung di-DROP)*.
3. **Pengaturan DNS Domain** (1 domain utama cukup untuk Master + puluhan VPS Node — cukup bedakan prefix subdomain):

| Server | Tipe | Name / Host | Target / Content | Proxy Status |
| :--- | :--- | :--- | :--- | :--- |
| **VPS Master** *(contoh: SG Tencent)* | **`A`** | `dns.domainkamu.com` | `<IP_VPS_MASTER>` | **DNS Only (awan abu-abu)** |
| **VPS Master** | **`NS`** | `dnstt.domainkamu.com` | `dns.domainkamu.com` | — |
| **VPS Master** *(HTTP Custom)* | **`NS`** | `hc.dnstt.domainkamu.com` | `dns.domainkamu.com` | — |
| **VPS Master** *(1FTunnel)* | **`NS`** | `1ft.dnstt.domainkamu.com` | `dns.domainkamu.com` | — |
| **VPS Node 1** *(contoh: SG DO)* | **`A`** | `dns-sgdo.domainkamu.com` | `<IP_VPS_SGDO>` | **DNS Only (awan abu-abu)** |
| **VPS Node 1** | **`NS`** | `dnstt-sgdo.domainkamu.com` | `dns-sgdo.domainkamu.com` | — |
| **VPS Node 1** *(HTTP Custom)* | **`NS`** | `hc.dnstt-sgdo.domainkamu.com` | `dns-sgdo.domainkamu.com` | — |
| **VPS Node 2** *(contoh: SG Leaseweb)* | **`A`** | `dns-sglw.domainkamu.com` | `<IP_VPS_SGLW>` | **DNS Only (awan abu-abu)** |
| **VPS Node 2** | **`NS`** | `dnstt-sglw.domainkamu.com` | `dns-sglw.domainkamu.com` | — |
| **VPS Node 2** *(HTTP Custom)* | **`NS`** | `hc.dnstt-sglw.domainkamu.com` | `dns-sglw.domainkamu.com` | — |

> **Penting:** Jangan pasang record **`AAAA` (IPv6)** pada host `dns...` mana pun. Tunggu 1–2 menit hingga record `A` mengarah ke IP VPS sebelum menjalankan installer.

---

## Panduan 1: Deploy / Update di VPS Master

### A. Instalasi Baru di VPS Master Kosong

1. **Cek port `53`, `5300`, dan `80` serta verifikasi DNS:**
   ```bash
   sudo ss -luntp | grep -E ':(53|5300|80) '
   sudo apt-get update -qq && sudo apt-get install -y -qq curl
   getent ahostsv4 dns.domainkamu.com
   ```
   *(Jika hanya `127.0.0.53:53` dari `systemd-resolved` yang muncul, aman. Jika ada `nginx`/`apache2` di `:80`, hentikan dulu sementara.)*

2. **Jalankan installer 1 perintah:**
   ```bash
   curl -fL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh -o install-dns-vless.sh && sudo bash install-dns-vless.sh
   ```
   Isi prompt yang muncul: **Domain utama**, **IPv4 publik** (Enter jika otomatis cocok), **Token Bot `@BotFather`**, dan **ID Telegram Admin**.

3. **Verifikasi seluruh layanan VPS Master:**
   ```bash
   /usr/local/bin/dns-vless-server -version
   systemctl is-active dns-vless-server dns-vless-hc dns-vless-bot vnstat \
     dns-vless-hc-reload.path dns-vless-vps-reboot.path \
     dns-vless-kernel-apply.path dns-vless-service-restart.path
   ```
   Pastikan seluruh unit berstatus **`active`**.

### B. Update VPS Master yang Sudah Terpasang Sebelumnya

Jika VPS Master sudah menjalankan versi lama (`v4.7` / `v5.x`), cukup jalankan:

```bash
sudo dns-vlessctl update
```

* Seluruh data lama (`accounts.json`, `bot_state.json`, `server_stats.json`, `tuning.json`, kunci Noise & HC, serta SSL) **tetap aman**.
* VPS Master otomatis terdaftar di Bot sebagai **`🏠 Server Utama`** (bisa diganti namanya lewat **Panel Admin → `🌐 Kelola Server` → pilih server → `✏️ Ganti Nama`**, misalnya menjadi `🇸🇬 SG Tencent`).

---

## Panduan 2: Tambah VPS Node Baru (Multi-Server)

Anda dapat menambahkan VPS baru tanpa batas (SG DigitalOcean, SG Leaseweb, ID, JP, dll.) tanpa memasang bot ganda:

### Langkah 1 — Siapkan Record DNS di Cloudflare / Panel DNS
Tambahkan 3 record (`A`, `NS`, dan `hc NS`) dengan prefix unik sesuai tabel di bagian Prasyarat (contoh prefix `sgdo` untuk DigitalOcean atau `sglw` untuk Leaseweb).

### Langkah 2 — Catat IPv4 Publik VPS Master
Jalankan di SSH **VPS Master** (VPS yang menjalankan Bot Telegram):
```bash
curl -4 ifconfig.me
```
Simpan alamat IPv4 publik tersebut untuk dimasukkan ke whitelist firewall VPS Node.

### Langkah 3 — Buka Port di Firewall Panel Provider VPS Node Baru
Di dashboard provider VPS Node baru, buka:
* `UDP 53` & `TCP 53`
* `UDP 5300` & `TCP 5300`
* `TCP 80` *(untuk Auto-SSL Let's Encrypt)*
* **`TCP 8089`** *(API HTTPS Master ↔ Node — di dalam OS VPS Node sudah otomatis di-whitelist hanya untuk IP VPS Master)*

### Langkah 4 — Jalankan Installer Mode `--node` di SSH VPS Baru
Login SSH ke **VPS Node baru** sebagai `root`, lalu jalankan:
```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh) --node
```
Saat diminta installer, isi:
1. **Domain utama** — contoh: `budistoremail.my.id`
2. **Prefix subdomain unik** — contoh: `sgdo` *(otomatis membentuk `dnstt-sgdo.budistoremail.my.id`, `dns-sgdo.budistoremail.my.id`, dan `hc.dnstt-sgdo.budistoremail.my.id`)*
3. **IPv4 publik VPS Master** — IP dari Langkah 2 *(pisah koma jika memiliki lebih dari 1 IP Master)*

Installer otomatis memasang:
* Server Utama + HTTP Custom `v4.7` polos (`hc.<domain>`) + `vnStat` + SSL Let's Encrypt
* Sertifikat HTTPS API ECDSA P-256 (`/etc/dns-vless-server/api-tls.crt` & `api-tls.key`)
* Firewall Whitelist otomatis (`dns-vless-node-fw.service`, chain `DNS_VLESS_API` khusus port `8089`)
* **Tanpa** mengaktifkan Bot Telegram ganda

Di akhir layar akan muncul **1 baris Join Code**:
```text
DNSVLESS-NODE:eyJ1IjoiaHR0cHM6Ly8...
```
*(Bisa dicetak ulang kapan saja di VPS Node dengan: `sudo dns-vlessctl join-code`.)*

### Langkah 5 — Tempel Join Code di Bot Telegram Master
1. Buka **Bot Telegram Master** → masuk **Panel Admin**.
2. Ketuk **`🌐 Kelola Server`** → **`➕ Tambah Server (Join Code)`**.
3. Ketik **Nama / Label Server** yang akan tampil ke user (contoh: `🇸🇬 SG DigitalOcean`).
4. Tempel **1 baris Join Code** (`DNSVLESS-NODE:...`) lalu kirim.
5. Bot otomatis memverifikasi koneksi **HTTPS + SHA-256 Pin** & latensi API. Begitu sukses, server langsung tampil di menu User dan seluruh fitur Admin (`Status Server`, `Tuning Performa`, `Mode & MTU HC`, `Kernel Sysctl`, `Restart Server & HC`, `My VPS`, `List Akun`, `Backup & Restore`) langsung aktif untuk Node tersebut!

### Langkah 6 — Mengubah VPS Lama Jadi Node / Update Whitelist IP Master
* **Punya VPS lama yang sudah terpasang script ini dan ingin digabungkan sebagai Node?**
  Jalankan di VPS tersebut:
  ```bash
  sudo dns-vlessctl update
  sudo dns-vlessctl node-enable <IP_VPS_MASTER>
  ```
  Lalu salin **Join Code** yang muncul ke Bot Master.
* **IP VPS Master berubah?** Tambahkan IP Master baru ke whitelist VPS Node dengan:
  ```bash
  sudo dns-vlessctl node-allow <IP_MASTER_BARU>
  ```

---

## Kontrol ON/OFF Server di Bot Telegram (Mode Server Full)

Di **Panel Admin → `🌐 Kelola Server`**, setiap server (termasuk **`🏠 Server Utama`**) memiliki tombol saklar **`🟢 Bot: ON` / `🔴 Bot: OFF (Full)`**:

* **Hanya berlaku di Bot Telegram:** Layanan `dns-vless-server`, `dns-vless-hc`, dan seluruh koneksi akun user yang sudah aktif di server tersebut **tetap berjalan normal seperti biasa** (tidak dimatikan dan tidak di-kick).
* **Tampilan di sisi User:** Saat server diset **OFF**, tombol server pada menu **`➕ Buat Akun`** otomatis berwarna merah (**`🔴 Nama Server (Server Full)`**), dan jika ditekan user akan muncul notifikasi popup **`🔴 Server Full`** agar user memilih server lain yang hijau (`🟢`).
* **Akun Lama Tetap Bisa Dicek:** User yang sebelumnya sudah membuat akun di server tersebut tetap dapat melihat kuota & link config-nya di **`📋 Detail Akun`**.

---

## Daftar Perintah CLI (`dns-vlessctl`)

| Perintah | Fungsi |
| :--- | :--- |
| `sudo dns-vlessctl status` | Cek status service server DNS-VLESS |
| `sudo dns-vlessctl log` | Lihat 60 baris log terbaru server |
| `sudo dns-vlessctl stats` | Cek trafik, sesi online, TLS/WS, dan diagnostik |
| `sudo dns-vlessctl stats-reset` | Reset counter statistik permanen (`server_stats.json`) ke `0` |
| `sudo dns-vlessctl vps` | Cek data JSON real-time `htop` (CPU/RAM/proses) & `vnStat` |
| `sudo dns-vlessctl kernel [default\|ideal\|hard]` | Cek atau ubah profil Kernel Sysctl secara live |
| `sudo dns-vlessctl tuning` / `tune <preset>` | Cek atau ubah preset live tuning (`lowping` / `balanced` / `maxspeed` / `reset`) |
| `sudo dns-vlessctl restart` | Validasi config lalu restart `dns-vless-server` |
| `sudo dns-vlessctl restart-all` | Validasi config lalu restart `dns-vless-server`, `dns-vless-hc` & `dns-vless-1ft` sekaligus |
| `sudo dns-vlessctl 1ft-status` / `1ft-pubkey` / `1ft-tuning` | Cek status, Public Key, atau setelan tuning 1FTunnel standalone |
| `sudo dns-vlessctl ssl [--force]` | Pasang / perbarui SSL Let's Encrypt Port 443 |
| `sudo dns-vlessctl pubkey` | Tampilkan Public Key server (Noise/MaxDNS) |
| `sudo dns-vlessctl join-code` | Cetak 1 baris Join Code HTTPS Node (`DNSVLESS-NODE:...`) |
| `sudo dns-vlessctl node-enable <ip_master>` | Aktifkan mode Node HTTPS + Firewall Whitelist IP Master pada VPS ini |
| `sudo dns-vlessctl node-allow <ip_master>` | Tambahkan IP Master tambahan ke whitelist firewall API port `8089` |
| `sudo dns-vlessctl user-list` / `user-add <nama> <hari> <maxIP> <gb>` | Lihat atau buat akun manual lewat CLI |
| `sudo dns-vlessctl bot-status` / `bot-restart` / `bot-log` | Cek status, restart, atau lihat log Bot Telegram |
| `sudo dns-vlessctl update` | Update otomatis dari GitHub tanpa menghapus akun, bot, statistik, maupun SSL |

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
