# SlowDNS Multi-Account (DNS-VLESS + Noise Public Key + Bot Telegram)

Server **SlowDNS / DNSTT Multi-Akun** berbasis Go dengan dukungan **Dual-Mode** dalam satu port (`UDP/TCP 53` & `5300`), dilengkapi manajemen akun otomatis (limit IP, kuota GB, masa aktif), **Bot Telegram**, optimasi kernel **`iptables NOTRACK`**, serta **Auto-SSL Let's Encrypt (ECDSA)** tanpa perlu memasang Xray maupun membuka port `443` ke publik.

## Fitur Utama

* **Dual-Mode Client:**
  * **App MaxDNS (Noise Public Key):** Mendukung jalur `Port 80 (No-TLS)` dan `Port 443 (TLS + WebSocket)` otomatis di dalam tunnel DNS tanpa Xray.
  * **App DeemXray & DnsVlessL (Mode 2):** Mendukung QTYPE `SPF`, `TXT`, `NULL`, `URI`, `CAA`, `DNSKEY`, serta kompatibel dengan resolver operator.
* **Manajemen Multi-Akun:** Pembatasan jumlah perangkat/IP aktif (`maxIP`), kuota bandwidth (`GB`), dan masa aktif (`expired`) per akun.
* **Bot Telegram Terintegrasi:** Panel Admin & User untuk buat akun otomatis/manual, cek kuota realtime, salin link 1-tap, pengaturan global, dan fitur Wajib Join Channel/Grup.
* **Stabil & Siap Produksi:**
  * Bypass `conntrack` otomatis (`iptables -t raw ... CT --notrack`) untuk mencegah *packet drop* UDP 53 pada VPS cloud.
  * Pengalihan aman DNS/DoT virtual VPN (`10.8.0.1:53` / `:853`) ke DNS publik.
  * Pemasangan & perpanjangan otomatis **SSL Let's Encrypt (ECDSA)** saat instalasi.

---

## Prasyarat Sebelum Instalasi

Siapkan 4 hal berikut sebelum masuk ke VPS baru (**Ubuntu 22.04/24.04** atau **Debian 11/12**, arsitektur `amd64`/`arm64`):

1. **Bot Telegram:**
   * Buat bot baru melalui `@BotFather` (`/newbot`) dan simpan **Token Bot**.
   * Cek **ID Telegram Admin** (angka, contoh: `123456789`) melalui `@userinfobot`.
2. **Firewall Panel Provider VPS** (Tencent Cloud / Vultr / AWS / Alibaba / GCP / DigitalOcean):
   Pastikan port berikut sudah dibuka:
   * `UDP 53` dan `TCP 53` *(wajib — jalur utama SlowDNS)*
   * `UDP 5300` dan `TCP 5300` *(port alternatif)*
   * `TCP 80` *(wajib — verifikasi & auto-renew SSL Let's Encrypt)*
   * *Port `443` dan `8089` **tidak perlu** dibuka ke publik.*
3. **Pengaturan DNS Domain** (contoh di Cloudflare — ganti `domainkamu.com` dengan domain Anda):

| Tipe | Name / Host | Target / Content | Proxy Status |
| :--- | :--- | :--- | :--- |
| **`A`** | `dns` (`dns.domainkamu.com`) | `<IP_PUBLIK_VPS_BARU>` | **DNS Only (awan abu-abu / matikan proxy)** |
| **`NS`** | `dnstt` (`dnstt.domainkamu.com`) | `dns.domainkamu.com` | — |

> **Penting:** Jangan buat record **`AAAA` (IPv6)** pada `dns.domainkamu.com`. Tunggu 1–2 menit hingga record `A` mengarah ke IP VPS baru sebelum memulai instalasi.

---

## Tahap 1: Cek Kondisi Awal VPS Kosong

Login ke VPS baru via SSH sebagai `root` (atau user `sudo`), lalu jalankan pengecekan berikut:

1. **Pastikan port `53`, `5300`, dan `80` tidak dipakai layanan lain:**
   ```bash
   sudo ss -luntp | grep -E ':(53|5300|80) '
   ```
   * Jika hanya muncul `127.0.0.53:53` milik `systemd-resolved`, **aman** (installer otomatis bind ke IP antarmuka utama VPS).
   * Jika ada `nginx`, `apache2`, atau `caddy` di port `:80`, hentikan dulu sementara (`sudo systemctl stop nginx`) agar pembuatan SSL otomatis berjalan lancar.
   * Jika ada `dnsmasq` atau `named` di `0.0.0.0:53`, hentikan dan nonaktifkan terlebih dahulu.

2. **Pasang `curl` dan pastikan DNS domain sudah mengarah ke VPS:**
   ```bash
   sudo apt-get update -qq && sudo apt-get install -y -qq curl
   getent ahostsv4 dns.domainkamu.com
   ```
   Pastikan IP yang muncul sama persis dengan IP publik VPS baru Anda.

---

## Tahap 2: Instalasi 1 Perintah (Server + Bot + NOTRACK + Auto-SSL)

Jalankan perintah berikut di terminal VPS:

```bash
curl -fL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh -o install-dns-vless.sh && sudo bash install-dns-vless.sh
```

Script akan otomatis memasang dependensi (`python3`, `iproute2`, `tar`, `iptables`, `ca-certificates`), mengompilasi binary `dns-vless-server` & `dns-vless-bot`, serta memasang `dns-vlessctl`, `dns-vless-notrack`, dan `dns-vless-ssl`.

Isi pertanyaan interaktif yang muncul secara berurutan:

1. **`Domain yang DNS-nya Anda kuasai (contoh: contoh.com):`**
   Ketik domain utama Anda (misal `domainkamu.com`) lalu tekan **Enter** *(otomatis membentuk `dnstt.domainkamu.com` dan `dns.domainkamu.com`)*.
2. **`IPv4 publik VPS untuk record A [...]:`**
   Tekan **Enter** jika IP publik yang terdeteksi otomatis sudah benar.
3. **`Token Bot Telegram dari @BotFather:`**
   Tempel token bot Anda lalu tekan **Enter** *(atau langsung Enter jika ingin diisi belakangan)*.
4. **`ID Telegram Admin:`**
   Masukkan angka ID Telegram Anda (pisah koma jika lebih dari satu admin, contoh: `123456789,987654321`) lalu tekan **Enter**.
5. **`UFW aktif. Tambahkan izin port 53, 5300 (UDP/TCP) dan 80/TCP untuk SSL...? [Y/n]:`** *(muncul jika UFW aktif)*
   Ketik `Y` lalu tekan **Enter**.
6. **Pemasangan SSL Otomatis:**
   Script otomatis memasang `certbot`, menerbitkan sertifikat **Let's Encrypt ECDSA** untuk `dns.domainkamu.com`, memasang hook auto-renew, mengaktifkan SSL di `config.json`, lalu merestart server.

Jika berhasil, ringkasan akhir akan menampilkan:
```text
============================================================
SERVER DNS-VLESS MULTI-AKUN AKTIF!
============================================================
Public Key (Noise/MaxDNS):
  <64-karakter-hex>

SSL Port 443 : AKTIF (Let's Encrypt ECDSA - dns.domainkamu.com)
Bot Telegram : AKTIF (kirim /start ke bot Anda)
```

---

## Tahap 3: Verifikasi Hasil Instalasi di VPS

Jalankan perintah berikut untuk memastikan seluruh layanan berjalan normal:

1. **Cek status server & Bot Telegram:**
   ```bash
   sudo dns-vlessctl status
   sudo dns-vlessctl bot-status
   ```
   Pastikan keduanya berstatus **`active (running)`**.

2. **Cek aturan `iptables NOTRACK` (anti-drop UDP 53):**
   ```bash
   sudo iptables -t raw -L -n -v
   ```
   Pastikan terlihat baris `CT notrack` (`dns-vless-notrack`) pada chain `PREROUTING` (`udp dpt:53`) dan `OUTPUT` (`udp spt:53`).

3. **Cek statistik, Public Key, dan status SSL aktif:**
   ```bash
   sudo dns-vlessctl stats
   ```
   Pastikan pada output JSON muncul:
   * `"publicKey"`: terisi 64 karakter hex
   * `"tlsMode": "custom-cert"` (menandakan SSL resmi Let's Encrypt aktif)
   * `"domain"` dan `"nameserver"` sesuai domain Anda

> **Catatan jika SSL belum aktif saat instalasi:** Tidak perlu install ulang. Pastikan record `A` (`dns.domainkamu.com`) sudah mengarah ke VPS dan port `80/TCP` terbuka di firewall provider, lalu jalankan:
> ```bash
> sudo dns-vlessctl ssl
> ```

---

## Tahap 4: Pengaturan Bot Telegram & Tes Koneksi di HP

1. **Buka Bot Telegram Anda** lalu kirim **`/start`** — panel **Admin** otomatis muncul karena ID Anda terdaftar di `adminIds`.
2. **Atur konfigurasi panel di dalam Bot:**
   * **⚙️ Setting Global:** atur batas default **Limit IP** (misal `2 Perangkat`), **Kuota GB** (misal `10 GB`), dan **Masa Aktif** (misal `30 Hari`).
   * **🟢 Akses Bot:** ubah ke **ON** agar semua user bisa membuat akun sendiri (atau **OFF** khusus admin).
   * **📣 Wajib Join:** opsional — tambahkan channel/grup wajib join *(pastikan bot dijadikan **Admin** di channel/grup tersebut)*.
3. **Buat akun tes** melalui tombol **➕ Buat Akun** di Bot (atau lewat CLI: `sudo dns-vlessctl user-add tes01 30 2 10`).
4. **Salin & import link sesuai aplikasi client:**
   * **App MaxDNS:** tap **`✅ App MaxDNS`**, lalu pilih **`⚡ Port 80 (No-TLS)`** *(paling ringan & cepat)* atau **`🔒 Port 443 (TLS)`**, tap link `maxdns://...` untuk menyalin, import ke App MaxDNS, lalu tekan **Connect**.
   * **App DeemXray & DnsVlessL (Mode 2):** tap **`🔗 App DeemXray&DnsVlessL`**, pilih QTYPE (`SPF` / `TXT` / `NULL` / `URI` / `CAA` / `DNSKEY`), tap link `dnstt://...`, lalu import ke aplikasi *(pastikan **Mode 2** aktif)*.
5. **Uji browsing** (buka `google.com` atau YouTube) lalu cek di VPS dengan `sudo dns-vlessctl stats` — pastikan `authenticatedStreams` dan `rxBytes` bertambah, serta `jobsPending` bernilai `0`.

---

## Daftar Perintah Pengelolaan (`dns-vlessctl`)

| Perintah | Fungsi |
| :--- | :--- |
| `sudo dns-vlessctl status` | Cek status service server DNS-VLESS |
| `sudo dns-vlessctl log` | Lihat 60 baris log terbaru server |
| `sudo dns-vlessctl stats` | Cek trafik, sesi online, TLS/WS, dan diagnostik |
| `sudo dns-vlessctl restart` | Validasi config lalu restart server |
| `sudo dns-vlessctl ssl` | Pasang/sinkronkan SSL Let's Encrypt (tambah `--force` untuk terbit ulang) |
| `sudo dns-vlessctl pubkey` | Tampilkan Public Key server (Noise/MaxDNS) |
| `sudo dns-vlessctl user-list` | Lihat semua akun, sesi aktif, pemakaian GB, dan masa aktif |
| `sudo dns-vlessctl user-add <nama> <hari> <maxIP> <gb>` | Buat akun manual lewat CLI |
| `sudo dns-vlessctl profile maxdns <nama>` | Cetak link `maxdns://` milik akun tertentu |
| `sudo dns-vlessctl profile SPF <nama>` | Cetak link `dnstt://` (Mode 2) milik akun tertentu |
| `sudo dns-vlessctl bot-status` / `bot-restart` / `bot-log` | Cek status, restart, atau lihat log Bot Telegram |
| `sudo dns-vlessctl update` | Update otomatis dari GitHub tanpa menghapus akun, bot, maupun SSL |

---

## Mengisi Token Bot Telegram Belakangan

Jika saat instalasi awal Anda melewati pengisian Token Bot Telegram, edit file konfigurasi bot:

```bash
sudo nano /etc/dns-vless-server/bot.json
```

Isi bagian `botToken` dan `adminIds`, simpan file, lalu aktifkan service bot:

```bash
sudo systemctl enable --now dns-vless-bot
sudo dns-vlessctl bot-status
```
