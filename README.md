# SlowDNS Multi-Account + Public Key (Dual-Mode) + Telegram Bot Panel

Implementasi server DNS/VLESS Multi-Akun berbasis Go (Dual-Mode: **Mode 2 Plain** & **Noise Public Key** sekaligus di port 53/5300) dilengkapi:
- **Dual-Mode Auto-Detect**:
  - **VLESS + Public Key (`Noise_NK_25519_ChaChaPoly_BLAKE2s`)**: otomatis generate `server.key` & `server.pub`, auto-detect `smux v1/v2`, format link `maxdns://<pubkey>@<nameserver>:53?...&uuid=<uuid>#<nama>`.
  - **VLESS Mode 2 Tanpa Public Key (Existing)**: tetap berjalan berdampingan tanpa mengganggu akun/profil lama (`dnstt://...`).
- **Multi-Akun Persisten** (`/etc/dns-vless-server/accounts.json`)
- **Masa Aktif (Expired per Hari)** dengan auto-kick otomatis
- **Limit IP / Perangkat** berbasis sesi aktif (`smux.Session` / `ClientID`)
- **Limit Kuota Bandwidth (GB)** real-time (TCP + UDP) + auto-kick saat habis
- **Admin HTTP API Lokal (`127.0.0.1:8089`)** tanpa restart server
- **Bot Telegram Pure-Go (Panel Admin & User)** dengan UI tombol inline modern:
  - **Admin**:
    - **Akses Bot ON/OFF** (ON = semua orang bisa akses, OFF = khusus Admin)
    - **Wajib Join Multi Channel/Grup ON/OFF** (bebas tambah berapa pun channel/grup; jika ON tapi daftar kosong otomatis dianggap OFF)
    - **Setting Global** (Limit IP, Kuota GB, Masa Aktif) + terapkan ke semua akun aktif
    - **List Akun Aktif/Semua** + username & ID user, Hapus 1 atau Semua Akun
    - **Kelola User** (limit 1 slot buat akun/ID, Reset Kuota, Tambah Kuota 1 User / Semua User bebas jumlah)
    - **Broadcast** ke semua user terdaftar
  - **User**: Buat Akun (tampil ketentuan limit global dari admin), Detail Akun (limit IP, kuota GB, pemakaian real-time + progress bar, Public Key, link `maxdns://...` & tombol pindah ke `dnstt://...`), dan Tutorial.

## Instalasi 1 Perintah di VPS (Ubuntu / Debian)

```bash
curl -fL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh -o install-dns-vless.sh && sudo bash install-dns-vless.sh
```

## Update & Pengelolaan CLI (`dns-vlessctl`)

```bash
sudo dns-vlessctl update
sudo dns-vlessctl ssl
sudo dns-vlessctl status
sudo dns-vlessctl pubkey
sudo dns-vlessctl profile maxdns nama
sudo dns-vlessctl profile SPF nama
sudo dns-vlessctl user-add nama 30 2 50
sudo dns-vlessctl user-list
sudo dns-vlessctl bot-status
```
