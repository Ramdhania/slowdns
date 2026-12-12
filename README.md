# SlowDNS Multi-Account + Telegram Bot Panel

Implementasi server DNS/VLESS Multi-Akun berbasis Go dilengkapi:
- **Multi-Akun Persisten** (`/etc/dns-vless-server/accounts.json`)
- **Masa Aktif (Expired per Hari)** dengan auto-kick otomatis
- **Limit IP / Perangkat** berbasis sesi aktif (`smux.Session` / `ClientID`)
- **Limit Kuota Bandwidth (GB)** real-time (TCP + UDP) + auto-kick saat habis
- **Admin HTTP API Lokal (`127.0.0.1:8089`)** tanpa restart server
- **Bot Telegram Pure-Go (Panel Admin & User)** dengan UI tombol inline modern:
  - **Admin**: Setting Global (Limit IP, Kuota GB, Masa Aktif), List Akun Aktif/Semua + username & ID user, Hapus 1 atau Semua Akun, Kelola User (limit 1 slot buat akun/ID, Reset Kuota, Tambah Kuota 1 User / Semua User bebas jumlah), Broadcast ke semua user.
  - **User**: Buat Akun (tampil ketentuan limit global dari admin), Detail Akun (limit IP, kuota GB, pemakaian real-time + progress bar, link config `dnstt://...`), dan Tutorial.

## Instalasi 1 Perintah di VPS (Ubuntu / Debian)

```bash
curl -fL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh -o install-dns-vless.sh && sudo bash install-dns-vless.sh
```

> Tidak perlu membuat GitHub Releases — skrip otomatis mengunduh source code dari branch `main`, mengompilasi binary server & bot di VPS, dan memasang service `systemd`.

## Pengelolaan CLI (`dns-vlessctl`)

```bash
sudo dns-vlessctl status
sudo dns-vlessctl stats
sudo dns-vlessctl user-add nama 30 2 50
sudo dns-vlessctl user-list
sudo dns-vlessctl bot-status
sudo dns-vlessctl bot-restart
```
