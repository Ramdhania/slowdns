# Panduan DNS-VLESS Multi-Akun & Bot Telegram (Admin & User Panel v2)

Paket ini berisi seluruh source code `dns-vless-lite` versi lengkap dengan fitur:

## Fitur Server
- **Multi-Akun persisten** (`/etc/dns-vless-server/accounts.json`) dengan auto-save atomik.
- **Masa Aktif (Expired per Hari)** dengan auto-kick otomatis setiap 5 detik.
- **Limit IP / Perangkat** berbasis sesi aktif (`smux.Session` / `ClientID`).
- **Limit Kuota Bandwidth (GB)** real-time (TCP + UDP) dengan auto-kick saat kuota habis.
- **Admin API Lokal (`127.0.0.1:8089`)** tanpa perlu restart server saat kelola akun.

## Fitur Bot Telegram (Full Button UI Modern)

### Panel Admin (`adminIds` di `bot.json`)
- **⚙️ Setting Global**: Atur Limit IP, Kuota GB, dan Masa Aktif secara global (otomatis berlaku & tampil saat user buat akun) + tombol terapkan langsung ke semua akun aktif.
- **📋 List Akun & Detail Akun**: Filter akun **Aktif** / **Semua** (pagination), tampilkan pemakaian kuota GB + progress bar, limit IP, **username Telegram (`@username`) & ID User**, tombol tambah/reset kuota GB, +30 hari, kick sesi, aktif/nonaktif, **hapus 1 akun**, atau **hapus semua akun sekaligus**.
- **👥 Kelola User & Kuota Buat Akun**:
  - Setiap user dibatasi default **1 kuota buat akun** per ID Telegram.
  - Admin bisa **Reset Limit Kuota** user tertentu.
  - Admin bisa **Tambah Kuota Buat Akun (+N bebas)** ke 1 user tertentu atau **Tambah Kuota langsung ke SEMUA user**.
- **📢 Broadcast**: Kirim pengumuman ke seluruh user terdaftar dengan pratinjau & laporan terkirim/gagal.
- **📊 Status Server** & **👤 Preview Menu User**.

### Panel User (Non-Admin)
- **➕ Buat Akun**: Menampilkan Limit IP, Kuota GB, dan Masa Aktif global yang diset admin + sisa jatah buat akun (limit 1 per ID Telegram). Bisa buat otomatis atau isi nama akun.
- **📋 Detail Akun**: Menampilkan Limit IP, Kuota GB, **pemakaian kuota GB real-time + progress bar**, masa aktif WIB, serta link `dnstt://...` dengan tombol ganti QTYPE (`SPF`/`TXT`/`NULL`/`URI`/`CAA`/`DNSKEY`).
- **📖 Tutorial**: Panduan lengkap pemasangan & tips penggunaan.

## Instalasi / Upgrade di VPS (Linux)

```bash
unzip dns-vless-multiaccount-v2.zip -d dns-vless-v2
cd dns-vless-v2
sudo bash server/build-and-install.sh
```

Lalu pastikan `botToken` & `adminIds` sudah diisi di `/etc/dns-vless-server/bot.json`, kemudian restart layanan:

```bash
sudo dns-vlessctl restart
sudo systemctl enable --now dns-vless-bot
sudo dns-vlessctl bot-restart
sudo dns-vlessctl bot-status
```
