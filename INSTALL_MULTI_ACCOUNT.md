# Panduan DNS-VLESS Multi-Akun & Bot Telegram (Admin & User Panel v2.2)

## Fitur Server
- **Multi-Akun persisten** (`/etc/dns-vless-server/accounts.json`) dengan auto-save atomik.
- **Masa Aktif (Expired per Hari)** dengan auto-kick otomatis setiap 5 detik.
- **Limit IP / Perangkat** berbasis sesi aktif (`smux.Session` / `ClientID`).
- **Limit Kuota Bandwidth (GB)** real-time (TCP + UDP) dengan auto-kick saat kuota habis.
- **Admin API Lokal (`127.0.0.1:8089`)** tanpa perlu restart server saat kelola akun.

## Fitur Bot Telegram (Full Button UI Modern)

### Panel Admin (`adminIds` di `bot.json`)
- **🟢/🔴 Akses Bot ON/OFF**:
  - **ON**: Semua pengguna Telegram bisa mengakses bot.
  - **OFF**: Bot hanya bisa diakses oleh Admin (user biasa mendapat pemberitahuan mode privat).
- **📣 Wajib Join Multi Channel/Grup (ON/OFF)**:
  - Bisa diaktifkan/dimatikan kapan saja.
  - Mendukung multi channel dan grup (publik `@username` / `https://t.me/...` maupun privat `-100ID https://t.me/+invite`) tanpa batas jumlah.
  - Jika saklar **ON** tetapi daftar channel/grup masih kosong, otomatis dianggap **OFF** sehingga tidak memblokir user.
  - Pastikan bot sudah dijadikan **Admin** di setiap channel/grup yang didaftarkan agar verifikasi keanggotaan berfungsi akurat.
- **⚙️ Setting Global**: Atur Limit IP, Kuota GB, dan Masa Aktif secara global + tombol terapkan ke semua akun aktif.
- **📋 List Akun & Detail Akun**: Filter akun **Aktif** / **Semua**, tampilkan pemakaian kuota GB + progress bar, limit IP, **username Telegram (`@username`) & ID User**, tambah/reset kuota GB, +30 hari, kick sesi, aktif/nonaktif, **hapus 1 akun**, atau **hapus semua akun**.
- **👥 Kelola User & Kuota Buat Akun**: Default limit 1 buat akun/ID Telegram, Reset Limit Kuota user, Tambah Kuota (+N bebas) ke 1 user atau langsung ke SEMUA user.
- **📢 Broadcast**: Kirim pengumuman asinkron ke seluruh user terdaftar dengan pratinjau.

### Panel User (Non-Admin)
- **➕ Buat Akun**: Menampilkan Limit IP, Kuota GB, dan Masa Aktif global dari admin + sisa jatah buat akun.
- **📋 Detail Akun**: Limit IP, Kuota GB, pemakaian kuota GB real-time + progress bar, masa aktif WIB, link `dnstt://...`, tombol ganti QTYPE (`SPF`/`TXT`/`NULL`/`URI`/`CAA`/`DNSKEY`).
- **📖 Tutorial**: Panduan lengkap pemasangan & tips penggunaan.

## Instalasi / Upgrade di VPS (Linux)

```bash
curl -fL https://raw.githubusercontent.com/Ramdhania/slowdns/main/server/install.sh -o install-dns-vless.sh && sudo bash install-dns-vless.sh
```
Atau jika sudah terpasang sebelumnya:
```bash
sudo dns-vlessctl update
```
