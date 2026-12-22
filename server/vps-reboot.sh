#!/usr/bin/env bash
# dns-vless-reboot — helper aman untuk Restart VPS dari Panel Admin Bot Telegram.
# Menghapus file pemicu + sync SEBELUM reboot dan memvalidasi stempel waktu (<=90s)
# agar mustahil terjadi boot-loop meskipun reboot terjadi mendadak.
set -euo pipefail

TRIGGER="/etc/dns-vless-server/.reboot-request"

if [[ ! -f "$TRIGGER" || -L "$TRIGGER" ]]; then
  exit 0
fi

RAW_TS="$(head -n 1 "$TRIGGER" 2>/dev/null | tr -cd '0-9' || true)"
rm -f "$TRIGGER"
sync

if [[ -z "$RAW_TS" ]]; then
  exit 0
fi

NOW_TS="$(date +%s)"
DIFF=$((NOW_TS - RAW_TS))
if (( DIFF < 0 )); then
  DIFF=$((-DIFF))
fi

# Tolak file trigger basi (> 90 detik) agar sisa file lama tidak pernah memicu reboot
if (( DIFF > 90 )); then
  exit 0
fi

# Beri jeda 2 detik agar Bot Telegram sempat mengirim konfirmasi ke HP admin
sleep 2

if command -v systemctl >/dev/null 2>&1; then
  systemctl reboot --no-block || /sbin/reboot
else
  /sbin/reboot
fi
