#!/usr/bin/env bash
# dns-vless-restart-services — helper root aman untuk merestart layanan
# dns-vless-server & dns-vless-hc dari menu Admin Bot Telegram (Tuning Performa).
# Setara persis dengan: sudo dns-vlessctl restart && sudo systemctl restart dns-vless-hc
# Menghapus file pemicu + sync SEBELUM restart dan memvalidasi stempel waktu (<=90s)
# agar mustahil terjadi restart-loop.
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

TRIGGER="/etc/dns-vless-server/.restart-services-request"
BIN="/usr/local/bin/dns-vless-server"
CONFIG="/etc/dns-vless-server/config.json"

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

# Tolak file trigger basi (> 90 detik) agar sisa file lama tidak pernah memicu restart
if (( DIFF > 90 )); then
  exit 0
fi

# Beri jeda 1 detik agar API & Bot Telegram sempat mengirim konfirmasi ke HP admin
sleep 1

# Validasi config.json terlebih dahulu (persis seperti `dns-vlessctl restart`)
if [[ -x "$BIN" && -f "$CONFIG" ]]; then
  "$BIN" -config "$CONFIG" -check >/dev/null
fi

systemctl restart dns-vless-server.service

if [[ -f /etc/systemd/system/dns-vless-hc.service && ! -f /etc/dns-vless-server/hc/.disabled ]] \
  || systemctl is-active --quiet dns-vless-hc.service 2>/dev/null \
  || systemctl is-enabled --quiet dns-vless-hc.service 2>/dev/null; then
  systemctl restart dns-vless-hc.service
fi

if [[ -f /etc/systemd/system/dns-vless-1ft.service && ! -f /etc/dns-vless-server/1ft/.disabled ]] \
  || systemctl is-active --quiet dns-vless-1ft.service 2>/dev/null \
  || systemctl is-enabled --quiet dns-vless-1ft.service 2>/dev/null; then
  systemctl restart dns-vless-1ft.service
fi
