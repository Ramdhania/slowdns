#!/bin/bash
# dns-vless-1ft — Installer & Manager untuk 1FTunnel SlowDNS Relay Standalone (sc-fast22)
# Berjalan 100% terisolasi di loopback (127.0.0.1:5354 -> 127.0.0.1:10081)
# tanpa mengganggu Server Utama (MaxDNS/DeemXray/DnsVlessL) maupun HTTP Custom (HC).
set -euo pipefail

CONFIG_DIR=/etc/dns-vless-server
CONFIG="$CONFIG_DIR/config.json"
FT_DIR="$CONFIG_DIR/1ft"
FT_KEY="$FT_DIR/server.key"
FT_PUB="$FT_DIR/server.pub"
FT_BIN=/usr/local/bin/dns-vless-1ft-bin
FT_RUN_BIN=/usr/local/bin/dns-vless-1ft-run
FT_ENV="$CONFIG_DIR/1ft.env"
FT_UNIT=/etc/systemd/system/dns-vless-1ft.service
FT_RELOAD_PATH=/etc/systemd/system/dns-vless-1ft-reload.path
FT_RELOAD_UNIT=/etc/systemd/system/dns-vless-1ft-reload.service
SRV_BIN=/usr/local/bin/dns-vless-server
SRV_UNIT=dns-vless-server.service

fail() { echo "GAGAL: $*" >&2; exit 1; }

require_root() {
  [[ ${EUID} == 0 ]] || fail 'Jalankan sebagai root (gunakan sudo dns-vlessctl 1ft-install ...).'
}

read_cfg_meta() {
  [[ -f "$CONFIG" ]] || fail "File konfigurasi $CONFIG tidak ditemukan."
  mapfile -t META < <(python3 - "$CONFIG" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
print(c.get("domain", ""))
print(c.get("nameserver", ""))
print(c.get("ftSubdomain") or "1ft")
print((c.get("ftDomain") or "").strip().lower().rstrip("."))
print(c.get("ftRelayTarget") or "127.0.0.1:5354")
print(c.get("ftVlessListen") or "127.0.0.1:10081")
PY
  )
  DOMAIN="${META[0]}"
  NAMESERVER="${META[1]}"
  FT_SUB="${META[2]}"
  FT_FULL_DOMAIN="${META[3]}"
  FT_RELAY="${META[4]}"
  FT_VLESS="${META[5]}"
  if [[ -n "$FT_FULL_DOMAIN" ]]; then
    FT_EFF_DOMAIN="$FT_FULL_DOMAIN"
  else
    FT_EFF_DOMAIN="${FT_SUB}.${DOMAIN}"
  fi
  [[ -n "$DOMAIN" ]] || fail "Field domain kosong di $CONFIG."
}

find_ft_binary() {
  local hint="${1:-}"
  if [[ -n "$hint" ]]; then
    [[ -f "$hint" ]] || fail "Binary 1FTunnel tidak ditemukan di: $hint"
    printf '%s' "$hint"
    return 0
  fi
  local arch="amd64"
  case "$(uname -m)" in
    aarch64|arm64) arch="arm64" ;;
  esac
  for cand in \
    "/root/1ft/dnstt-server-linux-${arch}" \
    "/root/1FTunnel-SlowDNS-server/dnstt-server-linux-${arch}" \
    "./dnstt-server-linux-${arch}" \
    "$FT_BIN"; do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

verify_elf() {
  python3 - "$1" <<'PY'
import sys
with open(sys.argv[1], "rb") as f:
    magic = f.read(4)
sys.exit(0 if magic == b"\x7fELF" else 1)
PY
}

do_install() {
  require_root
  read_cfg_meta

  local src_bin
  src_bin="$(find_ft_binary "${1:-}")" || fail "Binary 1FTunnel (dnstt-server-linux-amd64/arm64) tidak ditemukan. Jalankan: sudo dns-vlessctl 1ft-install /path/ke/dnstt-server-linux-amd64"
  verify_elf "$src_bin" || fail "File $src_bin bukan binary Linux ELF yang valid."

  echo "==> Memasang binary 1FTunnel v2 Native (ENGINE 2 XQ + 14 QTYPE) ke $FT_BIN..."
  if [[ "$src_bin" != "$FT_BIN" ]]; then
    install -o root -g root -m 755 "$src_bin" "${FT_BIN}.new"
    mv -f "${FT_BIN}.new" "$FT_BIN"
  else
    chmod 755 "$FT_BIN"
  fi

  install -d -o root -g dns-vless -m 750 "$FT_DIR"
  rm -f "$FT_DIR/.disabled"
  if [[ ! -s "$FT_KEY" ]]; then
    echo "==> Membuat pasangan kunci khusus 1FTunnel di $FT_DIR..."
    "$FT_BIN" -gen-key -privkey-file "$FT_KEY" -pubkey-file "$FT_PUB"
    chmod 600 "$FT_KEY"
    chmod 644 "$FT_PUB"
  else
    echo "==> Mempertahankan kunci 1FTunnel yang sudah ada di $FT_DIR..."
  fi

  # Tulis launcher ringan (exec) agar admin bisa mengatur MTU, KCP Window, Record Queue,
  # dan App Lock langsung dari Bot Telegram (auto-reload tanpa menyentuh server utama/HC).
  cat > "$FT_RUN_BIN" <<'RUNEOF'
#!/usr/bin/env bash
# dns-vless-1ft-run — launcher ringan (exec) untuk dns-vless-1ft-bin (1FTunnel sc-fast22).
# Membaca parameter terisolasi dari /etc/dns-vless-server/1ft.env (dan opsional
# FT_GOMEMLIMIT_MB dari /etc/dns-vless-server/resources.env, default tetap 192MiB)
# tanpa pernah menyentuh Server Utama maupun HTTP Custom (hc.env / tuning.json).
set -euo pipefail

if [[ $# -lt 5 ]]; then
  echo "Pemakaian: $0 <ft_bin> <ft_relay> <ft_key> <ft_domain> <ft_vless>" >&2
  exit 2
fi

FT_BIN="$1"
FT_RELAY="$2"
FT_KEY="$3"
FT_DOMAIN="$4"
FT_VLESS="$5"
FT_ENV="/etc/dns-vless-server/1ft.env"
RES_ENV="/etc/dns-vless-server/resources.env"

FT_MTU="1232"
FT_RECORD_QUEUE="2048"
FT_KCP_WINDOW="2048"
FT_KCP_INTERVAL="10"
FT_KCP_ACK_NODELAY="1"
FT_UDP_RCVBUF="2097152"
FT_APP_LOCK="off"
FT_GOMEMLIMIT_MB="192"

if [[ -f "$FT_ENV" ]]; then
  while IFS='=' read -r raw_k raw_v; do
    k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
    v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
    case "$k" in
      FT_MTU)             FT_MTU="$v" ;;
      FT_RECORD_QUEUE)    FT_RECORD_QUEUE="$v" ;;
      FT_KCP_WINDOW)      FT_KCP_WINDOW="$v" ;;
      FT_KCP_INTERVAL)    FT_KCP_INTERVAL="$v" ;;
      FT_KCP_ACK_NODELAY) FT_KCP_ACK_NODELAY="$v" ;;
      FT_UDP_RCVBUF)      FT_UDP_RCVBUF="$v" ;;
      FT_APP_LOCK)        FT_APP_LOCK="$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" ;;
    esac
  done < "$FT_ENV"
fi

if [[ -f "$RES_ENV" ]]; then
  while IFS='=' read -r raw_k raw_v; do
    k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
    v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
    if [[ "$k" == "FT_GOMEMLIMIT_MB" && "$v" =~ ^[0-9]+$ ]] && (( v >= 1 )); then
      FT_GOMEMLIMIT_MB="$v"
    fi
  done < "$RES_ENV"
fi

if ! [[ "$FT_MTU" =~ ^[0-9]+$ ]] || (( FT_MTU < 1 )); then
  FT_MTU="1232"
elif (( FT_MTU < 400 )); then
  FT_MTU="400"
fi
if ! [[ "$FT_RECORD_QUEUE" =~ ^[0-9]+$ ]] || (( FT_RECORD_QUEUE < 1 )); then
  FT_RECORD_QUEUE="2048"
fi
if ! [[ "$FT_KCP_WINDOW" =~ ^[0-9]+$ ]] || (( FT_KCP_WINDOW < 1 )); then
  FT_KCP_WINDOW="2048"
fi
if ! [[ "$FT_KCP_INTERVAL" =~ ^[0-9]+$ ]] || (( FT_KCP_INTERVAL < 1 )); then
  FT_KCP_INTERVAL="10"
fi
if [[ "$FT_KCP_ACK_NODELAY" != "0" && "$FT_KCP_ACK_NODELAY" != "1" ]]; then
  FT_KCP_ACK_NODELAY="1"
fi
if ! [[ "$FT_UDP_RCVBUF" =~ ^[0-9]+$ ]]; then
  FT_UDP_RCVBUF="2097152"
fi

export SLOWDNS_KCP_WINDOW="$FT_KCP_WINDOW"
export SLOWDNS_KCP_INTERVAL="$FT_KCP_INTERVAL"
export SLOWDNS_KCP_ACK_NODELAY="$FT_KCP_ACK_NODELAY"
export SLOWDNS_UDP_RCVBUF="$FT_UDP_RCVBUF"
export GOGC="300"
export GOMEMLIMIT="${FT_GOMEMLIMIT_MB}MiB"

if [[ "$FT_APP_LOCK" == "on" || "$FT_APP_LOCK" == "1" || "$FT_APP_LOCK" == "true" ]]; then
  export SLOWDNS_APP_LOCK="on"
else
  unset SLOWDNS_APP_LOCK || true
fi

exec "$FT_BIN" -udp "$FT_RELAY" -privkey-file "$FT_KEY" -mtu "$FT_MTU" -record-queue "$FT_RECORD_QUEUE" "$FT_DOMAIN" "$FT_VLESS"
RUNEOF
  chown root:root "$FT_RUN_BIN"
  chmod 755 "$FT_RUN_BIN"

  # Default awal 1ft.env (sesuai rekomendasi resmi 1FTunnel sc-fast22)
  if [[ ! -s "$FT_ENV" ]] || ! grep -q '^FT_MTU=' "$FT_ENV" 2>/dev/null; then
    cat > "$FT_ENV" <<'ENVEOF'
FT_MTU=1232
FT_RECORD_QUEUE=2048
FT_KCP_WINDOW=2048
FT_KCP_INTERVAL=10
FT_KCP_ACK_NODELAY=1
FT_UDP_RCVBUF=2097152
FT_APP_LOCK=off
ENVEOF
  fi
  if id dns-vless >/dev/null 2>&1; then
    chown dns-vless:dns-vless "$FT_ENV"
  fi
  chmod 640 "$FT_ENV"

  local systemctl_bin
  systemctl_bin="$(command -v systemctl || echo /bin/systemctl)"
  local ft_domain="$FT_EFF_DOMAIN"
  echo "==> Menulis service $FT_UNIT ($ft_domain -> $FT_RELAY -> $FT_VLESS)..."
  cat > "$FT_UNIT" <<EOF
[Unit]
Description=1FTunnel v2 Native SlowDNS Relay Backend (ENGINE 1 KCP + ENGINE 2 XQ loopback only)
After=network-online.target $SRV_UNIT
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=$FT_DIR
ExecStart=$FT_RUN_BIN $FT_BIN $FT_RELAY $FT_KEY $ft_domain $FT_VLESS
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$FT_UNIT"

  cat > "$FT_RELOAD_UNIT" <<EOF
[Unit]
Description=Reload 1FTunnel SlowDNS after Admin Tuning update
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=$systemctl_bin try-restart dns-vless-1ft.service
EOF
  chmod 644 "$FT_RELOAD_UNIT"

  cat > "$FT_RELOAD_PATH" <<EOF
[Unit]
Description=Watch 1FTunnel Tuning config ($FT_ENV)

[Path]
PathModified=$FT_ENV
Unit=dns-vless-1ft-reload.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$FT_RELOAD_PATH"
  systemctl daemon-reload

  echo "==> Mengaktifkan 1FTunnel Relay & VLESS Loopback di $CONFIG..."
  local tmp_cfg backup_cfg
  tmp_cfg=$(mktemp "$CONFIG_DIR/config.1ft.XXXXXX")
  trap 'rm -f "${tmp_cfg:-}"' EXIT
  python3 - "$CONFIG" "$tmp_cfg" "$FT_SUB" "$FT_FULL_DOMAIN" "$FT_RELAY" "$FT_VLESS" <<'PY'
import json, sys
src, dst, sub, full_dom, relay, vless = sys.argv[1:]
with open(src) as f:
    c = json.load(f)
if full_dom:
    c["ftDomain"] = full_dom
    c.pop("ftSubdomain", None)
else:
    c["ftSubdomain"] = sub
c["ftRelayTarget"] = relay
c["ftVlessListen"] = vless
with open(dst, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY

  "$SRV_BIN" -config "$tmp_cfg" -check || fail "Validasi config.json gagal; pastikan sudah update ke v6.4 terlebih dahulu."

  backup_cfg="${CONFIG}.backup.1ft.$(date +%Y%m%d%H%M%S)"
  install -o root -g root -m 600 "$CONFIG" "$backup_cfg"
  chown root:dns-vless "$tmp_cfg"
  chmod 640 "$tmp_cfg"
  mv -f "$tmp_cfg" "$CONFIG"

  systemctl enable dns-vless-1ft.service >/dev/null 2>&1 || true
  systemctl enable --now dns-vless-1ft-reload.path >/dev/null 2>&1 || true
  if ! systemctl restart dns-vless-1ft.service; then
    echo "PERINGATAN: dns-vless-1ft gagal start. Memulihkan $CONFIG agar server utama & HC tetap aman..." >&2
    install -o root -g dns-vless -m 640 "$backup_cfg" "$CONFIG"
    systemctl restart "$SRV_UNIT" || true
    fail "dns-vless-1ft.service gagal dijalankan. Cek: journalctl -u dns-vless-1ft -n 40 --no-pager"
  fi

  if ! systemctl restart "$SRV_UNIT"; then
    install -o root -g dns-vless -m 640 "$backup_cfg" "$CONFIG"
    systemctl restart "$SRV_UNIT" || true
    fail "dns-vless-server.service gagal restart; konfigurasi lama sudah dipulihkan."
  fi
  sleep 1
  systemctl is-active --quiet "$SRV_UNIT" || {
    install -o root -g dns-vless -m 640 "$backup_cfg" "$CONFIG"
    systemctl restart "$SRV_UNIT" || true
    fail "dns-vless-server.service tidak aktif; konfigurasi lama sudah dipulihkan."
  }
  systemctl is-active --quiet dns-vless-1ft.service || fail "dns-vless-1ft.service tidak aktif. Cek: journalctl -u dns-vless-1ft -n 40 --no-pager"

  local pub
  pub=$(cat "$FT_PUB" 2>/dev/null || true)
  printf '\n============================================================\n'
  printf '1FTUNNEL SLOWDNS RELAY AKTIF (TERISOLASI PENUH DARI UTAMA & HC)!\n'
  printf '============================================================\n'
  printf 'Tambahkan 1 record DNS (NS) di panel DNS Anda:\n'
  printf '  NS  %s  ->  %s\n\n' "$ft_domain" "$NAMESERVER"
  printf 'Setelan di Aplikasi 1FTunnel (v0.7.22+):\n'
  printf '  NS / SlowDNS : %s\n' "$ft_domain"
  printf '  Public Key   : %s\n' "$pub"
  printf '  Transport    : VLESS WS (/vless?ed=2048) Port 80 atau 443\n'
  printf '============================================================\n'
}

do_uninstall() {
  require_root
  systemctl stop dns-vless-1ft-reload.path dns-vless-1ft.service 2>/dev/null || true
  systemctl disable dns-vless-1ft-reload.path dns-vless-1ft.service 2>/dev/null || true
  rm -f "$FT_UNIT" "$FT_RELOAD_PATH" "$FT_RELOAD_UNIT" "$FT_RUN_BIN"
  systemctl daemon-reload

  if [[ -f "$CONFIG" ]]; then
    local tmp_cfg backup_cfg
    tmp_cfg=$(mktemp "$CONFIG_DIR/config.no1ft.XXXXXX")
    trap 'rm -f "${tmp_cfg:-}"' EXIT
    python3 - "$CONFIG" "$tmp_cfg" <<'PY'
import json, sys
src, dst = sys.argv[1:]
with open(src) as f:
    c = json.load(f)
for k in ("ftSubdomain", "ftDomain", "ftRelayTarget", "ftVlessListen"):
    c.pop(k, None)
with open(dst, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
    "$SRV_BIN" -config "$tmp_cfg" -check
    backup_cfg="${CONFIG}.backup.no1ft.$(date +%Y%m%d%H%M%S)"
    install -o root -g root -m 600 "$CONFIG" "$backup_cfg"
    chown root:dns-vless "$tmp_cfg"
    chmod 640 "$tmp_cfg"
    mv -f "$tmp_cfg" "$CONFIG"
    systemctl restart "$SRV_UNIT"
  fi
  install -d -o root -g dns-vless -m 750 "$FT_DIR"
  touch "$FT_DIR/.disabled"
  echo "1FTunnel Relay dinonaktifkan dan dihapus. Server Utama & HC tetap aktif normal; kunci 1FT di $FT_DIR tetap disimpan."
}

do_status() {
  read_cfg_meta
  echo "1FT Domain   : ${FT_EFF_DOMAIN}"
  echo "1FT Relay    : ${FT_RELAY} -> VLESS ${FT_VLESS}"
  if [[ -f "$FT_ENV" ]]; then echo "1FT Tuning   : $(tr '\n' ' ' < "$FT_ENV")"; fi
  if [[ -f "$FT_PUB" ]]; then
    echo "1FT PubKey   : $(cat "$FT_PUB")"
  else
    echo "1FT PubKey   : (belum terpasang)"
  fi
  echo ""
  systemctl --no-pager --full status dns-vless-1ft.service || true
}

do_pubkey() {
  [[ -f "$FT_PUB" ]] || fail "Kunci 1FTunnel belum ada. Jalankan: sudo dns-vlessctl 1ft-install /path/ke/dnstt-server-linux-amd64"
  cat "$FT_PUB"
}

case "${1:-status}" in
  install)   shift; do_install "${1:-}" ;;
  uninstall) do_uninstall ;;
  status)    do_status ;;
  pubkey)    do_pubkey ;;
  *)
    echo "Pakai: dns-vless-1ft [install <path_binary>|status|pubkey|uninstall]" >&2
    exit 2
    ;;
esac
