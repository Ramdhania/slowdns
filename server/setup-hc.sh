#!/bin/bash
set -euo pipefail

CONFIG_DIR=/etc/dns-vless-server
CONFIG="$CONFIG_DIR/config.json"
HC_DIR="$CONFIG_DIR/hc"
HC_KEY="$HC_DIR/server.key"
HC_PUB="$HC_DIR/server.pub"
HC_BIN=/usr/local/bin/dns-vless-hc-bin
HC_RUN_BIN=/usr/local/bin/dns-vless-hc-run
HC_ENV="$CONFIG_DIR/hc.env"
HC_UNIT=/etc/systemd/system/dns-vless-hc.service
HC_RELOAD_PATH=/etc/systemd/system/dns-vless-hc-reload.path
HC_RELOAD_UNIT=/etc/systemd/system/dns-vless-hc-reload.service
SRV_BIN=/usr/local/bin/dns-vless-server
SRV_UNIT=dns-vless-server.service

fail() { echo "GAGAL: $*" >&2; exit 1; }

require_root() {
  [[ ${EUID} == 0 ]] || fail 'Jalankan sebagai root (gunakan sudo dns-vlessctl hc-install ...).'
}

read_cfg_meta() {
  [[ -f "$CONFIG" ]] || fail "File konfigurasi $CONFIG tidak ditemukan."
  mapfile -t META < <(python3 - "$CONFIG" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
print(c.get("domain", ""))
print(c.get("nameserver", ""))
print(c.get("hcSubdomain") or "hc")
print((c.get("hcDomain") or "").strip().lower().rstrip("."))
print(c.get("hcRelayTarget") or "127.0.0.1:5353")
print(c.get("hcVlessListen") or "127.0.0.1:10080")
PY
  )
  DOMAIN="${META[0]}"
  NAMESERVER="${META[1]}"
  HC_SUB="${META[2]}"
  HC_FULL_DOMAIN="${META[3]}"
  HC_RELAY="${META[4]}"
  HC_VLESS="${META[5]}"
  if [[ -n "$HC_FULL_DOMAIN" ]]; then
    HC_EFF_DOMAIN="$HC_FULL_DOMAIN"
  else
    HC_EFF_DOMAIN="${HC_SUB}.${DOMAIN}"
  fi
  [[ -n "$DOMAIN" ]] || fail "Field domain kosong di $CONFIG."
}

find_hc_binary() {
  local hint="${1:-}"
  if [[ -n "$hint" ]]; then
    [[ -f "$hint" ]] || fail "Binary HC tidak ditemukan di: $hint"
    printf '%s' "$hint"
    return 0
  fi
  for cand in /root/slowdns/slowdns /root/hc/slowdns ./slowdns "$HC_BIN"; do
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
  src_bin="$(find_hc_binary "${1:-}")" || fail "Binary 'slowdns' dari hc server.zip tidak ditemukan. Upload file 'slowdns' ke /root/slowdns/slowdns lalu jalankan: sudo dns-vlessctl hc-install /root/slowdns/slowdns"
  verify_elf "$src_bin" || fail "File $src_bin bukan binary Linux ELF yang valid (pastikan Anda menunjuk file 'slowdns', bukan file .zip atau install.sh)."

  echo "==> Memasang binary HTTP Custom SlowDNS ke $HC_BIN..."
  if [[ "$src_bin" != "$HC_BIN" ]]; then
    install -o root -g root -m 755 "$src_bin" "${HC_BIN}.new"
    mv -f "${HC_BIN}.new" "$HC_BIN"
  else
    chmod 755 "$HC_BIN"
  fi

  install -d -o root -g dns-vless -m 750 "$HC_DIR"
  rm -f "$HC_DIR/.disabled"
  if [[ ! -s "$HC_KEY" ]]; then
    echo "==> Membuat pasangan kunci khusus HC di $HC_DIR..."
    "$HC_BIN" -gen-key -privkey-file "$HC_KEY" -pubkey-file "$HC_PUB"
    chmod 600 "$HC_KEY"
    chmod 644 "$HC_PUB"
  else
    echo "==> Mempertahankan kunci HC yang sudah ada di $HC_DIR..."
  fi

  # Tulis launcher ringan (exec) agar default berjalan 100% polos v4.7 tanpa -mtu,
  # namun admin tetap bisa mengaktifkan Custom -mtu kapan saja dari Bot Telegram.
  cat > "$HC_RUN_BIN" <<'RUNEOF'
#!/usr/bin/env bash
set -euo pipefail
HC_BIN="$1"
HC_RELAY="$2"
HC_KEY="$3"
HC_DOMAIN="$4"
HC_VLESS="$5"
HC_ENV="/etc/dns-vless-server/hc.env"
HC_MTU_MODE="plain"
HC_MTU="1232"
if [[ -f "$HC_ENV" ]]; then
  while IFS='=' read -r raw_k raw_v; do
    k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
    v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
    case "$k" in
      HC_MTU_MODE) HC_MTU_MODE="$v" ;;
      HC_MTU)      HC_MTU="$v" ;;
    esac
  done < "$HC_ENV"
fi
if [[ "$HC_MTU_MODE" == "custom" && "$HC_MTU" =~ ^[0-9]+$ ]] && (( HC_MTU >= 1 )); then
  EFF_MTU="$HC_MTU"
  if (( EFF_MTU < 400 )); then EFF_MTU="400"; fi
  exec "$HC_BIN" -udp "$HC_RELAY" -mtu "$EFF_MTU" -privkey-file "$HC_KEY" "$HC_DOMAIN" "$HC_VLESS"
fi
exec "$HC_BIN" -udp "$HC_RELAY" -privkey-file "$HC_KEY" "$HC_DOMAIN" "$HC_VLESS"
RUNEOF
  chown root:root "$HC_RUN_BIN"
  chmod 755 "$HC_RUN_BIN"

  # Default awal: HC_MTU_MODE=plain (polos v4.7 tanpa flag -mtu).
  if [[ ! -s "$HC_ENV" ]]; then
    printf 'HC_MTU_MODE=plain\nHC_MTU=1232\n' > "$HC_ENV"
  elif ! grep -q '^HC_MTU_MODE=' "$HC_ENV" 2>/dev/null; then
    printf 'HC_MTU_MODE=plain\nHC_MTU=1232\n' > "$HC_ENV"
  fi
  if id dns-vless >/dev/null 2>&1; then
    chown dns-vless:dns-vless "$HC_ENV"
  fi
  chmod 640 "$HC_ENV"

  local systemctl_bin
  systemctl_bin="$(command -v systemctl || echo /bin/systemctl)"
  local hc_domain="$HC_EFF_DOMAIN"
  echo "==> Menulis service $HC_UNIT ($hc_domain -> $HC_RELAY -> $HC_VLESS)..."
  cat > "$HC_UNIT" <<EOF
[Unit]
Description=HTTP Custom SlowDNS Relay Backend (loopback only)
After=network-online.target $SRV_UNIT
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=$HC_DIR
ExecStart=$HC_RUN_BIN $HC_BIN $HC_RELAY $HC_KEY $hc_domain $HC_VLESS
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$HC_UNIT"

  cat > "$HC_RELOAD_UNIT" <<EOF
[Unit]
Description=Reload HTTP Custom SlowDNS after Admin Mode/MTU update
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=$systemctl_bin try-restart dns-vless-hc.service
EOF
  chmod 644 "$HC_RELOAD_UNIT"

  cat > "$HC_RELOAD_PATH" <<EOF
[Unit]
Description=Watch HTTP Custom Mode/MTU config ($HC_ENV)

[Path]
PathModified=$HC_ENV
Unit=dns-vless-hc-reload.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$HC_RELOAD_PATH"
  systemctl daemon-reload

  echo "==> Mengaktifkan HC Relay & VLESS Loopback di $CONFIG..."
  local tmp_cfg backup_cfg
  tmp_cfg=$(mktemp "$CONFIG_DIR/config.hc.XXXXXX")
  trap 'rm -f "${tmp_cfg:-}"' EXIT
  python3 - "$CONFIG" "$tmp_cfg" "$HC_SUB" "$HC_FULL_DOMAIN" "$HC_RELAY" "$HC_VLESS" <<'PY'
import json, sys
src, dst, sub, full_dom, relay, vless = sys.argv[1:]
with open(src) as f:
    c = json.load(f)
if full_dom:
    c["hcDomain"] = full_dom
    c.pop("hcSubdomain", None)
else:
    c["hcSubdomain"] = sub
c["hcRelayTarget"] = relay
c["hcVlessListen"] = vless
with open(dst, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY

  "$SRV_BIN" -config "$tmp_cfg" -check || fail "Validasi config.json gagal; pastikan sudah menjalankan 'sudo dns-vlessctl update' ke v4.4 terlebih dahulu."

  backup_cfg="${CONFIG}.backup.hc.$(date +%Y%m%d%H%M%S)"
  install -o root -g root -m 600 "$CONFIG" "$backup_cfg"
  chown root:dns-vless "$tmp_cfg"
  chmod 640 "$tmp_cfg"
  mv -f "$tmp_cfg" "$CONFIG"

  systemctl enable dns-vless-hc.service >/dev/null 2>&1 || true
  systemctl enable --now dns-vless-hc-reload.path >/dev/null 2>&1 || true
  if ! systemctl restart dns-vless-hc.service; then
    echo "PERINGATAN: dns-vless-hc gagal start. Memulihkan $CONFIG agar server utama tetap aman..." >&2
    install -o root -g dns-vless -m 640 "$backup_cfg" "$CONFIG"
    systemctl restart "$SRV_UNIT" || true
    fail "dns-vless-hc.service gagal dijalankan. Cek: journalctl -u dns-vless-hc -n 40 --no-pager"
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
  systemctl is-active --quiet dns-vless-hc.service || fail "dns-vless-hc.service tidak aktif. Cek: journalctl -u dns-vless-hc -n 40 --no-pager"

  local pub
  pub=$(cat "$HC_PUB" 2>/dev/null || true)
  printf '\n============================================================\n'
  printf 'HTTP CUSTOM SLOWDNS RELAY AKTIF (TANPA MENGGANGGU SERVER UTAMA)!\n'
  printf '============================================================\n'
  printf 'Setelan di Aplikasi HTTP Custom (menu V2Ray -> SlowDNS):\n'
  printf '  Type         : Otomatis (atau TXT / NULL / ST / FT / RX / VX)\n'
  printf '  DNS          : 112.215.198.248 (seluler) atau tls://1.1.1.1 (Wi-Fi)\n'
  printf '  NS           : %s\n' "$hc_domain"
  printf '  Kunci publik : %s\n\n' "$pub"
  printf 'Setelan Server VLESS di HTTP Custom:\n'
  printf '  Alamat:Port  : %s:80 (Keamanan mati) atau %s:443 (Keamanan TLS)\n' "$NAMESERVER" "$NAMESERVER"
  printf '  UUID         : (sama dengan akun VLESS di Bot Telegram Anda)\n'
  printf '  Transport    : WS (Path: /vless?ed=2048) atau RAW (none)\n'
  printf '============================================================\n'
}

do_uninstall() {
  require_root
  systemctl stop dns-vless-hc-reload.path dns-vless-hc.service 2>/dev/null || true
  systemctl disable dns-vless-hc-reload.path dns-vless-hc.service 2>/dev/null || true
  rm -f "$HC_UNIT" "$HC_RELOAD_PATH" "$HC_RELOAD_UNIT" "$HC_RUN_BIN"
  systemctl daemon-reload

  if [[ -f "$CONFIG" ]]; then
    local tmp_cfg backup_cfg
    tmp_cfg=$(mktemp "$CONFIG_DIR/config.nohc.XXXXXX")
    trap 'rm -f "${tmp_cfg:-}"' EXIT
    python3 - "$CONFIG" "$tmp_cfg" <<'PY'
import json, sys
src, dst = sys.argv[1:]
with open(src) as f:
    c = json.load(f)
for k in ("hcSubdomain", "hcDomain", "hcRelayTarget", "hcVlessListen"):
    c.pop(k, None)
with open(dst, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
    "$SRV_BIN" -config "$tmp_cfg" -check
    backup_cfg="${CONFIG}.backup.nohc.$(date +%Y%m%d%H%M%S)"
    install -o root -g root -m 600 "$CONFIG" "$backup_cfg"
    chown root:dns-vless "$tmp_cfg"
    chmod 640 "$tmp_cfg"
    mv -f "$tmp_cfg" "$CONFIG"
    systemctl restart "$SRV_UNIT"
  fi
  install -d -o root -g dns-vless -m 750 "$HC_DIR"
  touch "$HC_DIR/.disabled"
  echo "HTTP Custom Relay dinonaktifkan dan dihapus. Kunci HC di $HC_DIR tetap disimpan."
}

do_status() {
  read_cfg_meta
  echo "HC Domain    : ${HC_EFF_DOMAIN}"
  echo "HC Relay     : ${HC_RELAY} -> VLESS ${HC_VLESS}"
  if [[ -f "$HC_ENV" ]]; then echo "HC Mode/MTU  : $(tr '\n' ' ' < "$HC_ENV")"; fi
  if [[ -f "$HC_PUB" ]]; then
    echo "HC PubKey    : $(cat "$HC_PUB")"
  else
    echo "HC PubKey    : (belum terpasang)"
  fi
  echo ""
  systemctl --no-pager --full status dns-vless-hc.service || true
}

do_pubkey() {
  [[ -f "$HC_PUB" ]] || fail "Kunci HC belum ada. Jalankan: sudo dns-vlessctl hc-install /path/ke/slowdns"
  cat "$HC_PUB"
}

case "${1:-status}" in
  install)   shift; do_install "${1:-}" ;;
  uninstall) do_uninstall ;;
  status)    do_status ;;
  pubkey)    do_pubkey ;;
  *)
    echo "Pakai: dns-vless-hc [install <path_binary_slowdns>|status|pubkey|uninstall]" >&2
    exit 2
    ;;
esac
