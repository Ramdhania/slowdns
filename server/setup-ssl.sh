#!/usr/bin/env bash
# dns-vless-ssl — Pasang otomatis SSL Let's Encrypt (ECDSA) untuk App MaxDNS Port 443
# beserta auto-renew hook dan konfigurasi /etc/dns-vless-server/config.json.
#
# Pemakaian:
#   sudo dns-vless-ssl [/etc/dns-vless-server/config.json] [--force]
#   atau lewat: sudo dns-vlessctl ssl [--force]
set -euo pipefail

if [[ ${EUID} != 0 ]]; then
  echo "Jalankan sebagai root: sudo dns-vlessctl ssl" >&2
  exit 1
fi

CONFIG="/etc/dns-vless-server/config.json"
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force|-f) FORCE=1 ;;
    *.json) CONFIG="$arg" ;;
  esac
done

CONFIG_DIR="$(dirname "$CONFIG")"
CERT_DST="$CONFIG_DIR/tls-cert.pem"
KEY_DST="$CONFIG_DIR/tls-key.pem"
BIN="/usr/local/bin/dns-vless-server"
SERVICE="dns-vless-server.service"

[[ -f "$CONFIG" ]] || { echo "GAGAL: File config tidak ditemukan: $CONFIG" >&2; exit 1; }

mapfile -t META < <(python3 - "$CONFIG" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
print((c.get("nameserver") or "").strip().lower().rstrip("."))
print((c.get("tlsCertFile") or "").strip())
print((c.get("tlsKeyFile") or "").strip())
PY
)

DOMAIN_NS="${META[0]:-}"
CUR_CERT="${META[1]:-}"
CUR_KEY="${META[2]:-}"

[[ -n "$DOMAIN_NS" ]] || { echo "GAGAL: Field nameserver di $CONFIG kosong." >&2; exit 1; }

LE_DIR="/etc/letsencrypt/live/$DOMAIN_NS"
HOOK_DIR="/etc/letsencrypt/renewal-hooks/deploy"
HOOK_FILE="$HOOK_DIR/dns-vless-reload.sh"

install_cert_files() {
  install -o root -g dns-vless -m 640 "$LE_DIR/fullchain.pem" "$CERT_DST"
  install -o root -g dns-vless -m 640 "$LE_DIR/privkey.pem" "$KEY_DST"

  mkdir -p "$HOOK_DIR"
  cat >"$HOOK_FILE" <<EOF
#!/bin/bash
set -euo pipefail
install -o root -g dns-vless -m 640 "$LE_DIR/fullchain.pem" "$CERT_DST"
install -o root -g dns-vless -m 640 "$LE_DIR/privkey.pem" "$KEY_DST"
systemctl restart "$SERVICE"
EOF
  chmod 755 "$HOOK_FILE"

  local tmp_cfg
  tmp_cfg=$(mktemp "$CONFIG_DIR/.config-ssl.XXXXXX")
  python3 - "$CONFIG" "$tmp_cfg" "$CERT_DST" "$KEY_DST" <<'PY'
import json, sys
src, dst, cert_p, key_p = sys.argv[1:]
with open(src) as f:
    c = json.load(f)
c["tlsCertFile"] = cert_p
c["tlsKeyFile"] = key_p
with open(dst, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
  if [[ -x "$BIN" ]] && ! "$BIN" -config "$tmp_cfg" -check >/dev/null 2>&1; then
    rm -f "$tmp_cfg"
    echo "GAGAL: Validasi config.json setelah pasang SSL gagal." >&2
    exit 1
  fi
  chown root:dns-vless "$tmp_cfg"
  chmod 640 "$tmp_cfg"
  mv -f "$tmp_cfg" "$CONFIG"
}

# Jika sertifikat Let's Encrypt sudah terpasang & aktif dan tidak --force, sinkronkan saja
if [[ "$FORCE" == "0" && -n "$CUR_CERT" && -n "$CUR_KEY" && -s "$CUR_CERT" && -s "$CUR_KEY" && -s "$LE_DIR/fullchain.pem" && -s "$LE_DIR/privkey.pem" ]]; then
  echo "==> SSL Let's Encrypt untuk $DOMAIN_NS sudah aktif."
  install_cert_files
  exit 0
fi

# Pastikan certbot terpasang
if ! command -v certbot >/dev/null 2>&1; then
  echo "==> Memasang Certbot untuk SSL Let's Encrypt (ECDSA)..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq certbot
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q certbot
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q certbot
  else
    echo "GAGAL: Package manager tidak didukung untuk memasang certbot otomatis." >&2
    exit 1
  fi
fi

# Jika UFW aktif, izinkan port 80/tcp untuk verifikasi HTTP-01 Let's Encrypt
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow 80/tcp comment "DNS VLESS LetsEncrypt" >/dev/null 2>&1 || true
fi

# Cek bentrok port 80 TCP sebelum menjalankan certbot standalone
if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE '(^|:)80$'; then
  echo "PERINGATAN: Port 80 TCP sedang dipakai layanan lain (misal Nginx/Apache)." >&2
  echo "Hentikan sementara layanan di port 80 lalu jalankan: sudo dns-vlessctl ssl" >&2
  exit 1
fi

echo "==> Menerbitkan sertifikat SSL Let's Encrypt (ECDSA) untuk $DOMAIN_NS..."
CERTBOT_ARGS=(
  certonly
  --standalone
  --key-type ecdsa
  -d "$DOMAIN_NS"
  --agree-tos
  --register-unsafely-without-email
  --non-interactive
)
if [[ "$FORCE" == "1" ]]; then
  CERTBOT_ARGS+=(--force-renewal)
else
  CERTBOT_ARGS+=(--keep-until-expiring)
fi

if ! certbot "${CERTBOT_ARGS[@]}"; then
  echo "PERINGATAN: Pembuatan SSL Let's Encrypt untuk $DOMAIN_NS gagal." >&2
  echo "Pastikan record A ($DOMAIN_NS -> IP VPS) sudah aktif (DNS Only / tidak diproxy) dan port 80 TCP terbuka di firewall provider VPS." >&2
  echo "Setelah siap, jalankan ulang: sudo dns-vlessctl ssl" >&2
  exit 1
fi

[[ -s "$LE_DIR/fullchain.pem" && -s "$LE_DIR/privkey.pem" ]] || {
  echo "GAGAL: File sertifikat tidak ditemukan di $LE_DIR." >&2
  exit 1
}

install_cert_files

echo "==> Merestart $SERVICE agar SSL Let's Encrypt aktif..."
systemctl restart "$SERVICE"
sleep 1
if ! systemctl is-active --quiet "$SERVICE"; then
  echo "GAGAL: $SERVICE tidak aktif setelah mengaktifkan SSL." >&2
  exit 1
fi

echo "==> SSL Let's Encrypt (ECDSA) aktif untuk $DOMAIN_NS + auto-renew terpasang!"
