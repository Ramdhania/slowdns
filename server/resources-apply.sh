#!/usr/bin/env bash
# dns-vless-resources-apply — helper root pasif untuk menerapkan profil RAM & CPU
# dari menu Admin Bot Telegram (My VPS -> RAM & CPU):
#   - default    : Setelan Bawaan v6.4 (Server 384/512 MB, 1FT 192 MB, 256 sesi, 2048 stream, 50000 QPS)
#   - bal2g      : 5 App Seimbang 2GB  (Server 768/1024 MB, 1FT 448 MB, 384 sesi, 4096 stream, 80000 QPS)
#   - hc1ft2g    : Fokus HC+1FT 2GB    (Server 704/960 MB,  1FT 448 MB, 320 sesi, 4096 stream, 80000 QPS)
#   - hc1ftmax2g : Fokus HC+1FT Max 2G (Server 640/896 MB,  1FT 512 MB, 256 sesi, 4096 stream, 80000 QPS)
#   - max        : Max CpRm 100+ User  (Server 1536/2048 MB, 1FT 768 MB, 512 sesi, 4096 stream, 80000 QPS)
#   - custom     : Bebas diatur Admin (semua angka sesuai /etc/dns-vless-server/resources.env)
# Tidak pernah mengubah config/binary HTTP Custom (hc.env / dns-vless-hc) maupun Kernel Sysctl.
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

NO_RESTART=0
for arg in "$@"; do
  case "$arg" in
    --no-restart) NO_RESTART=1 ;;
  esac
done

RES_ENV="/etc/dns-vless-server/resources.env"
CONFIG="/etc/dns-vless-server/config.json"
BIN="/usr/local/bin/dns-vless-server"
DROPIN_DIR="/etc/systemd/system/dns-vless-server.service.d"
DROPIN_FILE="$DROPIN_DIR/99-resources.conf"

if [[ ! -f "$RES_ENV" || -L "$RES_ENV" ]]; then
  exit 0
fi

RES_PROFILE="default"
SRV_GOMEMLIMIT_MB="384"
SRV_MEMORYMAX_MB="512"
FT_GOMEMLIMIT_MB="192"
CFG_MAX_SESSIONS="256"
CFG_MAX_STREAMS="2048"
CFG_MAX_QPS="50000"

while IFS='=' read -r raw_k raw_v; do
  k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
  v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
  case "$k" in
    RES_PROFILE)       RES_PROFILE="$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" ;;
    SRV_GOMEMLIMIT_MB) SRV_GOMEMLIMIT_MB="$v" ;;
    SRV_MEMORYMAX_MB)  SRV_MEMORYMAX_MB="$v" ;;
    FT_GOMEMLIMIT_MB)  FT_GOMEMLIMIT_MB="$v" ;;
    CFG_MAX_SESSIONS)  CFG_MAX_SESSIONS="$v" ;;
    CFG_MAX_STREAMS)   CFG_MAX_STREAMS="$v" ;;
    CFG_MAX_QPS)       CFG_MAX_QPS="$v" ;;
  esac
done < "$RES_ENV"

if ! [[ "$SRV_GOMEMLIMIT_MB" =~ ^[0-9]+$ ]] || (( SRV_GOMEMLIMIT_MB < 1 )); then SRV_GOMEMLIMIT_MB="384"; fi
if ! [[ "$SRV_MEMORYMAX_MB" =~ ^[0-9]+$ ]]; then SRV_MEMORYMAX_MB="512"; fi
if ! [[ "$FT_GOMEMLIMIT_MB" =~ ^[0-9]+$ ]] || (( FT_GOMEMLIMIT_MB < 1 )); then FT_GOMEMLIMIT_MB="192"; fi
if ! [[ "$CFG_MAX_SESSIONS" =~ ^[0-9]+$ ]] || (( CFG_MAX_SESSIONS < 1 )); then CFG_MAX_SESSIONS="256"; fi
if ! [[ "$CFG_MAX_STREAMS" =~ ^[0-9]+$ ]] || (( CFG_MAX_STREAMS < 1 )); then CFG_MAX_STREAMS="2048"; fi
if ! [[ "$CFG_MAX_QPS" =~ ^[0-9]+$ ]] || (( CFG_MAX_QPS < 100 )); then CFG_MAX_QPS="50000"; fi

# 1. Atur drop-in systemd untuk dns-vless-server.service (tanpa menyentuh unit dasar)
if [[ "$RES_PROFILE" == "default" && "$SRV_GOMEMLIMIT_MB" == "384" && "$SRV_MEMORYMAX_MB" == "512" ]]; then
  rm -f "$DROPIN_FILE"
  rmdir "$DROPIN_DIR" 2>/dev/null || true
else
  mkdir -p "$DROPIN_DIR"
  tmp_drop="$(mktemp "$DROPIN_DIR/.99-resources.XXXXXX")"
  chmod 644 "$tmp_drop"
  {
    echo "# Managed by dns-vless-resources-apply (profile: $RES_PROFILE)"
    echo "[Service]"
    echo "Environment=GOMEMLIMIT=${SRV_GOMEMLIMIT_MB}MiB"
    if (( SRV_MEMORYMAX_MB == 0 )); then
      echo "MemoryMax=infinity"
    else
      echo "MemoryMax=${SRV_MEMORYMAX_MB}M"
    fi
  } > "$tmp_drop"
  mv -f "$tmp_drop" "$DROPIN_FILE"
fi

# 2. Sinkronkan maxSessions, maxStreams, maxQPS ke config.json secara atomik & tervalidasi
if [[ -f "$CONFIG" ]]; then
  tmp_cfg="$(mktemp /etc/dns-vless-server/.config-res.XXXXXX)"
  trap 'rm -f "${tmp_cfg:-}"' EXIT
  CHANGED=$(python3 - "$CONFIG" "$tmp_cfg" "$CFG_MAX_SESSIONS" "$CFG_MAX_STREAMS" "$CFG_MAX_QPS" <<'PY'
import json, sys
src, dst, ms, mst, mq = sys.argv[1:]
ms, mst, mq = int(ms), int(mst), int(mq)
with open(src) as f:
    c = json.load(f)
changed = (c.get("maxSessions") != ms or c.get("maxStreams") != mst or c.get("maxQPS") != mq)
c["maxSessions"] = ms
c["maxStreams"] = mst
c["maxQPS"] = mq
with open(dst, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
print("1" if changed else "0")
PY
  )
  if [[ "$CHANGED" == "1" ]]; then
    if [[ ! -x "$BIN" ]] || "$BIN" -config "$tmp_cfg" -check >/dev/null 2>&1; then
      chown root:dns-vless "$tmp_cfg" 2>/dev/null || true
      chmod 640 "$tmp_cfg"
      mv -f "$tmp_cfg" "$CONFIG"
    else
      rm -f "$tmp_cfg"
    fi
  else
    rm -f "$tmp_cfg"
  fi
fi

systemctl daemon-reload >/dev/null 2>&1 || true

if [[ "$NO_RESTART" == "1" ]]; then
  exit 0
fi

# Jeda 1 detik agar API sempat mengembalikan respons JSON ke Bot Telegram sebelum restart
sleep 1

if [[ -x "$BIN" && -f "$CONFIG" ]]; then
  "$BIN" -config "$CONFIG" -check >/dev/null 2>&1 || exit 0
fi

systemctl restart dns-vless-server.service >/dev/null 2>&1 || true

if [[ -f /etc/systemd/system/dns-vless-1ft.service && ! -f /etc/dns-vless-server/1ft/.disabled ]] \
  || systemctl is-active --quiet dns-vless-1ft.service 2>/dev/null; then
  systemctl restart dns-vless-1ft.service >/dev/null 2>&1 || true
fi
