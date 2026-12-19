#!/bin/bash
# Installer & Updater langsung dari source code GitHub (tanpa GitHub Releases)
# Repo: https://github.com/Ramdhania/slowdns
set -euo pipefail

REPO="${SLOWDNS_REPO:-Ramdhania/slowdns}"
BRANCH="${SLOWDNS_BRANCH:-main}"
TARBALL_URL="https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz"

NONINTERACTIVE="${SLOWDNS_NONINTERACTIVE:-0}"
for arg in "$@"; do
  case "$arg" in
    --update|-y|--yes) NONINTERACTIVE=1 ;;
  esac
done

CONFIG_DIR=/etc/dns-vless-server
CONFIG="$CONFIG_DIR/config.json"
BOT_CONFIG="$CONFIG_DIR/bot.json"
UNIT=/etc/systemd/system/dns-vless-server.service
BOT_UNIT=/etc/systemd/system/dns-vless-bot.service
BIN=/usr/local/bin/dns-vless-server
BOT_BIN=/usr/local/bin/dns-vless-bot
CTL_BIN=/usr/local/bin/dns-vlessctl
NOTRACK_BIN=/usr/local/bin/dns-vless-notrack
REBOOT_BIN=/usr/local/bin/dns-vless-reboot
KERNEL_APPLY_BIN=/usr/local/bin/dns-vless-kernel-apply
SERVICE_RESTART_BIN=/usr/local/bin/dns-vless-restart-services
SSL_BIN=/usr/local/bin/dns-vless-ssl
HC_BIN=/usr/local/bin/dns-vless-hc

fail() { echo "GAGAL: $*" >&2; exit 1; }

prompt_read() {
  local prompt_msg="$1"
  local __var="$2"
  local val=""
  printf '%s' "$prompt_msg"
  if [[ -t 0 ]]; then
    IFS= read -r val || true
  elif [[ -r /dev/tty ]]; then
    IFS= read -r val < /dev/tty || true
  else
    IFS= read -r val || true
  fi
  printf -v "$__var" '%s' "$val"
}

[[ ${EUID} == 0 ]] || fail 'Jalankan di VPS sebagai root (gunakan sudo bash ...).'
[[ -f /etc/os-release ]] || fail 'OS tidak dikenali.'
. /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) fail 'Installer ini khusus Ubuntu/Debian dengan systemd.' ;;
esac
[[ -d /run/systemd/system ]] || fail 'Jalankan pada VPS dengan systemd (bukan Termux/container tanpa systemd).'

for cmd in curl python3 ip tar; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo '==> Memasang dependensi dasar (curl, python3, iproute2, tar, iptables, ca-certificates)...'
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl python3 iproute2 tar iptables
    break
  fi
done

# Pemasangan otomatis vnStat untuk monitor trafik VPS real-time (Harian/Mingguan/Bulanan/All)
if ! command -v vnstat >/dev/null 2>&1; then
  echo '==> Memasang vnStat otomatis untuk pemantauan trafik VPS (Menu My VPS)...'
  apt-get update -qq >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vnstat >/dev/null 2>&1 || echo '==> Peringatan: vnstat gagal dipasang otomatis (bisa pasang manual: sudo apt install -y vnstat).'
fi
if command -v vnstat >/dev/null 2>&1; then
  systemctl enable --now vnstat >/dev/null 2>&1 || true
fi

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) fail 'Arsitektur VPS didukung: x86_64 (amd64) atau ARM64.' ;;
esac

umask 077
# Gunakan /var/tmp agar tetap bisa eksekusi binary Go meski /tmp di-mount noexec
mkdir -p /var/tmp
TMP=$(mktemp -d /var/tmp/slowdns-build.XXXXXX)
cleanup_tmp() {
  chmod -R u+w "$TMP" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup_tmp EXIT

echo "==> Mengunduh source code terbaru dari github.com/$REPO (branch: $BRANCH)..."
curl --proto '=https' --tlsv1.2 -fL --retry 2 "$TARBALL_URL" -o "$TMP/src.tar.gz" \
  || fail "Gagal mengunduh source dari $TARBALL_URL. Pastikan repo bersifat Public dan branch '$BRANCH' ada."

mkdir -p "$TMP/src"
tar -xzf "$TMP/src.tar.gz" -C "$TMP/src" --strip-components=1
[[ -f "$TMP/src/core/go.mod" ]] || fail 'Struktur source tidak valid (core/go.mod tidak ditemukan).'

# ------------------------------------------------------------------------------
# Siapkan toolchain Go sementara jika Go di VPS belum terpasang atau < 1.26.2
# ------------------------------------------------------------------------------
GO_BIN=""
if command -v go >/dev/null 2>&1; then
  SYS_GO_VER=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
  if python3 - "$SYS_GO_VER" <<'PY'
import sys
def parse(v):
    parts = [int(x) for x in v.split(".")[:3] if x.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)
sys.exit(0 if parse(sys.argv[1]) >= (1, 26, 2) else 1)
PY
  then
    GO_BIN="$(command -v go)"
    echo "==> Menggunakan Go sistem: go$SYS_GO_VER"
  fi
fi

if [[ -z "$GO_BIN" ]]; then
  echo "==> Mengunduh toolchain Go sementara untuk compile (otomatis dihapus setelah selesai)..."
  mapfile -t GO_DL < <(python3 - "$ARCH" <<'PY'
import json, sys, urllib.request
arch = sys.argv[1]
req = urllib.request.Request("https://go.dev/dl/?mode=json", headers={"User-Agent": "slowdns-installer"})
with urllib.request.urlopen(req, timeout=20) as resp:
    releases = json.loads(resp.read().decode())
for rel in releases:
    if not rel.get("stable"):
        continue
    for f in rel.get("files", []):
        if f.get("os") == "linux" and f.get("arch") == arch and f.get("kind") == "archive":
            print(f["filename"])
            print(f["sha256"])
            sys.exit(0)
sys.exit(1)
PY
  ) || fail 'Gagal mendeteksi versi Go terbaru dari go.dev.'

  GO_FILE="${GO_DL[0]}"
  GO_SHA="${GO_DL[1]}"
  curl --proto '=https' --tlsv1.2 -fL --retry 2 "https://go.dev/dl/$GO_FILE" -o "$TMP/$GO_FILE" \
    || fail "Gagal mengunduh $GO_FILE"
  printf '%s  %s\n' "$GO_SHA" "$TMP/$GO_FILE" | sha256sum -c - >/dev/null \
    || fail 'Checksum Go tarball tidak cocok.'
  tar -C "$TMP" -xzf "$TMP/$GO_FILE"
  GO_BIN="$TMP/go/bin/go"
  echo "==> Toolchain siap: $("$GO_BIN" version)"
fi

echo "==> Mengompilasi dns-vless-server dan dns-vless-bot (butuh 20-60 detik)..."
(
  cd "$TMP/src/core"
  export HOME="$TMP/home"
  export GOPATH="$TMP/gopath"
  export GOCACHE="$TMP/gocache"
  export CGO_ENABLED=0
  export GOGC=50
  mkdir -p "$HOME"
  "$GO_BIN" build -trimpath -o "$TMP/dns-vless-server" ./cmd/dnsvless-server
  "$GO_BIN" build -trimpath -o "$TMP/dns-vless-bot" ./cmd/dnsvless-bot
) || fail 'Proses compile gagal. Pastikan RAM VPS cukup (>= 512 MB / aktifkan swap) dan koneksi internet stabil.'

chmod 700 "$TMP/dns-vless-server" "$TMP/dns-vless-bot"
SRV_VER=$("$TMP/dns-vless-server" -version 2>/dev/null || true)
[[ "$SRV_VER" == DNS\ VLESS\ Server* ]] || fail "Binary server tidak valid ($SRV_VER)."
echo "==> Build sukses: $SRV_VER"

if [[ -e "$BIN" ]] && [[ $("$BIN" -version 2>/dev/null || true) != DNS\ VLESS\ Server* ]]; then
  fail 'Path /usr/local/bin/dns-vless-server sudah dipakai program lain.'
fi

if id dns-vless >/dev/null 2>&1; then
  [[ $(id -u dns-vless) -lt 1000 ]] || fail 'User dns-vless bukan system user.'
fi

LOCAL_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++)if($i=="src"){print $(i+1);exit}}')
[[ -n "$LOCAL_IP" ]] || fail 'IP antarmuka VPS tidak ditemukan. Periksa jaringan VPS.'

IS_UPGRADE=0
if [[ -f "$CONFIG" ]]; then
  IS_UPGRADE=1
  echo '==> Konfigurasi server lama ditemukan; mempertahankan data & migrasi ke mode Multi-Akun...'
  cp "$CONFIG" "$TMP/config.json"
  python3 - "$TMP/config.json" "$LOCAL_IP" <<'PY'
import json, secrets, sys
path, ip = sys.argv[1:]
with open(path) as f:
    c = json.load(f)
if not c.get("altListen"):
    c["altListen"] = ip + ":5300"
if not c.get("accountsFile"):
    c["accountsFile"] = "/etc/dns-vless-server/accounts.json"
if not c.get("privKeyFile"):
    c["privKeyFile"] = "/etc/dns-vless-server/server.key"
if not c.get("pubKeyFile"):
    c["pubKeyFile"] = "/etc/dns-vless-server/server.pub"
if not c.get("apiListen"):
    c["apiListen"] = "127.0.0.1:8089"
if not c.get("apiToken"):
    c["apiToken"] = secrets.token_hex(24)
if c.get("maxSessions", 16) < 256:
    c["maxSessions"] = 256
if c.get("maxStreams", 256) < 2048:
    c["maxStreams"] = 2048
if c.get("maxQPS", 20000) < 50000:
    c["maxQPS"] = 50000
if c.get("window", 512) < 1024:
    c["window"] = 1024
with open(path, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
  "$TMP/dns-vless-server" -config "$TMP/config.json" -check
  mapfile -t META < <(python3 - "$TMP/config.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
print(c["domain"])
print(c["nameserver"])
print(c.get("listen", "0.0.0.0:53").split(":")[0])
PY
  )
  TUNNEL="${META[0]}"
  NAMESERVER="${META[1]}"
  LISTEN_IP="${META[2]}"
else
  [[ "$NONINTERACTIVE" == "0" ]] || fail 'Instalasi baru memerlukan input domain (jangan pakai --update).'
  prompt_read $'\nDomain yang DNS-nya Anda kuasai (contoh: contoh.com): ' DOMAIN
  DOMAIN=$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/\.$//')
  [[ -n "$DOMAIN" ]] || fail 'Domain wajib diisi.'
  TUNNEL="dnstt.$DOMAIN"
  NAMESERVER="dns.$DOMAIN"
  LISTEN_IP="${DNS_VLESS_LISTEN_IP:-$LOCAL_IP}"

  python3 - "$TMP/config.json" "$TUNNEL" "$NAMESERVER" "$LISTEN_IP" <<'PY'
import json, secrets, sys
path, domain, ns, ip = sys.argv[1:]
c = {
    "listen": ip + ":53",
    "altListen": ip + ":5300",
    "domain": domain,
    "nameserver": ns,
    "accountsFile": "/etc/dns-vless-server/accounts.json",
    "privKeyFile": "/etc/dns-vless-server/server.key",
    "pubKeyFile": "/etc/dns-vless-server/server.pub",
    "apiListen": "127.0.0.1:8089",
    "apiToken": secrets.token_hex(24),
    "maxUDP": 1232,
    "window": 8192,
    "maxSessions": 256,
    "maxStreams": 2048,
    "workers": 32,
    "maxQPS": 50000,
}
with open(path, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
  "$TMP/dns-vless-server" -config "$TMP/config.json" -check
fi

PUBLIC_DEFAULT=$(python3 - "$LOCAL_IP" <<'PY'
import ipaddress, sys
try:
    a = ipaddress.IPv4Address(sys.argv[1])
    print(a if a.is_global and not a.is_multicast and not a.is_reserved else "")
except ValueError:
    print("")
PY
)
if [[ -z "$PUBLIC_DEFAULT" ]]; then
  DETECTED_IP=$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)
  if python3 - "$DETECTED_IP" <<'PY' 2>/dev/null
import ipaddress, sys
a = ipaddress.IPv4Address(sys.argv[1])
sys.exit(0 if a.is_global and not a.is_multicast and not a.is_reserved else 1)
PY
  then
    PUBLIC_DEFAULT="$DETECTED_IP"
  fi
fi

if [[ "$NONINTERACTIVE" == "1" && -n "$PUBLIC_DEFAULT" ]]; then
  PUBLIC_IP="$PUBLIC_DEFAULT"
else
  prompt_read "IPv4 publik VPS untuk record A [${PUBLIC_DEFAULT:-wajib diisi}]: " PUBLIC_IP
  PUBLIC_IP="${PUBLIC_IP:-$PUBLIC_DEFAULT}"
fi

python3 - "$PUBLIC_IP" <<'PY' || fail 'IPv4 publik tidak valid.'
import ipaddress, sys
try:
    a = ipaddress.IPv4Address(sys.argv[1])
    assert a.is_global and not a.is_multicast and not a.is_reserved
except Exception:
    sys.exit(1)
PY

if ! systemctl is-active --quiet dns-vless-server.service; then
  python3 - "$LISTEN_IP" <<'PY' || fail 'Port 53/5300 pada IP pilihan sedang dipakai (misal oleh systemd-resolved). Periksa: ss -luntp | grep -E ":53 |:5300 "'
import socket, sys
ip = sys.argv[1]
ok = True
for port in (53, 5300):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        u.bind((ip, port))
        t.bind((ip, port))
    except OSError:
        ok = False
    finally:
        u.close()
        t.close()
sys.exit(0 if ok else 1)
PY
fi

# ------------------------------------------------------------------------------
# Konfigurasi Bot Telegram (/etc/dns-vless-server/bot.json)
# ------------------------------------------------------------------------------
BOT_READY=0
if [[ -f "$BOT_CONFIG" ]]; then
  cp "$BOT_CONFIG" "$TMP/bot.json"
  BOT_READY=$(python3 - "$TMP/config.json" "$TMP/bot.json" <<'PY'
import json, sys
srv = json.load(open(sys.argv[1]))
bot = json.load(open(sys.argv[2]))
bot["apiUrl"] = "http://" + srv.get("apiListen", "127.0.0.1:8089")
bot["apiToken"] = srv.get("apiToken", "")
bot.setdefault("stateFile", "/etc/dns-vless-server/bot_state.json")
bot.setdefault("defaultQtype", "SPF")
if bot.get("defaultResolver") in ("", None, "1.1.1.1:53"):
    bot["defaultResolver"] = "112.215.198.248:53"
if bot.get("maxdnsMode") in ("", None, "SPF"):
    bot["maxdnsMode"] = "max"
mr = str(bot.get("maxdnsResolver") or "").strip()
if mr in ("", "auto", "112.215.198.248:53"):
    bot["maxdnsResolver"] = "112.215.198.248"
elif mr.endswith(":53") and mr.count(":") == 1:
    bot["maxdnsResolver"] = mr[:-3]
if bot.get("maxdnsPort") in (None, 0, 443) and bot.get("maxdnsMode") == "max":
    bot["maxdnsPort"] = 80
    bot["maxdnsTls"] = False
with open(sys.argv[2], "w") as f:
    json.dump(bot, f, indent=2)
    f.write("\n")
tok = bot.get("botToken", "")
ids = bot.get("adminIds", [])
print("1" if tok and tok != "ISI_TOKEN_BOTFATHER" and len(ids) > 0 else "0")
PY
  )
  echo '==> Konfigurasi Bot Telegram lama dipertahankan & disinkronkan.'
else
  INPUT_BOT_TOKEN=""
  INPUT_ADMIN_IDS=""
  if [[ "$NONINTERACTIVE" == "0" ]]; then
    printf '\n--- Pengaturan Bot Telegram (Opsional, bisa diisi nanti) ---\n'
    prompt_read 'Token Bot Telegram dari @BotFather (kosongkan untuk lewati): ' INPUT_BOT_TOKEN
    if [[ -n "$INPUT_BOT_TOKEN" ]]; then
      prompt_read 'ID Telegram Admin (angka, pisah koma jika lebih dari satu): ' INPUT_ADMIN_IDS
    fi
  fi
  BOT_READY=$(python3 - "$TMP/config.json" "$TMP/bot.json" "$INPUT_BOT_TOKEN" "$INPUT_ADMIN_IDS" <<'PY'
import json, sys
srv_path, bot_path, tok, raw_ids = sys.argv[1:]
srv = json.load(open(srv_path))
tok = tok.strip()
admin_ids = []
for part in raw_ids.replace(" ", ",").split(","):
    part = part.strip()
    if part.isdigit():
        admin_ids.append(int(part))
ready = bool(tok and admin_ids)
bot = {
    "botToken": tok if tok else "ISI_TOKEN_BOTFATHER",
    "adminIds": admin_ids if admin_ids else [123456789],
    "apiUrl": "http://" + srv.get("apiListen", "127.0.0.1:8089"),
    "apiToken": srv.get("apiToken", ""),
    "stateFile": "/etc/dns-vless-server/bot_state.json",
    "defaultQtype": "SPF",
    "defaultResolver": "112.215.198.248:53",
    "maxdnsMode": "max",
    "maxdnsResolver": "112.215.198.248",
    "maxdnsPort": 80,
    "maxdnsTls": False,
}
with open(bot_path, "w") as f:
    json.dump(bot, f, indent=2)
    f.write("\n")
print("1" if ready else "0")
PY
  )
fi

# ------------------------------------------------------------------------------
# Pasang Binary, Konfigurasi, dan Service systemd
# ------------------------------------------------------------------------------
if ! id dns-vless >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin dns-vless
fi

install -d -o root -g dns-vless -m 770 "$CONFIG_DIR"

BACKUP_CFG=""
if [[ -f "$CONFIG" ]]; then
  BACKUP_CFG="${CONFIG}.backup.$(date +%Y%m%d%H%M%S)"
  install -o root -g root -m 600 "$CONFIG" "$BACKUP_CFG"
fi
if [[ -f "$BIN" ]]; then cp -p "$BIN" "$TMP/previous-bin"; fi
if [[ -f "$BOT_BIN" ]]; then cp -p "$BOT_BIN" "$TMP/previous-bot-bin"; fi
if [[ -f "$UNIT" ]]; then cp -p "$UNIT" "$TMP/previous-unit"; fi

install -o root -g dns-vless -m 640 "$TMP/config.json" "$CONFIG"
install -o root -g dns-vless -m 640 "$TMP/bot.json" "$BOT_CONFIG"

# Pastikan file state persisten dimiliki user dns-vless agar selalu bisa dibaca/tulis
for sf in "$CONFIG_DIR/accounts.json" "$CONFIG_DIR/bot_state.json" "$CONFIG_DIR/tuning.json" "$CONFIG_DIR/server_stats.json" "$CONFIG_DIR/hc.env" "$CONFIG_DIR/kernel.env" "$CONFIG_DIR/server.key" "$CONFIG_DIR/server.pub"; do
  if [[ -f "$sf" ]]; then
    chown dns-vless:dns-vless "$sf"
    if [[ "$sf" == *server.key ]]; then chmod 600 "$sf"; else chmod 640 "$sf"; fi
  fi
done
for tf in "$CONFIG_DIR/tls-cert.pem" "$CONFIG_DIR/tls-key.pem"; do
  if [[ -f "$tf" ]]; then
    chown root:dns-vless "$tf"
    chmod 640 "$tf"
  fi
done

install -o root -g root -m 755 "$TMP/dns-vless-server" "${BIN}.new"
mv -f "${BIN}.new" "$BIN"
install -o root -g root -m 755 "$TMP/dns-vless-bot" "${BOT_BIN}.new"
mv -f "${BOT_BIN}.new" "$BOT_BIN"

install -o root -g root -m 755 "$TMP/src/server/dns-vlessctl" "$CTL_BIN"
install -o root -g root -m 755 "$TMP/src/server/notrack.sh" "$NOTRACK_BIN"
install -o root -g root -m 755 "$TMP/src/server/setup-ssl.sh" "$SSL_BIN"
if [[ -f "$TMP/src/server/setup-hc.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/setup-hc.sh" "$HC_BIN"
fi
if [[ -f "$TMP/src/server/vps-reboot.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/vps-reboot.sh" "$REBOOT_BIN"
  rm -f "$CONFIG_DIR/.reboot-request"
  cat >/etc/systemd/system/dns-vless-vps-reboot.service <<EOF
[Unit]
Description=Safe VPS Reboot Triggered from DNS-VLESS Admin Panel
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=$REBOOT_BIN
EOF
  chmod 644 /etc/systemd/system/dns-vless-vps-reboot.service
  cat >/etc/systemd/system/dns-vless-vps-reboot.path <<EOF
[Unit]
Description=Watch Admin VPS Reboot Request ($CONFIG_DIR/.reboot-request)

[Path]
PathExists=$CONFIG_DIR/.reboot-request
Unit=dns-vless-vps-reboot.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-vps-reboot.path
fi
if [[ -f "$TMP/src/server/kernel-apply.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/kernel-apply.sh" "$KERNEL_APPLY_BIN"
  cat >/etc/systemd/system/dns-vless-kernel-apply.service <<EOF
[Unit]
Description=Apply Admin-Selected Kernel Sysctl Profile ($CONFIG_DIR/kernel.env)
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=$KERNEL_APPLY_BIN
EOF
  chmod 644 /etc/systemd/system/dns-vless-kernel-apply.service
  cat >/etc/systemd/system/dns-vless-kernel-apply.path <<EOF
[Unit]
Description=Watch Admin Kernel Sysctl Profile ($CONFIG_DIR/kernel.env)

[Path]
PathModified=$CONFIG_DIR/kernel.env
Unit=dns-vless-kernel-apply.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-kernel-apply.path
fi
if [[ -f "$TMP/src/server/service-restart.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/service-restart.sh" "$SERVICE_RESTART_BIN"
  rm -f "$CONFIG_DIR/.restart-services-request"
  cat >/etc/systemd/system/dns-vless-service-restart.service <<EOF
[Unit]
Description=Safe Restart of dns-vless-server and dns-vless-hc from Admin Panel
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=$SERVICE_RESTART_BIN
EOF
  chmod 644 /etc/systemd/system/dns-vless-service-restart.service
  cat >/etc/systemd/system/dns-vless-service-restart.path <<EOF
[Unit]
Description=Watch Admin Service Restart Request ($CONFIG_DIR/.restart-services-request)

[Path]
PathExists=$CONFIG_DIR/.restart-services-request
Unit=dns-vless-service-restart.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-service-restart.path
fi
install -o root -g root -m 644 "$TMP/src/server/dns-vless-server.service" "$UNIT"
install -o root -g root -m 644 "$TMP/src/server/dns-vless-bot.service" "$BOT_UNIT"

# Pastikan tidak ada sisa sysctl 4MB/BBR atau NOTRACK loopback 5353 dari v5.1/v5.2 agar kernel tetap standar Ubuntu
rm -f /etc/sysctl.d/99-slowdns-tuning.conf
if command -v iptables >/dev/null 2>&1; then
  for hc_dir in "--dport" "--sport"; do
    iptables -w 5 -t raw -D PREROUTING -i lo -p udp "$hc_dir" 5353 -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
    iptables -w 5 -t raw -D OUTPUT -o lo -p udp "$hc_dir" 5353 -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
  done
fi

systemctl daemon-reload
systemctl enable dns-vless-server.service >/dev/null 2>&1 || true
if [[ -f /etc/systemd/system/dns-vless-vps-reboot.path ]]; then
  systemctl enable --now dns-vless-vps-reboot.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/dns-vless-kernel-apply.path ]]; then
  systemctl enable --now dns-vless-kernel-apply.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/dns-vless-service-restart.path ]]; then
  systemctl enable --now dns-vless-service-restart.path >/dev/null 2>&1 || true
fi

rollback() {
  if [[ -n "$BACKUP_CFG" && -f "$BACKUP_CFG" ]]; then
    install -o root -g dns-vless -m 640 "$BACKUP_CFG" "$CONFIG"
  fi
  if [[ -f "$TMP/previous-bin" ]]; then
    install -m 755 "$TMP/previous-bin" "${BIN}.new"
    mv -f "${BIN}.new" "$BIN"
  fi
  if [[ -f "$TMP/previous-bot-bin" ]]; then
    install -m 755 "$TMP/previous-bot-bin" "${BOT_BIN}.new"
    mv -f "${BOT_BIN}.new" "$BOT_BIN"
  fi
  if [[ -f "$TMP/previous-unit" ]]; then
    install -m 644 "$TMP/previous-unit" "$UNIT"
    systemctl daemon-reload
  fi
  if [[ -f "$TMP/previous-bin" ]]; then
    systemctl restart dns-vless-server.service || true
  fi
}

if ! systemctl restart dns-vless-server.service; then
  rollback
  fail 'Service server gagal dijalankan. Lihat: journalctl -u dns-vless-server -n 40 --no-pager'
fi
sleep 1
if ! systemctl is-active --quiet dns-vless-server.service; then
  rollback
  fail 'Service server tidak aktif. Lihat: journalctl -u dns-vless-server -n 40 --no-pager'
fi

if systemctl is-active --quiet vnstat 2>/dev/null; then
  printf 'vnStat       : AKTIF (trafik harian/mingguan/bulanan/all di menu My VPS)\n'
fi
if [[ "$BOT_READY" == "1" ]]; then
  systemctl enable dns-vless-bot.service >/dev/null 2>&1 || true
  systemctl restart dns-vless-bot.service || true
fi

if [[ "$NONINTERACTIVE" == "0" && "$IS_UPGRADE" == "0" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  prompt_read 'UFW aktif. Tambahkan izin port 53, 5300 (UDP/TCP) dan 80/TCP untuk SSL (tanpa mengubah SSH)? [Y/n]: ' ALLOW
  case "$ALLOW" in
    n|N|no|NO) echo 'Buka port 53/5300 dan 80/TCP sendiri sebelum menguji.' ;;
    *)
      ufw allow 53/udp comment 'DNS VLESS tunnel'
      ufw allow 53/tcp comment 'DNS VLESS TCP fallback'
      ufw allow 5300/udp comment 'DNS VLESS alias'
      ufw allow 5300/tcp comment 'DNS VLESS alias TCP'
      ufw allow 80/tcp comment 'DNS VLESS LetsEncrypt'
      ;;
  esac
fi

# Pemasangan otomatis SSL Let's Encrypt (ECDSA) untuk App MaxDNS Port 443
SSL_ACTIVE=0
if [[ "$IS_UPGRADE" == "0" ]]; then
  echo ""
  echo "==> Memasang SSL Resmi Let's Encrypt (ECDSA) otomatis untuk $NAMESERVER (App MaxDNS Port 443)..."
  if "$SSL_BIN" "$CONFIG"; then
    SSL_ACTIVE=1
  else
    echo "==> SSL otomatis dilewati sementara (server tetap aktif). Pastikan record A $NAMESERVER -> $PUBLIC_IP dan port 80 TCP terbuka, lalu jalankan: sudo dns-vlessctl ssl"
  fi
else
  if python3 - "$CONFIG" <<'PY' 2>/dev/null
import json, os, sys
c = json.load(open(sys.argv[1]))
cert, key = c.get("tlsCertFile", ""), c.get("tlsKeyFile", "")
sys.exit(0 if cert and key and os.path.isfile(cert) and os.path.isfile(key) else 1)
PY
  then
    SSL_ACTIVE=1
  fi
fi


# Pemasangan otomatis HTTP Custom SlowDNS Relay (loopback terisolasi) jika binary tersedia di repo
HC_ACTIVE=0
if [[ "$ARCH" == "amd64" && -f "$TMP/src/server/bin/hc-slowdns-amd64" && -x "$HC_BIN" && ! -f "$CONFIG_DIR/hc/.disabled" ]]; then
  echo ""
  echo "==> Memasang & mengaktifkan HTTP Custom SlowDNS Relay (hc.$TUNNEL -> 127.0.0.1:5353 -> 127.0.0.1:10080)..."
  if "$HC_BIN" install "$TMP/src/server/bin/hc-slowdns-amd64"; then
    HC_ACTIVE=1
  else
    echo "==> HC Relay dilewati sementara (server utama MaxDNS/DeemXray/1FTunnel tetap aktif)."
  fi
elif systemctl is-active --quiet dns-vless-hc.service 2>/dev/null; then
  HC_ACTIVE=1
fi

printf '\n============================================================\n'
if [[ "$IS_UPGRADE" == "1" ]]; then
  printf 'UPDATE SERVER & BOT DNS-VLESS SELESAI (DATA TETAP AMAN)!\n'
else
  printf 'SERVER DNS-VLESS MULTI-AKUN AKTIF!\n'
fi
printf '============================================================\n'
printf 'Atur dua record DNS berikut pada domain Anda:\n'
printf '  A   %s   -> %s   (DNS only / jangan diproxy)\n' "$NAMESERVER" "$PUBLIC_IP"
printf '  NS  %s   -> %s\n\n' "$TUNNEL" "$NAMESERVER"
PUBKEY=$("$BIN" -config "$CONFIG" -pubkey 2>/dev/null || true)
if [[ -n "$PUBKEY" ]]; then
  printf 'Public Key (Noise/MaxDNS):\n  %s\n\n' "$PUBKEY"
fi
printf 'Buka UDP 53, TCP 53, dan TCP 80 (SSL) di firewall provider VPS Anda.\n'
printf 'Jangan pasang record AAAA pada host nameserver ini.\n\n'

if [[ "$SSL_ACTIVE" == "1" ]]; then
  printf "SSL Port 443 : AKTIF (Let's Encrypt ECDSA - %s)\n" "$NAMESERVER"
else
  printf 'SSL Port 443 : BELUM AKTIF (jalankan: sudo dns-vlessctl ssl setelah record A & port 80 siap)\n'
fi

if [[ "$HC_ACTIVE" == "1" ]]; then
  HC_PUBKEY=$("$HC_BIN" pubkey 2>/dev/null || true)
  printf 'HC Relay     : AKTIF (NS: hc.%s)\n' "$TUNNEL"
  if [[ -n "$HC_PUBKEY" ]]; then
    printf 'HC PubKey    : %s\n' "$HC_PUBKEY"
  fi
fi

if [[ "$BOT_READY" == "1" ]]; then
  printf 'Bot Telegram : AKTIF (kirim /start ke bot Anda)\n'
  printf 'Cek bot      : dns-vlessctl bot-status\n'
else
  printf 'Bot Telegram : BELUM AKTIF (belum diisi token/adminIds)\n'
  printf 'Aktifkan bot : nano /etc/dns-vless-server/bot.json\n'
  printf 'Lalu jalankan: systemctl enable --now dns-vless-bot\n'
fi

printf '\nPerintah cepat CLI:\n'
printf '  dns-vlessctl status\n'
printf "  dns-vlessctl ssl           (pasang / perbarui SSL Let's Encrypt Port 443)\n"
printf '  dns-vlessctl update        (update langsung dari GitHub tanpa pertanyaan)\n'
printf '  dns-vlessctl user-add budi 30 2 50\n'
printf '  dns-vlessctl user-list\n'
printf '============================================================\n'
