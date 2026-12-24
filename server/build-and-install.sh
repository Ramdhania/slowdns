#!/bin/bash
set -euo pipefail

if [[ ${EUID} != 0 ]]; then
  echo "Jalankan sebagai root: sudo bash server/build-and-install.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if ! command -v go >/dev/null 2>&1; then
  echo "Go belum terpasang. Pasang Go terlebih dahulu (minimal Go 1.26.2+) atau gunakan server/install.sh." >&2
  exit 1
fi

echo "==> Menjalankan go vet & go test..."
(
  cd "$ROOT_DIR/core"
  go vet ./...
  go test -race -count=1 -timeout 90s ./...
)

echo "==> Membangun binary dns-vless-server, dns-vless-bot, dan dns-vless-1ft-bin (1FTunnel v2 Native)..."
(
  cd "$ROOT_DIR/core"
  CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/dns-vless-server.new ./cmd/dnsvless-server
  CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/dns-vless-bot.new ./cmd/dnsvless-bot
  CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/dns-vless-1ft-bin.new ./cmd/dnsvless-1ft
)
chmod 755 /usr/local/bin/dns-vless-server.new /usr/local/bin/dns-vless-bot.new /usr/local/bin/dns-vless-1ft-bin.new
mv -f /usr/local/bin/dns-vless-server.new /usr/local/bin/dns-vless-server
mv -f /usr/local/bin/dns-vless-bot.new /usr/local/bin/dns-vless-bot

if ! id dns-vless >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin dns-vless
fi

install -d -o root -g dns-vless -m 770 /etc/dns-vless-server
install -o root -g root -m 755 "$SCRIPT_DIR/dns-vlessctl" /usr/local/bin/dns-vlessctl
install -o root -g root -m 755 "$SCRIPT_DIR/notrack.sh" /usr/local/bin/dns-vless-notrack
install -o root -g root -m 755 "$SCRIPT_DIR/setup-ssl.sh" /usr/local/bin/dns-vless-ssl
install -o root -g root -m 755 "$SCRIPT_DIR/setup-hc.sh" /usr/local/bin/dns-vless-hc
if [[ -f "$SCRIPT_DIR/setup-1ft.sh" ]]; then
  install -o root -g root -m 755 "$SCRIPT_DIR/setup-1ft.sh" /usr/local/bin/dns-vless-1ft
fi
if [[ -f "$SCRIPT_DIR/vps-reboot.sh" ]]; then
  install -o root -g root -m 755 "$SCRIPT_DIR/vps-reboot.sh" /usr/local/bin/dns-vless-reboot
  rm -f /etc/dns-vless-server/.reboot-request
  cat >/etc/systemd/system/dns-vless-vps-reboot.service <<'EOF'
[Unit]
Description=Safe VPS Reboot Triggered from DNS-VLESS Admin Panel
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/bin/dns-vless-reboot
EOF
  chmod 644 /etc/systemd/system/dns-vless-vps-reboot.service
  cat >/etc/systemd/system/dns-vless-vps-reboot.path <<'EOF'
[Unit]
Description=Watch Admin VPS Reboot Request (/etc/dns-vless-server/.reboot-request)

[Path]
PathExists=/etc/dns-vless-server/.reboot-request
Unit=dns-vless-vps-reboot.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-vps-reboot.path
fi
if [[ -f "$SCRIPT_DIR/kernel-apply.sh" ]]; then
  install -o root -g root -m 755 "$SCRIPT_DIR/kernel-apply.sh" /usr/local/bin/dns-vless-kernel-apply
  cat >/etc/systemd/system/dns-vless-kernel-apply.service <<'EOF'
[Unit]
Description=Apply Admin-Selected Kernel Sysctl Profile (/etc/dns-vless-server/kernel.env)
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/bin/dns-vless-kernel-apply
EOF
  chmod 644 /etc/systemd/system/dns-vless-kernel-apply.service
  cat >/etc/systemd/system/dns-vless-kernel-apply.path <<'EOF'
[Unit]
Description=Watch Admin Kernel Sysctl Profile (/etc/dns-vless-server/kernel.env)

[Path]
PathModified=/etc/dns-vless-server/kernel.env
Unit=dns-vless-kernel-apply.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-kernel-apply.path
fi
if [[ -f "$SCRIPT_DIR/resources-apply.sh" ]]; then
  install -o root -g root -m 755 "$SCRIPT_DIR/resources-apply.sh" /usr/local/bin/dns-vless-resources-apply
  cat >/etc/systemd/system/dns-vless-resources-apply.service <<'EOF'
[Unit]
Description=Apply Admin-Selected RAM & CPU Resource Profile (/etc/dns-vless-server/resources.env)
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/bin/dns-vless-resources-apply
EOF
  chmod 644 /etc/systemd/system/dns-vless-resources-apply.service
  cat >/etc/systemd/system/dns-vless-resources-apply.path <<'EOF'
[Unit]
Description=Watch Admin RAM & CPU Resource Profile (/etc/dns-vless-server/resources.env)

[Path]
PathModified=/etc/dns-vless-server/resources.env
Unit=dns-vless-resources-apply.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-resources-apply.path
fi
if [[ -f "$SCRIPT_DIR/service-restart.sh" ]]; then
  install -o root -g root -m 755 "$SCRIPT_DIR/service-restart.sh" /usr/local/bin/dns-vless-restart-services
  rm -f /etc/dns-vless-server/.restart-services-request
  cat >/etc/systemd/system/dns-vless-service-restart.service <<'EOF'
[Unit]
Description=Safe Restart of dns-vless-server and dns-vless-hc from Admin Panel
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/bin/dns-vless-restart-services
EOF
  chmod 644 /etc/systemd/system/dns-vless-service-restart.service
  cat >/etc/systemd/system/dns-vless-service-restart.path <<'EOF'
[Unit]
Description=Watch Admin Service Restart Request (/etc/dns-vless-server/.restart-services-request)

[Path]
PathExists=/etc/dns-vless-server/.restart-services-request
Unit=dns-vless-service-restart.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-service-restart.path
fi
if [[ -f "$SCRIPT_DIR/node-firewall.sh" ]]; then
  install -o root -g root -m 755 "$SCRIPT_DIR/node-firewall.sh" /usr/local/bin/dns-vless-node-fw
  cat >/etc/systemd/system/dns-vless-node-fw.service <<'EOF'
[Unit]
Description=Apply DNS-VLESS Node API Firewall Whitelist (TCP 8089)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/dns-vless-node-fw /etc/dns-vless-server/config.json

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-node-fw.service
fi
install -o root -g root -m 644 "$SCRIPT_DIR/dns-vless-server.service" /etc/systemd/system/dns-vless-server.service
install -o root -g root -m 644 "$SCRIPT_DIR/dns-vless-bot.service" /etc/systemd/system/dns-vless-bot.service

# Bersihkan sisa NOTRACK loopback 5353 & file lama 99-slowdns-tuning.conf (digantikan 99-slowdns-kernel.conf)
rm -f /etc/sysctl.d/99-slowdns-tuning.conf
if command -v iptables >/dev/null 2>&1; then
  for hc_dir in "--dport" "--sport"; do
    iptables -w 5 -t raw -D PREROUTING -i lo -p udp "$hc_dir" 5353 -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
    iptables -w 5 -t raw -D OUTPUT -o lo -p udp "$hc_dir" 5353 -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
  done
fi

# Default Kernel Sysctl v6.3: Setelan Ideal (bbr, fq, 208KB/8MB) bila belum dipilih manual di Bot Telegram
if [[ ! -s /etc/dns-vless-server/kernel.env ]] || ! grep -q '^KERNEL_PROFILE=' /etc/dns-vless-server/kernel.env 2>/dev/null; then
  printf 'KERNEL_PROFILE=ideal\n' > /etc/dns-vless-server/kernel.env
elif grep -q '^KERNEL_PROFILE=hard$' /etc/dns-vless-server/kernel.env 2>/dev/null && ! grep -q '^# updated=' /etc/dns-vless-server/kernel.env 2>/dev/null; then
  printf 'KERNEL_PROFILE=ideal\n' > /etc/dns-vless-server/kernel.env
fi
chown dns-vless:dns-vless /etc/dns-vless-server/kernel.env 2>/dev/null || true
chmod 640 /etc/dns-vless-server/kernel.env 2>/dev/null || true
if [[ -x /usr/local/bin/dns-vless-kernel-apply ]]; then
  /usr/local/bin/dns-vless-kernel-apply || true
fi

CONFIG=/etc/dns-vless-server/config.json
BOT_CONFIG=/etc/dns-vless-server/bot.json

if [[ -f "$CONFIG" ]]; then
  echo "==> Memperbarui config.json lama agar mendukung multi-akun & Admin API..."
  python3 - "$CONFIG" <<'PY'
import json, secrets, sys
path = sys.argv[1]
with open(path) as f:
    c = json.load(f)
changed = False
if not c.get("accountsFile"):
    c["accountsFile"] = "/etc/dns-vless-server/accounts.json"
    changed = True
if not c.get("privKeyFile"):
    c["privKeyFile"] = "/etc/dns-vless-server/server.key"
    changed = True
if not c.get("pubKeyFile"):
    c["pubKeyFile"] = "/etc/dns-vless-server/server.pub"
    changed = True
if not c.get("apiListen"):
    c["apiListen"] = "127.0.0.1:8089"
    changed = True
if not c.get("apiToken"):
    c["apiToken"] = secrets.token_hex(24)
    changed = True
if c.get("maxSessions", 16) < 256:
    c["maxSessions"] = 256
    changed = True
if c.get("maxStreams", 256) < 2048:
    c["maxStreams"] = 2048
    changed = True
if c.get("maxQPS", 20000) < 50000:
    c["maxQPS"] = 50000
    changed = True
if c.get("window", 512) < 8192:
    c["window"] = 8192
    changed = True
if c.get("workers", 4) < 16 or c.get("workers") == 32:
    c["workers"] = 16
    changed = True
if changed:
    with open(path, "w") as f:
        json.dump(c, f, indent=2)
        f.write("\n")
    print("config.json berhasil dimigrasi ke mode multi-akun.")
PY
  chown root:dns-vless "$CONFIG"
  chmod 640 "$CONFIG"
else
  echo "==> config.json belum ada. Menyalin contoh ke $CONFIG (silakan edit domain/nameserver lalu restart)."
  TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
  sed "s/GANTI_DENGAN_TOKEN_ACAK_PANJANG/$TOKEN/" "$SCRIPT_DIR/config.example.json" > "$CONFIG"
  chown root:dns-vless "$CONFIG"
  chmod 640 "$CONFIG"
fi

if [[ ! -f "$BOT_CONFIG" ]]; then
  API_TOKEN=$(python3 -c "import json; print(json.load(open('$CONFIG')).get('apiToken',''))")
  sed "s/GANTI_DENGAN_TOKEN_ACAK_PANJANG/$API_TOKEN/" "$SCRIPT_DIR/bot.example.json" > "$BOT_CONFIG"
  chown root:dns-vless "$BOT_CONFIG"
  chmod 640 "$BOT_CONFIG"
  echo "==> File $BOT_CONFIG dibuat otomatis dengan apiToken yang sinkron. Isi botToken dan adminIds Anda!"
else
  python3 - "$CONFIG" "$BOT_CONFIG" <<'PY'
import json, sys
srv = json.load(open(sys.argv[1]))
bot = json.load(open(sys.argv[2]))
_al = str(srv.get("apiListen", "127.0.0.1:8089"))
_ah, _, _ap = _al.rpartition(":")
_dial = f"127.0.0.1:{_ap}" if _ah in ("", "0.0.0.0", "::", "[::]") else _al
_sch = "https" if srv.get("apiTlsCertFile") and srv.get("apiTlsKeyFile") else "http"
bot["apiUrl"] = f"{_sch}://{_dial}"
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
PY
  chown root:dns-vless "$BOT_CONFIG"
  chmod 640 "$BOT_CONFIG"
fi

for sf in /etc/dns-vless-server/accounts.json /etc/dns-vless-server/bot_state.json /etc/dns-vless-server/tuning.json /etc/dns-vless-server/server_stats.json /etc/dns-vless-server/hc.env /etc/dns-vless-server/1ft.env /etc/dns-vless-server/kernel.env /etc/dns-vless-server/resources.env /etc/dns-vless-server/server.key /etc/dns-vless-server/server.pub; do
  if [[ -f "$sf" ]]; then
    chown dns-vless:dns-vless "$sf"
    if [[ "$sf" == *server.key ]]; then chmod 600 "$sf"; else chmod 640 "$sf"; fi
  fi
done
for tf in /etc/dns-vless-server/tls-cert.pem /etc/dns-vless-server/tls-key.pem /etc/dns-vless-server/api-tls.crt /etc/dns-vless-server/api-tls.key; do
  if [[ -f "$tf" ]]; then
    chown root:dns-vless "$tf"
    chmod 640 "$tf"
  fi
done

if ! command -v vnstat >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  echo '==> Memasang vnStat otomatis untuk pemantauan trafik VPS...'
  apt-get update -qq >/dev/null 2>&1 || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vnstat >/dev/null 2>&1 || true
fi
if command -v vnstat >/dev/null 2>&1; then
  systemctl enable --now vnstat >/dev/null 2>&1 || true
fi
systemctl daemon-reload
if [[ -f /etc/systemd/system/dns-vless-vps-reboot.path ]]; then
  systemctl enable --now dns-vless-vps-reboot.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/dns-vless-kernel-apply.path ]]; then
  systemctl enable --now dns-vless-kernel-apply.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/dns-vless-resources-apply.path ]]; then
  systemctl enable --now dns-vless-resources-apply.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/dns-vless-server/resources.env && -x /usr/local/bin/dns-vless-resources-apply ]]; then
  /usr/local/bin/dns-vless-resources-apply --no-restart || true
fi
if [[ -f /etc/systemd/system/dns-vless-service-restart.path ]]; then
  systemctl enable --now dns-vless-service-restart.path >/dev/null 2>&1 || true
fi
if [[ "$(uname -m)" == "x86_64" && -f "$SCRIPT_DIR/bin/hc-slowdns-amd64" && ! -f /etc/dns-vless-server/hc/.disabled && -f "$CONFIG" ]]; then
  echo "==> Memasang binary HTTP Custom SlowDNS Relay..."
  /usr/local/bin/dns-vless-hc install "$SCRIPT_DIR/bin/hc-slowdns-amd64" || echo "HC Relay dilewati (server utama tetap aman)."
fi
if [[ -f /usr/local/bin/dns-vless-1ft-bin.new && -x /usr/local/bin/dns-vless-1ft && ! -f /etc/dns-vless-server/1ft/.disabled && -f "$CONFIG" ]]; then
  echo "==> Memasang binary 1FTunnel v2 Native (ENGINE 1 KCP + ENGINE 2 XQ + 14 QTYPE + Noise_KK)..."
  /usr/local/bin/dns-vless-1ft install /usr/local/bin/dns-vless-1ft-bin.new || echo "1FTunnel Relay dilewati (server utama & HC tetap aman)."
fi
rm -f /usr/local/bin/dns-vless-1ft-bin.new
echo ""
echo "Selesai! Langkah selanjutnya:"
echo "1. Cek/edit /etc/dns-vless-server/config.json lalu jalankan:"
echo "   dns-vlessctl restart"
echo "2. Isi botToken & adminIds di /etc/dns-vless-server/bot.json lalu jalankan:"
echo "   systemctl enable --now dns-vless-bot"
echo "3. Kelola akun lewat Bot Telegram (/start) atau CLI:"
echo "   dns-vlessctl user-add budi 30 2 50"
