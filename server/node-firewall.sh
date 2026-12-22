#!/usr/bin/env bash
# dns-vless-node-fw — Firewall Whitelist IP Master khusus port TCP API Node (default 8089).
# Hanya mengelola chain khusus DNS_VLESS_API di tabel iptables filter (dan rule UFW bila aktif).
# TIDAK PERNAH menyentuh tabel raw (dns-vless-notrack) maupun port DNS 53/5300/5353.
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

CONFIG="${1:-/etc/dns-vless-server/config.json}"
CHAIN="DNS_VLESS_API"

[[ -f "$CONFIG" ]] || exit 0
command -v iptables >/dev/null 2>&1 || exit 0

mapfile -t FW_INFO < <(python3 - "$CONFIG" <<'PY'
import ipaddress, json, sys

with open(sys.argv[1]) as f:
    cfg = json.load(f)

api_listen = str(cfg.get("apiListen") or "").strip()
if not api_listen or ":" not in api_listen:
    print("DISABLED")
    sys.exit(0)

host, port_s = api_listen.rsplit(":", 1)
host = host.strip("[]")
try:
    port = int(port_s)
    assert 1 <= port <= 65535
except Exception:
    print("DISABLED")
    sys.exit(0)

try:
    ip = ipaddress.ip_address(host)
    if ip.is_loopback:
        print(f"LOCAL:{port}")
        sys.exit(0)
except ValueError:
    if host in ("localhost",):
        print(f"LOCAL:{port}")
        sys.exit(0)

allowed = []
for raw in cfg.get("apiAllowedIps") or []:
    s = str(raw).strip()
    if not s:
        continue
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            if net.version == 4:
                allowed.append(str(net))
        else:
            addr = ipaddress.ip_address(s)
            if addr.version == 4:
                allowed.append(str(addr))
    except ValueError:
        continue

print(f"ENABLE:{port}")
for item in allowed:
    print(item)
PY
)

MODE="${FW_INFO[0]:-DISABLED}"

cleanup_chain() {
  local port="$1"
  while iptables -w 5 -t filter -D INPUT -p tcp --dport "$port" -j "$CHAIN" 2>/dev/null; do :; done
  iptables -w 5 -t filter -F "$CHAIN" 2>/dev/null || true
  iptables -w 5 -t filter -X "$CHAIN" 2>/dev/null || true
}

if [[ "$MODE" == "DISABLED" ]]; then
  exit 0
fi

if [[ "$MODE" == LOCAL:* ]]; then
  API_PORT="${MODE#LOCAL:}"
  cleanup_chain "$API_PORT"
  exit 0
fi

API_PORT="${MODE#ENABLE:}"
ALLOWED_IPS=("${FW_INFO[@]:1}")

# Buat / kosongkan chain khusus DNS_VLESS_API
iptables -w 5 -t filter -N "$CHAIN" 2>/dev/null || true
iptables -w 5 -t filter -F "$CHAIN"

# Selalu izinkan loopback lokal (untuk dns-vlessctl) dan koneksi balik ESTABLISHED
iptables -w 5 -t filter -A "$CHAIN" -i lo -j ACCEPT
iptables -w 5 -t filter -A "$CHAIN" -s 127.0.0.0/8 -j ACCEPT
iptables -w 5 -t filter -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true

# Izinkan hanya IP VPS Master yang terdaftar di apiAllowedIps
for ip in "${ALLOWED_IPS[@]}"; do
  [[ -n "$ip" ]] || continue
  iptables -w 5 -t filter -A "$CHAIN" -s "$ip" -j ACCEPT
done

# Blokir semua IP lain yang mencoba mengakses port API Node
iptables -w 5 -t filter -A "$CHAIN" -j DROP

# Pastikan jump rule di urutan teratas INPUT agar tidak tertimpa rule ACCEPT umum
while iptables -w 5 -t filter -D INPUT -p tcp --dport "$API_PORT" -j "$CHAIN" 2>/dev/null; do :; done
iptables -w 5 -t filter -I INPUT 1 -p tcp --dport "$API_PORT" -j "$CHAIN"

# Jika UFW aktif, izinkan IP Master masuk ke port API agar tidak terblokir UFW
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  for ip in "${ALLOWED_IPS[@]}"; do
    [[ -n "$ip" ]] || continue
    ufw allow from "$ip" to any port "$API_PORT" proto tcp >/dev/null 2>&1 || true
  done
fi
