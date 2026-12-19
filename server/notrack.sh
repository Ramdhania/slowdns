#!/usr/bin/env bash
# dns-vless-notrack — pasang/lepas aturan NOTRACK iptables untuk UDP 53 & 5300.
# Mencegah conntrack kernel menahan/menjatuhkan balasan paket DNS pendek SlowDNS.
set -euo pipefail

ACTION="${1:-}"
CONFIG="${2:-/etc/dns-vless-server/config.json}"

case "$ACTION" in
  start|stop) ;;
  *)
    echo "Pemakaian: $0 start|stop [config.json]" >&2
    exit 1
    ;;
esac

if ! command -v iptables >/dev/null 2>&1; then
  exit 0
fi

# Deteksi IP, interface, dan daftar port UDP dari config.json
mapfile -t RULES < <(python3 - "$CONFIG" <<'PY'
import json, subprocess, sys

cfg_path = sys.argv[1]
try:
    with open(cfg_path) as f:
        c = json.load(f)
except Exception:
    sys.exit(0)

entries = []
for key in ("listen", "altListen"):
    val = (c.get(key) or "").strip()
    if ":" not in val:
        continue
    ip, port = val.rsplit(":", 1)
    if not port.isdigit():
        continue
    entries.append((ip, port))

if not entries:
    sys.exit(0)

# Cari interface untuk tiap IPv4
ip_to_iface = {}
try:
    out = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            iface = parts[1]
            addr = parts[3].split("/")[0]
            ip_to_iface[addr] = iface
except Exception:
    pass

default_iface = ""
default_ip = ""
try:
    out = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True)
    toks = out.split()
    for i, tok in enumerate(toks):
        if tok == "dev" and i + 1 < len(toks):
            default_iface = toks[i + 1]
        if tok == "src" and i + 1 < len(toks):
            default_ip = toks[i + 1]
except Exception:
    pass

seen = set()
for ip, port in entries:
    if ip in ("0.0.0.0", ""):
        ip = default_ip
        iface = default_iface
    else:
        iface = ip_to_iface.get(ip, default_iface)
    if not ip or not iface or ip.startswith("127."):
        continue
    key = (ip, iface, port)
    if key not in seen:
        seen.add(key)
        print(f"{ip} {iface} {port}")
PY
)

for rule in "${RULES[@]}"; do
  read -r ip iface port <<<"$rule"
  [[ -n "$ip" && -n "$iface" && -n "$port" ]] || continue
  if [[ "$ACTION" == "start" ]]; then
    iptables -w 5 -t raw -C PREROUTING -i "$iface" -d "$ip" -p udp --dport "$port" \
      -m comment --comment dns-vless-notrack -j CT --notrack 2>/dev/null || \
    iptables -w 5 -t raw -I PREROUTING 1 -i "$iface" -d "$ip" -p udp --dport "$port" \
      -m comment --comment dns-vless-notrack -j CT --notrack 2>/dev/null || true

    iptables -w 5 -t raw -C OUTPUT -s "$ip" -p udp --sport "$port" \
      -m comment --comment dns-vless-notrack -j CT --notrack 2>/dev/null || \
    iptables -w 5 -t raw -I OUTPUT 1 -s "$ip" -p udp --sport "$port" \
      -m comment --comment dns-vless-notrack -j CT --notrack 2>/dev/null || true
  else
    iptables -w 5 -t raw -D PREROUTING -i "$iface" -d "$ip" -p udp --dport "$port" \
      -m comment --comment dns-vless-notrack -j CT --notrack 2>/dev/null || true
    iptables -w 5 -t raw -D OUTPUT -s "$ip" -p udp --sport "$port" \
      -m comment --comment dns-vless-notrack -j CT --notrack 2>/dev/null || true
  fi
done

# Deteksi port loopback HC Relay (misal 127.0.0.1:5353) agar jalur internal HC
# juga bebas dari tabel nf_conntrack kernel pada beban tinggi.
mapfile -t HC_LO_PORTS < <(python3 - "$CONFIG" <<'PY'
import json, sys

cfg_path = sys.argv[1]
try:
    with open(cfg_path) as f:
        c = json.load(f)
except Exception:
    sys.exit(0)

seen = set()
val = (c.get("hcRelayTarget") or "").strip()
if ":" in val:
    ip, port = val.rsplit(":", 1)
    if ip.startswith("127.") and port.isdigit() and port not in seen:
        seen.add(port)
        print(port)
PY
)

for hc_port in "${HC_LO_PORTS[@]}"; do
  [[ -n "$hc_port" ]] || continue
  if [[ "$ACTION" == "start" ]]; then
    for dir in "--dport" "--sport"; do
      iptables -w 5 -t raw -C PREROUTING -i lo -p udp "$dir" "$hc_port" \
        -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || \
      iptables -w 5 -t raw -I PREROUTING 1 -i lo -p udp "$dir" "$hc_port" \
        -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true

      iptables -w 5 -t raw -C OUTPUT -o lo -p udp "$dir" "$hc_port" \
        -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || \
      iptables -w 5 -t raw -I OUTPUT 1 -o lo -p udp "$dir" "$hc_port" \
        -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
    done
  else
    for dir in "--dport" "--sport"; do
      iptables -w 5 -t raw -D PREROUTING -i lo -p udp "$dir" "$hc_port" \
        -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
      iptables -w 5 -t raw -D OUTPUT -o lo -p udp "$dir" "$hc_port" \
        -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
    done
  fi
done
