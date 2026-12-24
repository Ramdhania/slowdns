#!/bin/bash
# Installer & Updater langsung dari source code GitHub (tanpa GitHub Releases)
# Repo: https://github.com/Ramdhania/slowdns
set -euo pipefail

REPO="${SLOWDNS_REPO:-Ramdhania/slowdns}"
BRANCH="${SLOWDNS_BRANCH:-main}"
TARBALL_URL="https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz"

NONINTERACTIVE="${SLOWDNS_NONINTERACTIVE:-0}"
INSTALL_NODE="${SLOWDNS_NODE:-0}"
CLI_DOMAIN="${SLOWDNS_DOMAIN:-}"
CLI_NS="${SLOWDNS_NS:-}"
CLI_SLOT="${SLOWDNS_SLOT:-}"
CLI_SLOT_SET=0
if [[ -n "${SLOWDNS_SLOT+x}" ]]; then CLI_SLOT_SET=1; fi
CLI_MASTER_IP="${SLOWDNS_MASTER_IP:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --update|-y|--yes) NONINTERACTIVE=1; shift ;;
    --node|node) INSTALL_NODE=1; shift ;;
    --domain) [[ $# -ge 2 ]] || fail "--domain memerlukan nilai"; CLI_DOMAIN="$2"; shift 2 ;;
    --domain=*) CLI_DOMAIN="${1#--domain=}"; shift ;;
    --ns) [[ $# -ge 2 ]] || fail "--ns memerlukan nilai"; CLI_NS="$2"; shift 2 ;;
    --ns=*) CLI_NS="${1#--ns=}"; shift ;;
    --slot) [[ $# -ge 2 ]] || fail "--slot memerlukan nilai"; CLI_SLOT="$2"; CLI_SLOT_SET=1; shift 2 ;;
    --slot=*) CLI_SLOT="${1#--slot=}"; CLI_SLOT_SET=1; shift ;;
    --master-ip) [[ $# -ge 2 ]] || fail "--master-ip memerlukan nilai"; CLI_MASTER_IP="$2"; shift 2 ;;
    --master-ip=*) CLI_MASTER_IP="${1#--master-ip=}"; shift ;;
    *) shift ;;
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
RESOURCES_APPLY_BIN=/usr/local/bin/dns-vless-resources-apply
SERVICE_RESTART_BIN=/usr/local/bin/dns-vless-restart-services
NODE_FW_BIN=/usr/local/bin/dns-vless-node-fw
SSL_BIN=/usr/local/bin/dns-vless-ssl
HC_BIN=/usr/local/bin/dns-vless-hc
FT_BIN=/usr/local/bin/dns-vless-1ft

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
  "$GO_BIN" build -trimpath -o "$TMP/dns-vless-1ft-bin" ./cmd/dnsvless-1ft
) || fail 'Proses compile gagal. Pastikan RAM VPS cukup (>= 512 MB / aktifkan swap) dan koneksi internet stabil.'

chmod 700 "$TMP/dns-vless-server" "$TMP/dns-vless-bot" "$TMP/dns-vless-1ft-bin"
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
if c.get("window", 512) < 8192:
    c["window"] = 8192
if c.get("workers", 4) < 16 or c.get("workers") == 32:
    c["workers"] = 16
with open(path, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
  "$TMP/dns-vless-server" -config "$TMP/config.json" -check
  mapfile -t META < <(python3 - "$TMP/config.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
dom = c["domain"]
print(dom)
print(c["nameserver"])
print(c.get("listen", "0.0.0.0:53").split(":")[0])
print((c.get("dxDomain") or "").strip())
print((c.get("hcDomain") or ((c.get("hcSubdomain") or "hc") + "." + dom)).strip())
print((c.get("ftDomain") or ((c.get("ftSubdomain") or "1ft") + "." + dom)).strip())
PY
  )
  TUNNEL="${META[0]}"
  NAMESERVER="${META[1]}"
  LISTEN_IP="${META[2]}"
  DX_DOMAIN="${META[3]}"
  HC_EFF_DOMAIN="${META[4]}"
  FT_EFF_DOMAIN="${META[5]}"
  if python3 - "$TMP/config.json" <<'PY' 2>/dev/null
import json, sys
c = json.load(open(sys.argv[1]))
sys.exit(0 if c.get("apiTlsCertFile") else 1)
PY
  then
    INSTALL_NODE=1
  fi
else
  if [[ "$NONINTERACTIVE" == "1" && -z "$CLI_DOMAIN" ]]; then
    fail 'Instalasi baru memerlukan --domain (atau jalankan interaktif tanpa --update).'
  fi
  # Deteksi IPv4 publik lebih awal agar pengecekan DNS otomatis (Opsi A) tahu jika record sudah milik VPS ini
  PRE_PUBLIC_IP=$(python3 - "$LOCAL_IP" <<'PY'
import ipaddress, sys
try:
    a = ipaddress.IPv4Address(sys.argv[1])
    print(a if a.is_global and not a.is_multicast and not a.is_reserved else "")
except ValueError:
    print("")
PY
  )
  if [[ -z "$PRE_PUBLIC_IP" ]]; then
    for ip_url in https://api.ipify.org https://ifconfig.me/ip https://ipv4.icanhazip.com; do
      _cand=$(curl -4 -fsS --max-time 3 "$ip_url" 2>/dev/null | tr -d '[:space:]' || true)
      if [[ -n "$_cand" ]] && python3 - "$_cand" <<'PY' 2>/dev/null
import ipaddress, sys
a = ipaddress.IPv4Address(sys.argv[1])
sys.exit(0 if a.is_global and not a.is_multicast and not a.is_reserved else 1)
PY
      then
        PRE_PUBLIC_IP="$_cand"
        break
      fi
    done
  fi
  if [[ "$INSTALL_NODE" == "1" ]]; then
    printf '\n============================================================\n'
    printf 'MODE NODE MULTI-SERVER (HTTPS + FIREWALL WHITELIST IP MASTER)\n'
    printf '============================================================\n'
  fi
  if [[ -n "$CLI_DOMAIN" ]]; then
    DOMAIN="$CLI_DOMAIN"
  else
    prompt_read $'\nDomain utama yang DNS-nya Anda kuasai (contoh: budistoremail.my.id): ' DOMAIN
  fi
  DOMAIN=$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/\.$//')
  [[ -n "$DOMAIN" && "$DOMAIN" == *.* ]] || fail 'Domain utama tidak valid (contoh: budistoremail.my.id).'

  # Opsi A: Deteksi otomatis slot subdomain (mx/dx/hc/1ft -> mx1/dx1/hc1/1ft1 -> mx2/...) via DNS publik
  SLOT=""
  DETECTED_NS_HOST=""
  if [[ "$CLI_SLOT_SET" == "1" ]]; then
    SLOT=$(printf '%s' "$CLI_SLOT" | tr -cd '0-9')
    if [[ "$SLOT" == "0" ]]; then SLOT=""; fi
    echo "==> Slot subdomain dari perintah Bot/CLI: ${SLOT:-0 (utama tanpa angka)}"
  else
    echo "==> Mengecek DNS publik $DOMAIN untuk penomoran subdomain otomatis..."
    mapfile -t DNS_PROBE < <(python3 - "$DOMAIN" "${PRE_PUBLIC_IP:-}" <<'PY'
import socket, struct, sys
domain, self_ip = sys.argv[1].strip().lower().rstrip("."), sys.argv[2].strip()

def dns_query(qname, qtype, server="1.1.1.1"):
    tid = 0x4242
    hdr = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for lbl in qname.split("."):
        if lbl:
            q += bytes([len(lbl)]) + lbl.encode("ascii")
    q += b"\x00" + struct.pack("!HH", qtype, 1)
    pkt = hdr + q
    for srv in (server, "8.8.8.8"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)
            s.sendto(pkt, (srv, 53))
            data, _ = s.recvfrom(2048)
            s.close()
            return parse_dns(data, qtype)
        except Exception:
            pass
    return []

def read_name(data, off):
    labels = []
    jumped = False
    orig_off = off
    seen = set()
    while off < len(data):
        if off in seen:
            break
        seen.add(off)
        l = data[off]
        if l == 0:
            off += 1
            break
        if (l & 0xC0) == 0xC0 and off + 1 < len(data):
            ptr = ((l & 0x3F) << 8) | data[off + 1]
            if not jumped:
                orig_off = off + 2
                jumped = True
            off = ptr
            continue
        off += 1
        labels.append(data[off:off+l].decode("ascii", "ignore").lower())
        off += l
    return ".".join(labels), (orig_off if jumped else off)

def parse_dns(data, want_type):
    if len(data) < 12:
        return []
    qd, an = struct.unpack("!HH", data[4:8])
    off = 12
    for _ in range(qd):
        _, off = read_name(data, off)
        off += 4
    out = []
    for _ in range(an):
        if off >= len(data):
            break
        _, off = read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off+10])
        off += 10
        rdata_off = off
        off += rdlen
        if rtype == want_type:
            if want_type == 1 and rdlen == 4:
                out.append(".".join(str(b) for b in data[rdata_off:rdata_off+4]))
            elif want_type == 2:
                nm, _ = read_name(data, rdata_off)
                if nm:
                    out.append(nm)
    return out

chosen = ""
reason = "free"
matched_ns = ""
for idx in range(0, 21):
    suf = "" if idx == 0 else str(idx)
    ns_hosts = dns_query(f"mx{suf}.{domain}", 2)
    if not ns_hosts and idx == 0:
        ns_hosts = dns_query(f"dnstt.{domain}", 2)
    a_ips = dns_query(f"dns{suf}.{domain}", 1)
    if ns_hosts:
        target_ips = []
        for h in ns_hosts:
            target_ips.extend(dns_query(h, 1))
        if self_ip and self_ip in target_ips:
            chosen = suf
            reason = "self"
            matched_ns = ns_hosts[0]
            break
        continue
    if a_ips:
        if self_ip and self_ip in a_ips:
            chosen = suf
            reason = "self_a"
            matched_ns = f"dns{suf}.{domain}"
            break
        continue
    chosen = suf
    reason = "free"
    break
print(chosen)
print(reason)
print(matched_ns)
PY
    )
    SUGGEST_SLOT="${DNS_PROBE[0]:-}"
    PROBE_REASON="${DNS_PROBE[1]:-free}"
    DETECTED_NS_HOST="${DNS_PROBE[2]:-}"
    if [[ "$PROBE_REASON" == "self" || "$PROBE_REASON" == "self_a" ]]; then
      echo "    -> Record DNS untuk slot ${SUGGEST_SLOT:-utama (tanpa angka)} sudah mengarah ke IP VPS ini (${PRE_PUBLIC_IP})."
    elif [[ -n "$SUGGEST_SLOT" ]]; then
      echo "    -> Domain $DOMAIN sudah dipakai server lain; slot kosong otomatis berikutnya: $SUGGEST_SLOT (mx${SUGGEST_SLOT}/dx${SUGGEST_SLOT}/hc${SUGGEST_SLOT}/1ft${SUGGEST_SLOT})."
    else
      echo "    -> Slot utama (tanpa angka) tersedia: mx/dx/hc/1ft.${DOMAIN}"
    fi
    if [[ "$NONINTERACTIVE" == "1" ]]; then
      SLOT="$SUGGEST_SLOT"
    else
      prompt_read "Nomor slot subdomain [Enter = ${SUGGEST_SLOT:-0 (tanpa angka)} | ketik 0 / 1 / 2 ...]: " USER_SLOT
      USER_SLOT=$(printf '%s' "$USER_SLOT" | tr -cd '0-9')
      if [[ -z "$USER_SLOT" ]]; then
        SLOT="$SUGGEST_SLOT"
      elif [[ "$USER_SLOT" == "0" ]]; then
        SLOT=""
      else
        SLOT="$USER_SLOT"
      fi
    fi
  fi

  TUNNEL="mx${SLOT}.${DOMAIN}"
  DX_DOMAIN="dx${SLOT}.${DOMAIN}"
  HC_EFF_DOMAIN="hc${SLOT}.${DOMAIN}"
  FT_EFF_DOMAIN="1ft${SLOT}.${DOMAIN}"

  DEFAULT_NS_LABEL="dns${SLOT}"
  if [[ -n "$DETECTED_NS_HOST" && "$DETECTED_NS_HOST" == *".${DOMAIN}" ]]; then
    _cand_lbl="${DETECTED_NS_HOST%."${DOMAIN}"}"
    if [[ "$_cand_lbl" != *.* && "$_cand_lbl" != "mx${SLOT}" && "$_cand_lbl" != "dx${SLOT}" && "$_cand_lbl" != "hc${SLOT}" && "$_cand_lbl" != "1ft${SLOT}" ]]; then
      DEFAULT_NS_LABEL="$_cand_lbl"
    fi
  fi

  if [[ -n "$CLI_NS" ]]; then
    NS_INPUT="$CLI_NS"
  elif [[ "$NONINTERACTIVE" == "1" ]]; then
    NS_INPUT="$DEFAULT_NS_LABEL"
  else
    prompt_read "Subdomain Host A / Nameserver bebas (contoh: sg / id / vip | Enter = ${DEFAULT_NS_LABEL}): " NS_INPUT
  fi
  NS_INPUT=$(printf '%s' "${NS_INPUT:-}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/\.$//')
  if [[ -z "$NS_INPUT" ]]; then
    NAMESERVER="${DEFAULT_NS_LABEL}.${DOMAIN}"
  elif [[ "$NS_INPUT" == *.* ]]; then
    NAMESERVER="$NS_INPUT"
  else
    NS_LABEL=$(printf '%s' "$NS_INPUT" | tr -cd 'a-z0-9-')
    [[ -n "$NS_LABEL" ]] || NS_LABEL="$DEFAULT_NS_LABEL"
    NAMESERVER="${NS_LABEL}.${DOMAIN}"
  fi
  for _tdom in "$TUNNEL" "$DX_DOMAIN" "$HC_EFF_DOMAIN" "$FT_EFF_DOMAIN"; do
    if [[ "$NAMESERVER" == "$_tdom" || "$NAMESERVER" == *."$_tdom" ]]; then
      fail "Host A ($NAMESERVER) tidak boleh sama dengan atau berada di dalam subdomain tunnel ($_tdom). Gunakan nama lain seperti sg, id, atau dns."
    fi
  done

  # Peringatan keamanan jika record A Host Nameserver ternyata sudah menunjuk ke IP VPS lain
  if [[ -n "${PRE_PUBLIC_IP:-}" ]]; then
    EXISTING_NS_IP=$(python3 - "$NAMESERVER" <<'PY' 2>/dev/null || true
import socket, sys
try:
    print(socket.gethostbyname(sys.argv[1]))
except Exception:
    pass
PY
    )
    if [[ -n "$EXISTING_NS_IP" && "$EXISTING_NS_IP" != "$PRE_PUBLIC_IP" ]]; then
      echo "PERINGATAN: Record A $NAMESERVER saat ini mengarah ke IP lain ($EXISTING_NS_IP), bukan IP VPS ini ($PRE_PUBLIC_IP)."
      echo "Pastikan di Cloudflare Anda mengubah/memasang record A $NAMESERVER -> $PRE_PUBLIC_IP (DNS Only)."
    fi
  fi

  echo "==> Konfigurasi Subdomain Terpilih:"
  echo "    Host A (Nameserver) : $NAMESERVER"
  echo "    NS MaxDNS           : $TUNNEL"
  echo "    NS DeemXray/DnsVless: $DX_DOMAIN"
  echo "    NS HTTP Custom      : $HC_EFF_DOMAIN"
  echo "    NS 1FTunnel         : $FT_EFF_DOMAIN"

  NODE_MASTER_IPS=""
  if [[ "$INSTALL_NODE" == "1" ]]; then
    if [[ -n "$CLI_MASTER_IP" ]]; then
      NODE_MASTER_IPS="$CLI_MASTER_IP"
    else
      prompt_read 'IPv4 publik VPS Master (yang menjalankan Bot Telegram, pisah koma jika >1): ' NODE_MASTER_IPS
    fi
    [[ -n "$NODE_MASTER_IPS" ]] || fail 'IPv4 VPS Master wajib diisi untuk whitelist firewall API Node.'
  fi
  LISTEN_IP="${DNS_VLESS_LISTEN_IP:-$LOCAL_IP}"

  python3 - "$TMP/config.json" "$TUNNEL" "$DX_DOMAIN" "$HC_EFF_DOMAIN" "$FT_EFF_DOMAIN" "$NAMESERVER" "$LISTEN_IP" "$INSTALL_NODE" "$NODE_MASTER_IPS" <<'PY'
import ipaddress, json, secrets, sys
path, domain, dx_dom, hc_dom, ft_dom, ns, ip, is_node, raw_masters = sys.argv[1:]
c = {
    "listen": ip + ":53",
    "altListen": ip + ":5300",
    "domain": domain,
    "dxDomain": dx_dom,
    "hcDomain": hc_dom,
    "ftDomain": ft_dom,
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
    "workers": 16,
    "maxQPS": 50000,
}
if is_node == "1":
    masters = []
    for part in raw_masters.replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            ipaddress.ip_network(part, strict=False)
        else:
            ipaddress.ip_address(part)
        masters.append(part)
    if not masters:
        raise SystemExit("Minimal 1 IPv4 VPS Master yang valid wajib diisi.")
    c["apiListen"] = "0.0.0.0:8089"
    c["apiTlsCertFile"] = "/etc/dns-vless-server/api-tls.crt"
    c["apiTlsKeyFile"] = "/etc/dns-vless-server/api-tls.key"
    c["apiAllowedIps"] = masters
with open(path, "w") as f:
    json.dump(c, f, indent=2)
    f.write("\n")
PY
  "$TMP/dns-vless-server" -config "$TMP/config.json" -check
fi

PUBLIC_DEFAULT="${PRE_PUBLIC_IP:-}"
if [[ -z "$PUBLIC_DEFAULT" ]]; then
  PUBLIC_DEFAULT=$(python3 - "$LOCAL_IP" <<'PY'
import ipaddress, sys
try:
    a = ipaddress.IPv4Address(sys.argv[1])
    print(a if a.is_global and not a.is_multicast and not a.is_reserved else "")
except ValueError:
    print("")
PY
  )
fi
if [[ -z "$PUBLIC_DEFAULT" ]]; then
  for ip_url in https://api.ipify.org https://ifconfig.me/ip https://ipv4.icanhazip.com https://checkip.amazonaws.com; do
    DETECTED_IP=$(curl -4 -fsS --max-time 3 "$ip_url" 2>/dev/null | tr -d '[:space:]' || true)
    if [[ -n "$DETECTED_IP" ]] && python3 - "$DETECTED_IP" <<'PY' 2>/dev/null
import ipaddress, sys
a = ipaddress.IPv4Address(sys.argv[1])
sys.exit(0 if a.is_global and not a.is_multicast and not a.is_reserved else 1)
PY
    then
      PUBLIC_DEFAULT="$DETECTED_IP"
      break
    fi
  done
fi
if [[ -z "$PUBLIC_DEFAULT" && -n "${NAMESERVER:-}" ]]; then
  DETECTED_IP=$(python3 - "$NAMESERVER" <<'PY' 2>/dev/null || true
import ipaddress, socket, sys
try:
    ip = socket.gethostbyname(sys.argv[1])
    a = ipaddress.IPv4Address(ip)
    if a.is_global and not a.is_multicast and not a.is_reserved:
        print(ip)
except Exception:
    pass
PY
  )
  if [[ -n "$DETECTED_IP" ]]; then
    PUBLIC_DEFAULT="$DETECTED_IP"
  fi
fi

if [[ "$NONINTERACTIVE" == "1" ]]; then
  PUBLIC_IP="${PUBLIC_DEFAULT:-$LOCAL_IP}"
elif [[ "$IS_UPGRADE" == "1" && -n "$PUBLIC_DEFAULT" ]]; then
  PUBLIC_IP="$PUBLIC_DEFAULT"
elif [[ "$INSTALL_NODE" == "1" && -n "$CLI_DOMAIN" && -n "$CLI_MASTER_IP" && -n "$PUBLIC_DEFAULT" ]]; then
  PUBLIC_IP="$PUBLIC_DEFAULT"
  echo "==> IPv4 publik VPS Node terdeteksi otomatis: $PUBLIC_IP"
else
  prompt_read "IPv4 publik VPS untuk record A [${PUBLIC_DEFAULT:-wajib diisi}]: " PUBLIC_IP
  PUBLIC_IP="${PUBLIC_IP:-$PUBLIC_DEFAULT}"
fi

if [[ "$NONINTERACTIVE" == "0" || "$IS_UPGRADE" == "0" ]]; then
  python3 - "$PUBLIC_IP" <<'PY' || fail 'IPv4 publik tidak valid.'
import ipaddress, sys
try:
    a = ipaddress.IPv4Address(sys.argv[1])
    assert a.is_global and not a.is_multicast and not a.is_reserved
except Exception:
    sys.exit(1)
PY
fi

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
tok = bot.get("botToken", "")
ids = bot.get("adminIds", [])
print("1" if tok and tok != "ISI_TOKEN_BOTFATHER" and len(ids) > 0 else "0")
PY
  )
  echo '==> Konfigurasi Bot Telegram lama dipertahankan & disinkronkan.'
else
  INPUT_BOT_TOKEN=""
  INPUT_ADMIN_IDS=""
  if [[ "$NONINTERACTIVE" == "0" && "$INSTALL_NODE" == "0" ]]; then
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
_al = str(srv.get("apiListen", "127.0.0.1:8089"))
_ah, _, _ap = _al.rpartition(":")
_dial = f"127.0.0.1:{_ap}" if _ah in ("", "0.0.0.0", "::", "[::]") else _al
_sch = "https" if srv.get("apiTlsCertFile") and srv.get("apiTlsKeyFile") else "http"
bot = {
    "botToken": tok if tok else "ISI_TOKEN_BOTFATHER",
    "adminIds": admin_ids if admin_ids else [123456789],
    "apiUrl": f"{_sch}://{_dial}",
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
for sf in "$CONFIG_DIR/accounts.json" "$CONFIG_DIR/bot_state.json" "$CONFIG_DIR/tuning.json" "$CONFIG_DIR/server_stats.json" "$CONFIG_DIR/hc.env" "$CONFIG_DIR/1ft.env" "$CONFIG_DIR/kernel.env" "$CONFIG_DIR/resources.env" "$CONFIG_DIR/server.key" "$CONFIG_DIR/server.pub"; do
  if [[ -f "$sf" ]]; then
    chown dns-vless:dns-vless "$sf"
    if [[ "$sf" == *server.key ]]; then chmod 600 "$sf"; else chmod 640 "$sf"; fi
  fi
done
for tf in "$CONFIG_DIR/tls-cert.pem" "$CONFIG_DIR/tls-key.pem" "$CONFIG_DIR/api-tls.crt" "$CONFIG_DIR/api-tls.key"; do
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
if [[ -f "$TMP/src/server/setup-1ft.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/setup-1ft.sh" "$FT_BIN"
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
if [[ -f "$TMP/src/server/resources-apply.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/resources-apply.sh" "$RESOURCES_APPLY_BIN"
  cat >/etc/systemd/system/dns-vless-resources-apply.service <<EOF
[Unit]
Description=Apply Admin-Selected RAM & CPU Resource Profile ($CONFIG_DIR/resources.env)
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=$RESOURCES_APPLY_BIN
EOF
  chmod 644 /etc/systemd/system/dns-vless-resources-apply.service
  cat >/etc/systemd/system/dns-vless-resources-apply.path <<EOF
[Unit]
Description=Watch Admin RAM & CPU Resource Profile ($CONFIG_DIR/resources.env)

[Path]
PathModified=$CONFIG_DIR/resources.env
Unit=dns-vless-resources-apply.service

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-resources-apply.path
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
if [[ -f "$TMP/src/server/node-firewall.sh" ]]; then
  install -o root -g root -m 755 "$TMP/src/server/node-firewall.sh" "$NODE_FW_BIN"
  cat >/etc/systemd/system/dns-vless-node-fw.service <<EOF
[Unit]
Description=Apply DNS-VLESS Node API Firewall Whitelist (TCP 8089)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$NODE_FW_BIN $CONFIG

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 /etc/systemd/system/dns-vless-node-fw.service
fi
install -o root -g root -m 644 "$TMP/src/server/dns-vless-server.service" "$UNIT"
install -o root -g root -m 644 "$TMP/src/server/dns-vless-bot.service" "$BOT_UNIT"

# Bersihkan sisa NOTRACK loopback 5353 & file lama 99-slowdns-tuning.conf (digantikan 99-slowdns-kernel.conf)
rm -f /etc/sysctl.d/99-slowdns-tuning.conf
if command -v iptables >/dev/null 2>&1; then
  for hc_dir in "--dport" "--sport"; do
    iptables -w 5 -t raw -D PREROUTING -i lo -p udp "$hc_dir" 5353 -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
    iptables -w 5 -t raw -D OUTPUT -o lo -p udp "$hc_dir" 5353 -m comment --comment dns-vless-hc-notrack -j CT --notrack 2>/dev/null || true
  done
fi

# Default Kernel Sysctl saat instal baru maupun update v6.3: Setelan Ideal (bbr, fq, default 208KB / max 8MB).
# Jika admin pernah memilih profil secara manual lewat Bot Telegram (ada baris '# updated='), pilihan admin tetap dipertahankan.
# Jika kernel.env masih berisi default otomatis v6.2 (KERNEL_PROFILE=hard tanpa '# updated='), otomatis dimigrasi ke Setelan Ideal.
if [[ ! -s "$CONFIG_DIR/kernel.env" ]] || ! grep -q '^KERNEL_PROFILE=' "$CONFIG_DIR/kernel.env" 2>/dev/null; then
  printf 'KERNEL_PROFILE=ideal\n' > "$CONFIG_DIR/kernel.env"
elif grep -q '^KERNEL_PROFILE=hard$' "$CONFIG_DIR/kernel.env" 2>/dev/null && ! grep -q '^# updated=' "$CONFIG_DIR/kernel.env" 2>/dev/null; then
  printf 'KERNEL_PROFILE=ideal\n' > "$CONFIG_DIR/kernel.env"
fi
if id dns-vless >/dev/null 2>&1; then
  chown dns-vless:dns-vless "$CONFIG_DIR/kernel.env"
fi
chmod 640 "$CONFIG_DIR/kernel.env"
if [[ -x "$KERNEL_APPLY_BIN" ]]; then
  echo '==> Menerapkan profil Kernel Sysctl aktif (default: Setelan Ideal — bisa diubah dari Bot Telegram)...'
  "$KERNEL_APPLY_BIN" || true
fi

systemctl daemon-reload
systemctl enable dns-vless-server.service >/dev/null 2>&1 || true
if [[ -f /etc/systemd/system/dns-vless-vps-reboot.path ]]; then
  systemctl enable --now dns-vless-vps-reboot.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/dns-vless-kernel-apply.path ]]; then
  systemctl enable --now dns-vless-kernel-apply.path >/dev/null 2>&1 || true
fi
if [[ -f /etc/systemd/system/dns-vless-resources-apply.path ]]; then
  systemctl enable --now dns-vless-resources-apply.path >/dev/null 2>&1 || true
fi
if [[ -f "$CONFIG_DIR/resources.env" && -x "$RESOURCES_APPLY_BIN" ]]; then
  "$RESOURCES_APPLY_BIN" --no-restart || true
fi
if [[ -f /etc/systemd/system/dns-vless-service-restart.path ]]; then
  systemctl enable --now dns-vless-service-restart.path >/dev/null 2>&1 || true
fi
if [[ "$INSTALL_NODE" == "1" ]]; then
  "$BIN" -config "$CONFIG" -api-cert-init -api-cert-ip "$PUBLIC_IP" >/dev/null 2>&1 || true
  for tf in "$CONFIG_DIR/api-tls.crt" "$CONFIG_DIR/api-tls.key"; do
    if [[ -f "$tf" ]]; then
      chown root:dns-vless "$tf"
      chmod 640 "$tf"
    fi
  done
  if [[ -x "$NODE_FW_BIN" ]]; then
    "$NODE_FW_BIN" "$CONFIG" || true
    systemctl enable --now dns-vless-node-fw.service >/dev/null 2>&1 || true
  fi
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
  echo "==> Memasang & mengaktifkan HTTP Custom SlowDNS Relay ($HC_EFF_DOMAIN -> 127.0.0.1:5353 -> 127.0.0.1:10080)..."
  if "$HC_BIN" install "$TMP/src/server/bin/hc-slowdns-amd64"; then
    HC_ACTIVE=1
  else
    echo "==> HC Relay dilewati sementara (server utama MaxDNS/DeemXray/1FTunnel tetap aktif)."
  fi
elif systemctl is-active --quiet dns-vless-hc.service 2>/dev/null; then
  HC_ACTIVE=1
fi

# Pemasangan otomatis 1FTunnel v2 Native Relay standalone (ENGINE 1 KCP + ENGINE 2 XQ + 14 QTYPE, loopback terisolasi)
FT_ACTIVE=0
FT_SRC_BIN="$TMP/dns-vless-1ft-bin"
if [[ -f "$FT_SRC_BIN" && -x "$FT_BIN" && ! -f "$CONFIG_DIR/1ft/.disabled" ]]; then
  echo ""
  echo "==> Memasang & mengaktifkan 1FTunnel v2 Native Relay ($FT_EFF_DOMAIN -> 127.0.0.1:5354 -> 127.0.0.1:10081)..."
  if "$FT_BIN" install "$FT_SRC_BIN"; then
    FT_ACTIVE=1
  else
    echo "==> 1FTunnel Relay dilewati sementara (server utama & HC tetap aktif normal)."
  fi
elif systemctl is-active --quiet dns-vless-1ft.service 2>/dev/null; then
  FT_ACTIVE=1
fi

printf '\n============================================================\n'
if [[ "$IS_UPGRADE" == "1" ]]; then
  printf 'UPDATE SERVER & BOT DNS-VLESS SELESAI (DATA TETAP AMAN)!\n'
else
  printf 'SERVER DNS-VLESS MULTI-AKUN AKTIF!\n'
fi
printf '============================================================\n'
if [[ -n "${DX_DOMAIN:-}" ]]; then
  printf 'Atur 5 record DNS berikut di Cloudflare / panel DNS Anda:\n'
  printf '  A   %-30s -> %s   (DNS only / awan abu-abu)\n' "$NAMESERVER" "$PUBLIC_IP"
  printf '  NS  %-30s -> %s   (MaxDNS)\n' "$TUNNEL" "$NAMESERVER"
  printf '  NS  %-30s -> %s   (DeemXray / DnsVlessL)\n' "$DX_DOMAIN" "$NAMESERVER"
  printf '  NS  %-30s -> %s   (HTTP Custom)\n' "$HC_EFF_DOMAIN" "$NAMESERVER"
  printf '  NS  %-30s -> %s   (1FTunnel)\n\n' "$FT_EFF_DOMAIN" "$NAMESERVER"
else
  printf 'Record DNS aktif pada VPS ini (pola lama tetap dipertahankan):\n'
  printf '  A   %s   -> %s   (DNS only / jangan diproxy)\n' "$NAMESERVER" "$PUBLIC_IP"
  printf '  NS  %s   -> %s\n\n' "$TUNNEL" "$NAMESERVER"
fi
PUBKEY=$("$BIN" -config "$CONFIG" -pubkey 2>/dev/null || true)
if [[ -n "$PUBKEY" ]]; then
  printf 'Public Key (Noise/MaxDNS):\n  %s\n\n' "$PUBKEY"
fi
printf 'Buka UDP 53, TCP 53, dan TCP 80 (SSL) di firewall provider VPS Anda.\n'
printf 'Jangan pasang record AAAA pada host nameserver ini.\n\n'

CUR_KERNEL_PROF="ideal"
if [[ -f "$CONFIG_DIR/kernel.env" ]]; then
  _kp=$(grep -m1 '^KERNEL_PROFILE=' "$CONFIG_DIR/kernel.env" 2>/dev/null | cut -d= -f2 | tr -d '[:space:]"' | tr -d "'")
  if [[ -n "$_kp" ]]; then CUR_KERNEL_PROF="$_kp"; fi
fi
printf 'Kernel Sysctl: %s (ubah kapan saja di Bot -> Tuning Performa -> Kernel Sysctl)\n' "$CUR_KERNEL_PROF"
if [[ "$SSL_ACTIVE" == "1" ]]; then
  printf "SSL Port 443 : AKTIF (Let's Encrypt ECDSA - %s)\n" "$NAMESERVER"
else
  printf 'SSL Port 443 : BELUM AKTIF (jalankan: sudo dns-vlessctl ssl setelah record A & port 80 siap)\n'
fi

if [[ "$HC_ACTIVE" == "1" ]]; then
  HC_PUBKEY=$("$HC_BIN" pubkey 2>/dev/null || true)
  printf 'HC Relay     : AKTIF (NS: %s)\n' "$HC_EFF_DOMAIN"
  if [[ -n "$HC_PUBKEY" ]]; then
    printf 'HC PubKey    : %s\n' "$HC_PUBKEY"
  fi
fi

if [[ "$FT_ACTIVE" == "1" ]]; then
  FT_PUBKEY=$("$FT_BIN" pubkey 2>/dev/null || true)
  printf '1FT Relay    : AKTIF (NS: %s)\n' "$FT_EFF_DOMAIN"
  if [[ -n "$FT_PUBKEY" ]]; then
    printf '1FT PubKey   : %s\n' "$FT_PUBKEY"
  fi
fi

if [[ "$BOT_READY" == "1" ]]; then
  printf 'Bot Telegram : AKTIF (kirim /start ke bot Anda)\n'
  printf 'Cek bot      : dns-vlessctl bot-status\n'
elif [[ "$INSTALL_NODE" == "1" ]]; then
  printf 'Bot Telegram : NONAKTIF (Mode Node — dikontrol dari Bot VPS Master)\n'
else
  printf 'Bot Telegram : BELUM AKTIF (belum diisi token/adminIds)\n'
  printf 'Aktifkan bot : nano /etc/dns-vless-server/bot.json\n'
  printf 'Lalu jalankan: systemctl enable --now dns-vless-bot\n'
fi

if [[ "$INSTALL_NODE" == "1" ]]; then
  JOIN_CODE=$("$CTL_BIN" join-code 2>/dev/null || true)
  printf '\n============================================================\n'
  printf 'JOIN CODE NODE MULTI-SERVER (TEMPEL DI BOT TELEGRAM MASTER)\n'
  printf '============================================================\n'
  if [[ -n "$JOIN_CODE" ]]; then
    printf '%s\n' "$JOIN_CODE"
  else
    printf 'Jalankan: sudo dns-vlessctl join-code\n'
  fi
  printf '%s\n' '------------------------------------------------------------'
  printf 'Buka Panel Admin Bot Master -> 🌐 Kelola Server -> ➕ Tambah Server\n'
  printf 'Pastikan port TCP 8089 terbuka di firewall provider VPS Node ini\n'
  printf '(di dalam OS sudah otomatis di-whitelist khusus IP VPS Master).\n'
  printf '============================================================\n'
fi
printf '\nPerintah cepat CLI:\n'
printf '  dns-vlessctl status\n'
printf "  dns-vlessctl ssl           (pasang / perbarui SSL Let's Encrypt Port 443)\n"
printf '  dns-vlessctl update        (update langsung dari GitHub tanpa pertanyaan)\n'
printf '  dns-vlessctl user-add budi 30 2 50\n'
printf '  dns-vlessctl user-list\n'
printf '============================================================\n'
