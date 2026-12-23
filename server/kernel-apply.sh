#!/usr/bin/env bash
# dns-vless-kernel-apply — helper root pasif untuk menerapkan 3 profil Kernel Sysctl
# dari menu Admin Bot Telegram (Tuning Performa -> Kernel Sysctl):
#   - default : Default Ubuntu (Tanpa File sysctl) — cubic, fq_codel, buffer 208 KB
#   - ideal   : Setelan Ideal (Sweet Spot)         — bbr, fq, default 208 KB / max 8 MB
#   - hard    : Setelan Hard (Tuning Lama v5.2)    — bbr, fq, default 4 MB / max 16 MB
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

KERNEL_ENV="/etc/dns-vless-server/kernel.env"
SYSCTL_FILE="/etc/sysctl.d/99-slowdns-kernel.conf"
LEGACY_SYSCTL="/etc/sysctl.d/99-slowdns-tuning.conf"
MANUAL_SAFE_SYSCTL="/etc/sysctl.d/99-slowdns-safe.conf"

if [[ ! -f "$KERNEL_ENV" || -L "$KERNEL_ENV" ]]; then
  exit 0
fi

PROFILE=""
while IFS='=' read -r raw_k raw_v; do
  k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
  v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
  if [[ "$k" == "KERNEL_PROFILE" ]]; then
    PROFILE="$v"
  fi
done < "$KERNEL_ENV"

write_sysctl_atomic() {
  local content="$1"
  local tmp
  tmp="$(mktemp /etc/sysctl.d/.99-slowdns-kernel.XXXXXX)"
  chmod 644 "$tmp"
  printf '%s\n' "$content" > "$tmp"
  mv -f "$tmp" "$SYSCTL_FILE"
}

case "$PROFILE" in
  default)
    rm -f "$SYSCTL_FILE" "$LEGACY_SYSCTL" "$MANUAL_SAFE_SYSCTL"
    sysctl -w \
      net.core.default_qdisc=fq_codel \
      net.ipv4.tcp_congestion_control=cubic \
      net.core.rmem_default=212992 \
      net.core.wmem_default=212992 \
      net.core.rmem_max=212992 \
      net.core.wmem_max=212992 >/dev/null 2>&1 || true
    ;;
  ideal)
    rm -f "$LEGACY_SYSCTL" "$MANUAL_SAFE_SYSCTL"
    modprobe tcp_bbr 2>/dev/null || true
    write_sysctl_atomic "# DNS-VLESS Kernel Profile: ideal (Setelan Ideal / Sweet Spot)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_default = 212992
net.core.wmem_default = 212992
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608"
    sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1 || true
    ;;
  hard)
    rm -f "$LEGACY_SYSCTL" "$MANUAL_SAFE_SYSCTL"
    modprobe tcp_bbr 2>/dev/null || true
    write_sysctl_atomic "# DNS-VLESS Kernel Profile: hard (Setelan Hard)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216"
    sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1 || true
    ;;
  *)
    exit 0
    ;;
esac
