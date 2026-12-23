#!/usr/bin/env bash
# dns-vless-hc-run — launcher ringan (exec) untuk dns-vless-hc-bin.
# Mode default "plain" menjalankan binary polos tanpa flag -mtu (100% identik v4.7).
# Mode "custom" menambahkan flag -mtu <512..1400> sesuai /etc/dns-vless-server/hc.env.
set -euo pipefail

if [[ $# -lt 5 ]]; then
  echo "Pemakaian: $0 <hc_bin> <hc_relay> <hc_key> <hc_domain> <hc_vless>" >&2
  exit 2
fi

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
