#!/usr/bin/env bash
# dns-vless-1ft-run — launcher ringan (exec) untuk dns-vless-1ft-bin (1FTunnel sc-fast22).
# Membaca parameter terisolasi dari /etc/dns-vless-server/1ft.env (dan opsional
# FT_GOMEMLIMIT_MB dari /etc/dns-vless-server/resources.env, default tetap 192MiB)
# tanpa pernah menyentuh Server Utama maupun HTTP Custom (hc.env / tuning.json).
set -euo pipefail

if [[ $# -lt 5 ]]; then
  echo "Pemakaian: $0 <ft_bin> <ft_relay> <ft_key> <ft_domain> <ft_vless>" >&2
  exit 2
fi

FT_BIN="$1"
FT_RELAY="$2"
FT_KEY="$3"
FT_DOMAIN="$4"
FT_VLESS="$5"
FT_ENV="/etc/dns-vless-server/1ft.env"
RES_ENV="/etc/dns-vless-server/resources.env"

FT_MTU="1232"
FT_RECORD_QUEUE="2048"
FT_KCP_WINDOW="2048"
FT_KCP_INTERVAL="10"
FT_KCP_ACK_NODELAY="1"
FT_UDP_RCVBUF="2097152"
FT_APP_LOCK="off"
FT_GOMEMLIMIT_MB="192"

if [[ -f "$FT_ENV" ]]; then
  while IFS='=' read -r raw_k raw_v; do
    k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
    v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
    case "$k" in
      FT_MTU)             FT_MTU="$v" ;;
      FT_RECORD_QUEUE)    FT_RECORD_QUEUE="$v" ;;
      FT_KCP_WINDOW)      FT_KCP_WINDOW="$v" ;;
      FT_KCP_INTERVAL)    FT_KCP_INTERVAL="$v" ;;
      FT_KCP_ACK_NODELAY) FT_KCP_ACK_NODELAY="$v" ;;
      FT_UDP_RCVBUF)      FT_UDP_RCVBUF="$v" ;;
      FT_APP_LOCK)        FT_APP_LOCK="$(printf '%s' "$v" | tr '[:upper:]' '[:lower:]')" ;;
    esac
  done < "$FT_ENV"
fi

if [[ -f "$RES_ENV" ]]; then
  while IFS='=' read -r raw_k raw_v; do
    k="$(printf '%s' "$raw_k" | tr -d ' \t\r')"
    v="$(printf '%s' "$raw_v" | tr -d ' \t\r"'\''')"
    if [[ "$k" == "FT_GOMEMLIMIT_MB" && "$v" =~ ^[0-9]+$ ]] && (( v >= 1 )); then
      FT_GOMEMLIMIT_MB="$v"
    fi
  done < "$RES_ENV"
fi

if ! [[ "$FT_MTU" =~ ^[0-9]+$ ]] || (( FT_MTU < 1 )); then
  FT_MTU="1232"
elif (( FT_MTU < 400 )); then
  FT_MTU="400"
fi
if ! [[ "$FT_RECORD_QUEUE" =~ ^[0-9]+$ ]] || (( FT_RECORD_QUEUE < 1 )); then
  FT_RECORD_QUEUE="2048"
fi
if ! [[ "$FT_KCP_WINDOW" =~ ^[0-9]+$ ]] || (( FT_KCP_WINDOW < 1 )); then
  FT_KCP_WINDOW="2048"
fi
if ! [[ "$FT_KCP_INTERVAL" =~ ^[0-9]+$ ]] || (( FT_KCP_INTERVAL < 1 )); then
  FT_KCP_INTERVAL="10"
fi
if [[ "$FT_KCP_ACK_NODELAY" != "0" && "$FT_KCP_ACK_NODELAY" != "1" ]]; then
  FT_KCP_ACK_NODELAY="1"
fi
if ! [[ "$FT_UDP_RCVBUF" =~ ^[0-9]+$ ]]; then
  FT_UDP_RCVBUF="2097152"
fi

export SLOWDNS_KCP_WINDOW="$FT_KCP_WINDOW"
export SLOWDNS_KCP_INTERVAL="$FT_KCP_INTERVAL"
export SLOWDNS_KCP_ACK_NODELAY="$FT_KCP_ACK_NODELAY"
export SLOWDNS_UDP_RCVBUF="$FT_UDP_RCVBUF"
export GOGC="300"
export GOMEMLIMIT="${FT_GOMEMLIMIT_MB}MiB"

if [[ "$FT_APP_LOCK" == "on" || "$FT_APP_LOCK" == "1" || "$FT_APP_LOCK" == "true" ]]; then
  export SLOWDNS_APP_LOCK="on"
else
  unset SLOWDNS_APP_LOCK || true
fi

exec "$FT_BIN" -udp "$FT_RELAY" -privkey-file "$FT_KEY" -mtu "$FT_MTU" -record-queue "$FT_RECORD_QUEUE" "$FT_DOMAIN" "$FT_VLESS"
