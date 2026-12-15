#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-up}"
WG_CONFIG="${ZEON_WG_CONFIG:-$HOME/.config/wireguard/zeon-pq.conf}"

case "$ACTION" in
  up|down) ;;
  *)
    echo "usage: pq-tunnel.sh <up|down>" >&2
    exit 2
    ;;
esac

if [[ ! -r "$WG_CONFIG" ]]; then
  echo "WireGuard config not readable: $WG_CONFIG" >&2
  exit 1
fi

if [[ "$EUID" -eq 0 ]] || [[ "${ZEON_WG_NO_PKEXEC:-0}" == "1" ]]; then
  exec wg-quick "$ACTION" "$WG_CONFIG"
fi

exec pkexec wg-quick "$ACTION" "$WG_CONFIG"
