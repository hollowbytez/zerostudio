#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
WITH_CUDA=0
INSTALL_FIREWALL=0
INSTALL_UNITS=0
FORCE=0

for arg in "$@"; do
  case "$arg" in
    --with-cuda) WITH_CUDA=1 ;;
    --install-firewall) INSTALL_FIREWALL=1 ;;
    --install-units) INSTALL_UNITS=1 ;;
    --force) FORCE=1 ;;
    --help|-h)
      echo "usage: setup-cachyos.sh [--with-cuda] [--install-firewall] [--install-units] [--force]"
      exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-}" in
    cachyos|arch) ;;
    *)
      if [[ "$FORCE" -ne 1 ]]; then
        echo "expected CachyOS or Arch Linux (ID=${ID:-unknown}); pass --force to override" >&2
        exit 1
      fi
      ;;
  esac
fi

SUDO=""
if [[ "$EUID" -ne 0 ]]; then
  SUDO="sudo"
fi

packages=(rust cargo maturin openssh wireguard-tools nftables python python-pip base-devel git)
if [[ "$WITH_CUDA" -eq 1 ]]; then
  packages+=(cuda cudnn)
fi

$SUDO pacman -Sy --needed --noconfirm "${packages[@]}"

for command_name in rustc cargo maturin nft wg sshd git; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "required command not found after install: $command_name" >&2
    exit 1
  }
done

VENV_DIR="${ZEON_VENV_DIR:-$ROOT/.venv}"
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m pip install --upgrade pip wheel setuptools

if [[ -f "$ROOT/crypto-core/pyproject.toml" ]]; then
  "$VENV_DIR/bin/python" -m pip install "$ROOT/crypto-core"
elif [[ -f "$ROOT/crypto-core/Cargo.toml" ]]; then
  if [[ ! -x "$VENV_DIR/bin/maturin" ]]; then
    "$VENV_DIR/bin/python" -m pip install maturin
  fi
  VIRTUAL_ENV="$VENV_DIR" "$VENV_DIR/bin/maturin" develop \
    --manifest-path "$ROOT/crypto-core/Cargo.toml"
else
  echo "warning: no buildable crypto-core/pyproject.toml or Cargo.toml found; skipping crypto-core install" >&2
fi

if [[ -f "$ROOT/worker-ram/pyproject.toml" ]]; then
  "$VENV_DIR/bin/python" -m pip install --no-deps -e "$ROOT/worker-ram"
fi

if [[ "$INSTALL_FIREWALL" -eq 1 ]]; then
  nft -c -f "$ROOT/deploy/nftables-loopback.conf"
  if [[ -f /etc/nftables.conf ]]; then
    $SUDO cp /etc/nftables.conf "/etc/nftables.conf.bak.$(date +%Y%m%d%H%M%S)"
  fi
  $SUDO install -m 0644 "$ROOT/deploy/nftables-loopback.conf" /etc/nftables.conf
  $SUDO systemctl enable --now nftables.service
fi

if [[ "$INSTALL_UNITS" -eq 1 ]]; then
  install -D -m 0644 "$ROOT"/deploy/systemd/user/*.service \
    "$HOME/.config/systemd/user/"
  systemctl --user daemon-reload
  systemctl --user enable zeon-worker.service zeon-client.service
  echo "note: zeon-pq-tunnel.service is installed but not enabled; create a WireGuard config first" >&2
fi

"$VENV_DIR/bin/python" -c "import zeon_worker; print('zeon_worker', zeon_worker.__version__)"
echo "setup complete: $VENV_DIR"
echo "worker launch: $ROOT/deploy/launch-worker-shm.sh --mode A --host 127.0.0.1 --port 17431"
