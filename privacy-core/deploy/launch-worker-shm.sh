#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SHM_ROOT="${ZEON_SHM_ROOT:-/dev/shm}"
RUNTIME_DIR="$SHM_ROOT/zeon-worker"

if command -v findmnt >/dev/null 2>&1; then
  FSTYPE="$(findmnt -n -o FSTYPE "$SHM_ROOT" 2>/dev/null || true)"
  if [[ "$FSTYPE" != "tmpfs" && "${ZEON_ALLOW_NON_TMPFS:-0}" != "1" ]]; then
    echo "refusing to launch: $SHM_ROOT is not a tmpfs mount (FSTYPE=${FSTYPE:-unknown})" >&2
    exit 1
  fi
fi

if [[ -L "$RUNTIME_DIR" ]]; then
  echo "refusing to launch: $RUNTIME_DIR is a symlink" >&2
  exit 1
fi

KEEP_ENV=()
for _v in PATH LANG LC_ALL USER LOGNAME TZ; do
  if [[ -n "${!_v:-}" ]]; then
    KEEP_ENV+=("$_v=${!_v}")
  fi
done
while IFS= read -r _k; do
  case "$_k" in
    ZEON_*) KEEP_ENV+=("$_k=${!_k}") ;;
  esac
done < <(compgen -e)
export PYTHON_BIN="${PYTHON_BIN:-python3}"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT/.venv/bin/python"
fi

umask 077
ulimit -c 0

export PYTHONDONTWRITEBYTECODE=1
export PYTHONPYCACHEPREFIX="$RUNTIME_DIR/pycache"
export PYTHONHISTFILE=/dev/null
export HISTFILE=/dev/null
export PYTHONINSPECT=0
export PYTHONNOUSERSITE=1
export HOME="$RUNTIME_DIR/home"
export XDG_CACHE_HOME="$RUNTIME_DIR/cache"
export XDG_CONFIG_HOME="$RUNTIME_DIR/config"
export XDG_DATA_HOME="$RUNTIME_DIR/data"
export TMPDIR="$RUNTIME_DIR/tmp"
export TEMP="$RUNTIME_DIR/tmp"
export TMP="$RUNTIME_DIR/tmp"
export CUDA_CACHE_PATH="$RUNTIME_DIR/cuda-cache"
export TORCH_HOME="$RUNTIME_DIR/torch-home"
export HF_HOME="$RUNTIME_DIR/hf-home"
export MPLCONFIGDIR="$RUNTIME_DIR/mpl"

for subdir in cache config cuda-cache data hf-home home mpl pycache tmp torch-home; do
  if [[ -L "$RUNTIME_DIR/$subdir" ]]; then
    echo "refusing to launch: $RUNTIME_DIR/$subdir is a symlink" >&2
    exit 1
  fi
  mkdir -p "$RUNTIME_DIR/$subdir"
done

PYTHONPATH_VALUE="$ROOT/worker-ram/src:$ROOT/crypto-core/src${PYTHONPATH:+:$PYTHONPATH}"

cd "$RUNTIME_DIR"
if [[ $# -eq 0 ]]; then
  set -- --mode A --host 127.0.0.1 --port 17431
fi
exec env -i "${KEEP_ENV[@]}" \
  PYTHONDONTWRITEBYTECODE=1 \
  PYTHONPYCACHEPREFIX="$RUNTIME_DIR/pycache" \
  PYTHONHISTFILE=/dev/null HISTFILE=/dev/null PYTHONINSPECT=0 PYTHONNOUSERSITE=1 \
  HOME="$RUNTIME_DIR/home" XDG_CACHE_HOME="$RUNTIME_DIR/cache" \
  XDG_CONFIG_HOME="$RUNTIME_DIR/config" XDG_DATA_HOME="$RUNTIME_DIR/data" \
  TMPDIR="$RUNTIME_DIR/tmp" TEMP="$RUNTIME_DIR/tmp" TMP="$RUNTIME_DIR/tmp" \
  CUDA_CACHE_PATH="$RUNTIME_DIR/cuda-cache" TORCH_HOME="$RUNTIME_DIR/torch-home" \
  HF_HOME="$RUNTIME_DIR/hf-home" MPLCONFIGDIR="$RUNTIME_DIR/mpl" \
  PYTHONPATH="$PYTHONPATH_VALUE" ZEON_RUNTIME_DIR="$RUNTIME_DIR" \
  "$PYTHON_BIN" -B -m zeon_worker "$@"
