#!/bin/sh
set -eu
ROOT="${ZEROSTUDIO_HOME:-/usr/share/zerostudio}"
if [ -n "${APPDIR:-}" ] && [ -x "$APPDIR/zerostudio-desktop" ]; then
  exec "$APPDIR/zerostudio-desktop" "$@"
fi
for candidate in "$ROOT/zerostudio-desktop" "./zerostudio-desktop"; do
  if [ -x "$candidate" ]; then
    exec "$candidate" "$@"
  fi
done
if [ -x "$ROOT/harness-bridge" ] && ! curl -fsS "http://127.0.0.1:47831/health" >/dev/null 2>&1; then
  nohup "$ROOT/harness-bridge" >/tmp/zerostudio-harness.log 2>&1 &
fi
if [ -f "$ROOT/core-ui/apps/server/dist/bin.mjs" ]; then
  exec node "$ROOT/core-ui/apps/server/dist/bin.mjs" "$@"
fi
if [ -f "$ROOT/core-ui/apps/web/dist/index.html" ]; then
  exec python3 -m http.server 4173 --directory "$ROOT/core-ui/apps/web/dist"
fi
echo "ZeroStudio: no built UI found under $ROOT" >&2
echo "Build core-ui first (pnpm install && pnpm --filter @zerostudio/web build), then retry." >&2
exit 1
