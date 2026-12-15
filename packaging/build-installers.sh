#!/bin/bash
set -eu
ZS="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$ZS/packaging/stage"
DIST="$ZS/dist"
mkdir -p "$STAGE" "$DIST"
rm -rf "$STAGE"
mkdir -p "$STAGE/core-ui/apps/web" "$STAGE/core-ui/apps/server" "$STAGE/privacy-core" "$STAGE/harness-engine" "$STAGE/zero-engine"
install -m755 "$ZS/packaging/zerostudio-launcher.sh" "$STAGE/zerostudio"
if [ -f "$ZS/core-ui/apps/server/dist/bin.mjs" ]; then
  mkdir -p "$STAGE/core-ui/apps/server/dist"
  cp -a "$ZS/core-ui/apps/server/dist/." "$STAGE/core-ui/apps/server/dist/"
  printf '#!/bin/sh\nexec node "%s/core-ui/apps/server/dist/bin.mjs" "$@"\n' "/usr/share/zerostudio" > "$STAGE/zero"
  chmod +x "$STAGE/zero"
else
  printf '#!/bin/sh\necho "zero CLI requires a built core-ui server (pnpm --filter zero build)" >&2\nexit 1\n' > "$STAGE/zero"
  chmod +x "$STAGE/zero"
fi
if [ -d "$ZS/core-ui/apps/web/dist" ]; then
  cp -a "$ZS/core-ui/apps/web/dist" "$STAGE/core-ui/apps/web/dist"
fi
for f in README.md NOTICE THIRD_PARTY_LICENSES.md LEGAL.md UPSTREAM_VERSIONS.md LICENSE-MIT LICENSE-APACHE; do
  cp "$ZS/$f" "$STAGE/$f"
done
cp "$ZS/packaging/zerostudio.desktop" "$STAGE/zerostudio.desktop"
BRAND="$ZS/core-ui/assets/prod/zerostudio-black-web-icon-512x512.png"
cp "$BRAND" "$STAGE/icon-512x512.png"
cp "$BRAND" "$STAGE/zerostudio.png"
for d in crypto-core contracts worker-ram client-cachyos redteam-suite; do
  rsync -a --exclude='target' --exclude='.venv' --exclude='__pycache__' --exclude='.pytest_cache' "$ZS/privacy-core/$d" "$STAGE/privacy-core/"
done
rsync -a --exclude='__pycache__' --exclude='target' --exclude='build' --exclude='upstream/build' "$ZS/harness-engine/" "$STAGE/harness-engine/"
for bin_src in "$ZS/harness-engine/harness-bridge/target/release/harness-bridge" "$ZS/harness-engine/harness-bridge/target/debug/harness-bridge"; do
  if [ -x "$bin_src" ]; then cp "$bin_src" "$STAGE/harness-bridge"; break; fi
done
for bin_src in "$ZS/zero-engine/zero-engine-ctl/target/release/zero-engine-ctl" "$ZS/zero-engine/zero-engine-ctl/target/debug/zero-engine-ctl"; do
  if [ -x "$bin_src" ]; then cp "$bin_src" "$STAGE/zero-engine-ctl"; break; fi
done
for bin_src in "$ZS/zero-engine/gguf-inspect/target/release/gguf_inspect" "$ZS/zero-engine/gguf-inspect/target/debug/gguf_inspect"; do
  if [ -x "$bin_src" ]; then cp "$bin_src" "$STAGE/gguf_inspect"; break; fi
done
if [ -x "$ZS/zero-engine/upstream/build/bin/llama-server" ]; then
  cp "$ZS/zero-engine/upstream/build/bin/llama-server" "$STAGE/zero-engine-server"
fi
echo "staged: $STAGE"
ls -la "$STAGE"
cd "$ZS/packaging"
rm -rf src pkg zerostudio-*.pkg.tar.zst
makepkg --noconfirm --nodeps --skipinteg 2>&1 | tail -20
for pkg in zerostudio-*.pkg.tar.zst; do
  if [ -f "$pkg" ]; then cp "$pkg" "$DIST/"; echo "arch package: $DIST/$pkg"; fi
done
python3 - "$ZS" "$DIST" << 'PY'
import io, os, sys, tarfile, time, gzip
zs, dist = sys.argv[1], sys.argv[2]
stage = os.path.join(zs, "packaging/stage")
def tar_gz(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, mode in members:
            info = tarfile.TarInfo(name)
            info.size = len(data); info.mode = mode; info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()
data_members = []
for root, dirs, files in os.walk(stage):
    dirs.sort()
    for fn in sorted(files):
        p = os.path.join(root, fn)
        rel = os.path.relpath(p, stage)
        with open(p, "rb") as fh: data = fh.read()
        mode = 0o755 if os.access(p, os.X_OK) else 0o644
        data_members.append((f"./usr/share/zerostudio/{rel}", data, mode))
data_members.append(("./usr/bin/zerostudio", b"#!/bin/sh\nexec /usr/share/zerostudio/zerostudio \"$@\"\n", 0o755))
data_members.append(("./usr/bin/zero", b"#!/bin/sh\nexec /usr/share/zerostudio/zero \"$@\"\n", 0o755))
with open(os.path.join(stage, "zerostudio.desktop"), "rb") as fh:
    data_members.append(("./usr/share/applications/zerostudio.desktop", fh.read(), 0o644))
with open(os.path.join(stage, "icon-512x512.png"), "rb") as fh:
    png = fh.read()
data_members.append(("./usr/share/icons/hicolor/512x512/apps/zerostudio.png", png, 0o644))
control = (
    "Package: zerostudio\nVersion: 0.1.16-1\nSection: devel\nPriority: optional\n"
    "Architecture: amd64\nMaintainer: ZeroStudio contributors\n"
    "Description: ZeroStudio coding-agent workspace (unofficial independent fork)\n"
    " Unofficial independent project built on the MIT-licensed T3 Code source.\n"
    " Not affiliated with or endorsed by T3 Tools, Inc.\n"
).encode()
data_tar = tar_gz(data_members)
control_tar = tar_gz([("./control", control, 0o644)])
def ar_member(name, data):
    header = f"{name:<16}{0:<12}{0:<6}{0:<6}100644  {len(data):<10}`\n".encode()
    pad = b"\n" if len(data) % 2 else b""
    return header + data + pad
deb = b"!<arch>\n" + ar_member("debian-binary", b"2.0\n") + ar_member("control.tar.gz", control_tar) + ar_member("data.tar.gz", data_tar)
out = os.path.join(dist, "zerostudio_0.1.16-1_amd64.deb")
with open(out, "wb") as fh: fh.write(deb)
print(f"deb package: {out} ({len(deb)} bytes)")
PY
for artifact in "$ZS"/core-ui/release/ZeroStudio-*.AppImage "$ZS"/core-ui/release/ZeroStudio-*.deb; do
  if [ -f "$artifact" ]; then cp "$artifact" "$DIST/"; echo "upstream desktop artifact: $DIST/$(basename "$artifact")"; fi
done
if ! ls "$DIST"/ZeroStudio-*.AppImage >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
  TOOL=${TMPDIR:-/tmp}/zerostudio-tools/appimagetool-x86_64.AppImage
  if [ ! -x "$TOOL" ]; then
    curl -fsSL -o "$TOOL" "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage" || true
    chmod +x "$TOOL" 2>/dev/null || true
  fi
  if [ -x "$TOOL" ]; then
    APPDIR="$ZS/packaging/AppDir"
    rm -rf "$APPDIR"
    mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/zerostudio"
    cp -a "$STAGE/." "$APPDIR/usr/share/zerostudio/"
    cp "$STAGE/zerostudio" "$APPDIR/AppRun"
    chmod +x "$APPDIR/AppRun"
    cp "$STAGE/zerostudio.desktop" "$APPDIR/zerostudio.desktop"
    cp "$STAGE/icon-512x512.png" "$APPDIR/icon.png"
    cp "$STAGE/icon-512x512.png" "$APPDIR/zerostudio.png"
    ln -sf icon.png "$APPDIR/.DirIcon"
    mkdir -p "${TMPDIR:-/tmp}/zerostudio-tools"; (cd "${TMPDIR:-/tmp}/zerostudio-tools" && "$TOOL" --appimage-extract >/dev/null 2>&1 || true)
    EXTRACTED=${TMPDIR:-/tmp}/zerostudio-tools/squashfs-root/AppRun
    if [ -x "$EXTRACTED" ]; then
      ARCH=x86_64 "$EXTRACTED" "$APPDIR" "$DIST/ZeroStudio.AppImage" 2>&1 | tail -5 || true
    fi
    if [ -f "$DIST/ZeroStudio.AppImage" ]; then chmod +x "$DIST/ZeroStudio.AppImage"; echo "appimage: $DIST/ZeroStudio.AppImage"; fi
  fi
fi
ls -lh "$DIST" || true
