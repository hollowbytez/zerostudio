# Zeon Deployment (`deploy/`)

CachyOS host setup, loopback-only firewall, RAM-only launch, and
`systemd --user` units for the worker, the PQ tunnel, and the local client.

## Files

| Path | Purpose |
|------|---------|
| `setup-cachyos.sh` | Installs `pacman` deps (`rust`, `cargo`, `maturin`, `openssh`, `wireguard-tools`, `nftables`, `python`, `python-pip`, `base-devel`, `git`; `--with-cuda` adds `cuda`, `cudnn`), builds `crypto-core/` and `worker-ram/` into `$ROOT/.venv`, and optionally installs the firewall (`--install-firewall`) and user units (`--install-units`). |
| `launch-worker-shm.sh` | Zero-disk launcher: verifies `/dev/shm` is tmpfs, `ulimit -c 0`, sets `PYTHONDONTWRITEBYTECODE=1`, `HISTFILE=/dev/null`, `PYTHONHISTFILE=/dev/null`, points `TMPDIR`/`CUDA_CACHE_PATH`/`TORCH_HOME`/HF and XDG caches at `/dev/shm/zeon-worker/…` (mode `0700`, `umask 077`), then `exec`s the worker. |
| `pq-tunnel.sh` | `wg-quick up/down` wrapper for the PQ (WireGuard) tunnel config (`ZEON_WG_CONFIG`, default `~/.config/wireguard/zeon-pq.conf`); uses `pkexec` when not already root. |
| `nftables-loopback.conf` | Loopback-only ruleset (below). |
| `systemd/user/zeon-worker.service` | Hardened `--user` worker unit (launches via `launch-worker-shm.sh`, port `17431`). |
| `systemd/user/zeon-pq-tunnel.service` | `--user` tunnel unit (`pq-tunnel.sh up`, `RemainAfterExit=yes`). |
| `systemd/user/zeon-client.service` | `--user` local-client unit: one-shot attestation probe against the loopback worker. Replace `ExecStart` via a drop-in (`systemctl --user edit zeon-client.service`) with the real client-cachyos binary. |

## Usage

```bash
deploy/setup-cachyos.sh --install-units            # deps + venv + units
deploy/setup-cachyos.sh --with-cuda --install-firewall --install-units
systemctl --user enable --now zeon-pq-tunnel.service zeon-worker.service zeon-client.service
deploy/launch-worker-shm.sh --mode A --host 127.0.0.1 --port 17431 --worker-config ~/.config/zeon/worker-config.json --vault-file ~/.config/zeon/worker.vault --vault-password-file ~/.config/zeon/worker-password.bin --job-context-file ~/.config/zeon/job.json --weight-manifest ~/.config/zeon/weights.json --weight-root ~/.config/zeon   # manual launch
```

Units assume the repo lives at `~/Documents/ZeonEncryption`. From anywhere
else, add a drop-in overriding `ExecStart=`/`PYTHONPATH=`. Per-unit
environment overrides load from `~/.config/zeon/{worker,client,tunnel}.env`
where referenced.

## Firewall (`nftables-loopback.conf`)

`table inet zeon_loopback`, default-drop on input/forward/output:

- input: accept loopback and `established,related`; drop invalid; log+drop the rest;
- forward: drop everything;
- output: accept loopback destinations and `established,related`, and traffic
  on the `zeon-pq*` tunnel interface; log+drop everything else.

This is deliberately strict for a dedicated untrusted worker host: outbound
traffic must leave via the PQ tunnel or loopback, never directly. Validate
before installing with `nft -c -f deploy/nftables-loopback.conf`. The setup
script only installs it with `--install-firewall` (backing up any existing
`/etc/nftables.conf` first) because the output policy will break hosts that
rely on direct egress.

## Hardening notes and limits

- `--user` units cannot be sandboxed as strongly as system units
  (ArchWiki: *Systemd/Sandboxing*); the units therefore combine the
  directives that do apply (`NoNewPrivileges`, `PrivateTmp`, `LimitCORE=0`,
  `UMask=0077`, `LockPersonality`, `RestrictRealtime`, `ProtectHome=read-only`
  on the worker) with the worker's own tmpfs relocation and loopback bound.
  The tunnel unit intentionally omits `NoNewPrivileges` because `pkexec`
  must be able to gain rights for `wg-quick`; on a headless host pre-authorize
  that `pkexec` rule or run the tunnel as a system unit instead.
- `/dev/shm` is mounted `nosuid,nodev` by systemd; add `noexec` via
  `/etc/fstab` (`tmpfs /dev/shm tmpfs defaults,nosuid,nodev,noexec 0 0`) for
  defence in depth. The launcher verifies the tmpfs type either way.
- `setup-cachyos.sh` skips the `crypto-core` build with a warning if neither
  `crypto-core/pyproject.toml` nor `crypto-core/Cargo.toml` exists yet.
