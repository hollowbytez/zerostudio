import atexit
import os
import resource
from pathlib import Path

TMPFS_MAGIC = 0x01021994
DEFAULT_RUNTIME_ROOT = Path("/dev/shm")
ENV_ALLOWLIST = ("PATH", "LANG", "USER", "HOME", "TMPDIR", "PYTHONDONTWRITEBYTECODE")


def scrub_environ(environ: dict | None = None) -> dict[str, str]:
    env = os.environ if environ is None else environ
    allowed = set(ENV_ALLOWLIST)
    for key in list(env.keys()):
        if key not in allowed and not key.startswith("ZEON_"):
            del env[key]
    return dict(env)
_RUNTIME_SUBDIRS = (
    "cache",
    "config",
    "cuda-cache",
    "data",
    "hf-home",
    "home",
    "mpl",
    "pycache",
    "tmp",
    "torch-home",
)


def is_tmpfs(
    path: str | Path,
    statvfs_fn=None,
    mounts_path: str | Path = "/proc/self/mounts",
) -> bool:
    if statvfs_fn is not None:
        try:
            return getattr(statvfs_fn(path), "f_type", 0) == TMPFS_MAGIC
        except OSError:
            return False
    target = str(Path(path))
    best: str | None = None
    best_type = ""
    try:
        lines = Path(mounts_path).read_text(errors="ignore").splitlines()
    except OSError:
        return False
    for line in lines:
        fields = line.split()
        if len(fields) < 3:
            continue
        mount_point = fields[1].replace("\\040", " ")
        if (target == mount_point or target.startswith(mount_point.rstrip("/") + "/")) and (best is None or len(mount_point) > len(best)):
            best = mount_point
            best_type = fields[2]
    return best_type == "tmpfs"


def zero_disk_environment(runtime_dir: Path) -> dict[str, str]:
    runtime = Path(runtime_dir)
    return {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPYCACHEPREFIX": str(runtime / "pycache"),
        "PYTHONHISTFILE": "/dev/null",
        "HISTFILE": "/dev/null",
        "PYTHONINSPECT": "0",
        "PYTHONNOUSERSITE": "1",
        "HOME": str(runtime / "home"),
        "XDG_CACHE_HOME": str(runtime / "cache"),
        "XDG_CONFIG_HOME": str(runtime / "config"),
        "XDG_DATA_HOME": str(runtime / "data"),
        "TMPDIR": str(runtime / "tmp"),
        "TEMP": str(runtime / "tmp"),
        "TMP": str(runtime / "tmp"),
        "CUDA_CACHE_PATH": str(runtime / "cuda-cache"),
        "TORCH_HOME": str(runtime / "torch-home"),
        "HF_HOME": str(runtime / "hf-home"),
        "MPLCONFIGDIR": str(runtime / "mpl"),
        "ZEON_WORKER_RUNTIME": str(runtime),
    }


def _is_symlink_path(path: Path) -> bool:
    try:
        return path.is_symlink()
    except OSError:
        return True


def cleanup_runtime_dir(runtime_dir: Path) -> None:
    root = Path(runtime_dir)
    if _is_symlink_path(root):
        raise RuntimeError(f"refusing to clean symlink runtime dir: {root}")
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dirnames[:] = [d for d in dirnames if not _is_symlink_path(Path(dirpath) / d)]
        for name in filenames:
            target = Path(dirpath) / name
            if _is_symlink_path(target):
                try:
                    target.unlink()
                except OSError:
                    continue
                continue
            try:
                data = bytearray(target.read_bytes())
                try:
                    from .scrubbing import wipe_buffer

                    wipe_buffer(data)
                finally:
                    del data
                target.unlink()
            except OSError:
                continue
        try:
            Path(dirpath).rmdir()
        except OSError:
            continue


def harden_process(
    runtime_root: str | Path = DEFAULT_RUNTIME_ROOT,
    runtime_name: str | None = None,
    *,
    require_tmpfs: bool = True,
    chdir: bool = True,
) -> Path:
    scrub_environ()
    root = Path(runtime_root)
    if require_tmpfs and not is_tmpfs(root):
        raise RuntimeError(f"refusing to run: {root} is not a tmpfs mount")
    name = runtime_name or f"zeon-worker-{os.getpid()}"
    runtime_dir = root / name
    if _is_symlink_path(runtime_dir):
        raise RuntimeError(f"refusing to run: runtime dir is a symlink: {runtime_dir}")
    if runtime_dir.exists():
        if not runtime_dir.is_dir():
            raise RuntimeError(f"refusing to run: runtime path is not a directory: {runtime_dir}")
    else:
        runtime_dir.mkdir(mode=0o700, parents=True)
    if _is_symlink_path(runtime_dir):
        raise RuntimeError(f"refusing to run: runtime dir is a symlink: {runtime_dir}")
    for subdir in _RUNTIME_SUBDIRS:
        sub_path = runtime_dir / subdir
        if _is_symlink_path(sub_path):
            raise RuntimeError(f"refusing to run: runtime subdir is a symlink: {sub_path}")
        sub_path.mkdir(mode=0o700, exist_ok=True)
        if _is_symlink_path(sub_path):
            raise RuntimeError(f"refusing to run: runtime subdir is a symlink: {sub_path}")
    os.environ.update(zero_disk_environment(runtime_dir))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if chdir:
        os.chdir(runtime_dir)
    atexit.register(cleanup_runtime_dir, runtime_dir)
    return runtime_dir
