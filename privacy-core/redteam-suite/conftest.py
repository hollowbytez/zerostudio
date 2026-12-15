import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "client-cachyos" / "src"))
sys.path.insert(0, str(ROOT / "worker-ram" / "src"))
for candidate in sorted((ROOT / "crypto-core" / ".venv" / "lib").glob("python*/site-packages")):
    sys.path.insert(0, str(candidate))
