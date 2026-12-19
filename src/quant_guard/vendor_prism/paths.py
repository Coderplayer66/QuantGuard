from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
RUNTIME = ROOT / ".runtime"
LOGS_DIR = RUNTIME / "logs"
KILL_SWITCH_PATH = RUNTIME / "KILL_SWITCH"
