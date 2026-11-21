"""Run all attack tests and verify that every evidence JSON file is created."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = ROOT / "evidence"
EXPECTED = [
    "t01_client_trust.json",
    "t02_coupons.json",
    "t03_input_handling.json",
    "t04_workflow.json",
    "t05_twofa_logic.json",
    "t06_keystroke.json",
    "t07_context_passkey.json",
    "t08_passwords.json",
    "t09_totp.json",
    "t10_recovery.json",
    "x01_csrf.json",
    "x02_xss_output.json",
    "x03_cookies_headers.json",
]


def main():
    cmd = [sys.executable, "-m", "pytest", "tests/attacks", "-v"]
    res = subprocess.run(cmd, cwd=str(ROOT))
    if res.returncode != 0:
        sys.exit(res.returncode)
    missing = [name for name in EXPECTED if not (EVIDENCE_DIR / name).exists()]
    if missing:
        print("Missing evidence files:", ", ".join(missing))
        sys.exit(1)
    print(f"\nAll {len(EXPECTED)} evidence files verified in {EVIDENCE_DIR}")


if __name__ == "__main__":
    main()
