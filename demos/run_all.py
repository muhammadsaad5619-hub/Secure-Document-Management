"""
demos/run_all.py  --  run the 7 attack demos one after another  [Member B]

    python demos/run_all.py

Each demo saves its output to docs/evidence/<n>_<name>.txt.
Exit code 0 means every demo's checks passed.
"""
import subprocess
import sys
from pathlib import Path

DEMOS = [
    "demo_unauthorized_access.py",
    "demo_id_manipulation.py",
    "demo_storage_exposure.py",
    "demo_tamper.py",
    "demo_privilege_misuse.py",
    "demo_revocation.py",
    "demo_audit_tamper.py",
]

here = Path(__file__).resolve().parent
results = {}
for script in DEMOS:
    results[script] = subprocess.run([sys.executable, str(here / script)], cwd=here).returncode
    print()

print("SUMMARY")
for script, code in results.items():
    print(f"  {'PASS' if code == 0 else 'FAIL'}  {script}")
sys.exit(1 if any(results.values()) else 0)
