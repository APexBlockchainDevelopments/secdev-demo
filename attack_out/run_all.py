#!/usr/bin/env python3
"""Run every exploit in order against a live SecurePay instance.

    python attack_out/run_all.py [http://127.0.0.1:8000]

Exit code is the number of exploits that failed to reproduce.
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"

scripts = sorted(p for p in HERE.glob("*.py")
                 if p.name[0].isdigit())

results = []
for script in scripts:
    proc = subprocess.run([sys.executable, str(script), TARGET],
                          cwd=HERE, capture_output=True, text=True)
    sys.stdout.write(proc.stdout)
    if proc.stderr.strip():
        sys.stderr.write(proc.stderr)
    results.append((script.name, proc.returncode == 0))
    print()

print("=" * 74)
print("  SUMMARY")
print("=" * 74)
for name, ok in results:
    print(f"  [{'EXPLOITED    ' if ok else 'NOT REPRODUCED'}]  {name}")
failed = sum(1 for _, ok in results if not ok)
print(f"\n  {len(results) - failed}/{len(results)} exploits reproduced against {TARGET}")
sys.exit(failed)
