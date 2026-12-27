#!/usr/bin/env python3
"""Run every attack in order against a live SecurePay instance.

    python attack_out/run_all.py [http://127.0.0.1:8000]

Exits 0 if every attack was blocked or capped, 1 if any of them worked, and 2 if any
ended without a clear answer or there is no server.
"""
import pathlib
import subprocess
import sys
from collections import Counter

from _common import BASE, LABELS, preflight

HERE = pathlib.Path(__file__).resolve().parent

preflight()
results = []
for script in sorted(HERE.glob("0*.py")):
    done = subprocess.run([sys.executable, str(script), BASE], cwd=HERE)
    results.append((script.name, LABELS.get(done.returncode, "ERROR")))
    print(flush=True)

print("=" * 74)
print("  SUMMARY")
print("=" * 74)
for name, label in results:
    print(f"  [{label:9}]  {name}")

counts = Counter(label for _, label in results)
print(f"\n  {len(results)} attacks on {BASE}: "
      + ", ".join(f"{count} {label}" for label, count in counts.items()))
if counts["ERROR"]:
    print("  An error proves nothing either way.")
sys.exit(1 if counts["EXPLOITED"] else 2 if counts["ERROR"] else 0)
