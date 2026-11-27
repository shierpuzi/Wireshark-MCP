"""Run every offline self-check for @dsh-wireshark/plugin and print one transcript.

Dev-only (not in `package.json` `files`). Reproduces the transcript quoted in
`SELF-CHECK.md` and the last section of `docs/DETAIL.md`:

    python run-selfcheck.py

Exit code 0 means all three mandatory checks plus the behavior harness passed.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
steps = [
    ("1. JavaScript syntax: node --check index.js", ["node", "--check", "index.js"]),
    ("2. JavaScript syntax: node --check selfcheck.mjs", ["node", "--check", "selfcheck.mjs"]),
    ("3. YAML and JSON parse: python check-manifests.py", [sys.executable, "check-manifests.py"]),
    ("4. Behavior harness: node selfcheck.mjs", ["node", "selfcheck.mjs"]),
]

failures = 0
for label, argv in steps:
    print(f"### {label}")
    print(f"$ {' '.join(argv)}")
    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    for stream in (proc.stdout, proc.stderr):
        text = (stream or "").rstrip()
        if text:
            print(text)
    print(f"[exit code: {proc.returncode}]")
    print()
    if proc.returncode != 0:
        failures += 1

print(f"### summary: {len(steps)} steps, {failures} failed")
sys.exit(1 if failures else 0)
