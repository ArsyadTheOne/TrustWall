#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "ERROR: This directory is not a Git repository." >&2
    exit 1
fi

python3 - <<'PY'
import pathlib
import re
import subprocess
import sys

raw = subprocess.check_output(
    ["git", "ls-files", "-co", "--exclude-standard", "-z"]
)
paths = sorted({p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p})
allowed_templates = {".env.example", "deploy/oracle/trustwall-env.example"}
forbidden_path = re.compile(
    r"(^|/)(\.env($|\.)|id_rsa$|id_ed25519$|credentials(\.json)?$|"
    r"secrets?($|/)|\.ssh($|/)|.*\.(db|sqlite|sqlite3|pem|key|p12|pfx|crt|cer|der|jks|keystore|tfstate|tfvars)$)",
    re.IGNORECASE,
)
bad = [p for p in paths if p not in allowed_templates and forbidden_path.search(p)]
if bad:
    print("ERROR: Sensitive file paths are present in the publish set:")
    for path in bad:
        print(f"  - {path}")
    sys.exit(1)

# Detect a few high-confidence credential formats in publishable text files.
patterns = {
    "private-key block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
}
skipped = allowed_templates
findings = []
for name in paths:
    if name in skipped:
        continue
    path = pathlib.Path(name)
    try:
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        content = data.decode("utf-8", "ignore")
    except OSError:
        continue
    for label, pattern in patterns.items():
        if pattern.search(content):
            findings.append((name, label))
if findings:
    print("ERROR: Possible credentials detected. Review these paths before publishing:")
    for name, label in findings:
        print(f"  - {name}: {label}")
    sys.exit(1)

print(f"Publish-path check passed for {len(paths)} files.")
print("No blocked secret-file paths or high-confidence token patterns were detected.")
print("This is a guardrail, not a substitute for a full secret-history scan.")
PY

echo "Publication preflight: PASS"
