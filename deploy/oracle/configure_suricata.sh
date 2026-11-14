#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" -ne 0 ]]; then echo "Run this script with sudo." >&2; exit 1; fi
CONFIG=/etc/suricata/suricata.yaml
if [[ ! -f "$CONFIG" ]]; then echo "Suricata configuration not found: $CONFIG" >&2; exit 1; fi
IFACE="$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}')"
if [[ -z "$IFACE" ]]; then echo "Could not detect the primary network interface." >&2; exit 1; fi
BACKUP="$CONFIG.trustwall-backup.$(date -u +%Y%m%dT%H%M%SZ)"
cp -a "$CONFIG" "$BACKUP"
python3 - "$CONFIG" "$IFACE" <<'PY'
import re
import sys
from pathlib import Path
path = Path(sys.argv[1])
interface = sys.argv[2]
text = path.read_text(encoding="utf-8")
start = text.find("af-packet:")
if start < 0:
    raise SystemExit("The af-packet section is missing from suricata.yaml.")
section = text[start:]
match = re.search(r"(?m)^([ \t]*-[ \t]+interface:[ \t]*)[^\s#]+", section)
if match is None:
    raise SystemExit("No AF_PACKET interface entry was found.")
updated = section[:match.start()] + match.group(1) + interface + section[match.end():]
path.write_text(text[:start] + updated, encoding="utf-8")
print(f"Configured Suricata AF_PACKET interface: {interface}")
PY
if command -v suricata-update >/dev/null 2>&1; then
    suricata-update || echo "Warning: suricata-update did not complete; continuing with installed rules."
fi
suricata -T -c "$CONFIG"
systemctl enable --now suricata.service
systemctl restart suricata.service
if ! getent group suricata >/dev/null; then echo "The suricata group was not created by the package." >&2; exit 1; fi
usermod -aG suricata trustwall
printf '\nSuricata is configured on interface %s.\n' "$IFACE"
systemctl --no-pager --full status suricata.service | sed -n '1,12p'
