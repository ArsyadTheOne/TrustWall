#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT_SOURCE="$PROJECT_ROOT/deploy/systemd/user/trustwall-cloud-sensor.service"
EXAMPLE_ENV="$PROJECT_ROOT/deploy/systemd/user/cloud-sensor.env.example"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/trustwall"
ENV_FILE="$CONFIG_DIR/cloud-sensor.env"

if [[ ! -x "$PROJECT_ROOT/.venv/bin/python" ]]; then
    echo "Python virtual environment is missing: $PROJECT_ROOT/.venv" >&2
    exit 1
fi

if [[ ! -r /var/log/suricata/eve.json ]]; then
    echo "Cannot read /var/log/suricata/eve.json. Check that Suricata is running and the current user can read EVE JSON." >&2
    exit 1
fi

install -d -m 0700 "$CONFIG_DIR" "$UNIT_DIR"
if [[ ! -f "$ENV_FILE" ]]; then
    install -m 0600 "$EXAMPLE_ENV" "$ENV_FILE"
    echo "Created $ENV_FILE from the example."
else
    chmod 0600 "$ENV_FILE"
fi

install -m 0644 "$UNIT_SOURCE" "$UNIT_DIR/trustwall-cloud-sensor.service"
systemctl --user daemon-reload

if grep -Eq 'YOUR_CLOUD_HOSTNAME|REPLACE_WITH_CLOUD_INGEST_TOKEN' "$ENV_FILE"; then
    echo "Edit $ENV_FILE with the cloud HTTPS hostname and ingest token, then run this script again."
    exit 2
fi

if ! grep -Eq '^TRUSTWALL_API_URL=https://[^/]+/api/v1/events/batch$' "$ENV_FILE"; then
    echo "TRUSTWALL_API_URL must use HTTPS and end with /api/v1/events/batch." >&2
    exit 1
fi

if ! grep -Eq '^TRUSTWALL_INGEST_TOKEN=[A-Fa-f0-9]{64}$' "$ENV_FILE"; then
    echo "TRUSTWALL_INGEST_TOKEN must be a 64-character hexadecimal token." >&2
    exit 1
fi

systemctl --user enable --now trustwall-cloud-sensor.service

echo
echo "TrustWall cloud sensor is enabled."
echo "Check status: systemctl --user status trustwall-cloud-sensor"
echo "Check logs:   journalctl --user -u trustwall-cloud-sensor -f"
echo "To start it automatically before user login, run: sudo loginctl enable-linger $USER"
