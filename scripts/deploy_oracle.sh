#!/usr/bin/env bash
set -euo pipefail
PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$(id -u)" -ne 0 ]]; then exec sudo -- "$0" "$@"; fi
ENV_FILE=/etc/trustwall/trustwall.env
DB_FILE=/var/lib/trustwall/trustwall.db
if [[ ! -s "$ENV_FILE" ]]; then
    echo "Missing $ENV_FILE. Create it from deploy/oracle/trustwall-env.example first." >&2
    exit 1
fi
chmod 0600 "$ENV_FILE"
chown root:root "$ENV_FILE"
if [[ ! -s "$DB_FILE" ]]; then
    echo "Missing $DB_FILE. Migrate the existing TrustWall SQLite database before deployment." >&2
    echo "The deployment intentionally refuses to create a blank production database." >&2
    exit 1
fi
if ! command -v node >/dev/null 2>&1 || [[ "$(node -p 'Number(process.versions.node.split(".")[0])')" -lt 22 ]]; then
    echo "Node.js 22 or newer is required to build the dashboard." >&2
    exit 1
fi
if ! id trustwall >/dev/null 2>&1; then
    echo "The trustwall service account is missing. Run deploy/oracle/bootstrap.sh first." >&2
    exit 1
fi
install -d -o trustwall -g trustwall -m 0750 /var/lib/trustwall
chown trustwall:trustwall "$DB_FILE"
chmod 0600 "$DB_FILE"
printf '[1/5] Building the React dashboard...\n'
(
    cd "$PROJECT_ROOT/dashboard"
    npm ci
    npm run lint
    npm run build
)
printf '[2/5] Installing Python dependencies...\n'
python3 -m venv "$PROJECT_ROOT/.venv"
"$PROJECT_ROOT/.venv/bin/python" -m pip install --upgrade pip
"$PROJECT_ROOT/.venv/bin/python" -m pip install -r "$PROJECT_ROOT/requirements.txt"
printf '[3/5] Installing systemd units...\n'
chown -R root:trustwall "$PROJECT_ROOT"
install -m 0644 "$PROJECT_ROOT/deploy/systemd/system/trustwall-backend.service" /etc/systemd/system/trustwall-backend.service
install -m 0644 "$PROJECT_ROOT/deploy/systemd/system/trustwall-suricata-runner.service" /etc/systemd/system/trustwall-suricata-runner.service
printf '[4/5] Configuring Suricata...\n'
"$PROJECT_ROOT/deploy/oracle/configure_suricata.sh"
printf '[5/5] Starting TrustWall services...\n'
systemctl daemon-reload
systemctl enable --now trustwall-backend.service
systemctl enable --now trustwall-suricata-runner.service
printf '\n=== SERVICE STATUS ===\n'
systemctl is-active trustwall-backend.service
systemctl is-active trustwall-suricata-runner.service
systemctl is-active suricata.service
printf '\n=== LOCAL HEALTH CHECK ===\n'
curl --fail --silent --show-error http://127.0.0.1:8000/health
printf '\n\nDeployment completed. Configure public HTTPS using scripts/install_nginx_site.sh.\n'
