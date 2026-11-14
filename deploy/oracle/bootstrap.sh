#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" -ne 0 ]]; then echo "Run this script with sudo." >&2; exit 1; fi
if [[ ! -r /etc/os-release ]]; then echo "Cannot identify the operating system." >&2; exit 1; fi
. /etc/os-release
if [[ "$ID" != "ubuntu" || "$VERSION_ID" != "24.04" ]]; then
    echo "This bootstrap is prepared for Ubuntu 24.04 LTS on OCI Ampere A1." >&2
    exit 1
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl gnupg git sqlite3 python3 python3-venv python3-dev build-essential libffi-dev libssl-dev nginx certbot python3-certbot-nginx suricata ufw fail2ban unattended-upgrades
curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
apt-get update
apt-get install -y nodejs
if ! getent group trustwall >/dev/null; then groupadd --system trustwall; fi
if ! id trustwall >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --gid trustwall trustwall
fi
if getent group suricata >/dev/null; then usermod -aG suricata trustwall; fi
install -d -o root -g trustwall -m 0750 /opt/trustwall
install -d -o trustwall -g trustwall -m 0750 /var/lib/trustwall
install -d -o root -g root -m 0700 /etc/trustwall
rm -f /etc/nginx/sites-enabled/default
systemctl enable --now nginx
systemctl enable --now fail2ban
systemctl enable --now apt-daily-upgrade.timer
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable
printf '\nTrustWall OCI prerequisites installed.\n'
printf 'Python: %s\n' "$(python3 --version)"
printf 'Node: %s\n' "$(node --version)"
printf 'npm: %s\n' "$(npm --version)"
printf '\nNext: configure Suricata, prepare /etc/trustwall/trustwall.env, migrate the database, then run scripts/deploy_oracle.sh.\n'
