#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NGINX_AVAILABLE="/etc/nginx/sites-available/trustwall"
NGINX_ENABLED="/etc/nginx/sites-enabled/trustwall"
WEBROOT="/var/www/letsencrypt"
DOMAIN="${TRUSTWALL_DOMAIN:-}"
EMAIL="${TRUSTWALL_EMAIL:-}"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Jalankan skrip ini dengan hak administrator setelah domain dan DNS siap." >&2
    exit 1
fi

if [[ -z "$DOMAIN" || -z "$EMAIL" ]]; then
    echo "Set TRUSTWALL_DOMAIN dan TRUSTWALL_EMAIL sebelum menjalankan skrip." >&2
    exit 1
fi

if [[ ! "$DOMAIN" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; then
    echo "Format TRUSTWALL_DOMAIN tidak valid." >&2
    exit 1
fi

if ! command -v nginx >/dev/null 2>&1; then
    echo "Nginx belum terpasang." >&2
    exit 1
fi

if ! command -v certbot >/dev/null 2>&1; then
    echo "Certbot belum terpasang. Pasang Certbot dari repositori OS terlebih dahulu." >&2
    exit 1
fi

TMP_CONFIG="$(mktemp)"
trap 'rm -f "$TMP_CONFIG"' EXIT

install -d -m 0755 "$WEBROOT"
install -d -m 0755 "$(dirname "$NGINX_AVAILABLE")" "$(dirname "$NGINX_ENABLED")"

sed "s/__TRUSTWALL_DOMAIN__/$DOMAIN/g" \
    "$PROJECT_ROOT/deploy/nginx/trustwall-http.conf.template" > "$TMP_CONFIG"
install -m 0644 "$TMP_CONFIG" "$NGINX_AVAILABLE"
ln -sfn "$NGINX_AVAILABLE" "$NGINX_ENABLED"

nginx -t
systemctl reload nginx

certbot certonly --webroot \
    --webroot-path "$WEBROOT" \
    --domain "$DOMAIN" \
    --email "$EMAIL" \
    --agree-tos \
    --non-interactive \
    --keep-until-expiring

sed "s/__TRUSTWALL_DOMAIN__/$DOMAIN/g" \
    "$PROJECT_ROOT/deploy/nginx/trustwall.conf.template" > "$TMP_CONFIG"
install -m 0644 "$TMP_CONFIG" "$NGINX_AVAILABLE"

nginx -t
systemctl reload nginx

printf '\nTrustWall HTTPS reverse proxy berhasil dipasang untuk %s\n' "$DOMAIN"
printf 'Periksa sertifikat dengan: certbot certificates\n'
