# TrustWall HTTPS Reverse Proxy

Production architecture:

- Vite compiles React into static files. It is not a production web server.
- FastAPI/Uvicorn listens only on 127.0.0.1:8000.
- FastAPI serves dashboard/dist and the API from the same origin.
- Nginx listens on public ports 80/443, redirects HTTP to HTTPS, and terminates TLS.
- Let's Encrypt supplies the public TLS certificate.

## Prerequisites

1. A public domain or subdomain dedicated to TrustWall.
2. DNS A record pointing to the server's public IPv4 address. Add AAAA only if IPv6 is routed correctly.
3. Inbound TCP ports 80 and 443 allowed by the hosting/network firewall.
4. Nginx and Certbot installed.
5. The backend configured for production as described in docs/production-deployment.md.

Do not publish the application until the hostname, production secrets, HTTPS certificate, and production environment have been configured.

## Install certificate and HTTPS site

After DNS points to this server, run the installer as administrator. The script does not read or change Linux account passwords.

    sudo env TRUSTWALL_DOMAIN=trustwall.example.com TRUSTWALL_EMAIL=admin@example.com ./scripts/install_nginx_site.sh

Replace the example hostname and email with values you control.

The installer:
1. Installs a temporary HTTP-only ACME challenge site.
2. Validates and reloads Nginx.
3. Requests a Let's Encrypt certificate using the webroot challenge.
4. Installs the final HTTP redirect and HTTPS reverse-proxy site.
5. Validates Nginx again before reloading it.

The script does not create DNS records, open firewall ports, or change application credentials. Certbot must be installed first.

## Trusted proxy

Nginx forwards the original client address and HTTPS scheme. The backend must trust only the local Nginx peer:

    TRUSTWALL_TRUSTED_PROXIES=127.0.0.1,::1

Do not add public networks or arbitrary client IP ranges.

## Validation

    nginx -t
    systemctl reload nginx
    curl -I http://trustwall.example.com
    curl -I https://trustwall.example.com
    curl -fsS https://trustwall.example.com/health

Expected:
- HTTP redirects to HTTPS.
- HTTPS / returns the built TrustWall frontend.
- HTTPS /api/... reaches FastAPI.
- /health reports a healthy backend/database state.
- Port 5173 is not exposed by the production Nginx configuration.

Verify renewal with:

    certbot renew --dry-run

The operating system's Certbot timer/package integration should handle scheduled certificate renewal.
