# TrustWall Production Deployment

## Architecture

Production traffic follows one path:

Browser -> Nginx HTTPS (80/443) -> FastAPI/Uvicorn (127.0.0.1:8000)

FastAPI serves the compiled React frontend from `dashboard/dist` and exposes the API under `/api`. Vite is used only to create the production build.

## 1. Build the frontend

From the repository root:

```bash
./scripts/build_production.sh
```

The script runs ESLint, creates the optimized Vite build, checks that the frontend output exists, and rejects development-server references in the build.

## 2. Configure production environment

For an Oracle Cloud deployment, copy the template at `deploy/oracle/trustwall-env.example` to:

```text
/etc/trustwall/trustwall.env
```

Set the real hostname, database path, and two independent random values for `TRUSTWALL_JWT_SECRET` and `TRUSTWALL_INGEST_TOKEN`. Each secret must meet the application's minimum length requirement.

Keep the real environment file outside the repository. Do not commit it or share its values in chat.

Use these production principles:

- `APP_ENV=production`
- `TRUSTWALL_TRUSTED_PROXIES=127.0.0.1,::1`
- FastAPI listens only on `127.0.0.1:8000`.
- Ollama, when enabled, listens only on loopback.
- The SQLite database and Suricata checkpoint stay in persistent data directories outside Git.

## 3. Install system services

For the Oracle Cloud deployment, follow [oracle-deployment.md](oracle-deployment.md).

The deployment uses the system-level units in `deploy/systemd/system/`:

- `trustwall-backend.service`
- `trustwall-suricata-runner.service`

After the VM prerequisites, private environment file, and database migration are ready, run:

```bash
sudo bash scripts/deploy_oracle.sh
```

The deployment script builds the frontend, installs backend dependencies, installs the systemd units, configures Suricata, and starts the TrustWall services. Review the script before running it on a new host.

## 4. Configure public HTTPS

Follow [deploy/nginx/README.md](../deploy/nginx/README.md) after:

- A domain or subdomain is selected.
- DNS points to the server.
- TCP ports 80 and 443 can reach the server.
- Nginx and Certbot are installed.

Set the domain and certificate contact address when running the installer:

```bash
sudo env TRUSTWALL_DOMAIN=trustwall.example.com TRUSTWALL_EMAIL=admin@example.com ./scripts/install_nginx_site.sh
```

Replace both example values with details controlled by the deployment owner.

## 5. Verify production behavior

Check service status:

```bash
systemctl is-active nginx
systemctl is-active suricata
systemctl is-active trustwall-backend
systemctl is-active trustwall-suricata-runner
```

Check the local health endpoint and public HTTPS endpoint:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -I https://trustwall.example.com
curl -fsS https://trustwall.example.com/health
```

Expected behavior:

- The public hostname serves the TrustWall frontend over HTTPS.
- Frontend and API requests use the same HTTPS origin.
- The health endpoint reports a healthy backend and connected database.
- Suricata and the collector run as system services.
- Ports 8000, 5173, and 11434 are not exposed publicly.

## 6. Deployment prerequisites and limitations

A public HTTPS endpoint requires a real domain, correct DNS, reachable inbound ports 80/443, valid production secrets, and a configured TLS certificate.

Suricata observes traffic visible to the network interface on the host where it runs. A separate laptop sensor must remain online and send events to the backend through an authenticated, encrypted connection. Synthetic `SAMPLE` records must not be presented as live network observations.
