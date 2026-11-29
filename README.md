# TrustWall

TrustWall is an AI-assisted network security monitoring dashboard built around a FastAPI backend, React and Vite frontend, SQLite event store, and Suricata event collector.

## Main components

- React and Vite dashboard.
- FastAPI backend and REST API.
- SQLite storage for users, audit events, network events, and alert workflows.
- Suricata EVE collector and event ingestion.
- Optional Ollama-compatible AI analysis.
- Role-based access for administrator, security, and viewer users.

## Local development

Backend:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
    cp .env.example .env
    .venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

Frontend:

    cd dashboard
    npm ci
    npm run dev

## Production build

    ./scripts/build_production.sh

## Oracle Cloud Always Free deployment

The deployment guide, bootstrap scripts, systemd units, Suricata setup, and environment template are in:

- docs/oracle-deployment.md
- deploy/oracle/
- deploy/systemd/system/
- scripts/deploy_oracle.sh

The Oracle deployment keeps the real environment file and SQLite database outside the Git repository. Never commit .env, database files, logs, backups, tokens, passwords, private keys, or certificates.

## Hybrid local sensor to cloud

To forward telemetry from a local Kali Linux Suricata sensor to the cloud deployment, see [docs/hybrid-sensor-deployment.md](docs/hybrid-sensor-deployment.md). The dedicated user service and placeholder-only environment template are in `deploy/systemd/user/`; the real token stays in the local user configuration directory and must never be committed.

## Security notes

- Use a private GitHub repository.
- Use a read-only GitHub Deploy Key on the cloud VM.
- Store production settings in /etc/trustwall/trustwall.env with mode 0600.
- Keep the backend bound to loopback behind Nginx HTTPS.
- Do not expose the backend, development server, Ollama, or database ports publicly.
