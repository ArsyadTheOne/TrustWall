# TrustWall Hybrid Deployment: Local Sensor to Cloud Backend

This guide keeps the public TrustWall application independent from the development laptop while allowing the laptop's Suricata sensor to forward telemetry when it is online.

## Architecture

- Cloud VM: React production build, FastAPI, SQLite, Nginx/HTTPS, AI Commander and optional cloud-side Suricata sensor.
- Local Kali Linux: Suricata and a separate TrustWall cloud-sensor runner.
- The local runner sends EVE JSON batches to the cloud API over HTTPS using a dedicated ingest token.
- The cloud application remains available when the laptop is powered off. New telemetry from the laptop stops while the laptop is off.

## Prerequisites

1. Deploy the cloud application by following [oracle-deployment.md](oracle-deployment.md).
2. Confirm the cloud health endpoint works over HTTPS.
3. Confirm the cloud server's `TRUSTWALL_INGEST_TOKEN` is a random 64-character hexadecimal value.
4. Confirm the Kali machine has Suricata, the TrustWall repository, and its Python virtual environment.

## Configure the local sensor

On Kali Linux, copy the example file to the private user configuration directory:

```bash
install -d -m 0700 ~/.config/trustwall
install -m 0600 deploy/systemd/user/cloud-sensor.env.example ~/.config/trustwall/cloud-sensor.env
nano ~/.config/trustwall/cloud-sensor.env
```

Set:

- `TRUSTWALL_API_URL=https://YOUR_CLOUD_HOSTNAME/api/v1/events/batch`
- `TRUSTWALL_INGEST_TOKEN`: the same token configured on the cloud backend. Never commit or paste it into GitHub.
- `TRUSTWALL_SENSOR_ID=kali-local-01`
- `SURICATA_EVE_PATH=/var/log/suricata/eve.json`
- `SURICATA_CHECKPOINT_PATH=data/suricata-cloud-eve.checkpoint.json`

Keep the environment file at mode 0600. The installer also enforces this permission.

## Install and start the sensor service

From the repository root:

```bash
bash scripts/install_cloud_sensor.sh
```

The installer validates the Python virtual environment, EVE file readability, HTTPS API URL, and token format. It installs a separate user-level systemd service and does not stop or modify the existing local TrustWall backend, dashboard, Ollama, or local collector.

For automatic startup before the user logs in:

```bash
sudo loginctl enable-linger "$USER"
```

## Verify

```bash
systemctl --user is-active trustwall-cloud-sensor
journalctl --user -u trustwall-cloud-sensor -n 50 --no-pager
```

The runner advances its checkpoint only after the API accepts or deduplicates the full batch. Transient connection errors are retried, so an interrupted connection does not intentionally skip unaccepted records.

## Security and operating limits

- Use HTTPS only. Do not expose the backend port directly.
- Keep the ingest token out of Git, shell history, logs, and screenshots.
- Do not expose Ollama port 11434 to the public internet.
- Do not expose FastAPI port 8000 or Vite port 5173 to the public internet.
- When Kali is offline, the cloud website and cloud-side services remain available, but this laptop sensor cannot capture or send new events.
- If the local EVE file is rotated, the runner uses its checkpoint and rotation-handling logic. Keep the checkpoint file persistent between restarts.
