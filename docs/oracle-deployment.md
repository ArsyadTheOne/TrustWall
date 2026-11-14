# TrustWall on Oracle Cloud Always Free

This deployment target is the public TrustWall demonstration environment. The goal is to keep the application reachable while the development laptop is powered off.

## 1. Cost and capacity guardrails

Use only resources explicitly marked **Always Free** in the Oracle Cloud Console.

Recommended VM:

- Shape: **VM.Standard.A1.Flex** (Ampere ARM64).
- OCPUs: 2 total.
- Memory: 12 GB total.
- Image: Ubuntu 24.04 LTS ARM64.
- Boot volume: 50 GB.
- Keep total Block Volume allocation within the current 200 GB Always Free allowance.

Oracle documents the A1 Always Free allowance as 1,500 OCPU-hours and 9,000 GB-hours per month, equivalent to 2 OCPUs and 12 GB RAM. The 200 GB Block Volume allowance is shared across boot and block volumes. Always Free compute must be provisioned in the tenancy home region.

Important limitations:

- A1 capacity is not guaranteed. An "out of host capacity" message means the selected region or availability domain currently has no free capacity.
- Oracle may reclaim an Always Free compute instance if, over a 7-day period, CPU 95th-percentile utilization is below 20%, network utilization is below 20%, and (for A1) memory utilization is below 20%.
- Free Tier registration commonly requires a payment card for identity verification. Oracle may place a temporary authorization hold. Do not upgrade the account or provision resources that are not labelled Always Free.
- The promotional trial credit is time-limited. This project must not depend on paid trial resources.

Official references:
- https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
- https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier.htm
- https://www.oracle.com/cloud/free/

## 2. Create the Oracle account and VM

1. Create one Oracle Cloud Free Tier account using accurate personal details.
2. Choose the home region carefully. Prefer a region near Indonesia that shows A1 Always Free capacity. The home region cannot be changed later for Always Free compute.
3. Create a VCN and a public subnet with an Internet Gateway and a route to the Internet Gateway.
4. Create an ingress rule for TCP 22 restricted to your current public IP where practical.
5. Create public ingress rules for TCP 80 and TCP 443 from the Internet so the jury can open the application.
6. Do not open TCP 8000, 5173, 11434, or database ports to the Internet.
7. Launch one Ubuntu 24.04 ARM64 VM using VM.Standard.A1.Flex, 2 OCPUs, 12 GB RAM, and a 50 GB boot volume. Confirm the Console labels the selected compute and storage resources Always Free.
8. Add your SSH public key during instance creation. Keep the private key only on your own computer.

## 3. Configure a stable free hostname

A public HTTPS certificate needs a hostname. A free DuckDNS subdomain can be used without purchasing a domain.

1. Create a DuckDNS account and choose a subdomain, for example your-subdomain.duckdns.org.
2. Point its IPv4 record to the VM's public IPv4 address.
3. Wait for DNS propagation and verify that the hostname resolves to the VM.
4. Keep the subdomain name available. It must match TRUSTWALL_ALLOWED_HOSTS and the Nginx certificate configuration.

DuckDNS: https://www.duckdns.org/

## 4. Prepare a private GitHub repository

Keep the TrustWall repository private. Do not upload:

- .env or any real environment file.
- SQLite database files, WAL/SHM files, database backups, or exported user records.
- SSH private keys, API tokens, passwords, SMTP app passwords, certificates, or private keys.
- Runtime logs, local backups, or local Suricata EVE files.

Use a read-only GitHub Deploy Key for the Oracle VM:

1. On the VM, generate a dedicated SSH key for repository read access:

       sudo install -d -m 0700 /root/.ssh
       sudo ssh-keygen -t ed25519 -C trustwall-oci-readonly -f /root/.ssh/trustwall_deploy -N ""
       sudo cat /root/.ssh/trustwall_deploy.pub

2. Add only the displayed .pub public key under GitHub repository Settings > Deploy keys.
3. Leave write access disabled.
4. Keep the private deploy key on the VM under root's SSH directory. Never add it to GitHub.
5. Configure SSH to use that key and clone the private repository:

       sudo tee /root/.ssh/config >/dev/null <<'EOF'
       Host github-trustwall
           HostName github.com
           User git
           IdentityFile /root/.ssh/trustwall_deploy
           IdentitiesOnly yes
           StrictHostKeyChecking accept-new
       EOF
       sudo chmod 0600 /root/.ssh/config
       sudo git clone git@github-trustwall:OWNER/REPOSITORY.git /opt/trustwall

Replace OWNER/REPOSITORY with the private repository path. The bootstrap step is run after cloning.

## 5. Bootstrap the VM

After cloning the repository:

    cd /opt/trustwall
    sudo bash deploy/oracle/bootstrap.sh

The bootstrap installs Python, Node.js 22, Nginx, Certbot, Suricata, UFW, Fail2ban, and required build tools. It creates the restricted trustwall service account and persistent data directory.

The script opens only SSH, HTTP, and HTTPS at the host firewall. The matching OCI VCN ingress rules must also exist.

## 6. Create the private server environment file

Copy the example manually. The real file stays on the VM and must never be committed:

    sudo install -o root -g root -m 0600 /dev/null /etc/trustwall/trustwall.env
    sudo nano /etc/trustwall/trustwall.env

Use deploy/oracle/trustwall-env.example as the template. Replace the hostname and generate two different random values:

    openssl rand -hex 32

Use one output for TRUSTWALL_JWT_SECRET and another output for TRUSTWALL_INGEST_TOKEN. Do not send either value to ChatGPT or store them in GitHub.

Keep these production values:

- APP_ENV=production
- TRUSTWALL_SYSTEMD_SCOPE=system
- TRUSTWALL_DB_PATH=/var/lib/trustwall/trustwall.db
- TRUSTWALL_FRONTEND_DIST=/opt/trustwall/dashboard/dist
- TRUSTWALL_TRUSTED_PROXIES=127.0.0.1,::1
- SURICATA_EVE_PATH=/var/log/suricata/eve.json
- SURICATA_CHECKPOINT_PATH=/var/lib/trustwall/suricata-eve.checkpoint.json

Add the real DuckDNS hostname to TRUSTWALL_ALLOWED_HOSTS, together with localhost,127.0.0.1.

AI and SMTP are optional. Leave them empty until their services and credentials have been configured on the VM.

## 7. Migrate the existing SQLite database

The current administrator account and existing records are stored in the local SQLite database. Do not upload that database to GitHub.

Create a consistent SQLite backup on the development laptop:

    sqlite3 "$HOME/Trustwall/data/trustwall.db" ".backup '/tmp/trustwall-oci-migration.db'"

Transfer the backup to the VM over SSH:

    scp -i /path/to/your/oci_ssh_private_key /tmp/trustwall-oci-migration.db ubuntu@YOUR_VM_PUBLIC_IP:/tmp/

On the VM:

    sudo install -o trustwall -g trustwall -m 0600 /tmp/trustwall-oci-migration.db /var/lib/trustwall/trustwall.db
    sudo sqlite3 /var/lib/trustwall/trustwall.db "PRAGMA integrity_check;"

The integrity check must return ok. The migration preserves the existing user records and password hashes. The application initializes compatible schema changes at startup and inserts only the project's clearly synthetic SAMPLE events.

## 8. Deploy the application

From /opt/trustwall:

    sudo bash scripts/deploy_oracle.sh

The script:

- Runs frontend dependency installation, lint, and production build.
- Installs the Python virtual environment and backend dependencies.
- Installs system-level systemd units.
- Detects the VM network interface and configures Suricata AF_PACKET capture.
- Starts the backend, Suricata, and the TrustWall collector.
- Refuses to start if the migrated production database is missing.

The backend listens only on 127.0.0.1:8000.

## 9. Enable HTTPS

After the DuckDNS hostname resolves to the VM and OCI allows inbound TCP 80/443:

    cd /opt/trustwall
    sudo env TRUSTWALL_DOMAIN=your-subdomain.duckdns.org TRUSTWALL_EMAIL=YOUR_EMAIL_ADDRESS ./scripts/install_nginx_site.sh

Replace the sample hostname and email with the values you control.

The existing installer configures Nginx, obtains a Let's Encrypt certificate, redirects HTTP to HTTPS, and proxies traffic to the loopback backend. Certbot handles certificate renewal.

## 10. Verify

    systemctl is-active nginx
    systemctl is-active suricata
    systemctl is-active trustwall-backend
    systemctl is-active trustwall-suricata-runner
    curl -fsS http://127.0.0.1:8000/health
    curl -I https://YOUR_DUCKDNS_HOSTNAME
    curl -fsS https://YOUR_DUCKDNS_HOSTNAME/health

Expected:

- The public hostname serves the TrustWall frontend over HTTPS.
- The API and frontend use the same hostname.
- The health endpoint reports a connected database.
- Suricata and the collector run as system services.
- Ports 8000, 5173, and 11434 are not public.

### Sensor scope and demo-data transparency

Suricata installed on this OCI VM observes traffic visible to the OCI VM network interface. It does not automatically observe the development laptop's home or office LAN. To ingest events from a separate local sensor, that sensor must remain online and send batches to the cloud API through an authenticated, encrypted connection. If the laptop is powered off, its local sensor cannot send new events. The application also inserts clearly labelled `SAMPLE` records for demonstration; these records are synthetic and must not be presented as live network observations.

## 11. Update the deployment

Pull the reviewed GitHub changes into /opt/trustwall, then run:

    sudo bash scripts/deploy_oracle.sh

Back up the database before application or schema changes. Keep the database and real environment file outside the Git repository.

## 12. After the jury period

The VM can remain on Always Free resources. If you no longer need it, back up the database and then delete the VM and any other resources you created. Check the OCI Cost Analysis and Usage pages before and after provisioning to confirm that no paid resource was selected.
