# Deploying on one Linux host

I used Docker Engine with Compose v2, a static public IP and a proxied DNS record on Cloudflare. The [Compose file](../docker-compose.yaml) pins Bitwarden Lite and BunkerWeb. Check the image versions and [Bitwarden's installation guidance](https://bitwarden.com/help/) before you start. Reserve `172.29.0.0/24` for the backend or change both the subnet and trusted network.

## Prepare the origin

1. Create a proxied DNS record for your vault hostname. Choose **Full (strict)** in Cloudflare. Restrict public inbound TCP 443 to [Cloudflare addresses](https://www.cloudflare.com/ips/) and forward it to BunkerWeb's HTTPS port (default 8443). If forwarding UDP 443 too, apply the same restriction. Keep 8080 and the management UI private.
2. Run `cp -n .env.example .env` and `chmod 600 .env` in the repository root. Set `BW_DOMAIN` to the hostname without a scheme. Fill in the [installation ID and key](https://bitwarden.com/host/), admin and backup email addresses, and SMTP settings. For Gmail use an app password, port 587, SSL off and STARTTLS on.
3. Review `LAN_SUBNET` and `CROWDSEC_TRUSTED_IPS` separately. The former permits direct origin connections. The latter exempts trusted sources in CrowdSec. Check [logging and trust settings](security.md) and [outbound DNS](dns.md) before syncing your vault.
4. Create the following directories. These commands use the default paths, so adjust them if you changed `.env`.

```bash
sudo install -d -o 101 -g 101 -m 0770 /opt/bunkerweb /opt/bunkerweb/certs
sudo install -d -o root -g 101 -m 2770 /var/log/bunkerweb
sudo install -d -m 0750 /opt/bitwarden/ssl
```

Issue a [Cloudflare Origin CA certificate](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/) for the vault hostname. I used RSA 2048. Record the expiry date and renew both copies together. Download the matching RSA root separately.

| Default destination | Contents and permissions |
|---|---|
| `/opt/bitwarden/ssl/certificate.pem` and `private-key.pem` | Origin certificate and key readable by the Bitwarden service. Restrict the key to its owner. |
| `/opt/bunkerweb/certs/origin.pem` and `origin.key` | Same pair, owner `101:101`, certificate `0640` and key `0600` |
| `/opt/bunkerweb/certs/cloudflare-origin-ca-rsa.pem` | RSA root for upstream verification, owner `101:101`, mode `0640` |

On SELinux-enforcing hosts, label private bind mounts with `:Z` or `:ro,Z` for read-only files. Avoid relabeling shared system paths.

## Bring up the services

The checked-in defaults enforce blocking. For the first run, set `BUNKERWEB_SECURITY_MODE=detect` and `MODSECURITY_SEC_RULE_ENGINE=DetectionOnly` in `.env`. Temporarily replace the contents of [simulation.yaml](../crowdsec/simulation.yaml) with `simulation: true`. Remove the entire exclusions list during this phase because exclusions invert the global setting.

```bash
docker compose config --quiet
docker compose up -d
docker compose ps
docker exec bunkerweb cscli allowlists list
```

Startup took about a minute on my host. Wait until the last command succeeds, then run `./crowdsec/allowlist.sh`. Scenario simulation doesn't switch off every protection.

Open `https://YOUR-DOMAIN/admin` and use the admin email to invite your first account. Registration stays disabled. If the email fails to arrive, check SMTP before proceeding.

## Check the clients and enable blocking

Use a test login to check sync between two clients. Upload and download an attachment, try a file Send, and fetch an icon for a domain ending in `.tools`. Check the event IP and inspect BunkerWeb logs for unexpected rule matches. Treat logs as sensitive.

I would allow at least a day of normal usage and longer for infrequent clients. Once the checks pass, set the two environment values to `block` and `On` respectively. Restore the following policy in `crowdsec/simulation.yaml`.

```yaml
simulation: false
exclusions:
  - crowdsecurity/http-bad-user-agent
```

Run `docker compose up -d --force-recreate bunkerweb` to reload both settings and the mounted file. Recheck readiness, the allowlist and the same client operations. Schedule [hub-update.sh](../crowdsec/hub-update.sh) using cron or systemd with Docker access. It restarts CrowdSec when hub items change.

## Upgrades

Record the current tags and `bw --version`. Run a [verified export](../backup/README.md) and take a separate consistent snapshot of persistent data, configuration and keys. Read upstream migration notes before changing tags. Run `docker compose config --quiet`, `docker compose pull` and `docker compose up -d`. Recheck the clients and run another export. A database migration may require restoring the matching snapshot to roll back.

## Cloudflare Tunnel (untested)

For CGNAT, a tunnel would need its own network shared with BunkerWeb. Route to `https://bunkerweb:8443`, set [`originServerName` and the appropriate CA trust](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/cloudflared-parameters/origin-parameters/) for the vault hostname and keep certificate verification enabled. Replace the edge peer list with `REAL_IP_FROM` for the connector and adjust the origin filter accordingly. Verify the client IP and close public port forwarding. This path is outside the supplied deployment.
