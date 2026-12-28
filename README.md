# 🔐 Self-Hosted Bitwarden Lite in Production

Bitwarden Lite (`ghcr.io/bitwarden/lite`) is a clean, open-source single-container server backed by SQLite. Bitwarden's own docs already cover running the container itself. This repo collects the production layer around it: BunkerWeb with CrowdSec behind Cloudflare Free, the config fixes needed for attachments and log privacy, and a manual backup script that verifies the vault end to end.

![Architecture diagram](docs/architecture.svg)

## 🚀 Quick start

1. Copy `.env.example` to `.env` and fill in your domain, Bitwarden installation ID and key (from [bitwarden.com/host](https://bitwarden.com/host/)), admin email, and SMTP settings. For Gmail, use an App Password with port `587`, `ssl=false`, and `startTls=true`.
2. Prepare host directories and issue a 15-year **RSA (2048)** Cloudflare Origin CA certificate for `BW_DOMAIN`:
   - Create `${BUNKERWEB_DATA_DIR}` and `${BUNKERWEB_DATA_DIR}/certs` owned by `101:101` (`0770`), and `${BUNKERWEB_LOG_DIR}` owned by `root:101` (`2770`), since BunkerWeb runs as non-root `nginx` (`101:101`).
   - Place the cert and key at `${BITWARDEN_DATA_DIR}/ssl/certificate.pem` and `private-key.pem` (for Bitwarden), and `${BUNKERWEB_DATA_DIR}/certs/origin.pem` and `origin.key` (`101:101`, key `0600`, cert `0640`).
   - Place Cloudflare's Origin CA RSA root cert at `${BUNKERWEB_DATA_DIR}/certs/cloudflare-origin-ca-rsa.pem` (`101:101`, `0640`) so BunkerWeb verifies TLS to Bitwarden.
3. On SELinux-enforcing hosts (RHEL, Rocky, Fedora), append `:Z` to the read-write bind mounts and `,Z` (`:ro,Z`) to the read-only mounts in `docker-compose.yaml`.
4. Start in detection mode first: set `BUNKERWEB_SECURITY_MODE=detect` and `MODSECURITY_SEC_RULE_ENGINE=DetectionOnly` in `.env`, and in `crowdsec/simulation.yaml` set `simulation: true` while commenting out `exclusions:` (otherwise `exclusions` inverts and enforces `http-bad-user-agent`). Wait ~60 seconds for BunkerWeb and CrowdSec to finish starting, then add the allowlist:

```bash
docker compose up -d
./crowdsec/allowlist.sh
```

5. Registration is disabled by default (`globalSettings__disableUserRegistration=true`). On a brand-new server, invite your account from `/admin` (using `BW_ADMIN_EMAIL` and SMTP) or temporarily flip `disableUserRegistration` to `false` until your account is created. After ~24 hours of normal client use with no false positives, switch back to blocking (`block`, `On`, and `simulation: false` with `exclusions:` restored).

Schedule `./crowdsec/hub-update.sh` via cron or systemd to refresh CrowdSec hub items as `nginx` and restart only CrowdSec when anything changes, without interrupting Nginx.

## ⚙️ Production config notes

### Bitwarden Lite

- `globalSettings__baseServiceUri__vault=https://${BW_DOMAIN}` is required behind a reverse proxy. Without it, attachments and Sends break.
- `BW_ENABLE_EVENTS=true`, a pinned internal bridge (`bitwarden_backend`, `172.29.0.0/24`), and `globalSettings__knownNetworks=172.29.0.0/24` let Bitwarden unwind `X-Forwarded-For` so `Event.IpAddress` records the visitor rather than BunkerWeb, without Docker subnet drift across restarts.
- Bitwarden publishes no host ports. BunkerWeb talks to it only over the internal network using verified TLS.

### BunkerWeb and CrowdSec

- Attachment and Send uploads send the client-encrypted filename (base64 with `=` and `|`) in the multipart header. OWASP CRS `920120` blocks that with `403` and clients drop the session. Rule `1000002` disables `920120` only on the `FILES` target for `POST` requests to Bitwarden's upload endpoints, leaving form field names inspected. `MAX_CLIENT_SIZE` is `512m` for LAN or higher plans, though note that **Cloudflare Free caps single-request uploads at 100 MB** at the edge (including request overhead).
- Icon requests under `/icons/` can include vault domains containing `.env`, `.idea`, or `.tools`, which trip CRS `930130`. Rule `1000001` excludes `930130` only below `/icons/`.
- `LOG_FORMAT` omits query strings and referers so WebSocket and auth tokens never end up in access logs. `MODSECURITY_SEC_AUDIT_LOG_PARTS="FH"` keeps request headers and bodies out of ModSecurity audit logs. `USE_WHITELIST="no"` prevents trusted IPs from bypassing checks or writing whitelist log entries that echo WebSocket query parameters.
- `ALLOWED_METHODS` covers the full IANA verb list (per Bitwarden's proxy guidance), `USE_LIMIT_REQ="no"` avoids throttling sync bursts, and `BAD_BEHAVIOR_STATUS_CODES="403 404 405 444"` bans scanners without punishing occasional `401` password typos.
- CrowdSec runs inside the BunkerWeb all-in-one image (`CROWDSEC_MODE=stream`). AppSec virtual patching and the CAPI community blocklist enforce from day one; behaviour scenarios follow `crowdsec/simulation.yaml`, keeping `crowdsecurity/http-bad-user-agent` simulated so crawlers on shared residential IPs are not banned.
- Run `./crowdsec/allowlist.sh` to add your trusted networks and Cloudflare edge ranges to CrowdSec's database under `/data/crowdsec`. Do not bind-mount a whitelist parser into `/etc/crowdsec/parsers/`: Docker creates the parent directory owned by `root` and breaks BunkerWeb's non-root hub install.

## ☁️ Cloudflare Free ingress

1. **Static public IP with Full (Strict) TLS (tested in production).** Forward public TCP/UDP `443` on your router or firewall (such as Firewalla) to BunkerWeb's `BUNKERWEB_HTTPS_PORT`, restricted to [Cloudflare's published IP ranges](https://www.cloudflare.com/ips/). Set Cloudflare SSL/TLS to **Full (strict)**. `CUSTOM_CONF_HTTP_ORIGIN_LOCK` drops (`444`) any TCP peer outside Cloudflare, loopback, and `LAN_SUBNET` at BunkerWeb as well.
2. **Cloudflare Tunnel (untested alternative).** Behind CGNAT or a dynamic IP, you can run `cloudflared` on the same Docker network and point it to `https://bunkerweb:8443` with no open router ports. Because BunkerWeb will then see the `cloudflared` container IP as `$realip_remote_addr`, update `REAL_IP_FROM` (instead of `REAL_IP_FROM_URLS`) and `CUSTOM_CONF_HTTP_ORIGIN_LOCK` to trust the `cloudflared` subnet.

## 🌐 Optional DoH resolver for icons

Bitwarden's icon service resolves one domain per vault entry. A single sync burst can fire hundreds of DNS lookups.

If you run a fast, reliable local DNS server (for example, on a gateway like Firewalla), you do not need an extra DNS container. A dedicated DNS-over-HTTPS sidecar only helps if:

- icon loading times out during sync bursts;
- your ISP interferes with DNS resolution;
- you want to keep vault-domain lookups off your ISP's resolver. Privacy laws vary widely (Italy and the EU restrict ISPs from inspecting DNS traffic, while other countries do not), so DoH is a reasonable precaution if local rules are weak.

To enable it, add a `qdm12/dns` service and internal network to `docker-compose.yaml` (omitted from the default stack on purpose):

```yaml
services:
  bitwarden-dns:
    image: ghcr.io/qdm12/dns:2.0.0-rc10
    container_name: bitwarden-dns
    networks:
      bitwarden_egress:
      bitwarden_dns:
        ipv4_address: 172.31.0.254
    environment:
      - UPSTREAM_TYPE=DoH
      - DOH_RESOLVERS=cloudflare,quad9
      - CACHE_TYPE=lru
      - CACHE_LRU_MAX_ENTRIES=20000
      - DNSSEC_VALIDATION=on
      - BLOCK_MALICIOUS=on
      - BLOCK_SURVEILLANCE=off
      - BLOCK_ADS=off
    restart: unless-stopped

  bitwarden:
    dns:
      - 172.31.0.254
    networks:
      # Merge with existing bitwarden_egress and bitwarden_backend entries.
      - bitwarden_dns
    depends_on:
      - bitwarden-dns

networks:
  bitwarden_dns:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.31.0.0/24
```

## 💾 Verified manual backups

The backup tooling in [`backup/`](backup/README.md) is intentionally minimal: one bash wrapper and one Python helper, run by hand. That choice is deliberate. Storing the master password on the host for an unattended cron job is a tradeoff I did not want, and building a heavier automated pipeline adds moving parts and race conditions to something that has to work when everything else is broken.

Each run asks for the master password once, exports a portable password-protected vault JSON (over a PTY so the password never appears in `ps`) plus an AES-256 `gpg` extras archive with all attachments (`vault.zip`) and `trash.json`, keeps plaintext in memory and `/dev/shm`, and verifies both files before renaming them from `*.partial`: full counts and IDs against read-only `vault.db`, plus 10 live `bw get` spot-checks (8 random items across every type, archived, and attachments, 1 trashed item, and 1 byte-for-byte SHA-256 attachment check).

Local retention keeps the newest 20 backups. Offsite upload to Google Cloud Storage is opt-in (`GCS_BUCKET` in `.env`), runs append-only (so a replaced local disk cannot erase remote history; manage cloud retention with a GCS Object Lifecycle rule), and verifies every uploaded backup file by MD5. With ~2 MB per backup in `us-central1` Standard, running it in production costs **$0.00/month** on the GCS Free Tier. See [backup/README.md](backup/README.md) for setup and restore steps.

## 📄 License

[MIT](LICENSE)
