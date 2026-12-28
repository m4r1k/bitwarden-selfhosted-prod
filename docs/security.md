# Running Bitwarden behind BunkerWeb

The [Compose file](../docker-compose.yaml) contains both ModSecurity rules. If a client drops its session during an upload, check the HTTP status and CRS rule ID before troubleshooting Bitwarden authentication.

| Symptom | Cause | Exception |
|---|---|---|
| Uploading an attachment or Send returns 403 | The encrypted multipart filename can contain `=` and `\|`, triggering CRS 920120 | Rule 1000002 removes only the `FILES` target for matching POST upload paths. Field names stay in scope. |
| Some site icons fail to load | Domain segments such as `.env`, `.idea` or `.tools` can trigger CRS 930130 | Rule 1000001 skips 930130 only for paths beginning with `/icons/`. |

If uploads reach Bitwarden but downloads fail, check `globalSettings__baseServiceUri__vault`. It must match the public HTTPS URL so clients receive usable attachment and Send links.

## Where TLS terminates

[Cloudflare](https://developers.cloudflare.com/ssl/concepts/) sees the HTTP traffic and serves the web vault to browsers. Bitwarden encrypts vault contents on the client. That still leaves metadata such as request paths visible to the proxy.

Full (strict) verifies BunkerWeb's certificate. BunkerWeb then connects to `https://bitwarden:8443`, sends `BW_DOMAIN` as the TLS server name and verifies the certificate against the mounted Origin CA root. The UI binds to loopback by default. Check host firewall rules for the published HTTP and HTTPS ports.

## Which address gets logged?

BunkerWeb accepts `CF-Connecting-IP` from Cloudflare ranges. The origin filter checks the original peer via `$realip_remote_addr` and returns 444 outside Cloudflare, loopback and `LAN_SUBNET`.

The containers share only `bitwarden_backend`. Separate egress bridges prevent Docker from resolving the upstream over a second shared subnet. With events enabled, Bitwarden trusts `X-Forwarded-For` from `172.29.0.0/24` via `globalSettings__knownNetworks`. Keep unrelated containers off this bridge. If you renumber it, update both settings.

The real-IP configuration downloads ranges. The origin filter, [CrowdSec allowlist](../crowdsec/allowlist.sh) and firewall need separate updates when [Cloudflare's ranges](https://www.cloudflare.com/ips/) change. The script adds entries. Remove obsolete entries explicitly as described in its header.

## What remains in the logs?

WebSocket URLs can carry tokens. The access log uses `$uri` and omits the query string and referer. BunkerWeb's whitelist is off because whitelist notices can include the original URL. ModSecurity audit parts `FH` omit dedicated request header and body sections. Rule diagnostics can still include matched data.

Paths such as `/icons/example.org/icon.png` can reveal vault domains. Review diagnostics before sharing them and choose a [rotation policy](../bunkerweb/logrotate.conf) appropriate for your host. The supplied policy allows up to 365 rotations and a maximum age of 365 days. Review [CrowdSec sharing settings](../crowdsec/console.yaml) before enrolling a console.

## Bans and sync bursts

BunkerWeb allows the HTTP methods listed in Compose and leaves request rate limiting off because client syncs can burst. Its bad-behavior policy counts 403, 404, 405 and 444 responses toward a 30-in-60-seconds threshold. A 401 from a mistyped password doesn't count.

CrowdSec runs inside BunkerWeb in stream mode. Scenario simulation leaves AppSec and community decisions separate. The supplied policy simulates `http-bad-user-agent` because shared IPs can also carry crawler traffic. Use the database allowlist in `/data/crowdsec`. Mounting a parser under `/etc/crowdsec/parsers/` can leave a root-owned parent directory that prevents the unprivileged hub installer from writing there.
