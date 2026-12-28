# 🔐 How I ran Bitwarden Lite in production

In 2026 I moved my passwords from 1Password to the official Bitwarden server on a single Linux host. This is the [Docker Compose stack](docker-compose.yaml) I used, along with the tools I wrote to check my backups.

Attaching a file to a vault item sometimes logged me out. The upload never reached Bitwarden. ModSecurity had rejected the *encrypted filename*.

If you already run Bitwarden, the [two ModSecurity exceptions](docs/security.md) and the [backup scripts](backup/README.md) are the parts you can reuse independently. The scripts expect Bitwarden Lite with SQLite.

![Clients connect through Cloudflare and BunkerWeb to Bitwarden Lite. The backup script checks CLI exports against SQLite.](docs/architecture.svg)

## 🛡️ Running Bitwarden behind a WAF

I wanted to keep the OWASP Core Rule Set enabled. For attachments and Sends I could narrow the exception to one rule, the multipart filename and a handful of upload routes. Form field names still get inspected.

Icons caused a different problem. A perfectly valid domain ending in `.tools` could trigger a rule meant to protect restricted files. I excluded that rule only under `/icons/`.

Getting the right IP into Bitwarden's event log also took some work. I gave each container its own outbound network so Docker could only route traffic between them over the one subnet Bitwarden trusts for forwarded addresses. [Proxy, logging and CrowdSec settings](docs/security.md)

## 🌐 What my ISP could learn from vault icons

I might go months without visiting some of the sites in my vault. With a cold cache, fetching their icons can trigger hundreds of DNS lookups in seconds, including for sites I haven't visited in years.

If those queries leave my network in plaintext, my ISP could group them by timing and make a pretty good guess at which services I have accounts with. That's why I originally added DNS over HTTPS. A fast local resolver still leaks that pattern if it forwards queries upstream in plaintext.

The [DNS guide](docs/dns.md) covers the optional resolver, what the ISP can still see and when your gateway already does the job.

## 💾 How I check a backup

I run [`./backup/bw-backup.sh`](backup/README.md) by hand so I don't have to leave my master password on the host. The script asks for it once, writes two encrypted files and decrypts both before accepting them.

| What gets checked | How |
|---|---|
| Personal vault and trash | Compare the exact item IDs with a read-only view of `vault.db` |
| Folders and archived items | Compare counts with SQLite |
| Attachments on live items | Check counts and sizes, accounting for encryption overhead |
| Sampled content | Compare fields with `bw get` and check a sampled attachment by SHA-256 when available |

I keep 20 backup pairs locally. Optional uploads to Google Cloud Storage preserve older remote backups when local copies expire.

Recovery covers one personal vault. You have to reattach files manually. Organization data, Sends, attachments on trashed items and server configuration are outside its scope. [Restore instructions and test procedure](backup/README.md#restore)

## 🚀 Deployment

Start with the [deployment guide](docs/deployment.md) for prerequisites, certificates, detection mode, client checks and upgrades.

I ran this behind Cloudflare Free with a static public IP. Cloudflare terminates TLS and can see HTTP requests, including icon paths. Its [100 MB request limit](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/4xx-client-error/error-413/) applies even though BunkerWeb accepts `512m`.

## 🔧 Maintenance

I've since moved back to 1Password, mostly because I prefer its clients. I'm sharing the configuration I used and the fixes that took me the longest to track down. Check upstream releases and security advisories before deploying the pinned images.

## 📄 License

[MIT](LICENSE)
