# Vault backup

`bw-backup.sh` and `bw-backup-helper.py` are small and run by hand on purpose. An automated backup daemon would need the master password stored somewhere on the host, and a heavier pipeline adds state and race conditions to a recovery tool you only find out is broken when you need it. Keeping it to one shell wrapper and one Python helper makes the whole path easy to audit before you trust it with your vault.

## Prerequisites

- Bitwarden CLI (`bw`), `gpg`, and `python3` with `cryptography` (`pip install cryptography` or your distro's `python3-cryptography` package)
- Optional: Google Cloud CLI (`gcloud`), only if you set `GCS_BUCKET` in `.env`

## Usage

Run manually before upgrades or after large vault changes:

```bash
./backup/bw-backup.sh
```

The script reads defaults from `.env` in the repo root (environment variables override `.env`). It prompts for your master password once. Logging in confirms the password is correct, and that same password encrypts both files written to `BACKUP_DIR`:

| File | Contents | Encryption |
|---|---|---|
| `bw-export-<ts>.json` | All live items (archived included) and folders | Bitwarden password-protected export (PBKDF2 + AES-256) |
| `bw-extras-<ts>.tar.gpg` | `vault.zip` (attachments + second vault copy) and `trash.json` (trashed items) | `gpg` symmetric AES-256 (SHA-512 S2K) |

Files are written as `*.partial` and renamed only after every check passes.

## Security model

Plaintext never lands in a regular file. `bw-backup-helper.py` assembles the extras tar in memory and pipes it straight into `gpg` using `--passphrase-fd`. Because `bw export --password <pw>` would expose the password in `ps`, the helper types it into `bw`'s interactive prompt over a PTY instead.

`BITWARDENCLI_APPDATA_DIR` and `GNUPGHOME` live in a `0700` directory under `/dev/shm` that is removed on exit, with `umask 077` and `ulimit -c 0` active for the whole run. (If your host has unencrypted swap, process memory can still be swapped out.)

Exports use Bitwarden's password-protected format rather than account-restricted exports, so you can restore them onto a brand-new server with the master password that was active when the backup ran.

## Verification

Before renaming `*.partial` files to their final names, the helper decrypts both files in memory and runs two sets of checks:

- Against `vault.db` (read-only): live item count and exact ID set, archived item count (from the `Archives` JSON column), folder count, attachment count and sizes (accounting for Bitwarden's 49-byte header and 1–16 byte PKCS7 padding), and trash IDs.
- Against the live vault (`bw get`, read-only): 8 random live items by default (always including at least one of each item type present, one archived item, and one with attachments), 1 trashed item compared field by field, and 1 attachment checked byte for byte by SHA-256 (10 live checks total; adjust via `BACKUP_SAMPLES`).

After verification passes, retention keeps the newest `BACKUP_KEEP` (default 20) backup pairs.

## Optional Google Cloud Storage upload (Free Tier)

Leave `GCS_BUCKET` empty in `.env` for local-only backups. Set `GCS_BUCKET=gs://your-backup-bucket` (a bare bucket name is also accepted) to upload timestamped `bw-export-*.json` and `bw-extras-*.tar.gpg` files to GCS and verify every local backup file by MD5.

Uploads are **append-only** (no remote deletions) and ignore any unrelated files in `BACKUP_DIR`. That way, replacing a failed local backup disk and taking one fresh backup cannot wipe older cloud history. Handle cloud retention independently with a GCS Object Lifecycle rule on the bucket (for example, delete objects older than 180 or 365 days).

A production vault backup is about 2 MB per pair—even without lifecycle expiry, the 5 GB-months Free Tier in `us-central1` Standard holds around 2,500 backups, and running this in production costs **$0.00/month**. Set a €1/$1 budget alert on the billing account as an early warning.

Recommended bucket settings:

| Setting | Value |
|---|---|
| Region & class | `us-central1` Standard (Free Tier is US-only) |
| Access controls | Public access prevention enforced, uniform bucket-level access |
| Soft delete | 30 days (keeps deleted files recoverable even if the host is compromised) |
| Lifecycle rule | Optional cloud-side retention (e.g., delete objects older than 180 or 365 days), independent of local `BACKUP_KEEP` |
| Writer identity | Dedicated service account with `roles/storage.objectUser` on this bucket only, no project roles, no JSON key file. Grant your `gcloud` user `roles/iam.serviceAccountTokenCreator` on that SA and set `GCS_ACCOUNT` + `GCS_SA` in `.env` for runtime impersonation. Because the SA cannot change bucket settings, it cannot purge soft-deleted files. |
| Sync target | `gs://<bucket>/<GCS_PREFIX>` (not the bucket root, because `gcloud storage rsync` on a bucket root needs `storage.buckets.get`, which `objectUser` deliberately lacks) |

If `gcloud` cannot reach the bucket (for instance, after a login expires), the script stops before asking for your master password. If upload fails after local verification succeeds, the local backup is kept and the script exits with code `2`.

## Restore

Fetch files from Google Cloud Storage if the host is gone:

```bash
gcloud storage ls gs://<your-bucket>/bitwarden/
gcloud storage cp \
  gs://<your-bucket>/bitwarden/bw-export-<ts>.json \
  gs://<your-bucket>/bitwarden/bw-extras-<ts>.tar.gpg .

# Recover a file deleted within the last 30 days:
gcloud storage ls --soft-deleted gs://<your-bucket>/bitwarden/
gcloud storage restore gs://<your-bucket>/bitwarden/<file>#<generation>
```

1. **Restore the vault (one step).** Create your account on the new server, then import `bw-export-<ts>.json` through **Web Vault → Tools → Import data → Bitwarden (json)** (or `bw import bitwardenjson bw-export-<ts>.json`) using the master password from when that backup was taken.
2. **Restore attachments or trash (only if needed).** Decrypt in RAM, not on disk:

```bash
mkdir -m 700 /dev/shm/bw-restore && cd /dev/shm/bw-restore
gpg -d /path/to/bw-extras-<ts>.tar.gpg | tar -x
```

- Import `trash.json` the same way as step 1 (`Bitwarden (json)`). It includes only the folders used by trashed items (note: importing `trash.json` has not been tested in production yet).
- `vault.zip` holds `attachments/<item>/<file>`. Bitwarden has no bulk attachment importer, so re-attach files by hand.
- Delete the plaintext directory afterwards: `rm -rf /dev/shm/bw-restore`.
