# Personal vault backups

I run this from the Linux host before upgrades and after major changes. Each run produces a portable vault export and a separate archive with attachments and trash. Keep the master password used at backup time available outside the vault.

This covers a single personal account. It excludes organization data, Sends, attachments on trashed items and the server itself. Restore an item from trash before exporting if you need its attachments. Back up the instance separately using [Bitwarden’s guidance](https://bitwarden.com/help/backup-on-premise/).

## Prerequisites

- Bash, GNU core utilities, tar and unzip for recovery, a writable `/dev/shm`, enough RAM for the attachment archive and read access to `vault.db` (override its path with `VAULT_DB`).
- Check `bw --version` before upgrades. The helper expects the English prompt `Export file password`, ZIP export and archived item support. Verify dependency visibility with `python3 -I -c "import cryptography"`.

- Bitwarden CLI (`bw`), `gpg`, and `python3` with `cryptography` (`pip install cryptography` or your distro's `python3-cryptography` package)
- Optional: Google Cloud CLI (`gcloud`), only if you set `GCS_BUCKET` in `.env`

## Usage

Set `BW_BACKUP_EMAIL` and `BACKUP_DIR` in the root `.env`. For removable storage also set `BACKUP_MOUNTPOINT`. Avoid edits during the run because the CLI and SQLite reads happen at different times.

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

The helper keeps intermediate plaintext in memory. Run it on a trusted host. Credentials and session data pass through process environments during the run. `bw-backup-helper.py` assembles the extras tar in memory and pipes it straight into `gpg` using `--passphrase-fd`. Because `bw export --password <pw>` would expose the password in `ps`, the helper types it into `bw`'s interactive prompt over a PTY instead.

`BITWARDENCLI_APPDATA_DIR` and `GNUPGHOME` live in a `0700` directory under `/dev/shm` that is removed on exit, with `umask 077` and `ulimit -c 0` active for the whole run. (If your host has unencrypted swap, process memory can still be swapped out.)

Exports use Bitwarden's password-protected format rather than account-restricted exports, so you can restore them onto a brand-new server with the master password that was active when the backup ran.

## Verification

Before renaming `*.partial` files to their final names, the helper decrypts both files in memory and runs two sets of checks:

- Against `vault.db` (read-only): live item count and exact ID set, archived item count (from the `Archives` JSON column), folder count, attachment count and sizes (accounting for Bitwarden's 49-byte header and 1–16 byte PKCS7 padding), and trash IDs.
- Against the live vault (`bw get`, read-only): the default sample targets eight live items, prioritizing each type, archived items and items with attachments. When available, it also compares one trashed item and looks for the SHA-256 hash of one downloaded attachment anywhere in the ZIP. This checks content presence. It does not verify every file-to-item association. Adjust the sample with `BACKUP_SAMPLES`.

After verification passes, retention keeps the newest `BACKUP_KEEP` (default 20) backup pairs.

## Optional Google Cloud Storage upload (Free Tier)

Leave `GCS_BUCKET` empty in `.env` for local-only backups. Set `GCS_BUCKET=gs://your-backup-bucket` (a bare bucket name is also accepted) to upload timestamped `bw-export-*.json` and `bw-extras-*.tar.gpg` files to GCS and verify every local backup file by MD5.

The script leaves older remote objects in place. This is a property of the upload command, not an immutability policy. Uploads use timestamped filenames and ignore any unrelated files in `BACKUP_DIR`. That way, replacing a failed local backup disk and taking one fresh backup cannot wipe older cloud history. Handle cloud retention independently with a GCS Object Lifecycle rule on the bucket (for example, delete objects older than 180 or 365 days).

My backups were about 2 MB per pair and fit within the Google Cloud Free Tier in `us-central1`. Attachment volume, retention, operations and downloads affect [cost](https://cloud.google.com/storage/pricing). Set a budget alert.

Recommended bucket settings:

| Setting | Value |
|---|---|
| Region & class | `us-central1` Standard (Free Tier is US-only) |
| Access controls | Public access prevention enforced, uniform bucket-level access |
| Soft delete | 30 days (keeps deleted files recoverable even if the host is compromised) |
| Lifecycle rule | Optional cloud-side retention (e.g., delete objects older than 180 or 365 days), independent of local `BACKUP_KEEP` |
| Writer identity | Dedicated service account with `roles/storage.objectUser` on this bucket only, no project roles, no JSON key file. Grant your `gcloud` user `roles/iam.serviceAccountTokenCreator` on that SA and set `GCS_ACCOUNT` + `GCS_SA` in `.env` for runtime impersonation. Because the SA cannot change bucket settings, it cannot purge soft-deleted files. |
| Upload target | `gs://<bucket>/<GCS_PREFIX>` (not the bucket root, because `gcloud storage rsync` on a bucket root needs `storage.buckets.get`, which `objectUser` deliberately lacks) |

If `gcloud` cannot reach the bucket (for instance, after a login expires), the script stops before asking for your master password. If upload fails after local verification succeeds, the local backup is kept and the script exits with code `2`.

## Restore

Choose a matching pair of verified files. Avoid `*.partial` files. For cloud recovery, substitute the actual bucket, prefix and timestamp below. Use an identity with read access.

```bash
source_url=gs://your-bucket/bitwarden
stamp=20261228-120000
gcloud storage ls "$source_url/"
gcloud storage cp "$source_url/bw-export-$stamp.json" "$source_url/bw-extras-$stamp.tar.gpg" .
```

For deleted objects within the configured retention window, list generations with `gcloud storage ls --soft-deleted "$source_url/"` and use `gcloud storage restore` with the full object URL and generation.

1. Create a fresh account and import the encrypted JSON through **Web Vault → Tools → Import data → Bitwarden (json)**. Enter the master password used for that backup.
2. To recover attachments or inspect trash, extract the extras archive in a private temporary directory on Linux. Run the following in Bash from the directory containing the pair, with `stamp` set as above.

```bash
(
  set -euo pipefail
  umask 077
  work=$(mktemp -d /dev/shm/bw-restore.XXXXXX)
  trap 'rm -rf -- "$work"' EXIT
  gpg -d "bw-extras-${stamp}.tar.gpg" | tar -x -C "$work"
  unzip -q "$work/vault.zip" -d "$work/vault"
  printf 'Private restore directory: %s\n' "$work"
  read -r -p 'Press Enter after recovering files to remove the directory. '
)
```

Leave the prompt open while you reattach files from `vault/attachments/` manually. The ZIP also contains a second vault copy. Importing both copies can duplicate items. Treat `trash.json` as a separate recovery source. Its import has not been tested in production. Try it in an empty account first.

## Restore drill

Use a disposable instance and synthetic data before relying on recovery. Record the server and CLI versions and the date.

1. Create a login with a known password, a folder, an archived note, a trashed item and an attachment with a recorded SHA-256 hash.
2. Run the wrapper. Check that the pair has matching timestamps and neither filename ends in `.partial`.
3. Import into a new account following the steps above. Check the login, folder membership and archive state. Compare the recovered attachment hash and inspect the trashed item separately.
4. Record any missing fields or manual steps before retiring the source. Passing export verification alone doesn't establish that the target importer restored everything.

Run local regression checks from the repository root with `python3 -B -m unittest discover -s tests`. They use synthetic records and require no live credentials.
