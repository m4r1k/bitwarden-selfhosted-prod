#!/bin/bash
#
# Bitwarden vault backup -- run interactively before upgrades or after major
# vault changes (no timer, by design). Writes two encrypted files to BACKUP_DIR:
#
#   bw-export-<ts>.json      password-protected encrypted_json export (not
#                            account-restricted): all live items (archived
#                            included) and folders. Restores in one step.
#   bw-extras-<ts>.tar.gpg   gpg AES-256 archive (master password) containing
#                            vault.zip (attachments) and trash.json (trash).
#
# Both files are decrypted in memory, compared against vault.db (read-only),
# and spot-checked against live items (`bw get`, read-only). Files stay as
# *.partial until every check passes. Local retention keeps the newest
# BACKUP_KEEP pairs; if GCS_BUCKET is set, backup files are uploaded
# append-only to Google Cloud Storage (never deleting older remote backups) and
# verified by MD5. See backup/README.md.
#
# Security:
#   - One prompt: the master password, verified by `bw login`, encrypts both
#     backup files. Read via `read -s` (never echoed).
#   - Passed via BW_PASSWORD / BW_EXPORT_PASSWORD env vars, bw's own prompt
#     (over a PTY), and a pipe fd for gpg (never as CLI arguments).
#   - Plaintext stays in process memory: the extras archive is assembled in RAM
#     and piped to gpg; bw appdata and GNUPGHOME live in /dev/shm and are wiped
#     on exit. Core dumps are disabled; swap encryption depends on the host.
#   - umask 077: all created files are owner-only.
#

set -euo pipefail
umask 077
ulimit -c 0

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
HELPER="$SCRIPT_DIR/bw-backup-helper.py"

# Safely read KEY=VALUE pairs from .env without executing shell syntax.
# Values already present in the environment take precedence over .env.
load_env_file() {
    local file="$1" line key val
    [[ -f "$file" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
        key="${BASH_REMATCH[1]}"
        val="${BASH_REMATCH[2]}"
        if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then
            val="${BASH_REMATCH[1]}"
        fi
        if [[ -z "${!key+x}" ]]; then
            printf -v "$key" '%s' "$val"
        fi
    done < "$file"
    return 0
}

load_env_file "${BW_BACKUP_ENV_FILE:-$REPO_ROOT/.env}"

BACKUP_DIR="${BACKUP_DIR:-/var/backups/bitwarden}"
BACKUP_MOUNTPOINT="${BACKUP_MOUNTPOINT:-}"
BW_SERVER="${BW_SERVER:-${BW_DOMAIN:+https://$BW_DOMAIN}}"
VAULT_DB="${VAULT_DB:-${BITWARDEN_DATA_DIR:-/opt/bitwarden}/vault.db}"
KEEP="${BACKUP_KEEP:-20}"
SAMPLES="${BACKUP_SAMPLES:-8}"
DEFAULT_EMAIL="${BW_BACKUP_EMAIL:-${BW_ADMIN_EMAIL:-}}"

# Optional Google Cloud Storage upload (leave GCS_BUCKET empty for local-only).
GCS_BUCKET="${GCS_BUCKET:-}"
GCS_PREFIX="${GCS_PREFIX:-bitwarden}"
GCS_ACCOUNT="${GCS_ACCOUNT:-}"
GCS_SA="${GCS_SA:-}"
WORK=""
ISOLATED=0

cleanup() {
    unset BW_PASSWORD BW_EXPORT_PASSWORD BW_SESSION 2>/dev/null || true
    # Only touch bw/gpg state once isolated temp directories have been exported,
    # so early preflight failures never disturb the user's own sessions.
    if [[ "$ISOLATED" -eq 1 ]]; then
        bw logout --quiet >/dev/null 2>&1 || true
        gpgconf --kill gpg-agent >/dev/null 2>&1 || true
    fi
    if [[ -n "$WORK" ]]; then
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT
fail() { echo "ERROR: $*" >&2; exit 1; }

# --- Preflight checks ---

[[ -n "$BW_SERVER" ]] || fail "Set BW_SERVER or BW_DOMAIN (in .env or environment)."
[[ "$KEEP" =~ ^[1-9][0-9]*$ ]] || fail "BACKUP_KEEP must be a positive integer (got: $KEEP)."
[[ "$SAMPLES" =~ ^[1-9][0-9]*$ ]] || fail "BACKUP_SAMPLES must be a positive integer (got: $SAMPLES)."

REQ_CMDS=(bw gpg python3)
[[ -n "$GCS_BUCKET" ]] && REQ_CMDS+=(gcloud)
for cmd in "${REQ_CMDS[@]}"; do
    command -v "$cmd" &>/dev/null || fail "$cmd not found."
done
python3 -I -c "import cryptography" 2>/dev/null || fail "python3 cryptography module missing."
[[ -f "$HELPER" ]] || fail "$HELPER not found."
[[ -r "$VAULT_DB" ]] || fail "$VAULT_DB not readable."
if [[ -n "$BACKUP_MOUNTPOINT" ]]; then
    mountpoint -q "$BACKUP_MOUNTPOINT" || fail "$BACKUP_MOUNTPOINT is not mounted."
fi

if [[ -n "$GCS_BUCKET" ]]; then
    # Accept either "gs://bucket" or a bare "bucket" name.
    GCS_BUCKET="gs://${GCS_BUCKET#gs://}"
    # Sync into a prefix, not the bucket root: rsync to the root requires
    # storage.buckets.get, which a least-privilege objectUser SA lacks.
    GCS_URL="${GCS_BUCKET%/}/${GCS_PREFIX#/}"
    GCLOUD=(gcloud --quiet)
    [[ -n "$GCS_ACCOUNT" ]] && GCLOUD+=(--account="$GCS_ACCOUNT")
    [[ -n "$GCS_SA" ]] && GCLOUD+=(--impersonate-service-account="$GCS_SA")
    "${GCLOUD[@]}" --verbosity=none storage ls "$GCS_BUCKET" >/dev/null 2>&1 \
        || fail "Cannot reach $GCS_BUCKET (gcloud login expired? run: gcloud auth login${GCS_ACCOUNT:+ $GCS_ACCOUNT})"
fi

mkdir -p "$BACKUP_DIR"
# Keep bw's local cache and gpg's home in RAM, never in ~/.
WORK=$(mktemp -d /dev/shm/bw-backup.XXXXXX)
export BITWARDENCLI_APPDATA_DIR="$WORK/bw-appdata" GNUPGHOME="$WORK/gnupg"
mkdir -m 700 "$BITWARDENCLI_APPDATA_DIR" "$GNUPGHOME"
ISOLATED=1

# --- Configure server ---

bw config server "$BW_SERVER" --quiet || fail "Failed to configure Bitwarden server: $BW_SERVER"

# --- Prompt for credentials ---

if [[ -n "$DEFAULT_EMAIL" ]]; then
    read -r -p "Bitwarden email [$DEFAULT_EMAIL]: " BW_EMAIL
    BW_EMAIL="${BW_EMAIL:-$DEFAULT_EMAIL}"
else
    read -r -p "Bitwarden email: " BW_EMAIL
fi
[[ -n "$BW_EMAIL" ]] || fail "Bitwarden email is required."
IFS= read -r -s -p "Bitwarden master password: " BW_PASSWORD
echo
export BW_PASSWORD

# --- Login (fresh login forces a full sync from the server) ---

echo "Logging in..."
BW_SESSION=$(bw login "$BW_EMAIL" --passwordenv BW_PASSWORD --raw) || fail "Login failed."
export BW_SESSION

# Login proved this is the master password; reuse it to encrypt both backup
# files so there is only one password to type and remember. Kept unexported so
# only the helper invocations below receive it.
BW_EXPORT_PASSWORD="$BW_PASSWORD"
unset BW_PASSWORD

TIMESTAMP=$(date +%Y%m%d-%H%M%S)
EXPORT_FILE="$BACKUP_DIR/bw-export-${TIMESTAMP}.json"
EXTRAS_FILE="$BACKUP_DIR/bw-extras-${TIMESTAMP}.tar.gpg"
EXPORT_TMP="$EXPORT_FILE.partial"
EXTRAS_TMP="$EXTRAS_FILE.partial"

# --- 1. Password-protected vault export ---

echo "Exporting password-protected vault..."
BW_EXPORT_PASSWORD="$BW_EXPORT_PASSWORD" python3 -I "$HELPER" export "$EXPORT_TMP" \
    || fail "Export failed."

# --- 2. Extras: attachments + trash, built in memory, piped into gpg ---

echo "Exporting attachments and trash..."
BW_EXPORT_PASSWORD="$BW_EXPORT_PASSWORD" python3 -I "$HELPER" extras "$EXTRAS_TMP" \
    || fail "Extras archive failed."

# --- 3. Verify both files against vault.db + spot-check live items ---

echo "Verifying (decrypt, compare with vault.db, spot-check live items)..."

if BW_EXPORT_PASSWORD="$BW_EXPORT_PASSWORD" \
        python3 -I "$HELPER" verify "$EXPORT_TMP" "$EXTRAS_TMP" "$VAULT_DB" "$BW_EMAIL" "$SAMPLES"; then
    mv "$EXPORT_TMP" "$EXPORT_FILE"
    mv "$EXTRAS_TMP" "$EXTRAS_FILE"
    echo "Saved: $EXPORT_FILE"
    echo "       $EXTRAS_FILE"
else
    echo "Unverified files left as *.partial in $BACKUP_DIR: do not restore from them."
    exit 1
fi

# --- 4. Retention: keep the newest $KEEP backups (by timestamp) ---

mapfile -t STAMPS < <(find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'bw-export-*.json' -o -name 'bw-extras-*.tar.gpg' \) \
    -printf '%f\n' | sed -En 's/^bw-(export|extras)-([0-9]{8}-[0-9]{6})\.(json|tar\.gpg)$/\2/p' | sort -ru)
PRUNED=0
for stamp in "${STAMPS[@]:$KEEP}"; do
    rm -f "$BACKUP_DIR/bw-export-$stamp.json" "$BACKUP_DIR/bw-extras-$stamp.tar.gpg"
    PRUNED=$((PRUNED + 1))
done
echo "Retention: kept $(( ${#STAMPS[@]} < KEEP ? ${#STAMPS[@]} : KEEP )) backups, removed $PRUNED older."

# --- 5. Optional cloud copy: append-only upload to GCS, verify by MD5 ---

if [[ -z "$GCS_BUCKET" ]]; then
    echo "Cloud sync skipped (set GCS_BUCKET to enable Google Cloud Storage upload)."
    exit 0
fi

echo "Syncing backup files to $GCS_URL (append-only)..."
if [[ ${#STAMPS[@]} -eq 0 ]]; then
    fail "No local backups found; refusing to sync an empty folder."
fi
# Upload only timestamped bw-export/bw-extras files, never delete remote objects
# (so a replaced local disk cannot erase cloud history; manage remote retention
# with a GCS Object Lifecycle rule). Disable parallel composite uploads so
# objects >= 150 MiB keep an MD5 hash in GCS metadata for cloud-check.
if SYNC_LOG=$(CLOUDSDK_STORAGE_PARALLEL_COMPOSITE_UPLOAD_ENABLED=False \
        "${GCLOUD[@]}" --verbosity=error storage rsync "$BACKUP_DIR" "$GCS_URL" \
        --exclude='^(?!bw-(?:export|extras)-[0-9]{8}-[0-9]{6}\.(?:json|tar\.gpg)$).*' 2>&1) \
    || { echo "$SYNC_LOG" | tail -5; false; } \
    && python3 -I "$HELPER" cloud-check "$BACKUP_DIR" "$GCS_URL" "${GCLOUD[@]}"; then
    echo "✅  Cloud copy verified"
else
    echo "❌  CLOUD SYNC FAILED: the local backup above is fine; re-run or check gcloud login"
    exit 2
fi
