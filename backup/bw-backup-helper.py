#!/usr/bin/env python3
"""Helper for bw-backup.sh. Every plaintext stays in this process's memory.

  export <file>     password-protected `bw export`; types the password into
                    bw's own prompt via a pty, so it never appears in argv / ps.
  extras <file>     attachments (`bw export --format zip`) + trash
                    (`bw list --trash`), packed in memory and piped into
                    gpg AES-256: no plaintext file is ever written.
  verify <export> <extras> <db> <email> [samples]
                    decrypt both files in memory, compare them with vault.db
                    (read-only), spot-check random items against the live vault
                    (`bw get`, read-only) and print a summary. Exit 0 = all pass.
  cloud-check <dir> <gs://bucket> <gcloud args...>
                    verify every backup file in <dir> exists in the bucket with
                    matching size and MD5 (append-only: older remote backups
                    are preserved). Exit 0 = all local backups verified.

The password comes from BW_EXPORT_PASSWORD, the bw session from BW_SESSION.
"""

import base64
import hashlib
import hmac
import io
import json
import os
import pty
import random
import re
import select
import signal
import sqlite3
import subprocess
import sys
import tarfile
import time
import zipfile

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

OK, FAIL, WARN = "✅", "❌", "⚠️ "
ITEM_TYPES = {1: "login", 2: "note", 3: "card", 4: "identity", 5: "ssh key"}
GPG = ["gpg", "--batch", "--quiet", "--no-symkey-cache", "--pinentry-mode", "loopback"]


def password():
    pw = os.environ.get("BW_EXPORT_PASSWORD", "")
    if not pw:
        sys.exit("BW_EXPORT_PASSWORD is not set")
    return pw


def bw(*args):
    """Run a non-interactive bw command, return stdout bytes."""
    env = dict(os.environ, BW_NOINTERACTION="true")
    env.pop("BW_EXPORT_PASSWORD", None)
    res = subprocess.run(["bw", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"bw {args[0]} failed: {res.stderr.decode(errors='replace').strip()[:200]}")
    return res.stdout


def with_passphrase_fd(pw, fn):
    """Call fn(fd) with a pipe fd that yields the password (for gpg --passphrase-fd)."""
    r, w = os.pipe()
    os.write(w, pw.encode())
    os.close(w)
    try:
        return fn(r)
    finally:
        os.close(r)


# --- export ------------------------------------------------------------------

def cmd_export(output):
    pw = password()
    cmd = ["bw", "export", "--format", "encrypted_json", "--output", output, "--password"]
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.environ.pop("BW_EXPORT_PASSWORD", None)  # bw only needs it typed at the prompt
            os.execvp(cmd[0], cmd)
        finally:
            os._exit(127)

    buf, sent = b"", False
    start = time.monotonic()
    while True:
        elapsed = time.monotonic() - start
        if elapsed > 600 or (not sent and elapsed > 60):  # no prompt in 60 s: something else is asking
            os.kill(pid, signal.SIGTERM)
            break
        ready, _, _ = select.select([fd], [], [], 1)
        if not ready:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:  # EIO: child closed the pty
            break
        if not chunk:
            break
        buf += chunk
        if not sent and b"Export file password" in buf:
            os.write(fd, pw.encode() + b"\r")
            sent = True

    os.close(fd)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    if code != 0 or not sent:
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", buf.decode(errors="replace"))
        print(text.replace(pw, "<redacted>").strip(), file=sys.stderr)
        if not sent:
            print("bw never asked for the export password", file=sys.stderr)
        return 1
    return 0


# --- extras (in memory -> gpg) -------------------------------------------------

def build_trash_json():
    """Trash in Bitwarden's unencrypted JSON format (importable as "Bitwarden (json)").
    bw list hides archived items unless --archived, so collect both. Only the
    folders the trashed items use, so importing it doesn't duplicate folders."""
    items = json.loads(bw("list", "items", "--trash")) + json.loads(bw("list", "items", "--trash", "--archived"))
    items = list({i["id"]: i for i in items}.values())
    used = {i.get("folderId") for i in items} - {None}
    folders = [{"id": f["id"], "name": f["name"]} for f in json.loads(bw("list", "folders")) if f.get("id") in used]
    return json.dumps({"encrypted": False, "folders": folders, "items": items}, indent=2).encode()


def tar_member(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = len(data), int(time.time()), 0o600
    tar.addfile(info, io.BytesIO(data))


def cmd_extras(output):
    pw = password()
    try:
        vault_zip = bw("--raw", "export", "--format", "zip")
        if not vault_zip.startswith(b"PK"):
            raise RuntimeError("bw zip export did not return a zip file")
        trash_json = build_trash_json()
    except (RuntimeError, ValueError, KeyError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        tar_member(tar, "vault.zip", vault_zip)
        tar_member(tar, "trash.json", trash_json)
    del vault_zip, trash_json

    res = with_passphrase_fd(pw, lambda fd: subprocess.run(
        GPG + ["--yes", "--passphrase-fd", str(fd), "--symmetric", "--cipher-algo", "AES256",
               "--s2k-mode", "3", "--s2k-digest-algo", "SHA512", "--s2k-count", "65011712",
               "--output", output],
        input=buf.getvalue(), pass_fds=(fd,), stderr=subprocess.PIPE, check=False))
    if res.returncode != 0:
        print(f"ERROR: gpg failed: {res.stderr.decode(errors='replace').strip()}", file=sys.stderr)
        return 1
    return 0


# --- Bitwarden crypto (PBKDF2 export key + type-2 EncString) -------------------

def derive_key(pw, export):
    if export.get("kdfType") != 0:
        raise ValueError(f"kdfType {export.get('kdfType')} not supported (only PBKDF2)")
    master = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32,
        salt=export["salt"].encode(), iterations=export["kdfIterations"],
    ).derive(pw.encode())
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(master)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(master)
    return enc, mac


def decrypt_encstring(s, enc_key, mac_key):
    if not s.startswith("2."):
        raise ValueError("unexpected EncString type")
    iv, ct, mac = (base64.b64decode(p) for p in s[2:].split("|"))
    expected = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError("MAC mismatch (wrong password or corrupted file)")
    dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpad = padding.PKCS7(128).unpadder()
    return (unpad.update(padded) + unpad.finalize()).decode()


def gpg_decrypt(path, pw):
    res = with_passphrase_fd(pw, lambda fd: subprocess.run(
        GPG + ["--passphrase-fd", str(fd), "--decrypt", path],
        pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False))
    if res.returncode != 0:
        raise ValueError(res.stderr.decode(errors="replace").strip() or "gpg failed")
    return res.stdout


# --- vault.db (ground truth, read-only) ---------------------------------------

def db_state(db_path, email):
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT Id FROM User WHERE lower(Email) = lower(?)", (email,)).fetchone()
        if row is None:
            raise ValueError(f"user {email} not found in {db_path}")
        uid = row[0].lower()
        live, trash, archived, with_att, types = set(), set(), set(), set(), {}
        att_sizes, trash_attachments = [], 0
        for cid, ctype, deleted, archives, atts in con.execute(
                "SELECT Id, Type, DeletedDate, Archives, Attachments FROM Cipher WHERE lower(UserId) = ?", (uid,)):
            cid = cid.lower()
            types[cid] = ctype
            att = json.loads(atts) if atts else {}
            if deleted is not None:
                trash.add(cid)
                trash_attachments += len(att)
                continue
            live.add(cid)
            if att:
                with_att.add(cid)
            att_sizes += [int(a["Size"]) for a in att.values()]
            if archives and uid in {k.lower() for k, v in json.loads(archives).items() if v}:
                archived.add(cid)
        folders = con.execute("SELECT COUNT(*) FROM Folder WHERE lower(UserId) = ?", (uid,)).fetchone()[0]
        last_change = con.execute(
            "SELECT MAX(RevisionDate) FROM Cipher WHERE lower(UserId) = ?", (uid,)).fetchone()[0]
    finally:
        con.close()
    return {"live": live, "trash": trash, "archived": archived, "with_att": with_att, "types": types,
            "folders": folders, "attachments": len(att_sizes), "att_sizes": att_sizes,
            "trash_attachments": trash_attachments, "last_change": (last_change or "?")[:19]}


# --- verify ------------------------------------------------------------------

class Report:
    def __init__(self):
        self.failed = False

    def line(self, ok, label, detail=""):
        self.failed |= not ok
        print(f"  {OK if ok else FAIL} {label:<26} {detail}")

    def warn(self, label, detail=""):
        print(f"  {WARN} {label:<26} {detail}")


BROKEN_NAME = "[error: cannot decrypt]"  # what bw writes for items it could not decrypt


def undecryptable(objs):
    return sum(1 for o in objs if o.get("decryptionFailure") or o.get("name") == BROKEN_NAME)


def count_match(rep, label, got, want):
    rep.line(got == want, label, f"{got}" + ("" if got == want else f"  (vault has {want})"))


def unmatched_sizes(plain_sizes, stored_sizes):
    """Server stores each attachment as 1 type byte + 16 IV + 32 MAC + AES-CBC
    ciphertext (PKCS7, 16-byte blocks), so plaintext is 1..16 bytes shorter
    than the ciphertext. Pair every downloaded file with a stored one."""
    free = sorted(s - 49 for s in stored_sizes)
    bad = []
    for p in sorted(plain_sizes):
        match = next((c for c in free if c - 16 <= p <= c - 1), None)
        if match is None:
            bad.append(p)
        else:
            free.remove(match)
    return bad


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def verify_export(rep, path, pw, db, found):
    print(f"\n📦 Vault export   {path}  ({fmt_bytes(os.path.getsize(path))})")
    with open(path) as f:
        exp = json.load(f)
    protected = exp.get("encrypted") is True and exp.get("passwordProtected") is True and "items" not in exp
    rep.line(protected, "Password-protected",
             "no plaintext in file" if protected else "NOT password-protected")
    if not protected:
        return
    try:
        enc, mac = derive_key(pw, exp)
        decrypt_encstring(exp["encKeyValidation_DO_NOT_EDIT"], enc, mac)
        vault = json.loads(decrypt_encstring(exp["data"], enc, mac))
    except (ValueError, KeyError) as e:
        rep.line(False, "Decrypts with password", str(e))
        return
    rep.line(True, "Decrypts with password", f"PBKDF2 {exp['kdfIterations']:,} iterations")

    items = vault.get("items", [])
    found["items"] = {i["id"].lower(): i for i in items}
    ids = set(found["items"])
    count_match(rep, "Items", len(items), len(db["live"]))
    missing, extra = db["live"] - ids, ids - db["live"]
    rep.line(not missing and not extra, "Item IDs match vault",
             "exact match" if not (missing or extra) else f"{len(missing)} missing, {len(extra)} unexpected")
    count_match(rep, "Archived items included", sum(1 for i in items if i.get("archivedDate")),
                len(db["archived"]))
    count_match(rep, "Folders", len(vault.get("folders", [])), db["folders"])
    broken = undecryptable(items) + undecryptable(vault.get("folders", []))
    rep.line(not broken, "All items readable", "none failed to decrypt" if not broken
             else f"{broken} item(s)/folder(s) bw could not decrypt")
    types = {}
    for i in items:
        name = ITEM_TYPES.get(i.get("type"), f"type {i.get('type')}")
        types[name] = types.get(name, 0) + 1
    print(f"     {'':<26} " + ", ".join(f"{n} {t}s" for t, n in sorted(types.items(), key=lambda x: -x[1])))


def verify_extras(rep, path, pw, db, found):
    print(f"\n🗂  Extras archive {path}  ({fmt_bytes(os.path.getsize(path))})")
    try:
        raw = gpg_decrypt(path, pw)
    except ValueError as e:
        rep.line(False, "Decrypts with password", str(e))
        return
    rep.line(True, "Decrypts with password", "gpg AES-256")
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        names = tar.getnames()
        files = {n: tar.extractfile(n).read() for n in ("vault.zip", "trash.json") if n in names}
    del raw

    if "vault.zip" in files:
        with zipfile.ZipFile(io.BytesIO(files.pop("vault.zip"))) as z:
            att = [n for n in z.namelist() if n.startswith("attachments/") and not n.endswith("/")]
            count_match(rep, "Attachments", len(att), db["attachments"])
            sizes = [z.getinfo(n).file_size for n in att]
            if 0 in sizes:
                rep.line(False, "Attachments non-empty", f"{sizes.count(0)} empty file(s)")
            bad = unmatched_sizes(sizes, db["att_sizes"])
            rep.line(not bad, "Attachment sizes match",
                     f"{fmt_bytes(sum(sizes))} total" if not bad else f"{len(bad)} file(s) with unexpected size")
            found["att_hashes"] = {hashlib.sha256(z.read(n)).hexdigest() for n in att}
    else:
        rep.line(False, "Attachments", "vault.zip missing from archive")
    if db["trash_attachments"]:
        rep.warn("Trashed attachments", f"{db['trash_attachments']} not backed up (restore item first)")

    if "trash.json" in files:
        trash = json.loads(files.pop("trash.json")).get("items", [])
        found["trash"] = {i["id"].lower(): i for i in trash}
        count_match(rep, "Trash items", len(trash), len(db["trash"]))
        if undecryptable(trash):
            rep.line(False, "Trash items readable", f"{undecryptable(trash)} bw could not decrypt")
        same = set(found["trash"]) == db["trash"]
        rep.line(same, "Trash IDs match vault", "exact match" if same else "mismatch")
    else:
        rep.line(False, "Trash items", "trash.json missing from archive")


# --- spot-check: live items (bw get) vs decrypted backup -----------------------

SKIP = {"object", "attachments"}  # bw-get-only metadata, not part of an export
# Content fields: missing on one side (top-level or nested inside them) is a diff.
CORE = {"type", "name", "notes", "folderId", "favorite", "reprompt", "fields",
        "login", "card", "identity", "secureNote", "sshKey"}
# Known bw-get-only nested metadata keys absent from encrypted_json exports.
NESTED_SKIP = {"passwordRevisionDate", "uriChecksum"}


def is_empty(v):
    return v in (None, [], {}, "")


def compare(a, b, path=""):
    """Return (leaves compared, differing paths, non-content paths on one side only).
    Empty values (null, [], {}, "") are equal: bw get says [] where export says null."""
    if is_empty(a) and is_empty(b):
        return 1, [], []
    if isinstance(a, dict) and isinstance(b, dict):
        n, diff, only = 0, [], []
        for k in sorted(set(a) | set(b)):
            if not path and k in SKIP:
                continue
            p = f"{path}.{k}" if path else k
            if k not in a or k not in b:
                if not is_empty(a.get(k) if k in a else b.get(k)):
                    root = path.split(".", 1)[0].split("[", 1)[0] if path else k
                    is_core = root in CORE and (not path or k not in NESTED_SKIP)
                    (diff if is_core else only).append(p)
                continue
            n2, d2, o2 = compare(a[k], b[k], p)
            n, diff, only = n + n2, diff + d2, only + o2
        return n, diff, only
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return 1, [f"{path}[len]"], []
        n, diff, only = 0, [], []
        for i, (x, y) in enumerate(zip(a, b)):
            n2, d2, o2 = compare(x, y, f"{path}[{i}]")
            n, diff, only = n + n2, diff + d2, only + o2
        return n, diff, only
    return 1, ([] if a == b else [path]), []


def pick_samples(db, samples):
    """One of each item type, one archived, one with attachments, random fill."""
    live = sorted(db["live"])
    pick = []
    for t in sorted({db["types"][c] for c in live}):
        pick.append(random.choice([c for c in live if db["types"][c] == t]))
    for pool in (db["archived"], db["with_att"]):
        cands = sorted(pool - set(pick))
        if cands:
            pick.append(random.choice(cands))
    rest = [c for c in live if c not in pick]
    pick += random.sample(rest, max(0, min(len(rest), samples - len(pick))))
    return pick


def spot_check(rep, db, found, samples):
    print(f"\n🔎 Spot-check     live vault (bw get) vs backup, {samples} random items")

    def row(ok, cid, tags, detail):
        rep.failed |= not ok
        kind = ITEM_TYPES.get(db["types"].get(cid), "?")
        print(f"  {OK if ok else FAIL} {kind:<9} {cid[:8]}  {tags:<17} {detail}")

    def check(cid, ref, tags):
        live_item = json.loads(bw("get", "item", cid))
        if ref is None:
            row(False, cid, tags, "not found in backup")
            return live_item
        n, diff, _ = compare(live_item, ref)
        row(not diff, cid, tags, f"{n} fields identical" if not diff else f"differs: {', '.join(diff[:6])}")
        return live_item

    attach_item = None
    for cid in pick_samples(db, samples):
        tags = ", ".join(t for t, c in (("archived", cid in db["archived"]),
                                         ("attachment", cid in db["with_att"])) if c) or "-"
        item = check(cid, found.get("items", {}).get(cid), tags)
        if item.get("attachments") and attach_item is None:
            attach_item = item

    if db["trash"]:
        cid = random.choice(sorted(db["trash"]))
        check(cid, found.get("trash", {}).get(cid), "in trash")

    if attach_item:
        att = random.choice(attach_item["attachments"])
        data = bw("get", "attachment", att["id"], "--itemid", attach_item["id"], "--raw")
        ok = hashlib.sha256(data).hexdigest() in found.get("att_hashes", set())
        rep.failed |= not ok
        print(f"  {OK if ok else FAIL} {'file':<9} {attach_item['id'][:8]}  {'attachment':<17} "
              f"{'byte-identical (sha256)' if ok else 'content NOT found in backup'}")


def cmd_verify(export_path, extras_path, db_path, email, samples="8"):
    pw = password()
    rep = Report()
    try:
        db = db_state(db_path, email)
    except (sqlite3.Error, ValueError) as e:
        print(f"{FAIL} cannot read {db_path}: {e}")
        return 1

    print("\n══════════════════ Bitwarden backup summary ══════════════════")
    print(f"  Vault (vault.db): {len(db['live'])} items, {len(db['archived'])} archived, "
          f"{len(db['trash'])} in trash, {db['folders']} folders, {db['attachments']} attachments")
    print(f"  Last item change: {db['last_change']} UTC")
    found = {}  # decrypted backup contents, in memory only
    steps = ((verify_export, export_path), (verify_extras, extras_path))
    for step, path in steps:
        try:
            step(rep, path, pw, db, found)
        except Exception as e:  # corrupt or unexpected file: fail, but keep the summary
            rep.line(False, "File readable", f"{type(e).__name__}: {str(e)[:120]}")
    try:
        spot_check(rep, db, found, int(samples))
    except Exception as e:
        rep.line(False, "Spot-check ran", f"{type(e).__name__}: {str(e)[:120]}")
    found.clear()

    print("\n══════════════════════════════════════════════════════════════")
    if rep.failed:
        print(f"{FAIL}  BACKUP FAILED VERIFICATION, see the lines marked {FAIL} above")
    else:
        print(f"{OK}  BACKUP OK: complete, encrypted and restorable with your master password")
    print("══════════════════════════════════════════════════════════════")
    return 1 if rep.failed else 0


# --- cloud copy ----------------------------------------------------------------

BACKUP_FILE_RE = re.compile(r"^bw-(?:export|extras)-\d{8}-\d{6}\.(?:json|tar\.gpg)$")


def cmd_cloud_check(local_dir, bucket, *gcloud):
    local = {}
    for name in sorted(os.listdir(local_dir)):
        path = os.path.join(local_dir, name)
        if not os.path.isfile(path) or not BACKUP_FILE_RE.match(name):
            continue
        with open(path, "rb") as f:
            md5 = base64.b64encode(hashlib.md5(f.read()).digest()).decode()
        local[name] = (os.path.getsize(path), md5)

    url = bucket.rstrip("/") + ("/**" if bucket[5:].count("/") else "")
    res = subprocess.run([*gcloud, "storage", "objects", "list", url, "--format=json"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if res.returncode != 0:
        print(f"  {FAIL} {'Cloud copy':<26} cannot list {bucket}: "
              f"{res.stderr.decode(errors='replace').strip().splitlines()[-1:]}")
        return 1
    prefix = bucket[5:].partition("/")[2].rstrip("/")  # gs://bucket/<prefix>
    prefix = prefix + "/" if prefix else ""
    remote = {o["name"][len(prefix):]: (int(o["size"]), o.get("md5_hash"))
              for o in json.loads(res.stdout or b"[]") if o["name"].startswith(prefix)}

    missing = [n for n in local if n not in remote]
    differ = [n for n in local if n in remote and remote[n] != local[n]]
    backups = len({n.split("-", 2)[2].split(".")[0] for n in local})
    ok = not (missing or differ)
    detail = (f"{backups} local backup(s) ({len(local)} files) verified by MD5 in {bucket} "
              f"({len(remote)} remote object(s) total)" if ok else
              f"{len(missing)} missing, {len(differ)} different in {bucket}")
    print(f"  {OK if ok else FAIL} {'Cloud copy':<26} {detail}")
    return 0 if ok else 1


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "export":
        return cmd_export(sys.argv[2])
    if len(sys.argv) == 3 and sys.argv[1] == "extras":
        return cmd_extras(sys.argv[2])
    if len(sys.argv) in (6, 7) and sys.argv[1] == "verify":
        return cmd_verify(*sys.argv[2:])
    if len(sys.argv) >= 5 and sys.argv[1] == "cloud-check":
        return cmd_cloud_check(*sys.argv[2:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
