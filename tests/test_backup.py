"""Exercise verification with synthetic data only."""
import json
import runpy
import sqlite3
import tempfile
import unittest
from pathlib import Path

helper = runpy.run_path(str(Path(__file__).resolve().parents[1] / "backup/bw-backup-helper.py"))


class VerificationTests(unittest.TestCase):
    def test_missing_nested_content(self):
        for key in ("password", "totp"):
            with self.subTest(key=key):
                login = {"login": {"username": "demo", key: "sample"}}
                _, differences, _ = helper["compare"](login, {"login": {"username": "demo"}})
                self.assertIn("login." + key, differences)

    def test_empty_fields(self):
        _, differences, _ = helper["compare"]({"fields": None}, {"fields": []})
        self.assertEqual(differences, [])

    def test_attachment_sizes_include_padding(self):
        check = helper["unmatched_sizes"]
        self.assertEqual(check([15, 16], [65, 81]), [])
        self.assertEqual(check([16], [65]), [16])
        self.assertEqual(check([15, 15], [65]), [15])

    def test_personal_vault_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault.db"
            db = sqlite3.connect(path)
            db.executescript("""
                CREATE TABLE User (Id, Email);
                CREATE TABLE Folder (UserId);
                CREATE TABLE Cipher (Id, UserId, Type, DeletedDate, Archives,
                                     Attachments, RevisionDate);
                INSERT INTO User VALUES ('u', 'test@example.org');
                INSERT INTO Folder VALUES ('u'), ('other');
            """)
            attachment = json.dumps({"file": {"Size": 65}})
            db.executemany("INSERT INTO Cipher VALUES (?, ?, 1, ?, ?, ?, NULL)", [
                ("a", "u", None, '{"u":true}', attachment),
                ("b", "u", "yesterday", None, attachment),
                ("c", "other", None, None, attachment),
                ("d", None, None, None, attachment),
            ])
            db.commit()
            db.close()
            state = helper["db_state"](path, "TEST@example.org")
            self.assertEqual(state["live"], {"a"})
            self.assertEqual(state["archived"], {"a"})
            self.assertEqual(state["trash"], {"b"})
            self.assertEqual(state["folders"], 1)
            self.assertEqual(state["att_sizes"], [65])
            self.assertEqual(state["trash_attachments"], 1)
