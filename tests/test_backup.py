import io
import json
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import backup


class Backup(unittest.TestCase):
    def test_archive_is_compressed_encrypted_and_omits_destination_secrets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            private = root / "private"
            private.mkdir()
            state = private / "state.json"
            state.write_text(
                json.dumps(
                    {
                        "host": "mail.example.org",
                        "backups": {
                            "encryption_passphrase": "test-only-backup-passphrase",
                            "sftp_private_key": "test-only-private-key",
                        },
                    }
                )
            )
            config = root / "etc" / "postfix"
            config.mkdir(parents=True)
            (config / "main.cf").write_text("myhostname = mail.example.org\n")
            roundcube = root / "var" / "lib" / "roundcube"
            roundcube.mkdir(parents=True)
            database = roundcube / "roundcube.sqlite"
            connection = sqlite3.connect(database)
            connection.execute("CREATE TABLE contacts (email TEXT)")
            connection.execute("INSERT INTO contacts VALUES ('user@example.org')")
            connection.commit()
            connection.close()

            work = root / "work"
            work.mkdir()
            encrypted = root / "backup.gpg"
            with (
                patch.object(backup, "STATE", state),
                patch.object(backup, "ROUND_CUBE", roundcube),
                patch.object(backup, "SOURCES", (state, config, roundcube)),
            ):
                backup.encrypt_backup(
                    {"encryption_passphrase": "test-only-backup-passphrase"},
                    encrypted,
                    work,
                )

            decrypted = subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                    str(encrypted),
                ],
                input=b"test-only-backup-passphrase\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
            ).stdout
            with tarfile.open(fileobj=io.BytesIO(decrypted), mode="r:gz") as archive:
                saved_state = json.load(archive.extractfile("var/lib/maildesk/private/state.json"))
                self.assertNotIn("backups", saved_state)
                database_name = next(
                    name
                    for name in archive.getnames()
                    if name.endswith("/var/lib/roundcube/roundcube.sqlite")
                )
                db_copy = archive.extractfile(database_name).read()
                self.assertTrue(db_copy.startswith(b"SQLite format 3\x00"))
                config_name = next(
                    name for name in archive.getnames() if name.endswith("/etc/postfix/main.cf")
                )
                config_copy = archive.extractfile(config_name).read()
                self.assertIn(b"myhostname = mail.example.org", config_copy)
