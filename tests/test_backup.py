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
    def test_backup_service_allows_sqlite_wal_shared_memory_without_weakening_hardening(self):
        service = (
            Path(__file__).resolve().parents[1] / "config" / "maildesk-backup.service"
        ).read_text()
        self.assertIn("ProtectSystem=strict", service)
        self.assertIn("NoNewPrivileges=yes", service)
        self.assertIn(
            "ReadWritePaths=/var/backups /var/tmp /var/lib/maildesk/private "
            "/var/lib/dbconfig-common/sqlite3/roundcube",
            service,
        )

    def test_roundcube_database_path_uses_php_without_privilege_switch(self):
        configured_path = "/var/lib/dbconfig-common/sqlite3/roundcube/roundcube"
        with patch.object(
            backup.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                ["/usr/bin/php"], 0, stdout=(configured_path + "\n").encode()
            ),
        ) as run:
            self.assertEqual(
                backup.roundcube_database_path(),
                Path(configured_path),
            )
        self.assertEqual(run.call_args.args[0][:2], ["/usr/bin/php", "-r"])
        self.assertNotIn("runuser", run.call_args.args[0])
        php = run.call_args.args[0][-1]
        self.assertIn("$config['db_dsnw']", php)
        self.assertIn("str_starts_with($dsn, 'sqlite:/')", php)
        self.assertIn("str_starts_with($dsn, 'sqlite3:/')", php)
        self.assertIn("explode('?',", php)
        self.assertNotIn("$basepath", php)
        self.assertNotIn("$dbname", php)

    def test_sftp_upload_uses_password_auth_without_exposing_password_in_command(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            host_key = b"backup.example.org ssh-ed25519 AAAATESTKEY\n"

            def run(command, **kwargs):
                if command[0] == "ssh-keyscan":
                    return subprocess.CompletedProcess(command, 0, stdout=host_key)
                if command[0] == "ssh-keygen":
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        stdout=b"256 SHA256:" + b"A" * 43 + b" host (ED25519)\n",
                    )
                self.assertEqual(command[0], "sftp")
                self.assertIn("-oBatchMode=no", command)
                self.assertLess(command.index("-oBatchMode=no"), command.index("-b"))
                self.assertIn("-oPreferredAuthentications=password", command)
                self.assertIn("-oPubkeyAuthentication=no", command)
                self.assertNotIn("sftp_password_value", " ".join(command))
                self.assertEqual(kwargs["env"]["SSH_ASKPASS_REQUIRE"], "force")
                password_file = Path(kwargs["env"]["SFTP_PASSWORD_FILE"])
                self.assertEqual(password_file.read_text(), "sftp_password_value\n")
                self.assertEqual(password_file.stat().st_mode & 0o777, 0o600)
                return subprocess.CompletedProcess(command, 0)

            with patch.object(backup.subprocess, "run", side_effect=run):
                backup.sftp_upload(
                    {
                        "sftp_host": "backup.example.org",
                        "sftp_port": 22,
                        "sftp_user": "maildesk",
                        "sftp_path": "/backups/mail",
                        "sftp_fingerprint": "SHA256:" + "A" * 43,
                        "sftp_auth_method": "password",
                        "sftp_password": "sftp_password_value",
                    },
                    work / "backup.gpg",
                    "archive.gpg",
                    work,
                )

    def test_sftp_upload_reports_remote_transfer_error(self):
        host_key = b"backup.example.org ssh-ed25519 AAAATESTKEY\n"
        fingerprint = b"256 SHA256:" + b"A" * 43 + b" host (ED25519)\n"

        def run(command, **kwargs):
            if command[0] == "ssh-keyscan":
                return subprocess.CompletedProcess(command, 0, stdout=host_key)
            if command[0] == "ssh-keygen":
                return subprocess.CompletedProcess(command, 0, stdout=fingerprint)
            self.assertEqual(command[0], "sftp")
            self.assertEqual(kwargs["stderr"], subprocess.PIPE)
            return subprocess.CompletedProcess(
                command, 1, stderr=b"Permission denied\n"
            )

        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            encrypted = work / "backup.gpg"
            encrypted.write_bytes(b"encrypted test data")
            config = {
                "sftp_host": "backup.example.org",
                "sftp_port": 22,
                "sftp_user": "maildesk",
                "sftp_path": "/backups/mail",
                "sftp_fingerprint": "SHA256:" + "A" * 43,
                "sftp_auth_method": "password",
                "sftp_password": "test-password",
            }
            with patch.object(backup.subprocess, "run", side_effect=run):
                with self.assertRaisesRegex(RuntimeError, "SFTP transfer failed: Permission denied"):
                    backup.sftp_upload(config, encrypted, "backup.tar.gz.gpg", work)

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
            dbconfig = root / "var" / "lib" / "dbconfig-common" / "sqlite3" / "roundcube"
            dbconfig.mkdir(parents=True)
            database = dbconfig / "roundcube"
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
                patch.object(backup, "roundcube_database_path", return_value=database),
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
                    if name.endswith("/var/lib/dbconfig-common/sqlite3/roundcube/roundcube")
                )
                db_copy = archive.extractfile(database_name).read()
                self.assertTrue(db_copy.startswith(b"SQLite format 3\x00"))
                config_name = next(
                    name for name in archive.getnames() if name.endswith("/etc/postfix/main.cf")
                )
                config_copy = archive.extractfile(config_name).read()
                self.assertIn(b"myhostname = mail.example.org", config_copy)
