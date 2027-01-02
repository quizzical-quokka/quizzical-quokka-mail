import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

import restore


class RestoreArchiveTests(unittest.TestCase):
    def add_file(self, archive, name, content):
        info = tarfile.TarInfo(name)
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))

    def add_dir(self, archive, name):
        info = tarfile.TarInfo(name)
        info.type = tarfile.DIRTYPE
        archive.addfile(info)

    def create_archive(self, path, *, include_database=True):
        state = {
            "host": "mail.example.org",
            "domains": {"example.org": {"active": {"selector": "md123"}}},
            "mailboxes": {"alice@example.org": {"enabled": True}},
            "aliases": {},
        }
        with tarfile.open(path, "w:gz") as archive:
            for name in (
                "etc/dovecot/dovecot.conf",
                "etc/maildesk/login.json",
                "etc/opendkim.conf",
                "etc/postfix/main.cf",
                "etc/roundcube/config.inc.php",
            ):
                self.add_file(archive, name, b"test")
            self.add_file(archive, "etc/roundcube/maildesk/brand.php", b"old Roundcube integration")
            self.add_file(archive, restore.STATE_MEMBER, json.dumps(state).encode())
            for name in ("var/lib/roundcube", "var/vmail", "etc/apache2", "etc/letsencrypt", "etc/roundcube/maildesk", "etc/systemd/system"):
                self.add_dir(archive, name)
            if include_database:
                self.add_file(
                    archive,
                    "var/lib/dbconfig-common/sqlite3/roundcube/roundcube",
                    b"SQLite format 3\x00" + b"x" * 100,
                )
            self.add_file(archive, "etc/apache2/sites-enabled/maildesk.conf", b"old apache config")
            self.add_file(archive, "etc/letsencrypt/live/mail.example.org/fullchain.pem", b"old certificate")
            self.add_file(archive, "etc/systemd/system/maildesk-backup.service", b"old service")

    def test_inspects_archive_and_preserves_fresh_host_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "backup.tar.gz"
            self.create_archive(path)
            state, sqlite_paths, total_size = restore.inspect_archive(path)
            self.assertEqual(state["host"], "mail.example.org")
            self.assertIn(
                "var/lib/dbconfig-common/sqlite3/roundcube/roundcube", sqlite_paths
            )
            with tarfile.open(path, "r:gz") as archive:
                names = [restore.normalize_member(member) for member in archive.getmembers()]
            selected = {
                name for name in names if restore.selected_member(name, sqlite_paths)
            }
            self.assertIn("etc/postfix/main.cf", selected)
            self.assertIn(
                "var/lib/dbconfig-common/sqlite3/roundcube/roundcube", selected
            )
            self.assertNotIn("etc/apache2/sites-enabled/maildesk.conf", selected)
            self.assertNotIn(
                "etc/letsencrypt/live/mail.example.org/fullchain.pem", selected
            )
            self.assertNotIn("etc/systemd/system/maildesk-backup.service", selected)
            self.assertIn("etc/roundcube/config.inc.php", selected)
            self.assertNotIn("etc/roundcube/maildesk/brand.php", selected)
            self.assertGreater(total_size, 0)

    def test_rejects_archive_without_roundcube_database(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "backup.tar.gz"
            self.create_archive(path, include_database=False)
            with self.assertRaisesRegex(RuntimeError, "No Roundcube SQLite database"):
                restore.inspect_archive(path)

    def test_rejects_path_traversal(self):
        with self.assertRaises(RuntimeError):
            restore.normalize_member(tarfile.TarInfo("../../etc/passwd"))

    def test_rejects_absolute_path(self):
        with self.assertRaises(RuntimeError):
            restore.normalize_member(tarfile.TarInfo("/etc/passwd"))

    def test_rejects_escaping_symlink(self):
        member = tarfile.TarInfo("var/vmail/link")
        member.type = tarfile.SYMTYPE
        member.linkname = "../../../../etc/shadow"
        with self.assertRaises(RuntimeError):
            restore.normalize_member(member)

    def test_rejects_member_beneath_archive_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "unsafe.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                link = tarfile.TarInfo("var/vmail/redirect")
                link.type = tarfile.SYMTYPE
                link.linkname = "mailboxes"
                archive.addfile(link)
                self.add_file(archive, "var/vmail/redirect/message", b"unsafe")
            with self.assertRaisesRegex(RuntimeError, "beneath a symlink"):
                restore.inspect_archive(path)

    def test_rejects_child_listed_before_archive_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "unsafe-order.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                self.add_file(archive, "var/vmail/redirect/message", b"unsafe")
                link = tarfile.TarInfo("var/vmail/redirect")
                link.type = tarfile.SYMTYPE
                link.linkname = "mailboxes"
                archive.addfile(link)
            with self.assertRaisesRegex(RuntimeError, "beneath a symlink"):
                restore.inspect_archive(path)

    def test_rejects_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "duplicate.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                self.add_file(archive, "etc/postfix/main.cf", b"one")
                self.add_file(archive, "etc/postfix/main.cf", b"two")
            with self.assertRaisesRegex(RuntimeError, "Duplicate path"):
                restore.inspect_archive(path)


if __name__ == "__main__":
    unittest.main()
