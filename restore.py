#!/usr/bin/env python3
"""Restore a Quizzical Quokka Mail backup onto a fresh Debian 13 installation."""

import argparse
import getpass
import grp
import json
import os
import posixpath
import pwd
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

STATE_MEMBER = "var/lib/maildesk/private/state.json"
SQLITE_MAGIC = b"SQLite format 3\x00"

# Restore application and mail data, but retain the fresh host's certificate,
# Apache vhost and systemd units. control.py --render recreates generated rules.
RESTORE_PREFIXES = (
    "etc/aliases",
    "etc/default/spamd",
    "etc/dovecot",
    "etc/fail2ban",
    "etc/maildesk",
    "etc/opendkim",
    "etc/opendkim.conf",
    "etc/postfix",
    "etc/roundcube",
    "etc/spamassassin",
    STATE_MEMBER,
    "var/lib/roundcube",
    "var/lib/spamassassin",
    "var/vmail",
)
PRESERVE_PREFIXES = (
    "etc/apache2",
    "etc/letsencrypt",
    "etc/roundcube/maildesk",
    "etc/systemd/system",
)
REQUIRED_MEMBERS = (
    STATE_MEMBER,
    "etc/dovecot/dovecot.conf",
    "etc/maildesk/login.json",
    "etc/opendkim.conf",
    "etc/postfix/main.cf",
    "etc/roundcube/config.inc.php",
    "var/lib/roundcube",
    "var/vmail",
)


def under(name, prefix):
    return name == prefix or name.startswith(prefix + "/")


def normalize_member(member):
    raw = member.name
    name = raw.rstrip("/")
    if (
        not name
        or name.startswith("/")
        or "\\" in name
        or "\x00" in name
        or any(part in ("", ".", "..") for part in name.split("/"))
    ):
        raise RuntimeError(f"Unsafe path in backup archive: {raw!r}")
    if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
        raise RuntimeError(f"Unsupported file type in backup archive: {raw!r}")
    if member.issym() or member.islnk():
        link = member.linkname
        if not link or link.startswith("/") or "\\" in link or "\x00" in link:
            raise RuntimeError(f"Unsafe link in backup archive: {raw!r}")
        if member.issym():
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), link))
        else:
            target = posixpath.normpath(link)
        if target in ("", ".", "..") or target.startswith("../") or target.startswith("/"):
            raise RuntimeError(f"Link escapes the restore root: {raw!r}")
    return name


def selected_member(name, sqlite_paths):
    if any(under(name, prefix) for prefix in PRESERVE_PREFIXES):
        return False
    if any(under(name, prefix) for prefix in RESTORE_PREFIXES):
        return True
    return name in sqlite_paths and name.startswith("var/lib/")


def inspect_archive(archive_path):
    state = None
    sqlite_paths = set()
    names = set()
    symlinks = set()
    member_count = 0
    total_size = 0

    with tarfile.open(archive_path, mode="r:gz") as archive:
        for member in archive:
            member_count += 1
            if member_count > 2_000_000:
                raise RuntimeError("Backup contains an unreasonable number of archive entries.")
            name = normalize_member(member)
            if name in names:
                raise RuntimeError(f"Duplicate path in backup archive: {name}")
            names.add(name)
            parts = name.split("/")
            for index in range(1, len(parts)):
                if "/".join(parts[:index]) in symlinks:
                    raise RuntimeError(f"Archive contains a path beneath a symlink: {name}")
            if member.issym():
                symlinks.add(name)
            if member.isfile():
                total_size += member.size
                stream = archive.extractfile(member)
                if stream is None:
                    raise RuntimeError(f"Could not read archive member: {name}")
                with stream:
                    if name == STATE_MEMBER:
                        raw = stream.read(4 * 1024 * 1024 + 1)
                        if len(raw) > 4 * 1024 * 1024:
                            raise RuntimeError("The archived application state is unexpectedly large.")
                        try:
                            state = json.loads(raw)
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise RuntimeError("The archived application state is invalid JSON.") from exc
                    elif name.startswith("var/lib/") and member.size >= len(SQLITE_MAGIC):
                        if stream.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC:
                            sqlite_paths.add(name)

    for name in names:
        parts = name.split("/")
        if any("/".join(parts[:index]) in symlinks for index in range(1, len(parts))):
            raise RuntimeError(f"Archive contains a path beneath a symlink: {name}")

    missing = [name for name in REQUIRED_MEMBERS if name not in names]
    if missing:
        raise RuntimeError("Backup is missing required data: " + ", ".join(missing))
    if not isinstance(state, dict) or not isinstance(state.get("host"), str):
        raise RuntimeError("Backup does not contain a valid Quizzical Quokka Mail state file.")
    for key in ("domains", "mailboxes", "aliases"):
        if not isinstance(state.get(key), dict):
            raise RuntimeError(f"Archived application state has no valid {key} map.")
    if not sqlite_paths:
        raise RuntimeError("No Roundcube SQLite database was found in the backup archive.")
    external_databases = {
        name for name in sqlite_paths if not under(name, "var/lib/roundcube")
    }
    if any(not name.startswith("var/lib/") for name in external_databases):
        raise RuntimeError("The Roundcube database is outside the supported /var/lib location.")
    return state, sqlite_paths, total_size


def check_current_install(expected_host):
    if os.geteuid() != 0:
        raise RuntimeError("Run this restore utility as root.")
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("A systemd installation is required.")
    try:
        os_release = Path("/etc/os-release").read_text()
    except OSError as exc:
        raise RuntimeError("Cannot identify the operating system.") from exc
    fields = dict(
        line.split("=", 1) for line in os_release.splitlines() if "=" in line
    )
    if (
        fields.get("ID", "").strip('"') != "debian"
        or fields.get("VERSION_ID", "").strip('"') != "13"
    ):
        raise RuntimeError("Restore requires Debian 13.")
    if not Path("/var/lib/maildesk/installed").is_file():
        raise RuntimeError("Quizzical Quokka Mail is not installed. Install it before restoring.")
    marker = Path("/var/lib/maildesk/install-host")
    if not marker.is_file() or marker.read_text().strip() != expected_host:
        raise RuntimeError(
            f"The backup belongs to {expected_host}; install the fresh server with that exact hostname first."
        )
    state_path = Path("/var/lib/maildesk/private/state.json")
    if not state_path.is_file() or not Path("/opt/maildesk/control.py").is_file():
        raise RuntimeError("The managed installation is incomplete; run the installer/update first.")
    try:
        current = json.loads(state_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("The fresh server's application state cannot be read.") from exc
    if current.get("host") != expected_host:
        raise RuntimeError("The fresh server state does not match its installation hostname.")
    if current.get("mailboxes") or current.get("aliases"):
        raise RuntimeError(
            "Refusing to overwrite an installation that already has mailboxes or aliases."
        )
    mail_root = Path("/var/vmail")
    if mail_root.is_symlink():
        raise RuntimeError("Refusing a symlinked /var/vmail; mount mailbox storage as a real directory.")
    if not mail_root.is_dir() or any(mail_root.iterdir()):
        raise RuntimeError(
            "Refusing to overwrite non-empty /var/vmail; restore only onto a fresh installation."
        )


def check_destination_paths(members):
    for member in members:
        name = normalize_member(member)
        target = Path("/").joinpath(*name.split("/"))
        current = Path("/")
        for part in name.split("/")[:-1]:
            current = current / part
            if current.is_symlink():
                raise RuntimeError(f"Restore destination has a symlinked parent: {current}")
            if current.exists() and not current.is_dir():
                raise RuntimeError(f"Restore destination parent is not a directory: {current}")
        if target.exists() and member.isdir() and not target.is_dir():
            raise RuntimeError(f"A file blocks restore directory: {target}")
        if target.exists() and not member.isdir() and target.is_dir():
            raise RuntimeError(f"A directory blocks restore file: {target}")


def check_disk_space(members):
    required = {}
    locations = {}
    for member in members:
        if not member.isfile():
            continue
        target = Path("/").joinpath(*normalize_member(member).split("/"))
        parent = target.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        device = os.stat(parent).st_dev
        required[device] = required.get(device, 0) + member.size
        locations[device] = parent
    reserve = 64 * 1024 * 1024
    for device, size in required.items():
        free = shutil.disk_usage(locations[device]).free
        if free < size + reserve:
            raise RuntimeError(
                f"Not enough free space on the filesystem containing {locations[device]} "
                f"(need approximately {size / (1024 ** 3):.2f} GiB plus reserve)."
            )


def remove_existing_symlink_targets(members):
    for member in members:
        target = Path("/").joinpath(*normalize_member(member).split("/"))
        if target.is_symlink():
            target.unlink()
        elif (member.issym() or member.islnk()) and target.exists():
            raise RuntimeError(f"Cannot replace non-symlink with archive link: {target}")


def chown_tree(path, user, group):
    root = Path(path)
    if not root.exists():
        return
    uid = pwd.getpwnam(user).pw_uid
    gid = grp.getgrnam(group).gr_gid
    for directory, subdirs, files in os.walk(root, topdown=True, followlinks=False):
        current = Path(directory)
        os.chown(current, uid, gid, follow_symlinks=False)
        for name in subdirs + files:
            child = current / name
            if not child.is_symlink():
                os.chown(child, uid, gid, follow_symlinks=False)


def fix_ownership(roundcube_database):
    chown_tree("/var/vmail", "vmail", "vmail")
    chown_tree("/etc/opendkim", "root", "opendkim")
    chown_tree("/etc/maildesk", "root", "maildesk")
    chown_tree("/var/lib/spamassassin", "debian-spamd", "debian-spamd")
    users = pwd.getpwnam("root").pw_uid
    dovecot_gid = grp.getgrnam("dovecot").gr_gid
    users_file = Path("/etc/dovecot/maildesk-users")
    if users_file.exists():
        os.chown(users_file, users, dovecot_gid)
        os.chmod(users_file, 0o640)
    private = Path("/var/lib/maildesk/private")
    os.chown(private, 0, 0)
    os.chmod(private, 0o700)
    state = private / "state.json"
    os.chown(state, 0, 0)
    os.chmod(state, 0o600)
    www_uid = pwd.getpwnam("www-data").pw_uid
    www_gid = grp.getgrnam("www-data").gr_gid
    if not roundcube_database.is_file():
        raise RuntimeError("The configured Roundcube SQLite database was not restored.")
    os.chown(roundcube_database, www_uid, www_gid)
    os.chmod(roundcube_database, 0o660)


def roundcube_database_path(sqlite_paths):
    php = (
        "require '/etc/roundcube/config.inc.php'; "
        "$dsn = $config['db_dsnw'] ?? null; "
        "if (!is_string($dsn) || "
        "(!str_starts_with($dsn, 'sqlite:/') && "
        "!str_starts_with($dsn, 'sqlite3:/'))) { exit(1); } "
        "$path = '/' . ltrim(explode('?', substr($dsn, strpos($dsn, ':') + 1), 2)[0], '/'); "
        "echo $path, PHP_EOL;"
    )
    result = subprocess.run(
        ["/usr/bin/php", "-r", php],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    output = result.stdout.decode("utf-8", "replace").strip()
    if result.returncode or not output.startswith("/") or len(output.splitlines()) != 1:
        raise RuntimeError("Could not determine the restored Roundcube SQLite database path.")
    database = Path(output)
    relative = str(database.relative_to("/"))
    if relative not in sqlite_paths:
        raise RuntimeError("The configured Roundcube database was not included in the backup archive.")
    return database


def validate_roundcube_database(sqlite_paths):
    php = (
        "require '/etc/roundcube/config.inc.php'; "
        "$dsn = $config['db_dsnw'] ?? null; "
        "if (!is_string($dsn) || "
        "(!str_starts_with($dsn, 'sqlite:/') && "
        "!str_starts_with($dsn, 'sqlite3:/'))) { exit(1); } "
        "$path = '/' . ltrim(explode('?', substr($dsn, strpos($dsn, ':') + 1), 2)[0], '/'); "
        "if (!is_file($path) || !is_readable($path) || !is_writable($path) || "
        "!is_writable(dirname($path))) { exit(2); } "
        "$db = new SQLite3($path, SQLITE3_OPEN_READONLY); "
        "if ($db->querySingle('PRAGMA quick_check') !== 'ok') { exit(3); } "
        "echo $path, PHP_EOL;"
    )
    result = subprocess.run(
        ["runuser", "-u", "www-data", "--", "/usr/bin/php", "-r", php],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    output = result.stdout.decode("utf-8", "replace").strip()
    if result.returncode or not output.startswith("/") or len(output.splitlines()) != 1:
        raise RuntimeError(
            "Roundcube's restored SQLite database is not readable, writable or healthy for www-data."
        )
    relative = str(Path(output).relative_to("/"))
    if relative not in sqlite_paths:
        raise RuntimeError("The configured Roundcube database was not included in the backup archive.")


def run_checked(command):
    subprocess.run(command, stdin=subprocess.DEVNULL, check=True)


def stop_services():
    units = (
        "maildesk-backup.timer",
        "roundcube-gc.timer",
        "roundcube-cleandb.timer",
        "spamassassin-maintenance.timer",
        "certbot.timer",
        "maildesk-backup.service",
        "roundcube-gc.service",
        "roundcube-cleandb.service",
        "spamassassin-maintenance.service",
        "certbot.service",
        "maildesk.socket",
        "maildesk-control.socket",
        "maildesk",
        "apache2",
        "php8.4-fpm",
        "postfix",
        "dovecot",
        "opendkim",
        "spamd",
        "spamass-milter",
        "fail2ban",
    )
    for unit in units:
        subprocess.run(
            ["systemctl", "stop", unit],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def validate_configuration():
    run_checked(["/usr/bin/python3", "-I", "/opt/maildesk/control.py", "--render"])
    run_checked(["newaliases"])
    run_checked(["postfix", "check"])
    subprocess.run(
        ["doveconf", "-n"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True
    )
    run_checked(["opendkim", "-n", "-x", "/etc/opendkim.conf"])
    run_checked(["spamassassin", "--lint"])
    run_checked(["fail2ban-client", "-t"])
    run_checked(["apache2ctl", "configtest"])
    run_checked(["php", "-l", "/etc/roundcube/config.inc.php"])


def start_services():
    run_checked(
        [
            "systemctl", "enable", "dovecot", "opendkim", "spamd",
            "spamass-milter", "postfix", "fail2ban",
        ]
    )
    run_checked(
        [
            "systemctl", "enable", "--now",
            "maildesk-control.socket", "maildesk.socket",
            "spamassassin-maintenance.timer", "maildesk-backup.timer",
            "roundcube-gc.timer", "roundcube-cleandb.timer", "certbot.timer",
        ]
    )
    services = (
        "dovecot", "opendkim", "spamd", "spamass-milter", "postfix",
        "fail2ban", "maildesk", "php8.4-fpm", "apache2",
    )
    run_checked(["systemctl", "restart", *services])
    for service in services:
        run_checked(["systemctl", "is-active", "--quiet", service])


def restore(archive_path):
    if os.geteuid() != 0:
        raise RuntimeError("Run this restore utility as root.")
    if not sys.stdin.isatty():
        raise RuntimeError(
            "Run restore from an interactive terminal so the passphrase and confirmation "
            "can be entered safely."
        )
    archive_path = Path(archive_path).resolve(strict=True)
    if not archive_path.is_file():
        raise RuntimeError("The encrypted backup path must be a regular file.")
    if (
        shutil.disk_usage("/var/tmp").free
        < archive_path.stat().st_size + 64 * 1024 * 1024
    ):
        raise RuntimeError("Not enough free space in /var/tmp to decrypt the archive safely.")

    with tempfile.TemporaryDirectory(prefix="maildesk-restore-", dir="/var/tmp") as temporary:
        work = Path(temporary)
        os.chmod(work, 0o700)
        plaintext = work / "backup.tar.gz"
        passphrase = getpass.getpass("Backup encryption passphrase: ")
        if not passphrase:
            raise RuntimeError("The backup encryption passphrase cannot be empty.")
        result = subprocess.run(
            [
                "gpg", "--batch", "--yes", "--no-symkey-cache",
                "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                "--output", str(plaintext), "--decrypt", str(archive_path),
            ],
            input=(passphrase + "\n").encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
        passphrase = ""
        if result.returncode:
            raise RuntimeError("GPG decryption failed. Check the passphrase and archive integrity.")
        os.chmod(plaintext, 0o600)
        state, sqlite_paths, total_size = inspect_archive(plaintext)
        expected_host = state["host"]
        check_current_install(expected_host)

        external_databases = sorted(
            name for name in sqlite_paths if not under(name, "var/lib/roundcube")
        )
        for name in external_databases:
            parent = Path("/").joinpath(*name.split("/")).parent
            if not parent.is_dir():
                raise RuntimeError(
                    f"The Roundcube database directory does not exist on the fresh server: {parent}"
                )

        with tarfile.open(plaintext, mode="r:gz") as archive:
            all_members = archive.getmembers()
            selected = [
                member for member in all_members
                if selected_member(normalize_member(member), sqlite_paths)
            ]
            if not selected:
                raise RuntimeError("The backup contains no restorable files.")
            check_destination_paths(selected)
            check_disk_space(selected)
            selected_names = {normalize_member(member) for member in selected}
            for member in selected:
                if member.islnk():
                    link_target = posixpath.normpath(member.linkname)
                    if link_target not in selected_names:
                        raise RuntimeError(
                            f"Hard-link target is not part of the restore selection: {member.name}"
                        )
            missing_db = [name for name in sqlite_paths if name not in selected_names]
            if missing_db:
                raise RuntimeError("The Roundcube SQLite database is not in the restore selection.")

            print(f"\nBackup hostname: {expected_host}")
            print(f"Hosted domains: {', '.join(sorted(state['domains']))}")
            print(f"Mailboxes: {len(state['mailboxes'])}; aliases: {len(state['aliases'])}")
            print(f"SQLite database files: {len(sqlite_paths)}")
            print(f"Uncompressed archive data: {total_size / (1024 ** 3):.2f} GiB")
            print(
                "\nThis will restore mailboxes, Roundcube data, mail configuration, "
                "DKIM keys and application state."
            )
            print("The fresh server's TLS certificates, Apache and Roundcube integration configuration, and systemd units will be kept.")
            if state.get("server_ips"):
                print("WARNING: the backup contains manually configured server IPs; update them after restore.")
            if state.get("admin_ip_restriction") or state.get("webmail_ip_restriction"):
                print(
                    "WARNING: saved admin/webmail IP restrictions will be restored; "
                    "ensure your current IP is allowed."
                )
            print("Backup destination credentials and encryption passphrase are not included; configure backups again afterwards.")
            if input("Type RESTORE to continue: ") != "RESTORE":
                print("Restore cancelled.")
                return

            stop_services()
            remove_existing_symlink_targets(selected)

            def preserve_metadata(member, destination):
                return member

            archive.extractall(
                path="/",
                members=selected,
                numeric_owner=True,
                filter=preserve_metadata,
            )

        restored_state_path = Path("/var/lib/maildesk/private/state.json")
        restored_state = json.loads(restored_state_path.read_text())
        restored_state.pop("backups", None)
        fd, temporary_state_name = tempfile.mkstemp(
            prefix=".state.json.restore-", dir=restored_state_path.parent
        )
        temporary_state = Path(temporary_state_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(restored_state, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
                os.fchown(stream.fileno(), 0, 0)
                os.fchmod(stream.fileno(), 0o600)
            os.replace(temporary_state, restored_state_path)
        finally:
            temporary_state.unlink(missing_ok=True)

        database = roundcube_database_path(sqlite_paths)
        fix_ownership(database)
        validate_roundcube_database(sqlite_paths)
        validate_configuration()
        start_services()

        print("\nRestore completed successfully.")
        print(
            "Next: update DNS A/AAAA and PTR records for the new server, then update "
            "Server IPs in the admin panel."
        )
        print("Check that your administrator IP is allowed by any restored access restrictions.")
        print("Re-enter the backup encryption passphrase and SFTP destination credentials in Backups settings.")
        print(
            "Run the mail self-delivery test and verify an external inbound/outbound message "
            "before switching production traffic."
        )


def main():
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    parser = argparse.ArgumentParser(
        description="Restore a Quizzical Quokka Mail encrypted backup onto a fresh Debian 13 installation."
    )
    parser.add_argument("archive", help="Path to the .tar.gz.gpg backup archive")
    args = parser.parse_args()
    try:
        restore(args.archive)
    except (
        OSError, RuntimeError, subprocess.SubprocessError, tarfile.TarError, ValueError, KeyError
    ) as exc:
        print(f"Restore failed: {exc}", file=sys.stderr)
        print(
            "If the restore had already stopped services, leave them stopped until the "
            "configuration is checked.",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
