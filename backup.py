"""Create a compressed, encrypted backup of the managed mail installation."""

import fcntl
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path("/var/lib/maildesk/private")
STATE = ROOT / "state.json"
STATUS = ROOT / "backup-status.json"
LOCK = ROOT / "control.lock"
ROUND_CUBE = Path("/var/lib/roundcube")
SOURCES = (
    Path("/etc/apache2"),
    Path("/etc/dovecot"),
    Path("/etc/fail2ban"),
    Path("/etc/letsencrypt"),
    Path("/etc/maildesk"),
    Path("/etc/opendkim"),
    Path("/etc/opendkim.conf"),
    Path("/etc/postfix"),
    Path("/etc/roundcube"),
    Path("/etc/spamassassin"),
    Path("/etc/default/spamd"),
    Path("/etc/systemd/system/maildesk-backup.service"),
    Path("/etc/systemd/system/maildesk-backup.timer"),
    Path("/etc/systemd/system/maildesk-control@.service"),
    Path("/etc/systemd/system/maildesk-control.socket"),
    Path("/etc/systemd/system/maildesk.service"),
    Path("/etc/systemd/system/maildesk.socket"),
    Path("/etc/systemd/system/spamass-milter.service"),
    Path("/etc/aliases"),
    Path("/var/lib/maildesk/private/state.json"),
    Path("/var/lib/spamassassin"),
    ROUND_CUBE,
    Path("/var/vmail"),
)
REQUIRED_SOURCES = (
    Path("/etc/dovecot"),
    Path("/etc/letsencrypt"),
    Path("/etc/maildesk"),
    Path("/etc/opendkim"),
    Path("/etc/postfix"),
    Path("/etc/roundcube"),
    Path("/var/lib/maildesk/private/state.json"),
    ROUND_CUBE,
    Path("/var/vmail"),
)


def timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def write_status(status):
    fd, name = tempfile.mkstemp(dir=ROOT)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(json.dumps(status))
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o600)
        os.replace(name, STATUS)
    finally:
        Path(name).unlink(missing_ok=True)


def roundcube_database_path():
    result = subprocess.run(
        [
            "/usr/bin/php",
            "-r",
            "require '/etc/roundcube/config.inc.php'; "
            "$dsn = $config['db_dsnw'] ?? null; "
            "if (!is_string($dsn) || "
            "(!str_starts_with($dsn, 'sqlite:/') && "
            "!str_starts_with($dsn, 'sqlite3:/'))) { exit(1); } "
            "$path = explode('?', substr($dsn, strpos($dsn, ':') + 1), 2)[0]; "
            "if ($path === '') { exit(1); } "
            "echo '/' . ltrim($path, '/'), PHP_EOL;",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=10,
        check=False,
    )
    output = result.stdout.decode("utf-8").strip()
    if result.returncode or len(output.splitlines()) != 1:
        raise RuntimeError("Could not determine the configured Roundcube database path.")
    database = Path(output)
    if not database.is_absolute():
        raise RuntimeError("The configured Roundcube database path must be absolute.")
    return database


def sqlite_snapshots(work, configured_database):
    snapshots = {}
    if not ROUND_CUBE.is_dir():
        raise RuntimeError("The Roundcube data directory is missing.")
    paths = list(ROUND_CUBE.rglob("*"))
    if configured_database not in paths:
        paths.append(configured_database)
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            with path.open("rb") as source:
                if source.read(16) != b"SQLite format 3\x00":
                    continue
            source_uri = path.resolve().as_uri() + "?mode=ro"
            source_db = sqlite3.connect(source_uri, uri=True, timeout=30)
            target = work / f"sqlite-{len(snapshots)}.db"
            target_db = sqlite3.connect(target)
            try:
                source_db.backup(target_db)
            finally:
                target_db.close()
                source_db.close()
            snapshots[path] = target
        except (OSError, sqlite3.Error) as exc:
            raise RuntimeError(f"Could not snapshot the Roundcube database {path.name}.") from exc
    if not snapshots:
        raise RuntimeError("No Roundcube SQLite database was found to back up.")
    return snapshots


def add_state(archive, state):
    if state is None:
        state = json.loads(STATE.read_text())
    state.pop("backups", None)
    content = json.dumps(state, sort_keys=True).encode()
    info = tarfile.TarInfo("var/lib/maildesk/private/state.json")
    info.size = len(content)
    info.mode = 0o600
    info.mtime = STATE.stat().st_mtime
    archive.addfile(info, io.BytesIO(content))


def add_tree(archive, path, snapshots, state):
    name = str(path).lstrip("/")
    if path == STATE:
        add_state(archive, state)
        return
    if not path.exists() and not path.is_symlink():
        return
    if path == ROUND_CUBE:
        roundcube_snapshots = {
            original: snapshot
            for original, snapshot in snapshots.items()
            if ROUND_CUBE in original.parents
        }
        replaced = {
            str(item.relative_to(ROUND_CUBE)) for item in roundcube_snapshots
        }

        def filter_member(member):
            relative = member.name.removeprefix(name + "/")
            if relative in replaced or any(
                relative in (f"{entry}-wal", f"{entry}-shm", f"{entry}-journal")
                for entry in replaced
            ):
                return None
            if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
                return None
            return member

        archive.add(path, arcname=name, recursive=True, filter=filter_member)
        for original, snapshot in roundcube_snapshots.items():
            arcname = f"{name}/{original.relative_to(ROUND_CUBE)}"
            info = archive.gettarinfo(str(original), arcname=arcname)
            info.size = snapshot.stat().st_size
            with snapshot.open("rb") as source:
                archive.addfile(info, source)
        return

    if path in snapshots:
        info = archive.gettarinfo(str(path), arcname=name)
        info.size = snapshots[path].stat().st_size
        with snapshots[path].open("rb") as source:
            archive.addfile(info, source)
        return

    def filter_member(member):
        if not (member.isdir() or member.isfile() or member.issym() or member.islnk()):
            return None
        return member

    archive.add(path, arcname=name, recursive=True, filter=filter_member)


def create_tar_stream(stream, work, state):
    database = roundcube_database_path()
    snapshots = sqlite_snapshots(work, database)
    sources = SOURCES
    if ROUND_CUBE not in database.parents:
        sources = (*SOURCES, database)
    with tarfile.open(fileobj=stream, mode="w|gz", compresslevel=6) as archive:
        for path in sources:
            add_tree(archive, path, snapshots, state)


def encrypt_backup(config, destination, work, state=None):
    gnupg_home = work / "gnupg"
    gnupg_home.mkdir(mode=0o700)
    read_fd, write_fd = os.pipe()
    process = None
    try:
        process = subprocess.Popen(
            [
                "gpg",
                "--batch",
                "--yes",
                "--no-symkey-cache",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                str(read_fd),
                "--symmetric",
                "--cipher-algo",
                "AES256",
                "--s2k-mode",
                "3",
                "--s2k-count",
                "65011712",
                "--output",
                str(destination),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            pass_fds=(read_fd,),
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GNUPGHOME": str(gnupg_home)},
        )
        os.close(read_fd)
        read_fd = -1
        os.write(write_fd, config["encryption_passphrase"].encode() + b"\n")
        os.close(write_fd)
        write_fd = -1
        try:
            create_tar_stream(process.stdin, work, state)
            process.stdin.close()
        except (BrokenPipeError, OSError, tarfile.TarError):
            if process.stdin and not process.stdin.closed:
                process.stdin.close()
            process.wait()
            raise RuntimeError("Could not compress and encrypt the backup.")
        if process.wait() != 0:
            raise RuntimeError("Could not compress and encrypt the backup.")
    finally:
        if read_fd >= 0:
            os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)
        if process and process.poll() is None:
            process.kill()
            process.wait()


def local_directory(value):
    path = Path(value)
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        resolved = path.resolve(strict=True)
        resolved.relative_to(Path("/var/backups").resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            "Local backup directories must be writable paths under /var/backups."
        ) from exc
    if not resolved.is_dir():
        raise RuntimeError("The local backup destination must be a directory.")
    os.chown(resolved, 0, 0)
    os.chmod(resolved, 0o700)
    return resolved


def candidate_filename():
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    from secrets import token_hex

    return f"maildesk-{stamp}-{token_hex(8)}.tar.gz.gpg"


def sftp_upload(config, encrypted_file, filename, work):
    host = config["sftp_host"]
    port = config["sftp_port"]
    result = subprocess.run(
        ["ssh-keyscan", "-T", "15", "-p", str(port), host],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    expected = config["sftp_fingerprint"]
    known_host = host if port == 22 else f"[{host}]:{port}"
    accepted = []
    for line in result.stdout.decode("ascii", "ignore").splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[0].startswith("#"):
            continue
        fingerprint = subprocess.run(
            ["ssh-keygen", "-lf", "-"],
            input=f"{fields[1]} {fields[2]}\n".encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        if re.search(rb"SHA256:[A-Za-z0-9+/]{43}", fingerprint.stdout):
            value = re.search(rb"SHA256:[A-Za-z0-9+/]{43}", fingerprint.stdout).group().decode()
            if value == expected:
                accepted.append(f"{known_host} {fields[1]} {fields[2]}")
    if not accepted:
        raise RuntimeError("The SFTP host key did not match the saved fingerprint.")

    known_hosts = work / "known_hosts"
    known_hosts.write_text("\n".join(accepted) + "\n")
    os.chmod(known_hosts, 0o600)
    remote = f"{config['sftp_path'].rstrip('/')}/{filename}"
    partial = f"{config['sftp_path'].rstrip('/')}/.{filename}.partial"
    batch = f'put "{encrypted_file}" "{partial}"\nrename "{partial}" "{remote}"\n'
    command = [
        "sftp",
        "-F",
        "/dev/null",
    ]
    if config.get("sftp_auth_method", "key") == "password":
        # sftp -b adds its own -obatchmode yes for the ssh subprocess.
        # OpenSSH uses the first value, so this override must precede -b.
        command.append("-oBatchMode=no")
    command.extend(
        [
            "-b",
            "-",
            "-P",
            str(port),
            "-oIdentityAgent=none",
            "-oStrictHostKeyChecking=yes",
            f"-oUserKnownHostsFile={known_hosts}",
            "-oConnectTimeout=20",
        ]
    )
    env = None
    if config.get("sftp_auth_method", "key") == "password":
        password_file = work / "sftp_password"
        password_file.write_text(config["sftp_password"] + "\n")
        os.chmod(password_file, 0o600)
        askpass = work / "sftp_askpass"
        askpass.write_text('#!/bin/sh\nexec /bin/cat "$SFTP_PASSWORD_FILE"\n')
        os.chmod(askpass, 0o700)
        command.extend(
            [
                "-oPreferredAuthentications=password",
                "-oPasswordAuthentication=yes",
                "-oPubkeyAuthentication=no",
                "-oNumberOfPasswordPrompts=1",
            ]
        )
        env = os.environ.copy()
        env.update(
            SSH_ASKPASS=str(askpass),
            SSH_ASKPASS_REQUIRE="force",
            SFTP_PASSWORD_FILE=str(password_file),
        )
    else:
        private_key = work / "sftp_key"
        private_key.write_text(config["sftp_private_key"] + "\n")
        os.chmod(private_key, 0o600)
        command.extend(
            [
                "-oBatchMode=yes",
                "-i",
                str(private_key),
                "-oPreferredAuthentications=publickey",
                "-oPasswordAuthentication=no",
                "-oIdentitiesOnly=yes",
            ]
        )
    command.append(f"{config['sftp_user']}@{host}")
    transfer = subprocess.run(
        command,
        input=batch.encode(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=24 * 60 * 60,
        check=False,
        env=env,
    )
    if transfer.returncode:
        detail = (transfer.stderr or b"").decode("utf-8", "replace")
        detail = " ".join("".join(
            character if character.isprintable() else " " for character in detail
        ).split())[-180:]
        if detail:
            raise RuntimeError(f"SFTP transfer failed: {detail}")
        raise RuntimeError(
            f"SFTP transfer failed with exit status {transfer.returncode}."
        )


def run_backup():
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        state = json.loads(STATE.read_text())
    config = state.get("backups", {})
    if not config.get("encryption_passphrase"):
        raise RuntimeError("Save backup settings in the admin panel before running a backup.")
    if config.get("storage") not in ("local", "sftp"):
        raise RuntimeError("Backup settings have an unsupported storage destination.")
    started = timestamp()
    status = {"state": "running", "started": started}
    write_status(status)
    temp = Path(tempfile.mkdtemp(prefix="maildesk-backup-", dir="/var/tmp"))
    os.chmod(temp, 0o700)
    filename = candidate_filename()
    encrypted = None
    try:
        missing = [str(path) for path in REQUIRED_SOURCES if not path.exists()]
        if missing:
            raise RuntimeError("Required backup source is missing: " + ", ".join(missing))
        target_dir = (
            local_directory(config["local_path"])
            if config["storage"] == "local"
            else temp
        )
        while (target_dir / filename).exists():
            filename = candidate_filename()
        encrypted = target_dir / f".{filename}.partial"
        encrypt_backup(config, encrypted, temp, state)
        if config["storage"] == "local":
            final = target_dir / filename
            os.replace(encrypted, final)
            os.chmod(final, 0o600)
        else:
            sftp_upload(config, encrypted, filename, temp)
        completed = timestamp()
        write_status(
            {
                "state": "completed",
                "started": started,
                "completed": completed,
                "filename": filename,
                "storage": config["storage"],
                "destination": config["local_path"]
                if config["storage"] == "local"
                else f"{config['sftp_host']}:{config['sftp_path']}",
            }
        )
    except Exception as exc:
        write_status(
            {
                "state": "failed",
                "started": started,
                "completed": timestamp(),
                "error": str(exc)[:240],
            }
        )
        raise
    finally:
        if encrypted and encrypted.exists():
            encrypted.unlink()
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        run_backup()
    except Exception as exc:
        print(f"Backup failed: {exc}", flush=True)
        raise SystemExit(1) from exc
