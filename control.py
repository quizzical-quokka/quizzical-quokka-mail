"""One request per systemd connection. Keep the privileged API narrow and typed."""

import base64
import copy
import fcntl
import grp
import hashlib
import json
import os
import re
import secrets
import subprocess
import struct
import sys
import tempfile
import time
import zlib
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from pathlib import Path

import argon2
import dns.resolver

ROOT = Path("/var/lib/maildesk/private")
STATE = ROOT / "state.json"
BACKUP_STATUS = ROOT / "backup-status.json"
KEYS = Path("/etc/opendkim/keys")
ADMIN_IP_RESTRICTION = Path("/etc/apache2/maildesk-admin-ip-restriction.conf")
WEBMAIL_IP_RESTRICTION = Path("/etc/apache2/maildesk-webmail-ip-restriction.conf")
BRAND_CONFIG = Path("/etc/roundcube/maildesk/brand.json")
BRAND_ASSETS = Path("/var/lib/roundcube/public_html/brand")
BRAND_IMAGES = ("light_logo", "dark_logo", "favicon")
SERVICES = {
    "postfix": "Postfix",
    "dovecot": "Dovecot",
    "apache2": "Apache",
    "php8.4-fpm": "PHP-FPM",
    "opendkim": "OpenDKIM",
    "spamd": "SpamAssassin",
    "spamass-milter": "SpamAssassin milter",
    "fail2ban": "Fail2Ban",
    "certbot.timer": "Certificate timer",
}
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def domain_name(value):
    name = value.strip().lower()
    require(
        name.isascii()
        and len(name) <= 225
        and re.fullmatch(rf"(?:{LABEL}\.)+[a-z][a-z0-9-]*[a-z0-9]", name)
        and len(name.rsplit(".", 1)[1]) <= 63
        and not name.endswith(".localhost"),
        "Enter a full domain name such as example.org. Use ASCII or Punycode.",
    )
    return name


def address(value, domains):
    local, _, domain = value.strip().lower().partition("@")
    require(
        domain in domains
        and len(local) <= 64
        and len(local + domain) < 254
        and re.fullmatch(r"[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*", local),
        "Use an address at a hosted domain with letters, digits, dots, hyphens or underscores.",
    )
    return local + "@" + domain


def run(*args, timeout=25, check=True):
    # No shell, no passwords in argv. Diagnostics go to the unit journal only.
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=timeout, check=check
    )
    return result.stdout


def directory(path, group):
    path.mkdir(exist_ok=True)
    os.chown(path, 0, grp.getgrnam(group).gr_gid)
    path.chmod(0o750)


def atomic(path, content, mode=0o600, group="root"):
    path = Path(path)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(content.encode() if isinstance(content, str) else content)
            os.fchown(fd, 0, grp.getgrnam(group).gr_gid)
            os.fchmod(fd, mode)
            file.flush()
            os.fsync(fd)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def new_key(domain):
    selector = "md" + secrets.token_hex(5)
    directory(KEYS / domain, "opendkim")
    path = KEYS / domain / (selector + ".private")
    key = run(
        "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-quiet"
    )
    atomic(path, key, 0o640, "opendkim")
    public = run("openssl", "pkey", "-in", path, "-pubout", "-outform", "DER")
    return {
        "selector": selector,
        "public": base64.b64encode(public).decode(),
        "verified": False,
        "checked": None,
    }


def dns_matches(domain, key):
    from dnshealth import dkim_matches

    name = f"{key['selector']}._domainkey.{domain}."
    try:
        records = dns.resolver.resolve(name, "TXT", lifetime=5)
    except dns.exception.DNSException:
        return False
    return dkim_matches([b"".join(r.strings).decode("ascii", "replace") for r in records], key)


def public_ip(text):
    try:
        address = ip_address(text)
    except ValueError:
        return None
    if (
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and "%" not in text
        and not getattr(address, "ipv4_mapped", None)
    ):
        return str(address)
    return None


def server_ips(state):
    """An independent reference for forward DNS, including NAT and multihomed servers."""
    if state.get("server_ips"):
        return state["server_ips"]
    try:
        interfaces = json.loads(run("ip", "-j", "address", "show", "up", "scope", "global"))
    except (subprocess.SubprocessError, OSError, ValueError):
        return []
    values = {
        public_ip(entry["local"])
        for interface in interfaces
        for entry in interface.get("addr_info", [])
        if "local" in entry and not entry.get("temporary") and not entry.get("deprecated")
    }
    values.discard(None)
    return sorted(values) if len(values) <= 8 else []


def dns_check(domain, host, key, ips):
    """Run DNS and SPF processing without privileged credentials or filesystem access."""
    parameters = {
        "domain": domain,
        "host": host,
        "ips": ips,
        "key": {"public": key["public"], "selector": key["selector"]},
    }
    worker = subprocess.run(
        [sys.executable, "-I", Path(__file__).resolve().with_name("dnshealth.py")],
        input=json.dumps(parameters).encode(),
        stdout=subprocess.PIPE,
        cwd="/",
        user="nobody",
        group="nogroup",
        extra_groups=(),
        timeout=25,
        check=True,
        env={"LC_ALL": "C.UTF-8"},
    )
    return json.loads(worker.stdout)


def now():
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def number(fields, key, minimum, maximum):
    val = fields.get(key, "")
    require(
        re.fullmatch("[0-9]{1,7}", val) and minimum <= int(val) <= maximum,
        f"Use a whole number between {minimum} and {maximum}.",
    )
    return int(val)


def ip_networks(value):
    require(len(value) <= 4096, "Enter up to 32 IP addresses or ranges.")
    entries = value.splitlines()
    require(len(entries) <= 32, "Enter up to 32 IP addresses or ranges.")
    require(
        all("%" not in entry for entry in entries),
        "Enter IPv6 addresses without interface scope identifiers.",
    )
    try:
        networks = {
            str(ip_network(entry.strip(), strict=False)) for entry in entries if entry.strip()
        }
    except ValueError as exc:
        raise Invalid("Enter IP addresses or CIDR ranges, one per line.") from exc
    require(len(networks) <= 32, "Enter up to 32 IP addresses or ranges.")
    return sorted(networks)


def backup_settings(fields, current):
    local_path = fields.get("local_path", "").strip()
    require(
        re.fullmatch(r"/var/backups(?:/[A-Za-z0-9._-]+)+", local_path)
        and all(part not in (".", "..") for part in Path(local_path).parts),
        "Choose a local directory below /var/backups.",
    )
    passphrase = fields.get("passphrase", "")
    if passphrase:
        require(
            16 <= len(passphrase) <= 128 and passphrase.isprintable(),
            "Use 16 to 128 printable characters for the encryption passphrase.",
        )
    else:
        passphrase = current.get("encryption_passphrase", "")
    require(
        16 <= len(passphrase) <= 128 and passphrase.isprintable(),
        "Enter an encryption passphrase of 16 to 128 printable characters.",
    )
    storage = fields.get("storage", "")
    require(storage in ("local", "sftp"), "Choose local or SFTP storage.")
    settings = {
        "storage": storage,
        "local_path": local_path,
        "encryption_passphrase": passphrase,
    }
    if storage == "sftp":
        host = fields.get("sftp_host", "").strip()
        try:
            ip_address(host)
        except ValueError:
            host = domain_name(host.lower())
        port = number(fields, "sftp_port", 1, 65535)
        username = fields.get("sftp_user", "").strip()
        path = fields.get("sftp_path", "").strip()
        fingerprint = fields.get("sftp_fingerprint", "").strip()
        auth_method = fields.get("sftp_auth_method", "key")
        require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", username) is not None,
            "Enter a valid SFTP username.",
        )
        require(auth_method in ("key", "password"), "Choose key or password authentication.")
        require(
            len(path) <= 1024
            and path.startswith("/")
            and all(part not in ("", ".", "..") for part in path.split("/")[1:]),
            "Enter an absolute SFTP directory without empty, dot or parent path components.",
        )
        require(
            re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint) is not None,
            "Enter the SFTP server's SHA256 host-key fingerprint.",
        )
        private_key = fields.get("sftp_private_key", "").strip()
        if not private_key:
            private_key = current.get("sftp_private_key", "")
        else:
            require(len(private_key) <= 16384, "The SFTP private key must be 16 KiB or smaller.")
            fd, name = tempfile.mkstemp()
            try:
                with os.fdopen(fd, "w") as key_file:
                    key_file.write(private_key + "\n")
                    key_file.flush()
                    os.fchmod(key_file.fileno(), 0o600)
                try:
                    subprocess.run(
                        ["ssh-keygen", "-y", "-P", "", "-f", name],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        check=True,
                    )
                except (subprocess.SubprocessError, OSError) as exc:
                    raise Invalid("Enter a valid, unencrypted OpenSSH private key.") from exc
            finally:
                Path(name).unlink(missing_ok=True)
        password = fields.get("sftp_password", "")
        if password:
            require(
                len(password) <= 1024 and password.isprintable(),
                "Enter a printable SFTP password of up to 1024 characters.",
            )
        else:
            password = current.get("sftp_password", "")
        if auth_method == "key":
            require(private_key, "Enter an unencrypted OpenSSH private key for SFTP.")
        else:
            require(password, "Enter an SFTP password.")
        settings.update(
            sftp_host=host,
            sftp_port=port,
            sftp_user=username,
            sftp_path=path,
            sftp_fingerprint=fingerprint,
            sftp_auth_method=auth_method,
            sftp_private_key=private_key,
            sftp_password=password,
        )
    else:
        settings.update(
            sftp_host=current.get("sftp_host", ""),
            sftp_port=current.get("sftp_port", 22),
            sftp_user=current.get("sftp_user", ""),
            sftp_path=current.get("sftp_path", ""),
            sftp_fingerprint=current.get("sftp_fingerprint", ""),
            sftp_auth_method=current.get("sftp_auth_method", "key"),
            sftp_private_key=current.get("sftp_private_key", ""),
            sftp_password=current.get("sftp_password", ""),
        )
    return settings


def brand_uploads(fields):
    uploads = {}
    for key in BRAND_IMAGES:
        encoded = fields.get(key, "")
        if not encoded:
            continue
        require(len(encoded) <= 4 * 1024 * 1024, "Each image must be 2 MiB or smaller.")
        try:
            content = base64.b64decode(encoded, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise Invalid("Upload a valid PNG image.") from exc
        require(len(content) <= 2 * 1024 * 1024, "Each image must be 2 MiB or smaller.")
        require(valid_png(content), "Upload a valid PNG image no larger than 4096 by 4096 pixels.")
        digest = hashlib.sha256(content).hexdigest()
        filename = f"{key}-{digest}.png"
        uploads[filename] = content
        fields[key] = filename
    return uploads


def valid_png(content):
    if not content.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    offset, width, height, depth, image_type = 8, 0, 0, 0, None
    first, ended, has_palette = True, False, False
    compressed = bytearray()
    while offset + 12 <= len(content):
        length = struct.unpack_from(">I", content, offset)[0]
        kind = content[offset + 4 : offset + 8]
        end = offset + 12 + length
        if end > len(content):
            return False
        payload = content[offset + 8 : offset + 8 + length]
        checksum = struct.unpack_from(">I", content, offset + 8 + length)[0]
        if zlib.crc32(kind + payload) != checksum:
            return False
        if first:
            if kind != b"IHDR" or length != 13:
                return False
            width, height, depth, image_type, compression, filtering, interlace = struct.unpack(
                ">IIBBBBB", payload
            )
            depth_options = {
                0: (1, 2, 4, 8, 16),
                2: (8, 16),
                3: (1, 2, 4, 8),
                4: (8, 16),
                6: (8, 16),
            }
            if (
                not 0 < width <= 4096
                or not 0 < height <= 4096
                or width * height > 4_194_304
                or depth not in depth_options.get(image_type, ())
                or compression != 0
                or filtering != 0
                or interlace not in (0, 1)
            ):
                return False
            first = False
        elif kind == b"IDAT":
            if image_type == 3 and not has_palette:
                return False
            compressed.extend(payload)
        elif kind == b"PLTE":
            if compressed or not 3 <= length <= 768 or length % 3:
                return False
            has_palette = True
        elif kind == b"IEND":
            ended = length == 0 and end == len(content)
            break
        elif kind[0] & 0x20 == 0 and kind not in (b"PLTE",):
            return False
        offset = end
    if first or not compressed or not ended:
        return False
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[image_type]
    row_size = (width * channels * depth + 7) // 8
    expected = (row_size + 1) * height
    max_output = expected + 1 if interlace == 0 else 17_000_001
    try:
        decoder = zlib.decompressobj()
        pixels = decoder.decompress(compressed, max_output)
    except zlib.error:
        return False
    valid_data = (
        len(pixels) == expected
        and all(pixels[row * (row_size + 1)] <= 4 for row in range(height))
        if interlace == 0
        else len(pixels) <= 17_000_000
    )
    return valid_data and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail


def change(state, fields):
    """Validate against current authoritative state, then update a private copy."""
    action = fields.get("action")
    domains, boxes, aliases = state["domains"], state["mailboxes"], state["aliases"]
    if action == "backup_config":
        state["backups"] = backup_settings(fields, state.get("backups", {}))
        return None, "Saved backup settings"
    if action == "dns_ips":
        inputs = fields.get("ips", "").replace(",", " ").split()
        values = [public_ip(ip) for ip in inputs]
        require(
            len(values) <= 8 and all(values), "Enter up to eight public IPv4 or IPv6 addresses."
        )
        state["server_ips"] = sorted(set(values))
        for entry in domains.values():
            entry.pop("health", None)
        return None, "Updated the server IPs. Recheck DNS for each domain."
    if action == "customization":
        name = fields.get("name", "").strip()
        require(
            1 <= len(name) <= 80 and name.isprintable(),
            "Enter a name of 1 to 80 printable characters.",
        )
        customization = state.setdefault(
            "customization",
            {
                "name": "Quizzical Quokka Mail",
                "light_logo": "logo-light.png",
                "dark_logo": "logo-dark.png",
                "favicon": "favicon.png",
            },
        )
        customization["name"] = name
        for key in BRAND_IMAGES:
            filename = fields.get(key)
            if filename:
                require(
                    re.fullmatch(rf"{key}-[a-f0-9]{{64}}[.]png", filename) is not None,
                    "Invalid image upload.",
                )
                customization[key] = filename
        return "customization", f"Saved customization for {name}"
    if action == "dns_check":
        domain = domain_name(fields.get("domain", ""))
        require(domain in domains, "Unknown domain.")
        entry = domains[domain]
        key, ips = entry["active"], server_ips(state)
        rows = dns_check(domain, state["host"], key, ips)
        checked = now()
        entry["health"] = {"rows": rows, "checked": checked, "ips": ips}
        dkim = next(row for row in rows if row["name"] == "DKIM")
        if dkim["status"] != "orange":
            key.update(checked=checked, verified=dkim["status"] == "green")
        return None, f"Checked DNS for {domain}"
    if action in ("domain_add", "domain_remove", "key_stage", "key_verify", "key_activate"):
        domain = domain_name(fields.get("domain", ""))
        if action == "domain_add":
            require(domain != state["host"], "The server hostname is reserved for local mail.")
            require(domain not in domains, "That domain is already hosted.")
            domains[domain] = {"active": new_key(domain), "pending": None}
            return "keys", f"Added {domain}. Publish its DNS records before use."
        require(domain in domains, "Unknown domain.")
        entry = domains[domain]
        if action == "domain_remove":
            require(fields.get("confirm") == domain, "Type the domain name to confirm removal.")
            require(
                not any(a.endswith("@" + domain) for a in [*boxes, *aliases]),
                "Only empty domains can be removed. Disabled mailboxes still own their data.",
            )
            del domains[domain]
            return "keys", f"Removed {domain}"
        if action == "key_stage":
            require(not entry["pending"], "A replacement key is already waiting for DNS.")
            entry["pending"] = new_key(domain)
            return None, f"Created a replacement DKIM key for {domain}"
        key = entry["pending"] or entry["active"]
        require(fields.get("selector") == key["selector"], "Key changed. Refresh this page.")
        key.update(checked=now(), verified=dns_matches(domain, key))
        if action == "key_verify":
            if not entry["pending"]:
                entry.pop("health", None)
            status = "matched" if key["verified"] else "did not match"
            return None, f"DKIM DNS {status} for {domain}"
        require(
            entry["pending"] and key["verified"],
            "Publish the replacement TXT record and wait for DNS propagation before switching.",
        )
        entry.update(active=key, pending=None)
        entry.pop("health", None)
        return "keys", f"Activated selector {key['selector']} for {domain}"
    if action in ("mailbox_add", "password", "disable", "enable", "alias_add", "alias_remove"):
        addr = address(fields.get("address", ""), domains)
        if action in ("mailbox_add", "alias_add"):
            require(addr not in aliases and addr not in boxes, "That address is already in use.")
        if action == "alias_add":
            target = fields.get("target", "")
            require(target in boxes and boxes[target]["enabled"], "Select an active local mailbox.")
            aliases[addr] = target
            return "mail", f"Added alias {addr}"
        if action == "alias_remove":
            require(addr in aliases, "Unknown alias.")
            del aliases[addr]
            return "mail", f"Removed alias {addr}"
        if action == "mailbox_add":
            boxes[addr] = {"enabled": True}
        require(addr in boxes, "Unknown mailbox.")
        if action in ("enable", "disable"):
            require(
                action == "enable" or addr not in aliases.values(),
                "Remove aliases pointing to this mailbox first.",
            )
            boxes[addr]["enabled"] = action == "enable"
            return "mail", f"{action.capitalize()}d {addr}"
        password = fields.get("password", "")
        require(
            14 <= len(password) <= 128 and password.isprintable(),
            "Use 14 to 128 printable characters for the password.",
        )
        boxes[addr]["hash"] = "{ARGON2ID}" + argon2.PasswordHasher().hash(password)
        return "mail", ("Created " if action == "mailbox_add" else "Reset password for ") + addr
    if action == "spam":
        score = fields.get("score", "")
        require(
            re.fullmatch(r"[0-9]{1,2}(?:\.[0-9])?", score) and 1 <= float(score) <= 20,
            "Use a spam score from 1 to 20, with at most one decimal place.",
        )
        state["spam"] = {"score": float(score), "tag": fields.get("tag") == "on"}
        return "spam", "Updated SpamAssassin settings"
    if action == "guard":
        state["guard"] = {
            "attempts": number(fields, "attempts", 2, 20),
            "window": number(fields, "window", 1, 1440),
            "ban": number(fields, "ban", 1, 10080),
        }
        return "guard", "Updated Fail2Ban settings"
    if action in ("admin_ip_restriction", "webmail_ip_restriction"):
        state[action] = ip_networks(fields.get("networks", ""))
        app = "administration panel" if action == "admin_ip_restriction" else "webmail"
        if state[action]:
            return action, f"Updated the {app} IP restriction"
        return action, f"Removed the {app} IP restriction"
    if action == "renew":
        require(
            time.time() - state.get("renewed", 0) >= 3600,
            "Renewal was checked in the past hour. Automatic checks are also scheduled.",
        )
        run(
            "certbot",
            "renew",
            "--cert-name",
            state["host"],
            "--non-interactive",
            "--no-random-sleep-on-renew",
            timeout=120,
        )
        state["renewed"] = time.time()
        return None, "Checked certificate renewal with Certbot"
    raise Invalid("Unsupported operation.")


def lines(entries):
    return "".join(f"{key} {value}\n" for key, value in sorted(entries.items()))


def mail_files(state):
    boxes = {a: b["hash"] for a, b in state["mailboxes"].items() if b["enabled"]}
    senders = {addr: addr for addr in boxes}
    senders.update(
        {alias: target for alias, target in state["aliases"].items() if target in boxes}
    )
    return {
        "domains": lines(dict.fromkeys(state["domains"], "OK")),
        "mailboxes": lines({a: a for a in boxes}),
        "aliases": lines(state["aliases"]),
        "sender-login": lines(senders),
        "users": "".join(f"{addr}:{value}::::::\n" for addr, value in sorted(boxes.items())),
    }


def render(state, kind, live=True, uploads=None):
    if kind in ("all", "customization"):
        for filename, content in (uploads or {}).items():
            require(
                re.fullmatch(r"(?:light_logo|dark_logo|favicon)-[a-f0-9]{64}[.]png", filename)
                is not None,
                "Invalid image upload.",
            )
            atomic(BRAND_ASSETS / filename, content, 0o644)
        customization = state.get(
            "customization",
            {
                "name": "Quizzical Quokka Mail",
                "light_logo": "logo-light.png",
                "dark_logo": "logo-dark.png",
                "favicon": "favicon.png",
            },
        )
        atomic(
            BRAND_CONFIG,
            json.dumps(
                {
                    "name": customization["name"],
                    "light_logo": customization["light_logo"],
                    "dark_logo": customization["dark_logo"],
                    "favicon": customization["favicon"],
                }
            ),
            0o640,
            "www-data",
        )
    if kind in ("all", "admin_ip_restriction", "webmail_ip_restriction"):
        restrictions = (
            (
                "admin_ip_restriction",
                ADMIN_IP_RESTRICTION,
                r"^/admin(?:/|$)",
            ),
            (
                "webmail_ip_restriction",
                WEBMAIL_IP_RESTRICTION,
                r"^/webmail(?:/|$)",
            ),
        )
        for key, path, location in restrictions:
            if kind not in ("all", key):
                continue
            networks = state.get(key, [])
            content = ""
            if networks:
                requirements = "\n".join(f"        Require ip {network}" for network in networks)
                content = (
                    f'<LocationMatch "{location}">\n'
                    "    AuthMerging And\n"
                    "    <RequireAny>\n"
                    f"{requirements}\n"
                    "    </RequireAny>\n"
                    "</LocationMatch>\n"
                )
            atomic(path, content, 0o644)
        if live and kind != "all":
            run("apache2ctl", "configtest")
            run("systemctl", "reload", "apache2")
    if kind in ("all", "keys"):
        keys, signing = {}, {}
        for domain, pair in state["domains"].items():
            selector = pair["active"]["selector"]
            name = f"{selector}._domainkey.{domain}"
            keys[name] = f"{domain}:{selector}:{KEYS}/{domain}/{selector}.private"
            signing["*@" + domain] = name
        for suffix, entries in (("KeyTable", keys), ("SigningTable", signing)):
            atomic("/etc/opendkim/maildesk-" + suffix, lines(entries), 0o640, "opendkim")
        if live:
            run("systemctl", "restart", "opendkim")
    if kind in ("all", "keys", "mail"):
        maps = mail_files(state)
        atomic("/etc/dovecot/maildesk-users", maps.pop("users"), 0o640, "dovecot")
        for suffix, content in maps.items():
            path = "/etc/postfix/maildesk-" + suffix
            atomic(path, content, 0o644)
            run("postmap", "hash:" + path)
            os.chmod(path + ".db", 0o644)
        if live:
            run("systemctl", "reload", "dovecot", "postfix")
    if kind in ("all", "spam"):
        spam = state["spam"]
        tag = "rewrite_header Subject [SPAM]\n" if spam["tag"] else ""
        atomic(
            "/etc/spamassassin/maildesk.cf",
            f"required_score {spam['score']:.1f}\nreport_safe 0\n{tag}",
            0o644,
        )
        if live:
            run("spamassassin", "--lint")
            run("systemctl", "restart", "spamd")
    if kind in ("all", "guard"):
        guard = state["guard"]
        common = (
            f"enabled = true\nbackend = systemd\nbanaction = nftables-multiport\n"
            f"maxretry = {guard['attempts']}\nfindtime = {guard['window']}m\n"
            f"bantime = {guard['ban']}m\n"
        )
        jails = {
            "postfix-sasl": "465,587",
            "dovecot": "993",
            "maildesk-roundcube": "443",
            "maildesk-admin": "443",
        }
        atomic(
            "/etc/fail2ban/jail.d/maildesk.local",
            "".join(f"[{name}]\nport = {port}\n{common}\n" for name, port in jails.items()),
            0o644,
        )
        if live:
            run("fail2ban-client", "-t")
            run("fail2ban-client", "reload")


def certificate(host):
    path = Path("/etc/letsencrypt/live") / host / "fullchain.pem"
    if not path.exists():
        return None
    details = run(
        "openssl",
        "x509",
        "-in",
        path,
        "-noout",
        "-issuer",
        "-enddate",
        "-serial",
        "-dateopt",
        "iso_8601",
    ).decode()
    info = dict(line.split("=", 1) for line in details.splitlines())
    expiry = datetime.fromisoformat(info["notAfter"])
    return {
        "issuer": info["issuer"],
        "serial": info["serial"],
        "expires": expiry.strftime("%d %b %Y"),
        "days": (expiry - datetime.now(UTC)).days,
    }


def public(state):
    data = {
        k: state[k]
        for k in ("domains", "aliases", "host", "spam", "guard", "events")
    }
    data["admin_ip_restriction"] = state.get("admin_ip_restriction", [])
    data["webmail_ip_restriction"] = state.get("webmail_ip_restriction", [])
    data["customization"] = state.get(
        "customization",
        {
            "name": "Quizzical Quokka Mail",
            "light_logo": "logo-light.png",
            "dark_logo": "logo-dark.png",
            "favicon": "favicon.png",
        },
    )
    data["mailboxes"] = {addr: box["enabled"] for addr, box in state["mailboxes"].items()}
    backup = state.get("backups", {})
    data["backups"] = {
        "storage": backup.get("storage", "local"),
        "local_path": backup.get("local_path", "/var/backups/maildesk"),
        "sftp_host": backup.get("sftp_host", ""),
        "sftp_port": backup.get("sftp_port", 22),
        "sftp_user": backup.get("sftp_user", ""),
        "sftp_path": backup.get("sftp_path", ""),
        "sftp_fingerprint": backup.get("sftp_fingerprint", ""),
        "sftp_auth_method": backup.get("sftp_auth_method", "key"),
        "passphrase_set": bool(backup.get("encryption_passphrase")),
        "sftp_key_set": bool(backup.get("sftp_private_key")),
        "sftp_password_set": bool(backup.get("sftp_password")),
    }
    return data


def handle(fields):
    require(
        isinstance(fields, dict) and all(isinstance(v, str) for v in fields.values()),
        "Malformed request.",
    )
    old = json.loads(STATE.read_text())
    if fields.get("action") == "status":
        result = public(old)
        if fields.get("section") == "backups":
            try:
                result["backup_status"] = json.loads(BACKUP_STATUS.read_text())
            except FileNotFoundError:
                result["backup_status"] = {}
            result["backup_running"] = (
                subprocess.run(
                    ["systemctl", "is-active", "--quiet", "maildesk-backup.service"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                ).returncode
                == 0
            )
        if fields.get("section") == "dns":
            result["ips"] = server_ips(old)
            result["manual_ips"] = old.get("server_ips", [])
        result["certificate"] = certificate(old["host"])
        units = run("systemctl", "is-active", *SERVICES, check=False).decode().splitlines()
        result["services"] = {
            label: (i < len(units) and units[i] == "active")
            for i, label in enumerate(SERVICES.values())
        }
        return result
    if fields.get("action") == "backup_now":
        require(
            old.get("backups", {}).get("encryption_passphrase"),
            "Save backup settings before starting a backup.",
        )
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", "maildesk-backup.service"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        require(active.returncode != 0, "A backup is already running.")
        run("systemctl", "start", "--no-block", "maildesk-backup.service")
        return {"message": "Backup started. Refresh this page to check its status."}
    state = copy.deepcopy(old)
    uploads = brand_uploads(fields) if fields.get("action") == "customization" else None
    kind, event = change(state, fields)
    state["events"] = [[now(), event], *old["events"]][:30]
    try:
        if kind:
            render(state, kind, uploads=uploads)
        atomic(STATE, json.dumps(state))
    except Exception:
        if kind:
            render(old, kind)
        raise
    if fields["action"] in ("disable", "password"):
        run("doveadm", "kick", fields["address"].strip().lower(), check=False)
    print(event, file=sys.stderr)
    return {"message": event}


def main():
    os.umask(0o077)
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C")
    with (ROOT / "control.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if len(sys.argv) > 1:
            if sys.argv[1:] == ["--render"]:
                render(json.loads(STATE.read_text()), "all", live=False)
                return
            require(
                len(sys.argv) == 4 and sys.argv[1] == "--init" and not STATE.exists(),
                "Expected --init host domain on an uninitialized server, or --render.",
            )
            host = domain_name(sys.argv[2])
            state = {
                "host": host,
                "domains": {},
                "mailboxes": {},
                "aliases": {},
                "spam": {"score": 5.0, "tag": True},
                "guard": {"attempts": 5, "window": 10, "ban": 60},
                "events": [[now(), "Initialized " + host]],
            }
            change(state, {"action": "domain_add", "domain": sys.argv[3]})
            atomic(STATE, json.dumps(state))
            render(state, "all", live=False)
            return
        try:
            response = handle(json.loads(sys.stdin.buffer.readline(9_000_000)))
        except (Invalid, json.JSONDecodeError) as exc:
            response = {"error": str(exc)}
        except Exception:  # noqa: BLE001 - keep the privileged traceback off the HTTP response.
            import traceback

            traceback.print_exc(file=sys.stderr)
            response = {
                "error": "Operation failed. Check the configuration service journal on the server."
            }
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    # -I excludes the script directory. Load sibling modules from the trusted install path.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
