"""Run with python3 -m unittest discover -s tests from the checkout."""

import copy
import base64
import json
import re
import struct
import unittest
import zlib
from io import BytesIO
from unittest.mock import patch

import dns.rrset
from argon2 import PasswordHasher

import control
from panel import NAV, create_app


def example():
    pair = {
        "active": {
            "selector": "mdtest",
            "public": "ABCD",
            "verified": True,
            "checked": "2026-03-01",
        },
        "pending": None,
    }
    return {
        "domains": {"example.org": pair},
        "mailboxes": {},
        "aliases": {},
        "host": "mail.example.org",
        "spam": {"score": 5.0, "tag": True},
        "guard": {"attempts": 5, "window": 10, "ban": 60},
        "events": [],
    }


class Backend(unittest.TestCase):
    def setUp(self):
        self.state = example()

    def edit(self, action, **fields):
        candidate = copy.deepcopy(self.state)
        control.change(candidate, dict(action=action, **fields))
        self.state = candidate

    def test_injection_and_reserved_names(self):
        for d in [
            "*.domain.org",
            "local",
            "../etc/passwd",
            "localhost",
            "x.y\npostmap",
            "mail.example.org",
            "user@host.com",
            "example.org",
            "x;echo.com",
            "-a.com",
            "a..com",
        ]:
            with self.subTest(d=d), self.assertRaises(control.Invalid):
                self.edit("domain_add", domain=d)
        for a in [
            "x@y.z",
            "x..y@example.org",
            "x:y@example.org",
            "'x'@example.org",
            "/@example.org",
            "x\ny@example.org",
            "a@b@example.org",
            "@example.org",
        ]:
            with self.subTest(a=a), self.assertRaises(control.Invalid):
                self.edit("mailbox_add", address=a, password="secure-password-15")

    def test_mailboxes_and_aliases(self):
        addr, alias = "john.doe@example.org", "hello@example.org"
        self.edit("mailbox_add", address=addr.upper(), password="not-a-real-password")
        files = control.mail_files(self.state)
        self.assertIn(addr + ":{ARGON2ID}$argon2id$", files["users"])
        self.assertNotIn("argon2", json.dumps(control.public(self.state)))
        self.assertNotIn("not-a-real-password", json.dumps(self.state))
        with self.assertRaises(control.Invalid):
            self.edit("alias_add", address=alias, target="example@external.org")
        self.edit("alias_add", address=alias, target=addr)
        files = control.mail_files(self.state)
        self.assertIn(f"{alias} {addr}", files["aliases"])
        self.assertIn(f"{alias} {addr}", files["sender-login"])
        self.assertIn(f"{addr} {addr}", files["sender-login"])
        with self.assertRaises(control.Invalid):
            self.edit("disable", address=addr)
        self.edit("alias_remove", address=alias)
        self.assertNotIn(alias, control.mail_files(self.state)["sender-login"])
        self.edit("disable", address=addr)
        self.assertEqual(control.mail_files(self.state)["users"], "")
        self.assertEqual(control.mail_files(self.state)["mailboxes"], "")
        self.assertEqual(control.mail_files(self.state)["sender-login"], "")
        with self.assertRaises(control.Invalid):
            self.edit("domain_remove", domain="example.org", confirm="example.org")
        self.edit("enable", address=addr)
        self.assertIn(addr, control.mail_files(self.state)["mailboxes"])

    def test_numeric_settings(self):
        for score in ["NaN", "1\nexec", "-1", "21", "5.01"]:
            with self.assertRaises(control.Invalid):
                self.edit("spam", score=score)
        with self.assertRaises(control.Invalid):
            self.edit("guard", attempts="2", window="100", ban="1\nenabled = false")
        self.edit("guard", attempts="2", window="30", ban="1")
        self.assertEqual(self.state["guard"]["window"], 30)
        self.edit("spam", score="6.5")
        self.assertEqual(self.state["spam"], {"score": 6.5, "tag": False})

    def test_backup_settings_and_secret_redaction(self):
        self.edit(
            "backup_config",
            storage="local",
            local_path="/var/backups/maildesk",
            passphrase="a-long-backup-passphrase",
        )
        settings = self.state["backups"]
        self.assertEqual(settings["storage"], "local")
        self.assertEqual(settings["encryption_passphrase"], "a-long-backup-passphrase")
        visible = control.public(self.state)["backups"]
        self.assertTrue(visible["passphrase_set"])
        self.assertNotIn("a-long-backup-passphrase", json.dumps(visible))
        fields = {
            "storage": "local",
            "local_path": "/var/backups/maildesk",
            "passphrase": "a-long-backup-passphrase",
        }
        for path in ["/var/backups/../etc", "/tmp/maildesk", "/var/backups/"]:
            with self.subTest(path=path), self.assertRaises(control.Invalid):
                control.backup_settings({**fields, "local_path": path}, {})
        with self.assertRaises(control.Invalid):
            control.backup_settings({**fields, "passphrase": "too-short"}, {})

    def test_sftp_backup_settings_require_pinned_safe_destination(self):
        current = {
            "encryption_passphrase": "a-long-backup-passphrase",
            "sftp_private_key": "existing-private-key",
        }
        fields = {
            "storage": "sftp",
            "local_path": "/var/backups/maildesk",
            "passphrase": "",
            "sftp_host": "backup.example.org",
            "sftp_port": "2222",
            "sftp_user": "maildesk",
            "sftp_path": "/backups/mail",
            "sftp_fingerprint": "SHA256:" + "A" * 43,
            "sftp_private_key": "",
        }
        settings = control.backup_settings(fields, current)
        self.assertEqual(settings["sftp_port"], 2222)
        self.assertEqual(settings["sftp_private_key"], current["sftp_private_key"])
        password_settings = control.backup_settings(
            {**fields, "sftp_auth_method": "password", "sftp_password": "secret-password"},
            current,
        )
        self.assertEqual(password_settings["sftp_auth_method"], "password")
        self.assertEqual(password_settings["sftp_password"], "secret-password")
        self.assertEqual(password_settings["sftp_private_key"], current["sftp_private_key"])
        self.assertNotIn(
            "secret-password",
            json.dumps(
                control.public({**self.state, "backups": password_settings})["backups"]
            ),
        )
        self.assertEqual(
            control.backup_settings(
                {**fields, "sftp_auth_method": "password", "sftp_password": ""},
                {**current, "sftp_password": "saved-password"},
            )["sftp_password"],
            "saved-password",
        )
        with self.assertRaises(control.Invalid):
            control.backup_settings(
                {**fields, "sftp_auth_method": "password", "sftp_private_key": ""},
                {},
            )
        for path in ["/backups/../other", "relative/path"]:
            with self.subTest(path=path), self.assertRaises(control.Invalid):
                control.backup_settings({**fields, "sftp_path": path}, current)
        with self.assertRaises(control.Invalid):
            control.backup_settings({**fields, "sftp_fingerprint": "unverified"}, current)

    def test_customization_and_uploaded_png_validation(self):
        state = self.state
        control.change(state, {"action": "customization", "name": "Example Mail"})
        self.assertEqual(state["customization"]["name"], "Example Mail")
        def chunk(kind, payload):
            return (
                struct.pack(">I", len(payload))
                + kind
                + payload
                + struct.pack(">I", zlib.crc32(kind + payload))
            )

        png = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0\0\0\0\0"))
            + chunk(b"IEND", b"")
        )
        fields = {"light_logo": base64.b64encode(png).decode()}
        uploads = control.brand_uploads(fields)
        filename = next(iter(uploads))
        self.assertRegex(filename, r"^light_logo-[a-f0-9]{64}[.]png$")
        self.assertEqual(uploads[filename], png)
        control.change(state, {"action": "customization", "name": "Example Mail", **fields})
        self.assertEqual(state["customization"]["light_logo"], filename)
        for name in ["", "  ", "x" * 81, "bad\nname"]:
            with self.subTest(name=name), self.assertRaises(control.Invalid):
                control.change(state, {"action": "customization", "name": name})
        for image in ["not base64", base64.b64encode(b"not png").decode()]:
            with self.subTest(image=image), self.assertRaises(control.Invalid):
                control.brand_uploads({"favicon": image})

    def test_ip_restrictions_are_validated_and_independent(self):
        self.edit(
            "admin_ip_restriction",
            networks="203.0.113.7\n2001:db8::1\n10.0.0.9/24",
        )
        self.assertEqual(
            self.state["admin_ip_restriction"],
            ["10.0.0.0/24", "2001:db8::1/128", "203.0.113.7/32"],
        )
        self.edit("webmail_ip_restriction", networks="198.51.100.0/24")
        self.assertEqual(self.state["webmail_ip_restriction"], ["198.51.100.0/24"])
        self.edit("admin_ip_restriction", networks="")
        self.assertEqual(self.state["admin_ip_restriction"], [])
        self.assertEqual(self.state["webmail_ip_restriction"], ["198.51.100.0/24"])
        for value in ["not-an-ip", "10.0.0.1/33", "fe80::1%eth0", "10.0.0.1\n" * 33]:
            with self.subTest(value=value), self.assertRaises(control.Invalid):
                control.change(self.state, {"action": "webmail_ip_restriction", "networks": value})

    def test_ip_restriction_rendering_is_separate(self):
        with patch("control.atomic") as atomic:
            control.render(
                {"admin_ip_restriction": ["203.0.113.7/32"]},
                "admin_ip_restriction",
                live=False,
            )
        atomic.assert_called_once_with(
            control.ADMIN_IP_RESTRICTION,
            '<LocationMatch "^/admin(?:/|$)">\n'
            "    AuthMerging And\n"
            "    <RequireAny>\n"
            "        Require ip 203.0.113.7/32\n"
            "    </RequireAny>\n"
            "</LocationMatch>\n",
            0o644,
        )

    def test_submission_jail_covers_starttls_and_implicit_tls(self):
        with patch("control.atomic") as atomic:
            control.render(self.state, "guard", live=False)
        jail_config = atomic.call_args.args[1]
        self.assertIn("[postfix-sasl]\nport = 465,587\n", jail_config)

    def test_dns_record_must_be_unique_and_match(self):
        name = "mdtest._domainkey.example.org."
        key = self.state["domains"]["example.org"]["active"]
        with patch("control.dns.resolver.resolve") as resolve:
            resolve.return_value = dns.rrset.from_text(
                name, 300, "IN", "TXT", '"v=DKIM1; k=rsa; p=AB" "CD"'
            )
            self.assertTrue(control.dns_matches("example.org", key))
            resolve.assert_called_once_with(name, "TXT", lifetime=5)
            resolve.return_value = dns.rrset.from_text(
                name, 300, "IN", "TXT", '"v=DKIM1; k=rsa; p=ABCD"', '"v=DKIM1; p=other"'
            )
            self.assertFalse(control.dns_matches("example.org", key))
            resolve.side_effect = dns.resolver.NXDOMAIN
            self.assertFalse(control.dns_matches("example.org", key))

    def test_key_rotation_requires_dns(self):
        domain = "example.org"
        with patch("control.new_key", return_value={"selector": "rotated", "verified": False}):
            self.edit("key_stage", domain=domain)
        with patch("control.dns_matches", return_value=False), self.assertRaises(control.Invalid):
            self.edit("key_activate", domain=domain, selector="rotated")
        self.assertEqual(self.state["domains"][domain]["active"]["selector"], "mdtest")
        with patch("control.dns_matches", return_value=True):
            self.edit("key_activate", domain=domain, selector="rotated")
        self.assertEqual(self.state["domains"][domain]["active"]["selector"], "rotated")

    def test_failed_reload_restores_old_configuration(self):
        with (
            patch("control.STATE") as path,
            patch("control.render", side_effect=[OSError(), None]) as render,
        ):
            path.read_text.return_value = json.dumps(self.state)
            with self.assertRaises(OSError):
                control.handle({"action": "spam", "score": "10"})
            self.assertEqual(render.call_args_list[-1].args, (self.state, "spam"))


class Panel(unittest.TestCase):
    def setUp(self):
        self.state = example()
        self.calls = []

        def backend(fields):
            self.calls.append(fields)
            if fields["action"] == "status":
                return {
                    **control.public(self.state),
                    "certificate": None,
                    "services": {"Postfix": True},
                }
            return {"message": "Saved"}

        self.app = create_app(
            {"secret": "test", "hash": PasswordHasher().hash("demo-password")}, backend
        )
        self.app.config.update(
            TESTING=True, SERVER_NAME="mail.example.org", PREFERRED_URL_SCHEME="https"
        )
        self.client = self.app.test_client()

    def login(self):
        response = self.client.get("/admin/login")
        self.assertIn("Secure", response.headers["Set-Cookie"])
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        token = re.search('name="csrf" value="([^"]+)"', response.text)[1]
        result = self.client.post("/admin/login", data={"csrf": token, "password": "demo-password"})
        self.assertEqual(result.status_code, 303)
        return token

    def test_authorization_and_csrf(self):
        self.assertEqual(self.client.get("/admin/").status_code, 303)
        self.assertEqual(self.client.post("/admin/apply", data={}).status_code, 400)
        self.assertEqual(self.calls, [])
        token = self.login()
        self.assertEqual(
            self.client.post("/admin/apply", data={"csrf": token, "action": "renew"}).status_code,
            400,
        )
        with self.client.session_transaction("/admin/") as session:
            fresh = session["csrf"]
        self.assertEqual(
            self.client.post("/admin/apply", data={"csrf": fresh, "action": "exec"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/admin/apply", data={"csrf": fresh, "action": "renew"}).status_code,
            303,
        )
        self.assertEqual(self.calls, [{"action": "renew"}])
        self.client.post("/admin/logout", data={"csrf": fresh})
        self.assertEqual(self.client.get("/admin/").status_code, 303)

    def test_all_pages(self):
        self.login()
        for enabled in (False, True):
            if enabled:
                self.state["mailboxes"]["hello@example.org"] = {"enabled": True}
                self.state["aliases"]["info@example.org"] = "hello@example.org"
            for section in NAV:
                url = "/admin/" + (section if section != "overview" else "")
                with self.subTest(url=url):
                    result = self.client.get(url)
                    self.assertEqual(result.status_code, 200)
                    self.assertIn("no-store", result.headers["Cache-Control"])
                    self.assertIn(NAV[section][0], result.text)

    def test_security_page_posts_independent_actions(self):
        self.login()
        page = self.client.get("/admin/security")
        self.assertEqual(page.status_code, 200)
        self.assertIn("SpamAssassin", page.text)
        self.assertIn("Fail2Ban", page.text)
        self.assertIn("Admin IP restriction", page.text)
        self.assertIn("Webmail IP restriction", page.text)
        for legacy in (
            "spam",
            "guard",
            "admin-ip-restriction",
            "webmail-ip-restriction",
        ):
            self.assertEqual(
                self.client.get("/admin/" + legacy).headers["Location"],
                "/admin/security",
            )
        page = self.client.get("/admin/security")
        token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
        submissions = (
            ("spam", {"score": "6.5"}),
            ("guard", {"attempts": "3", "window": "20", "ban": "30"}),
            ("admin_ip_restriction", {"networks": "203.0.113.8"}),
            ("webmail_ip_restriction", {"networks": "2001:db8::/48"}),
        )
        for action, fields in submissions:
            with self.subTest(action=action):
                result = self.client.post(
                    "/admin/apply",
                    data={"csrf": token, "action": action, **fields},
                )
                self.assertEqual(result.status_code, 303)
                self.assertEqual(result.headers["Location"], "/admin/security")
                self.assertEqual(self.calls[-1]["action"], action)

    def test_customization_page_and_image_submission(self):
        self.login()
        page = self.client.get("/admin/customization")
        self.assertEqual(page.status_code, 200)
        self.assertIn('enctype="multipart/form-data"', page.text)
        self.assertIn('name="light_logo"', page.text)
        token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
        result = self.client.post(
            "/admin/apply",
            data={
                "csrf": token,
                "action": "customization",
                "name": "Custom Mail",
                "light_logo": (BytesIO(b"png content"), "logo.png"),
                "dark_logo": (BytesIO(b""), ""),
                "favicon": (BytesIO(b""), ""),
            },
        )
        self.assertEqual(result.status_code, 303)
        self.assertEqual(self.calls[-1]["action"], "customization")
        self.assertEqual(self.calls[-1]["name"], "Custom Mail")
        self.assertEqual(self.calls[-1]["light_logo"], base64.b64encode(b"png content").decode())
        self.assertNotIn("dark_logo", self.calls[-1])

    def test_backups_page_and_manual_backup_action(self):
        self.login()
        page = self.client.get("/admin/backups")
        self.assertEqual(page.status_code, 200)
        self.assertIn("2:00 am server time", page.text)
        self.assertIn('name="sftp_fingerprint"', page.text)
        token = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
        result = self.client.post(
            "/admin/apply", data={"csrf": token, "action": "backup_now"}
        )
        self.assertEqual(result.status_code, 303)
        self.assertEqual(self.calls[-1], {"action": "backup_now"})
