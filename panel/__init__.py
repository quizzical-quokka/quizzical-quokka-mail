"""Quizzical Quokka Mail administration, available only through Apache."""

import base64
import json
import secrets
import socket
import sys
from datetime import timedelta
from ipaddress import ip_address
from pathlib import Path

import argon2
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from dnshealth import DMARC, checks

NAV = {
    "overview": ("Overview", "grid"),
    "domains": ("Domains", "globe"),
    "mailboxes": ("Mailboxes", "inbox"),
    "aliases": ("Aliases", "forward"),
    "dns": ("DNS Health", "network"),
    "certificate": ("TLS certificate", "lock"),
    "dkim": ("DKIM keys", "key"),
    "security": ("Security", "shield"),
    "customization": ("Customization", "user"),
    "backups": ("Backups", "server"),
}
LEGACY_SECURITY_PAGES = {
    "spam",
    "guard",
    "admin-ip-restriction",
    "webmail-ip-restriction",
}
TARGETS = {
    "dns_check": "dns",
    "dns_ips": "dns",
    "domain_add": "domains",
    "domain_remove": "domains",
    "mailbox_add": "mailboxes",
    "password": "mailboxes",
    "enable": "mailboxes",
    "disable": "mailboxes",
    "alias_add": "aliases",
    "alias_remove": "aliases",
    "key_verify": "dkim",
    "key_stage": "dkim",
    "key_activate": "dkim",
    "renew": "certificate",
    "spam": "security",
    "guard": "security",
    "admin_ip_restriction": "security",
    "webmail_ip_restriction": "security",
    "customization": "customization",
    "backup_config": "backups",
    "backup_now": "backups",
}
MAX_IMAGE_SIZE = 2 * 1024 * 1024
BRAND_IMAGES = ("light_logo", "dark_logo", "favicon")


def control(data):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(150)
        sock.connect("/run/maildesk-control.sock")
        sock.sendall(json.dumps(data).encode() + b"\n")
        with sock.makefile("rb") as f:
            return json.load(f)


def create_app(credentials=None, backend=control):
    if credentials is None:
        credentials = json.loads(Path("/etc/maildesk/login.json").read_text())
    app = Flask(__name__, static_url_path="/admin/static")
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    app.config.update(
        SECRET_KEY=credentials["secret"],
        MAX_CONTENT_LENGTH=6_500_000,
        SESSION_COOKIE_NAME="quokka_mail_session",
        SESSION_COOKIE_PATH="/admin/",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )

    @app.before_request
    def check_auth():
        if request.endpoint == "static":
            return
        if request.method == "POST":
            token = request.form.get("csrf", "")
            if (
                not token.isascii()
                or not secrets.compare_digest(token, session.get("csrf", "-"))
                or not session.get("csrf")
            ):
                abort(400, "Session expired. Refresh the page and try again.")
        if request.endpoint == "login" or session.get("admin"):
            session.setdefault("csrf", secrets.token_hex(24))
        else:
            return redirect(url_for("login"), 303)

    @app.after_request
    def secure(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @app.route("/admin/login", methods=["GET", "POST"])
    def login():
        if session.get("admin"):
            return redirect(url_for("page"))
        if request.method == "POST":
            try:
                argon2.PasswordHasher().verify(
                    credentials["hash"], request.form.get("password", "")
                )
            except argon2.exceptions.VerifyMismatchError:
                try:
                    ip = ip_address(request.remote_addr)
                except ValueError:
                    ip = "unknown"
                print(f"maildesk authentication failed for {ip}", file=sys.stderr, flush=True)
                return render_template("login.html", failed=True), 401
            session.clear()
            session.permanent = True
            session.update(admin=True, csrf=secrets.token_hex(24))
            return redirect(url_for("page"), 303)
        return render_template("login.html")

    @app.post("/admin/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"), 303)

    def call(data):
        try:
            return backend(data)
        except (OSError, ValueError):
            app.logger.exception("Control socket unavailable")
            return {"error": "Cannot reach the configuration service. Check the server journal."}

    @app.get("/admin/", defaults={"section": "overview"})
    @app.get("/admin/<section>")
    def page(section):
        if section in LEGACY_SECURITY_PAGES:
            return redirect(url_for("page", section="security"), 302)
        if section not in NAV:
            abort(404)
        data = call({"action": "status", "section": section})
        if "error" in data:
            return render_template("login.html", unavailable=data["error"]), 503
        counts = {d: 0 for d in data["domains"]}
        for addr in data["mailboxes"]:
            counts[addr.split("@")[1]] += 1
        if section == "dns":
            ips = data.get("ips", [])
            for domain, entry in data["domains"].items():
                report = entry.get("health", {})
                if report.get("ips") != ips:
                    report = {}
                # Older reports may include retired checks. Only score the current rows.
                saved = {row["name"]: row for row in report.get("rows", [])}
                preview = checks(domain, data["host"], entry["active"], ips)
                rows = [saved.get(row["name"], row) for row in preview]
                levels = [r["status"] for r in rows]
                entry["report"] = dict(
                    report,
                    rows=rows,
                    passed=levels.count("green"),
                    level=next(
                        color for color in ("red", "orange", "grey", "green") if color in levels
                    ),
                )
        return render_template(
            "page.html", section=section, nav=NAV, data=data, counts=counts, dmarc=DMARC
        )

    @app.post("/admin/apply")
    def apply():
        fields = request.form.to_dict()
        fields.pop("csrf", None)
        action = fields.get("action")
        if action not in TARGETS:
            abort(400)
        if action == "customization":
            for image in BRAND_IMAGES:
                upload = request.files.get(image)
                if upload and upload.filename:
                    content = upload.stream.read(MAX_IMAGE_SIZE + 1)
                    if len(content) > MAX_IMAGE_SIZE:
                        flash("Each image must be 2 MiB or smaller.", "error")
                        return redirect(url_for("page", section="customization"), 303)
                    if not content:
                        flash("Choose a non-empty PNG image.", "error")
                        return redirect(url_for("page", section="customization"), 303)
                    fields[image] = base64.b64encode(content).decode("ascii")
        result = call(fields)
        if "error" in result:
            flash(result["error"], "error")
        else:
            flash(result["message"], "success")
        if action == "dns_check":
            return redirect(url_for("page", section="dns", domain=fields.get("domain", "")), 303)
        return redirect(url_for("page", section=TARGETS[action]), 303)

    return app
