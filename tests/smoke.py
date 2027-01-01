#!/usr/bin/env python3
"""Check a deployed Quizzical Quokka Mail host with Python 3. Run with --help for details."""

import argparse
import base64
import imaplib
import re
import secrets
import smtplib
import socket
import ssl
import sys
import time
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.policy import default
from email.utils import formatdate, make_msgid
from getpass import getpass
from http.client import HTTPException, HTTPSConnection
from ipaddress import ip_address
from unittest.mock import patch
from urllib.parse import urljoin, urlsplit


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def web_login(host, path, context):
    url = f"https://{host}{path}"
    for _ in range(4):
        parts = urlsplit(url)
        require(
            parts.scheme == "https"
            and parts.netloc.lower() == host
            and parts.path.startswith(path),
            f"Unexpected redirect from {path}",
        )
        conn = HTTPSConnection(host, context=context, timeout=15)
        try:
            conn.request("GET", parts.path + ("?" + parts.query if parts.query else ""))
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                url = urljoin(url, response.getheader("Location", ""))
                continue
            require(response.status == 200, f"{path} returned HTTP {response.status}")
            require(
                re.search(
                    rb"""<input\b[^>]*\btype\s*=\s*['"]?password\b""",
                    response.read(512 * 1024),
                    re.IGNORECASE,
                ),
                f"Missing password field on {path}",
            )
            print(f"PASS  HTTPS {path} login form")
            return
        finally:
            conn.close()
    raise RuntimeError(f"Redirect loop at {path}")


def smtp_tls(server, port, context):
    require(server.ehlo()[0] == 250, f"EHLO failed on {port}")
    require(not server.has_extn("auth"), f"AUTH advertised before TLS on {port}")
    server.starttls(context=context)
    require(server.ehlo()[0] == 250, f"EHLO failed after STARTTLS on {port}")
    if port == 587:
        require(
            "PLAIN" in server.esmtp_features.get("auth", "").upper().split(),
            "Missing AUTH PLAIN after STARTTLS on 587",
        )
    else:
        require(not server.has_extn("auth"), "Unexpected AUTH on 25")
    print(f"PASS  SMTP {port} STARTTLS and AUTH policy")


def smtp_implicit_tls(server):
    require(server.ehlo()[0] == 250, "EHLO failed on 465")
    require(
        "PLAIN" in server.esmtp_features.get("auth", "").upper().split(),
        "Missing AUTH PLAIN on implicit-TLS port 465",
    )
    print("PASS  SMTP 465 implicit TLS and AUTH policy")


def sieve_response(reader):
    lines = []
    while True:
        line = reader.readline(4096)
        require(line, "ManageSieve closed the connection unexpectedly")
        lines.append(line)
        if line.upper().startswith(b"OK"):
            return lines


def managesieve_tls(host, context):
    with socket.create_connection((host, 4190), timeout=15) as conn:
        reader = conn.makefile("rb")
        sieve_response(reader)
        conn.sendall(b"CAPABILITY\r\n")
        capabilities = sieve_response(reader)
        require(
            any(b'"STARTTLS"' in line.upper() for line in capabilities),
            "ManageSieve does not advertise STARTTLS",
        )
        conn.sendall(b"STARTTLS\r\n")
        require(
            sieve_response(reader)[-1].upper().startswith(b"OK"),
            "ManageSieve STARTTLS command was rejected",
        )
        reader.close()
        with context.wrap_socket(conn, server_hostname=host):
            pass
    print("PASS  ManageSieve 4190 STARTTLS")


def authenticate(server, inbox, address, password):
    # AUTH PLAIN over the verified TLS sockets supports UTF-8 passwords.
    auth = f"\0{address}\0{password}".encode()
    inbox.authenticate("PLAIN", lambda _: auth)
    require(inbox.select("INBOX", readonly=True)[0] == "OK", "Cannot open INBOX")
    code, _ = server.docmd("AUTH", "PLAIN " + base64.b64encode(auth).decode())
    require(code == 235, f"Submission authentication failed ({code})")


def deliver(server, inbox, address, *, spam=False):
    token = secrets.token_hex(16)
    msg = EmailMessage()
    msg["To"] = msg["From"] = address
    msg["Date"] = formatdate()
    msg["Message-ID"] = make_msgid(domain=address.split("@")[1])
    msg["Subject"] = f"Quizzical Quokka Mail delivery check {token}"
    if spam:
        msg.set_content("XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X")
    else:
        msg.set_content("This message was sent by the Quizzical Quokka Mail installation check.")
    server.send_message(msg)
    print(f"PASS  Submitted to self. Checking INBOX for {token}")

    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        inbox.noop()
        status, data = inbox.uid("SEARCH", None, "SUBJECT", token)
        require(status == "OK", "IMAP UID SEARCH failed")
        if data[0]:
            uid = data[0].split()[-1]
            break
        time.sleep(2)
    else:
        raise RuntimeError("No matching message in INBOX after 60 seconds")
    status, data = inbox.uid(
        "FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (DKIM-Signature X-Spam-Flag)])"
    )
    require(status == "OK" and data and isinstance(data[0], tuple), "IMAP UID FETCH failed")
    headers = BytesHeaderParser(policy=default).parsebytes(data[0][1])
    if spam:
        require(
            headers.get("X-Spam-Flag", "").strip().upper() == "YES",
            "GTUBE message arrived without X-Spam-Flag: YES",
        )
        print("PASS  SpamAssassin flagged the inbound GTUBE message")
        return
    domain = address.split("@")[1]
    for value in headers.get_all("DKIM-Signature", []):
        tags = {
            key.strip(): val.strip()
            for key, _, val in (part.partition("=") for part in value.split(";"))
        }
        if tags.get("d", "").lower() == domain and tags.get("s") and tags.get("b"):
            print(
                f"PASS  IMAP received message with DKIM header for {domain}, selector {tags['s']}"
            )
            return
    raise RuntimeError(f"Missing DKIM signature header for {domain}")


def main():
    parser = argparse.ArgumentParser(
        description="Verify TLS, web login pages and mail listeners. No mail sent by default."
    )
    parser.add_argument("host", help="Server hostname on the certificate, e.g. mail.example.org")
    parser.add_argument(
        "--connect-ip", type=ip_address, help="Override DNS, keeping TLS verification"
    )
    parser.add_argument("--ca-file", help="Use this PEM trust anchor instead of system roots")
    parser.add_argument(
        "--mailbox", help="Authenticate and send one test message to this same mailbox"
    )
    parser.add_argument(
        "--password-stdin", action="store_true", help="Read mailbox password from stdin"
    )
    parser.add_argument(
        "--check-spam",
        action="store_true",
        help="Send a second message with GTUBE on port 25 (loopback only)",
    )
    args = parser.parse_args()
    if args.password_stdin and not args.mailbox:
        parser.error("--password-stdin requires --mailbox")
    if args.check_spam and not (args.mailbox and args.connect_ip and args.connect_ip.is_loopback):
        parser.error("--check-spam requires --mailbox and a loopback --connect-ip")
    if args.mailbox and not re.fullmatch(r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+", args.mailbox):
        parser.error("Use a single local mailbox address")
    host = args.host.lower()
    context = ssl.create_default_context(cafile=args.ca_file)
    resolve = socket.getaddrinfo

    def lookup(name, *params, **kwargs):
        if name == host and args.connect_ip:
            name = str(args.connect_ip)
        return resolve(name, *params, **kwargs)

    # Keep the original host for SNI, certificate validation and the HTTP Host header.
    with patch("socket.getaddrinfo", lookup):
        for path in ("/admin/", "/webmail/"):
            web_login(host, path, context)
        with smtplib.SMTP(host, 25, timeout=20) as server:
            smtp_tls(server, 25, context)
        with imaplib.IMAP4_SSL(host, 993, ssl_context=context, timeout=20) as inbox:
            require("IMAP4REV1" in inbox.capabilities, "Missing IMAP4rev1 capability")
            print("PASS  IMAPS 993")
            with smtplib.SMTP(host, 587, timeout=20) as server:
                smtp_tls(server, 587, context)
                if args.mailbox:
                    password = (
                        sys.stdin.readline().rstrip("\r\n")
                        if args.password_stdin
                        else getpass("Mailbox password: ")
                    )
                    require(password, "Password missing")
                    authenticate(server, inbox, args.mailbox.lower(), password)
                    deliver(server, inbox, args.mailbox.lower())
            with smtplib.SMTP_SSL(host, 465, context=context, timeout=20) as server:
                smtp_implicit_tls(server)
            managesieve_tls(host, context)
            if args.check_spam:
                with smtplib.SMTP(host, 25, timeout=90) as inbound:
                    smtp_tls(inbound, 25, context)
                    deliver(inbound, inbox, args.mailbox.lower(), spam=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, HTTPException, imaplib.IMAP4.error, EOFError) as exc:
        sys.exit(f"FAIL  {exc}")
