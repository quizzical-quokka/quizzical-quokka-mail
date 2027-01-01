# Verify an installation

Run from the project directory using Python 3. The basic check sends no mail and needs no credentials.

```sh
python3 tests/smoke.py mail.example.org
```

The check looks for the two HTTPS sign-in forms, negotiates STARTTLS on ports 25 and 587, checks authenticated SMTP over implicit TLS on port 465, verifies ManageSieve STARTTLS on 4190, and opens IMAPS on 993. It verifies the certificate chain and hostname on every connection. Run this from a network that allows outbound port 25.

For a delivery test, create a local mailbox with no forwarding rules. Run the following on the mail server, substituting the actual server name and mailbox address.

```sh
python3 tests/smoke.py mail.example.org --connect-ip 127.0.0.1 \
    --mailbox test@example.org --check-spam
```

Enter the **mailbox password** when prompted. For automated checks, use `--password-stdin` with a secret supplied on standard input. Keep passwords out of command arguments.

* `--mailbox` signs in to IMAP and SMTP, submits a message to that same address, and waits up to 60 seconds for it in INBOX. The test checks for a DKIM signature header with the expected signing domain. Check public DKIM DNS and signature validity separately.
* `--check-spam` sends a second message to that mailbox on port 25 using the standard GTUBE test string. This requires an explicit loopback address and expects the default policy of delivery with `X-Spam-Flag: YES`. Omit this option if you reject spam or route it to another folder.
* `--connect-ip` bypasses DNS for the server connection while keeping TLS hostname checks. For an isolated test system, add `--ca-file /path/to/test-ca.pem` to trust the test CA.

The checks leave test messages unread in INBOX. They do not exercise Roundcube sign-in, public DNS resolution when using an IP override, or delivery to other providers.
