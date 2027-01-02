# Quizzical Quokka Mail for Debian 13

Quizzical Quokka Mail provisions a small, self-hosted mail system for one administrator and multiple mail domains. Apache serves a private administration panel at `https://mail.example.org/admin` and Roundcube at `https://mail.example.org/webmail`. Substitute your domain for `example.org` throughout.

**Use a fresh Debian 13 server with systemd for a new installation.** The installer configures the host directly.

## Before installation

1. Choose a static public IP and a provider that allows inbound **and outbound TCP 25**, permits running a mail server, and lets you set reverse DNS. A practical starting point is 1 CPU core and 1 GB RAM, with storage sized for the mailboxes and backups.
2. Create an **A** record for `mail.example.org` pointing to that IP. Use DNS-only mode. Set the IP's **PTR** at the hosting provider to `mail.example.org`. Add an **AAAA** record only with working IPv6, matching reverse DNS and the same firewall rules. If the machine has outbound IPv6, configure reverse DNS there as well or disable outbound SMTP over IPv6.
3. Keep SSH access, including a recovery console. Allow the following inbound TCP ports in both the provider and host firewalls. The installer does not change the base firewall policy.

| Port | Use |
| --- | --- |
| 25 | Mail delivery between servers, opportunistic STARTTLS |
| 80 | Let's Encrypt HTTP-01 validation and redirects to HTTPS |
| 443 | Administration and Roundcube |
| 587 | SMTP submission with mandatory STARTTLS and authentication |
| 465 | SMTP submission with implicit TLS and authentication |
| 993 | IMAP with implicit TLS |
| 4190 | ManageSieve with STARTTLS |

Allow outbound DNS, SMTP, package updates, time synchronization, certificate requests and spam rule downloads. Make sure public DNS has propagated and port 80 reaches the machine directly. Avoid putting a proxy in front of Apache. Fail2Ban uses the direct client IP. The panel and Roundcube share an origin, so keep Roundcube patched. The administration panel and webmail can be restricted independently from their respective IP restriction pages in the admin panel.

## Install

From an interactive shell, extract and run the installer as root.

```sh
git clone https://github.com/quizzical-quokka/quizzical-quokka-mail.git
cd quizzical-quokka-mail
sudo ./install.sh example.org contact@example.net
```

Pass the bare primary domain in lowercase, without `mail.`. The second argument is a working external address for Let's Encrypt. Running the installer accepts the [Let's Encrypt subscriber agreement](https://letsencrypt.org/repository/). Choose a long unique administrator password at the prompt. There is one administrator and no default password.

The installer uses Debian packages. It configures Apache, PHP 8.4 FPM, Roundcube with SQLite, Postfix, Dovecot 2.4, OpenDKIM, SpamAssassin, Fail2Ban and Certbot. It then checks both HTTPS login pages and the mail listeners over loopback, verifying the certificate. The portal redirects both public paths to their trailing-slash forms.

If installation stops partway through, resolve the reported failure and rerun the same command. The installer recognizes its own incomplete setup and preserves credentials, mail state and signing keys. Do not rerun it as an upgrade. If ACME fails, check public A/AAAA records, firewall rules, port forwarding, CAA restrictions and Certbot logs before trying again. Repeated failed requests can hit rate limits.

## Start receiving mail

1. Visit **https://mail.example.org/admin** and use the administrator password. The primary domain is already present. Add secondary domains under **Domains**. Every domain uses the same mail host and certificate. Use **Customization** to set the service name and upload light/dark logos and a favicon; Roundcube displays the chosen name followed by “Webmail”.
2. In **Mailboxes**, create a mailbox with a strong password. Add `postmaster` and `abuse` aliases for each domain pointing to a monitored mailbox. Login names are full email addresses. Aliases only deliver to existing local mailboxes.
3. Select a domain in **Domains** for the exact DNS names and values. Publish the records at your DNS provider. Enter names relative to the zone if your provider appends the domain automatically.
4. Open **DNS Health**, confirm the server IPs and choose **Recheck DNS** next to the domain. Allow for DNS caching. Check authentication results on messages received at another provider before enforcing a strict DMARC policy.
5. Open **https://mail.example.org/webmail** and log in with the full mailbox address and mailbox password. To send from an alias, add it under Roundcube **Settings → Identities**; the alias must already point to that mailbox in the administration panel. Roundcube's **Settings → Filters** manages server-side Sieve rules. Other clients use `mail.example.org` for IMAPS on 993, ManageSieve on 4190 with STARTTLS, and authenticated SMTP submission on either port 587 with STARTTLS or port 465 with implicit TLS. Use the same hostname for secondary domains.

For a domain sending only through this server, these are typical DNS records. The panel supplies the real selector and public key.

| Type | Owner | Value |
| --- | --- | --- |
| MX | `example.org` | `10 mail.example.org.` |
| TXT | `example.org` | `v=spf1 mx -all` |
| TXT | `<selector>._domainkey.example.org` | `v=DKIM1; k=rsa; p=<public key>` |
| TXT | `_dmarc.example.org` | `v=DMARC1; p=reject; aspf=s; adkim=s` |

Maintain one SPF policy per domain. Include all legitimate senders before using `-all`. DNS providers may split a long DKIM value into multiple quoted chunks of a **single** TXT record. Keep the private key on the server. Strict DMARC alignment requires an exact domain match with the visible From domain for at least one passing SPF or DKIM result. Validate all sending services before publishing rejection.

## DNS Health

Visit `https://mail.example.org/admin/dns`. Expand a domain to compare **Current value** and **Recommended value**. Use **Recheck DNS** on that domain for a fresh lookup. Each report retains its own time in UTC. Green means pass, yellow means review or incomplete verification, red means a confirmed problem, and grey means unchecked. Lookups use the server's recursive DNS resolver, so TTLs and local resolver policies apply. The panel never writes to your DNS provider.

The panel detects public interface addresses independently of DNS. Use **Server IPs** for NAT, multiple interfaces, or a dedicated mail IP. Enter only the public IPv4 and IPv6 addresses used by this server. This setting is shared by all hosted domains. Saving it resets existing reports. Clear the field to return to automatic detection.

| Check | How to interpret the result |
| --- | --- |
| MX | The shared mail hostname should have the lowest preference number. Priority 10 is recommended. A different preferred number or a tie shows yellow. |
| SPF | The checker looks for one SPF policy, checks syntax, and evaluates `postmaster@domain` for every expected sender IP, including dependent DNS lookups. Merge any additional mail services into your existing SPF policy. |
| DKIM | The TXT record must match the **active** selector and public key. Use **DKIM keys** to verify and activate a pending replacement. |
| DMARC | At `_dmarc.<domain>`, publish one DMARC1 record. Only `p=reject`, `aspf=s` and `adkim=s` are scored. Tag order and unrelated options such as `rua`, `ruf`, `pct`, `fo` and `sp` do not affect the result. Suggested corrections preserve those options. |
| A and AAAA | Each address family must match the expected IPs for the shared mail hostname. No AAAA is needed for IPv4-only servers. |
| PTR | Each public IP should point back to that same hostname. The hosting provider usually controls these records. |

## Verify

Run the self-delivery test on the mail server from the extracted project. Use a real mailbox that you created. The script prompts for the mailbox password and leaves two test messages in its inbox.

```sh
python3 tests/smoke.py mail.example.org --connect-ip 127.0.0.1 \
    --mailbox test@example.org --check-spam
```

This checks the login pages, TLS, authentication policy, authenticated delivery with a DKIM signature header, IMAP retrieval and SpamAssassin's GTUBE test message. From another machine run `python3 tests/smoke.py mail.example.org` to check public resolution and access. See [the smoke test guide](tests/SMOKE.md). Test inbound and outbound delivery with an independent provider and inspect its SPF, DKIM and DMARC results. A local test cannot establish public deliverability or IP reputation.

## Manage the server

| Panel page | What changes |
| --- | --- |
| Overview | Counts, service status, certificate lifetime and recent changes |
| Domains | Add domains, display DNS records and remove empty domains |
| Mailboxes | Create, reset passwords, disable or re-enable accounts |
| Aliases | Add or remove a local forwarding address; an alias can send through the mailbox it points to |
| DNS Health | Compare DNS values, set expected addresses and recheck individual domains |
| TLS certificate | Inspect the shared certificate and ask Certbot to renew if due. Its timer renews automatically and a hook reloads all three TLS services. |
| DKIM keys | Inspect the active public key, check DNS, stage a new RSA-2048 selector and switch once its DNS matches |
| SpamAssassin | Set the spam score threshold and toggle the subject prefix on incoming mail |
| Fail2Ban | Set retry count, observation window and ban duration for IMAPS, submission, the panel and Roundcube |
| Backups | Configure encrypted local or SFTP backups and run one manually. A systemd timer starts backups daily at 2:00 am in the server's time zone. |

Backups contain mailbox files, user and service state, mail and web configuration, TLS and DKIM keys, and Roundcube data. The Roundcube SQLite database configured by the `db_dsnw` setting in `/etc/roundcube/config.inc.php` is copied using SQLite's online backup API. Archives are gzip-compressed and encrypted with GnuPG AES-256 before they are written or transferred. Local archives are kept in a root-only directory below `/var/backups`; SFTP supports administrator-provided private-key or password authentication and requires a pinned SHA256 host-key fingerprint. The remote directory must already exist. The encryption passphrase and SFTP credentials are deliberately excluded from the archive. Keep the passphrase separately: restore/decrypt with `gpg --output maildesk.tar.gz --decrypt maildesk-....tar.gz.gpg`.

The Backups page shows the last run's status. Scheduled and manual runs use the same service; failures are available in `journalctl -u maildesk-backup.service`. For SFTP, obtain the host-key fingerprint through a trusted channel and configure remote storage retention at the SFTP destination.

## Restore to a fresh server

A restore is intended for a **fresh Debian 13 installation using the same mail hostname and primary domain** as the backup. It is not an in-place rollback or a merge into an existing mail server.

1. Provision the new server, point the mail hostname's A/AAAA records to its new public IP, configure PTR and firewall rules, and allow HTTP-01 certificate validation on port 80.
2. Clone the repository and run the normal installer with the same primary domain and ACME contact address. The installer obtains a new certificate for the new host.
3. Copy the encrypted \`.tar.gz.gpg\` archive onto the new server, for example under \`/root/\`.
4. Run the restore utility:

   \`\`\`sh
   sudo /usr/bin/python3 -I /opt/maildesk/restore.py /root/maildesk-backup.tar.gz.gpg
   \`\`\`

   Enter the backup encryption passphrase when prompted, inspect the archive summary, and type \`RESTORE\` to confirm. The utility checks the archive and hostname, refuses a target with existing mailboxes, restores mailbox and application data, fixes service-account ownership, regenerates derived configuration, validates services and restarts them.

The utility restores mailboxes, Roundcube and its SQLite database, mail configuration, DKIM private keys, application state and the existing administrator credential. It deliberately keeps the new server's TLS certificate, Apache vhost and systemd units. It does not restore Debian packages, network/SSH identity, DNS records, or the backup destination credentials and encryption passphrase.

After restoration, update **Server IPs** in the admin panel (clear the field for automatic detection, or enter the new public IPs), check any restored admin/webmail IP restrictions, verify DNS and external mail delivery, and re-enter the backup destination and encryption passphrase under **Backups**. The restored DKIM keys and hosted domains are retained, so keep their existing DNS records unless you intentionally rotate them. Use the original administrator password; the password chosen during the fresh install is replaced by the restored administrator credential.

The restore utility is installed by \`install.sh\` and refreshed by \`update.sh\`. It requires an interactive terminal and root privileges. If validation fails after services have been stopped, leave them stopped until the reported configuration problem is corrected.

**Data retention.** Disabling a mailbox blocks new authentication and delivery. Existing mail remains on disk. Remove dependent aliases first. Quizzical Quokka Mail deliberately provides no mailbox purge button. Domains with mailboxes cannot be deleted. Retired DKIM files remain on disk for the administrator to archive securely. When rotating, keep the previous public TXT record for at least seven days after activation for delayed mail.

**Mail policy.** Postfix restricts relaying and enforces envelope sender ownership on authenticated submission. OpenDKIM selects the signing domain from the authenticated account. The free-form display name and message From header are not restricted to the login address. Use trusted mailbox holders. There are no per-user quotas or outbound rate limits. Postfix accepts up to 25 MiB per encoded message. SpamAssassin tags incoming mail, with a default threshold of 5.0, and skips messages over 1,024,000 bytes. Tagged messages still reach the inbox. The two web jails protect the same HTTPS port. Debian's separate SSH jail and other host settings are outside the panel's controls.

**Access and recovery.** Keep the applications and Debian security patches current. To reset the administrator password and invalidate sessions, use the server console.

```sh
sudo /usr/local/sbin/maildesk-password
```

For diagnostics and renewal testing, use the following commands.

```sh
sudo systemctl status apache2 php8.4-fpm postfix dovecot opendkim spamd spamass-milter fail2ban
sudo systemctl status maildesk.socket maildesk-control.socket
sudo journalctl -u maildesk.service -u 'maildesk-control@*.service' --since today
sudo fail2ban-client status
sudo postqueue -p
sudo certbot renew --dry-run
```

The web service may be idle until its first request. To remove an accidental admin ban from the console, use `sudo fail2ban-client set maildesk-admin unbanip YOUR_IP`. The other managed jails are `maildesk-roundcube`, `dovecot` and `postfix-sasl`.
