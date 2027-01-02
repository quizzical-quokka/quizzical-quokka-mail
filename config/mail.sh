#!/bin/bash
# Fresh Debian 13 installation. The caller installs packages, certificates
# and the vmail account and starts services after creating all lookup tables.
set -euo pipefail
umask 022
host=${1:?Expected the validated service hostname}
[[ $host =~ ^[a-z0-9.-]+$ ]] || exit 2
tls=/etc/letsencrypt/live/$host
uid=$(id -u vmail)
gid=$(id -g vmail)
[[ $uid -gt 0 && $gid -gt 0 && $(id -gn vmail) == vmail ]] || exit 1

# The submission milter uses this setgid directory to create a socket
# writable by Postfix without giving Postfix access to DKIM private keys.
install -d -m 2750 -o opendkim -g postfix /var/spool/postfix/opendkim
cat > /etc/opendkim.conf <<'CONF'
Syslog yes
UserID opendkim
UMask 007
Socket local:/var/spool/postfix/opendkim/opendkim.sock
PidFile /run/opendkim/opendkim.pid
Mode s
Canonicalization relaxed/relaxed
OversignHeaders From
SignatureAlgorithm rsa-sha256
RequireSafeKeys yes
KeyTable file:/etc/opendkim/maildesk-KeyTable
SigningTable refile:/etc/opendkim/maildesk-SigningTable
# Debian builds OpenDKIM with _FFR_SENDER_MACRO. Choose the signing domain
# from Postfix's SASL login, never from an arbitrary client-supplied header.
SenderMacro {auth_authen}
CONF

# One spam policy for all virtual accounts. No OS username is selected from
# recipient input. Let SpamAssassin rewrite flagged subjects if enabled.
install -d -m 2750 -o spamass-milter -g postfix /var/spool/postfix/spamass
cat > /etc/default/spamd <<'CONF'
OPTIONS="--listen=127.0.0.1 --username=debian-spamd --nouser-config --max-children=3 --helper-home-dir"
PIDFILE="/run/spamd.pid"
CONF
# Trixie ships only a SysV script. Run in the foreground so systemd sees
# failures. The setgid directory grants Postfix access to the new socket.
cat > /etc/systemd/system/spamass-milter.service <<'CONF'
[Unit]
Description=SpamAssassin input filter for Postfix
Wants=spamd.service
After=spamd.service
Before=postfix.service

[Service]
Type=exec
User=spamass-milter
Group=spamass-milter
UMask=0007
ExecStartPre=-/usr/bin/unlink /var/spool/postfix/spamass/spamass.sock
ExecStart=/usr/sbin/spamass-milter -p /var/spool/postfix/spamass/spamass.sock -- -d 127.0.0.1 -s 1024000
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/spool/postfix/spamass

[Install]
WantedBy=multi-user.target
CONF

# A standalone Dovecot 2.4 configuration avoids the distro's system-user
# authentication and mbox defaults. passwd-file is also the LMTP userdb so
# removed or disabled accounts cannot receive mail via a wildcard userdb.
cat > /etc/dovecot/dovecot.conf <<CONF
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0

hostname = $host
protocols = imap lmtp sieve
ssl = required
ssl_min_protocol = TLSv1.2
ssl_server_cert_file = $tls/fullchain.pem
ssl_server_key_file = $tls/privkey.pem
first_valid_uid = $uid
last_valid_uid = $uid
mail_uid = vmail
mail_gid = vmail
mail_driver = maildir
mail_home = /var/vmail/%{user | domain}/%{user | username}
mail_path = %{home}/Maildir

auth_mechanisms = plain login
auth_username_format = %{user | lower}
auth_verbose = yes
passdb passwd-file {
  passwd_file_path = /etc/dovecot/maildesk-users
}
userdb passwd-file {
  passwd_file_path = /etc/dovecot/maildesk-users
}

namespace inbox {
  inbox = yes
  mailbox Drafts {
    auto = subscribe
    special_use = \Drafts
  }
  mailbox Junk {
    auto = subscribe
    special_use = \Junk
  }
  mailbox Trash {
    auto = subscribe
    special_use = \Trash
  }
  mailbox Sent {
    auto = subscribe
    special_use = \Sent
  }
}

service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
service managesieve-login {
  inet_listener sieve {
    port = 4190
  }
}
protocol lmtp {
  mail_plugins {
    sieve = yes
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
CONF

# Keep the package-managed local delivery, pickup and queue services.
# TCP 25 is strictly for delivery, including from this host. Authentication
# and relaying are available only over the dedicated submission service.
postconf -e \
  "myhostname = $host" \
  'myorigin = $myhostname' \
  'mydestination = $myhostname, localhost' \
  'mynetworks = 127.0.0.0/8, [::1]/128' \
  'inet_interfaces = all' \
  'inet_protocols = all' \
  'alias_maps = hash:/etc/aliases' \
  'alias_database = hash:/etc/aliases' \
  'relay_domains =' \
  'relayhost =' \
  'recipient_delimiter =' \
  'message_size_limit = 26214400' \
  'virtual_mailbox_domains = hash:/etc/postfix/maildesk-domains' \
  'virtual_mailbox_maps = hash:/etc/postfix/maildesk-mailboxes' \
  'virtual_alias_maps = hash:/etc/postfix/maildesk-aliases' \
  'virtual_transport = lmtp:unix:private/dovecot-lmtp' \
  'smtpd_relay_restrictions = reject_unauth_destination' \
  'smtpd_reject_unlisted_recipient = yes' \
  'smtpd_sasl_auth_enable = no' \
  'smtpd_sasl_type = dovecot' \
  'smtpd_sasl_path = private/auth' \
  'smtpd_tls_auth_only = yes' \
  'smtpd_tls_security_level = may' \
  'smtpd_tls_mandatory_protocols = >=TLSv1.2' \
  "smtpd_tls_cert_file = $tls/fullchain.pem" \
  "smtpd_tls_key_file = $tls/privkey.pem" \
  'smtp_tls_security_level = may' \
  'smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt' \
  'smtpd_milters = unix:spamass/spamass.sock' \
  'milter_default_action = tempfail'

postconf -M 'smtp/inet=smtp inet n - y - - smtpd' \
  'submission/inet=submission inet n - y - - smtpd' \
  'smtps/inet=smtps inet n - y - - smtpd'
postconf -P \
  'submission/inet/syslog_name=postfix/submission' \
  'submission/inet/smtpd_tls_security_level=encrypt' \
  'submission/inet/smtpd_sasl_auth_enable=yes' \
  'submission/inet/smtpd_sender_login_maps=hash:/etc/postfix/maildesk-sender-login' \
  'submission/inet/smtpd_sender_restrictions=reject_non_fqdn_sender,reject_sender_login_mismatch' \
  'submission/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject' \
  'submission/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject' \
  'submission/inet/smtpd_milters=unix:opendkim/opendkim.sock' \
  'smtps/inet/syslog_name=postfix/smtps' \
  'smtps/inet/smtpd_tls_wrappermode=yes' \
  'smtps/inet/smtpd_tls_security_level=encrypt' \
  'smtps/inet/smtpd_sasl_auth_enable=yes' \
  'smtps/inet/smtpd_sender_login_maps=hash:/etc/postfix/maildesk-sender-login' \
  'smtps/inet/smtpd_sender_restrictions=reject_non_fqdn_sender,reject_sender_login_mismatch' \
  'smtps/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject' \
  'smtps/inet/smtpd_recipient_restrictions=permit_sasl_authenticated,reject' \
  'smtps/inet/smtpd_milters=unix:opendkim/opendkim.sock'
