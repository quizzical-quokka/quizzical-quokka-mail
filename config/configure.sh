#!/bin/bash
# Internal installation step. Arguments have been checked by install.sh.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
umask 022
host=$1
domain=$2
email=$3
systemctl stop postfix dovecot spamass-milter spamd opendkim
systemctl disable --now dovecot.socket
for name in vmail maildesk; do
    if ! id "$name" >/dev/null 2>&1; then
        home=/nonexistent
        if [[ $name == vmail ]]; then home=/var/vmail; fi
        useradd --system --user-group --no-create-home --home-dir "$home" --shell /usr/sbin/nologin "$name"
    fi
done
install -d -o vmail -g vmail -m 0700 /var/vmail
install -d -m 0755 /var/lib/maildesk /opt/maildesk /opt/maildesk/panel{,/templates,/static}
install -d -m 0700 /var/lib/maildesk/private
install -d -g maildesk -m 0750 /etc/maildesk
install -d -g opendkim -m 0750 /etc/opendkim /etc/opendkim/keys
install -m 0644 control.py dnshealth.py spfcheck.py backup.py restore.py /opt/maildesk/
install -m 0644 panel/__init__.py /opt/maildesk/panel/
install -m 0644 panel/templates/*.html /opt/maildesk/panel/templates/
install -m 0644 panel/static/* /opt/maildesk/panel/static/
install -m 0755 config/password /usr/local/sbin/maildesk-password
install -m 0644 config/admin-filter.conf /etc/fail2ban/filter.d/maildesk-admin.conf
install -m 0644 config/roundcube-filter.conf /etc/fail2ban/filter.d/maildesk-roundcube.conf
if [[ ! -f /etc/maildesk/login.json ]]; then
    /usr/local/sbin/maildesk-password
fi
chown root:maildesk /etc/maildesk/login.json
chmod 0640 /etc/maildesk/login.json

bash config/web.sh "$host" "$email"
bash config/mail.sh "$host"
install -m 0644 config/maildesk*.socket config/maildesk*.service /etc/systemd/system/
install -m 0644 config/maildesk-backup.timer /etc/systemd/system/
systemctl daemon-reload
if [[ ! -f /var/lib/maildesk/private/state.json ]]; then
    /usr/bin/python3 -I /opt/maildesk/control.py --init "$host" "$domain"
else
    /usr/bin/python3 -I /opt/maildesk/control.py --render
fi
newaliases
postfix check
doveconf -n >/dev/null
opendkim -n -x /etc/opendkim.conf
spamassassin --lint
fail2ban-client -t
systemctl enable --now maildesk-control.socket maildesk.socket spamassassin-maintenance.timer maildesk-backup.timer
units=(dovecot spamd spamass-milter opendkim postfix fail2ban)
systemctl enable "${units[@]}"
for unit in "${units[@]}" maildesk; do
    systemctl restart "$unit"
done
for unit in "${units[@]}" maildesk apache2 php8.4-fpm; do
    systemctl is-active --quiet "$unit" || { echo "Check journalctl -u $unit" >&2; exit 1; }
done
