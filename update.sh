#!/bin/bash
# Download and apply the latest main-branch update to an existing installation.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

die() { echo "$*" >&2; exit 1; }
usage() { die "Usage: sudo ./update.sh"; }

[[ $EUID == 0 ]] || die "Run as root, for example: sudo ./update.sh"
[[ -f /var/lib/maildesk/installed && -f /var/lib/maildesk/install-host ]] ||
    die "No completed Quizzical Quokka Mail installation was found."

source /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && -d /run/systemd/system ]] ||
    die "Updates require Debian 13 with systemd."

if [[ ${1:-} == --apply ]]; then
    [[ $# == 2 && -d $2 ]] || usage
    source_dir=$(realpath -e -- "$2")
    [[ -f $source_dir/control.py && -f $source_dir/backup.py &&
        -f $source_dir/config/maildesk-backup.service &&
        -f $source_dir/config/maildesk-backup.timer &&
        -f $source_dir/config/mail.sh &&
        -f $source_dir/config/web-roundcube.php.in &&
        -f $source_dir/config/web-brand.php &&
        -f $source_dir/restore.py &&
        -f $source_dir/panel/__init__.py &&
        -f $source_dir/tests/smoke.py ]] ||
        die "The update source is incomplete."
    host=$(cat /var/lib/maildesk/install-host)
    [[ $host =~ ^mail\.[a-z0-9.-]+$ ]] || die "Invalid installed hostname."
    [[ -f /var/lib/maildesk/private/state.json &&
        -f /etc/roundcube/maildesk/config.inc.php &&
        -f /etc/postfix/main.cf && -f /etc/dovecot/dovecot.conf ]] ||
        die "The managed installation files are incomplete."

    backup="/var/backups/quokka-mail.$(date -u +%Y%m%dT%H%M%SZ)"
    [[ ! -e $backup ]] || die "Backup path already exists: $backup"
    install -d -m 0700 "$backup"
    tar -C / -cpf "$backup/before-update.tar" \
        opt/maildesk \
        etc/roundcube/maildesk \
        etc/dovecot \
        etc/postfix \
        etc/opendkim \
        etc/default/spamd \
        etc/systemd/system/spamass-milter.service \
        etc/spamassassin/maildesk.cf \
        etc/fail2ban/filter.d/maildesk-admin.conf \
        etc/fail2ban/filter.d/maildesk-roundcube.conf \
        etc/fail2ban/jail.d/maildesk.local \
        etc/apache2/sites-available/maildesk-https.conf \
        usr/local/sbin/maildesk-password
    chmod 0600 "$backup/before-update.tar"
    on_error() {
        status=$?
        echo "Update failed; the pre-update files are in $backup." >&2
        exit "$status"
    }
    trap on_error ERR

    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends \
        dovecot-sieve dovecot-managesieved roundcube-plugins openssh-client

    install -d -m 0755 /opt/maildesk /opt/maildesk/panel{,/templates,/static}
    install -m 0644 "$source_dir/control.py" "$source_dir/dnshealth.py" \
        "$source_dir/spfcheck.py" "$source_dir/backup.py" "$source_dir/restore.py" /opt/maildesk/
    install -m 0644 "$source_dir/config/maildesk-backup.service" \
        "$source_dir/config/maildesk-backup.timer" /etc/systemd/system/
    install -m 0644 "$source_dir/panel/__init__.py" /opt/maildesk/panel/
    install -m 0644 "$source_dir"/panel/templates/*.html /opt/maildesk/panel/templates/
    install -m 0644 "$source_dir"/panel/static/* /opt/maildesk/panel/static/
    install -m 0755 "$source_dir/config/password" /usr/local/sbin/maildesk-password
    install -m 0644 "$source_dir/config/admin-filter.conf" \
        /etc/fail2ban/filter.d/maildesk-admin.conf
    install -m 0644 "$source_dir/config/roundcube-filter.conf" \
        /etc/fail2ban/filter.d/maildesk-roundcube.conf

    site=/etc/apache2/sites-available/maildesk-https.conf
    for application in admin webmail; do
        include="    IncludeOptional /etc/apache2/maildesk-$application-ip-restriction.conf"
        if ! grep -Fqx "$include" "$site"; then
            sed -i "/^    ProxyRequests Off$/i\\$include" "$site"
        fi
        grep -Fqx "$include" "$site" ||
            die "Could not add the $application IP restriction include to the Apache site."
    done

    bash "$source_dir/config/mail.sh" "$host"
    install -g www-data -m 0640 "$source_dir/config/web-brand.php" \
        /etc/roundcube/maildesk/brand.php
    install -m 0644 "$source_dir/panel/static/quokka.png" \
        /var/lib/roundcube/public_html/brand/logo-light.png
    install -m 0644 "$source_dir/panel/static/quokka.png" \
        /var/lib/roundcube/public_html/brand/logo-dark.png
    install -m 0644 "$source_dir/panel/static/favicon.png" \
        /var/lib/roundcube/public_html/brand/favicon.png
    sed "s/@HOST@/$host/g" "$source_dir/config/web-roundcube.php.in" \
        > /etc/roundcube/maildesk/config.inc.php
    php -l /etc/roundcube/maildesk/config.inc.php
    /usr/bin/python3 -I /opt/maildesk/control.py --render

    systemctl daemon-reload
    systemctl enable --now maildesk-backup.timer
    postfix check
    doveconf -n >/dev/null
    opendkim -n -x /etc/opendkim.conf
    spamassassin --lint
    fail2ban-client -t
    apache2ctl configtest
    services=(dovecot opendkim spamd spamass-milter postfix fail2ban maildesk php8.4-fpm apache2)
    systemctl restart "${services[@]}"
    for unit in "${services[@]}"; do
        systemctl is-active --quiet "$unit" || die "Check journalctl -u $unit"
    done
    /usr/bin/python3 -I "$source_dir/tests/smoke.py" "$host" --connect-ip 127.0.0.1
    trap - ERR
    echo "Update complete. A pre-update backup is available at $backup."
    exit 0
fi

[[ $# == 0 ]] || usage
work=$(mktemp -d /tmp/quokka-mail-update.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
/usr/bin/python3 -I - "$work/source" <<'PY'
import io
import pathlib
import sys
import tarfile
import urllib.request

destination = pathlib.Path(sys.argv[1])
url = "https://github.com/quizzical-quokka/quizzical-quokka-mail/archive/refs/heads/main.tar.gz"
with urllib.request.urlopen(url, timeout=60) as response:
    archive_data = response.read(64 * 1024 * 1024 + 1)
if len(archive_data) > 64 * 1024 * 1024:
    raise SystemExit("Update archive exceeds the 64 MiB safety limit.")

with tarfile.open(fileobj=io.BytesIO(archive_data), mode="r:gz") as archive:
    members = archive.getmembers()
    roots = set()
    for member in members:
        path = pathlib.PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise SystemExit("Update archive contains an unsafe path.")
        roots.add(path.parts[0])
        if not (member.isdir() or member.isfile()):
            raise SystemExit("Update archive contains an unsupported file type.")
        if member.size > 128 * 1024 * 1024:
            raise SystemExit("Update archive contains an oversized file.")
    if len(members) > 5000 or sum(member.size for member in members) > 128 * 1024 * 1024:
        raise SystemExit("Update archive exceeds the extraction safety limit.")
    if len(roots) != 1:
        raise SystemExit("Update archive does not have a single source directory.")
    archive.extractall(destination, members=members)
PY

source_dir=$(find "$work/source" -mindepth 1 -maxdepth 1 -type d -print -quit)
[[ -n $source_dir && -f $source_dir/update.sh ]] ||
    die "The main-branch archive did not contain update.sh."
bash "$source_dir/update.sh" --apply "$source_dir"
