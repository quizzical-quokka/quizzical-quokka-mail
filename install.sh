#!/bin/bash
# Provision a dedicated Debian 13 server. See README.md for DNS and firewall setup.
set -Eeuo pipefail
cd "$(dirname "$0")"
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { echo "$*" >&2; exit 1; }
[[ $# == 2 ]] || die "Usage: sudo ./install.sh example.org acme-contact@example.net"
[[ $EUID == 0 && -t 0 ]] || die "Run as root in an interactive terminal."
source /etc/os-release
[[ $ID == debian && $VERSION_ID == 13 && -d /run/systemd/system ]] || die "Requires Debian 13 with systemd."
domain=$1
email=$2
host=mail.$domain
export LC_ALL=C
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
fqdn="^($label\\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
[[ $domain =~ $fqdn && $domain != *.localhost && ${#host} -le 225 ]] || die "Enter a lowercase domain such as example.org."
[[ $email =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*@ && ${email#*@} =~ $fqdn ]] || die "Enter a valid ACME contact address."
[[ ! -e /var/lib/maildesk/installed ]] || die "Quizzical Quokka Mail is already installed. See the maintenance notes."
if [[ -f /var/lib/maildesk/install-host ]]; then
    [[ $(cat /var/lib/maildesk/install-host) == "$host" ]] || die "Resume with the original hostname."
else
    for package in apache2 postfix exim4-base sendmail-bin dovecot-core opendkim spamassassin fail2ban roundcube-core certbot; do
        if [[ $(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null) == installed ]]; then
            die "$package is already installed. Use a fresh dedicated host."
        fi
    done
    for name in vmail maildesk; do
        if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then
            die "Account or group $name already exists."
        fi
    done
    for path in /etc/maildesk /opt/maildesk /var/vmail /var/lib/maildesk /etc/letsencrypt /etc/opendkim; do
        [[ ! -e $path ]] || die "$path already exists. Use a fresh host."
    done
    install -d -m 0755 /var/lib/maildesk
    echo "$host" > /var/lib/maildesk/install-host
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
debconf-set-selections < config/preseed
echo "postfix postfix/mailname string $host" | debconf-set-selections
mapfile -t packages < config/packages
# Leave host policies intact. On a plain install keep unconfigured daemons offline.
if [[ ! -e /usr/sbin/policy-rc.d && ! -L /usr/sbin/policy-rc.d ]]; then
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
    chmod 755 /usr/sbin/policy-rc.d
    trap 'unlink /usr/sbin/policy-rc.d' EXIT
fi
apt-get install -y --no-remove --no-install-recommends "${packages[@]}"
if [[ -n $(trap -p EXIT) ]]; then
    unlink /usr/sbin/policy-rc.d
    trap - EXIT
fi
bash config/configure.sh "$host" "$domain" "$email"
/usr/bin/python3 -I tests/smoke.py "$host" --connect-ip 127.0.0.1
touch /var/lib/maildesk/installed
echo "Sign in at https://$host/admin/ to publish DNS records and add mailboxes."
echo "Use the full mailbox address at https://$host/webmail/."
