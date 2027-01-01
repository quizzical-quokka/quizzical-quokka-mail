#!/bin/bash
# Configure the two web applications on the single public mail hostname.
set -euo pipefail
umask 022
cd "$(dirname "$0")"
host=${1:?missing hostname}
email=${2:?missing ACME contact address}
if [[ ! $host =~ ^[a-z0-9][a-z0-9.-]*[.][a-z0-9-]+$ ]]; then
    echo "Invalid hostname" >&2
    exit 1
fi

acme=/var/lib/maildesk/acme
sites=/etc/apache2/sites-available
install -d -m 0755 "$acme/.well-known/acme-challenge"
runuser -u www-data -- test -x "$acme/.well-known/acme-challenge"
a2enmod ssl rewrite headers proxy_http proxy_fcgi setenvif env dir
for site in 000-default default-ssl; do
    if [[ -L /etc/apache2/sites-enabled/$site.conf ]]; then
        a2dissite "$site"
    fi
done
if [[ -L /etc/apache2/conf-enabled/roundcube.conf ]]; then
    a2disconf roundcube
fi

# Start with an HTTP-only site for the first HTTP-01 challenge. Keep this
# exception in place so automatic renewals never need to stop Apache.
cat > "$sites/maildesk-http.conf" <<EOF
ServerName $host
<VirtualHost *:80>
    ServerName $host
    DocumentRoot $acme
    <Directory "$acme">
        Options None
        AllowOverride None
        Require all granted
    </Directory>
    RewriteEngine On
    RewriteRule ^/?[.]well-known/acme-challenge/[A-Za-z0-9_-]+$ - [END]
    RewriteRule ^ https://$host%{REQUEST_URI} [R=308,END]
</VirtualHost>
EOF
a2ensite maildesk-http
apache2ctl configtest
systemctl enable --now apache2
systemctl reload apache2
certbot certonly --non-interactive --agree-tos --email "$email" \
    --webroot --webroot-path "$acme" --cert-name "$host" -d "$host" --keep-until-expiring

# dbconfig-common owns the SQLite schema and Debian generates a per-host
# encryption key in config.inc.php. Load our settings *after* Debian's.
test -f /var/lib/roundcube/public_html/index.php
runuser -u www-data -- php -r '
    require "/etc/roundcube/config.inc.php";
    if (($dbtype ?? "") !== "sqlite3" || empty($config["des_key"]) ||
        !is_writable("$basepath/$dbname") || !is_writable($basepath)) {
        fwrite(STDERR, "Roundcube SQLite setup failed. Check dpkg-reconfigure roundcube-core.\n");
        exit(1);
    }
'
install -d -m 0750 -g www-data /etc/roundcube/maildesk
sed "s/@HOST@/$host/g" web-roundcube.php.in > /etc/roundcube/maildesk/config.inc.php
php -l /etc/roundcube/maildesk/config.inc.php
sed -e "s/@HOST@/$host/g" -e "s/@HOST_PATTERN@/${host//./[.]}/g" \
    web-https.conf.in > "$sites/maildesk-https.conf"
a2ensite maildesk-https
systemctl enable --now php8.4-fpm roundcube-gc.timer roundcube-cleandb.timer
bash web-brand.sh

hooks=/etc/letsencrypt/renewal-hooks/deploy
install -d -m 0755 "$hooks"
cat > "$hooks/maildesk" <<EOF
#!/bin/sh
set -eu
[ "\${RENEWED_LINEAGE:-}" = "/etc/letsencrypt/live/$host" ] || exit 0
apache2ctl configtest
doveconf -n >/dev/null
postfix check
systemctl reload apache2 dovecot postfix
EOF
chmod 0755 "$hooks/maildesk"
systemctl enable --now certbot.timer
