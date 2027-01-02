#!/bin/bash
# Apply webmail branding on a new installation or an existing managed host.
set -euo pipefail
umask 022
cd "$(dirname "$0")"
site=/etc/apache2/sites-available/maildesk-https.conf
rc=/etc/roundcube/maildesk
assets=/var/lib/roundcube/public_html/brand
test -f "$site" && test -f "$rc/config.inc.php" || {
    echo "Expected the managed Apache site and Roundcube configuration." >&2
    exit 1
}

# Keep public assets separate from admin-only paths and Debian's skin files.
install -d -m 0755 "$assets"
install -m 0644 ../panel/static/quokka.png "$assets/logo-light.png"
install -m 0644 ../panel/static/quokka.png "$assets/logo-dark.png"
install -m 0644 ../panel/static/favicon.png "$assets/favicon.png"
install -m 0644 web-empty.html "$assets/empty.html"
php -l web-brand.php
install -g www-data -m 0640 web-brand.php "$rc/brand.php"
if [[ ! -f $rc/brand.json ]]; then
    printf '%s\n' '{"name":"Quizzical Quokka Mail","light_logo":"logo-light.png","dark_logo":"logo-dark.png","favicon":"favicon.png"}' > "$rc/brand.json"
fi
chown root:www-data "$rc/brand.json"
chmod 0640 "$rc/brand.json"

# On older installations only add the brand include and favicon rule. Preserve
# any other customizations to the generated configuration.
include="require __DIR__ . '/brand.php';"
if ! grep -Fqx "$include" "$rc/config.inc.php"; then
    printf '\n%s\n' "$include" >> "$rc/config.inc.php"
fi
php -l "$rc/config.inc.php"
if ! grep -Fq '/webmail/brand/favicon.png' "$site"; then
    sed -i '/^    RewriteRule !/i\    RewriteRule ^/?favicon[.]ico$ /webmail/brand/favicon.png [R=302,END]' "$site"
    grep -Fq '/webmail/brand/favicon.png' "$site" || {
        echo "Custom Apache site detected. Add the favicon rule from web-https.conf.in." >&2
        exit 1
    }
fi
apache2ctl configtest
systemctl reload apache2
