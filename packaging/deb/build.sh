#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: packaging/deb/build.sh OUTPUT.deb" >&2
    exit 2
fi

source_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT HUP INT TERM

install -d "$staging/DEBIAN" "$staging/usr/bin" \
    "$staging/usr/lib/shieldbot/shieldbot" "$staging/usr/share/doc/shieldbot" \
    "$staging/lib/systemd/system" "$staging/etc/default" "$staging/usr/share/shieldbot"
cat > "$staging/DEBIAN/control" <<'CONTROL'
Package: shieldbot
Version: 0.6.0
Architecture: all
Maintainer: Saptarshi Halder <62690091+saptarshihalder@users.noreply.github.com>
Depends: python3 (>= 3.11), python3-numpy, python3-aiohttp, python3-cryptography (>= 40)
Suggests: bubblewrap, python3-apt
Section: utils
Priority: optional
Description: ShieldBot supervised containment research prototype
 A local CLI for reviewed artifact release, scanning, and trace experiments.
CONTROL
cat > "$staging/usr/bin/shieldbot" <<'SH'
#!/bin/sh
exec /usr/bin/python3 /usr/lib/shieldbot/shieldbot-entry.py "$@"
SH
chmod 755 "$staging/usr/bin/shieldbot"
cat > "$staging/usr/bin/shieldbotd" <<'SH'
#!/bin/sh
exec /usr/bin/shieldbot service "$@"
SH
chmod 755 "$staging/usr/bin/shieldbotd"
install -m 755 "$source_root"/packaging/deb/postinst "$source_root"/packaging/deb/prerm \
    "$source_root"/packaging/deb/postrm "$staging/DEBIAN/"
install -m 644 "$source_root/packaging/deb/shieldbot.service" "$staging/lib/systemd/system/"
install -m 644 "$source_root/packaging/deb/shieldbot.default" "$staging/etc/default/shieldbot"
printf '%s\n' /etc/default/shieldbot > "$staging/DEBIAN/conffiles"
install -m 644 "$source_root/signatures/default.yar" "$staging/usr/share/shieldbot/"
install -m 644 "$source_root/LICENSE" "$staging/usr/share/doc/shieldbot/copyright"
cat > "$staging/usr/lib/shieldbot/shieldbot-entry.py" <<'PY'
from shieldbot.__main__ import main

main()
PY
install -d "$staging/usr/lib/shieldbot/shieldbot/research"
install -m 644 "$source_root"/shieldbot/research/*.py "$staging/usr/lib/shieldbot/shieldbot/research/"
install -d "$staging/usr/lib/shieldbot/shieldbot/data"
install -m 644 "$source_root"/shieldbot/data/*.json "$staging/usr/lib/shieldbot/shieldbot/data/"
install -d "$staging/usr/lib/shieldbot/shieldbot/dashboard"
install -m 644 "$source_root"/shieldbot/dashboard/* "$staging/usr/lib/shieldbot/shieldbot/dashboard/"
install -m 644 "$source_root"/shieldbot/*.py "$staging/usr/lib/shieldbot/shieldbot/"
install -m 644 "$source_root/README.md" "$source_root/tray-ui/index.html" "$staging/usr/share/doc/shieldbot/"
dpkg-deb --root-owner-group --build "$staging" "$1"
