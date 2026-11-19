#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: check_ubuntu_service.sh SHIELDBOT.deb on a disposable Ubuntu VM" >&2
    exit 2
fi
package=$(realpath "$1")
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends "$package"
directory=$(sudo mktemp -d /.shieldbot-ci.XXXXXX)
trap 'sudo rm -rf -- "$directory"' EXIT
sudo chown "$(id -u):$(id -g)" "$directory"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if sudo journalctl -u shieldbot.service -b --output=cat | grep -q 'monitoring started in enforce'; then
        break
    fi
    sleep 1
done
sudo systemctl is-active --quiet shieldbot.service
python3 - "$directory" <<'PY'
import errno
import subprocess
import sys
from pathlib import Path

fixture = Path(sys.argv[1]) / "eicar-check"
fixture.write_bytes(bytes.fromhex(
    "58354f2150254041505b345c505a58353428505e2937434329377d244549434152"
    "2d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a"
))
fixture.chmod(0o700)
try:
    subprocess.run([fixture], check=True)
except OSError as error:
    if error.errno != errno.EACCES:
        raise
else:
    raise SystemExit("expected execution to be denied")
print("EICAR fixture got EACCES from execution permission gate")
PY
cat /var/lib/shieldbot/decoys/project-notes.txt >/dev/null
for _ in 1 2 3 4 5; do
    alerts=$(sudo journalctl -u shieldbot.service -b --output=cat)
    if printf '%s\n' "$alerts" | grep -q '"event": "SIGNATURE_MATCH", "decision": "BLOCKED"' &&
       printf '%s\n' "$alerts" | grep -q '"event": "DECOY_OPEN", "decision": "ALERT"'; then
        echo "Journal confirms signature denial and decoy-open alert"
        exit 0
    fi
    sleep 1
done
echo "Expected service receipts are missing" >&2
sudo journalctl -u shieldbot.service -b --output=cat >&2
exit 1
