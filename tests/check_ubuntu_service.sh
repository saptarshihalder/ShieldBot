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
verify_exec() {
    python3 - "$directory" "$1" <<'PYTEST'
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
expected = getattr(errno, sys.argv[2])
try:
    subprocess.run([fixture], check=True)
except OSError as error:
    if error.errno != expected:
        raise
else:
    raise SystemExit(f"expected errno {expected}")
print(f"EICAR fixture returned {sys.argv[2]}")
PYTEST
}
verify_exec EPERM
cat /var/lib/shieldbot/decoys/project-notes.txt >/dev/null
for _ in 1 2 3 4 5; do
    alerts=$(sudo journalctl -u shieldbot.service -b --output=cat)
    if printf '%s\n' "$alerts" | grep -q '"event": "SIGNATURE_MATCH", "decision": "BLOCKED"' &&
       printf '%s\n' "$alerts" | grep -q '"event": "DECOY_OPEN", "decision": "ALERT"'; then
        echo "Journal confirms signature denial and decoy-open alert"
        printf '%s\n' SHIELDBOT_MODE=shadow | sudo tee /etc/default/shieldbot >/dev/null
        sudo systemctl restart shieldbot.service
        for _ in 1 2 3 4 5; do
            if sudo journalctl -u shieldbot.service -b --output=cat | grep -q 'monitoring started in shadow'; then
                break
            fi
            sleep 1
        done
        verify_exec ENOEXEC
        for _ in 1 2 3 4 5; do
            if sudo journalctl -u shieldbot.service -b --output=cat | grep -q '"event": "SIGNATURE_MATCH", "decision": "WOULD_BLOCK"'; then
                echo "Journal confirms shadow-mode would-block receipt"
                exit 0
            fi
            sleep 1
        done
        echo "Expected shadow receipt is missing" >&2
        sudo journalctl -u shieldbot.service -b --output=cat >&2
        exit 1
    fi
    sleep 1
done
echo "Expected service receipts are missing" >&2
sudo journalctl -u shieldbot.service -b --output=cat >&2
exit 1
