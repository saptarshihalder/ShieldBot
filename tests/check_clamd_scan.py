import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


def main():
    content = b"ShieldBot local scanner integration fixture\n" * 4
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        database = root / "database"
        database.mkdir()
        checksum = hashlib.sha256(content).hexdigest()
        (database / "fixture.hsb").write_text(f"{checksum}:{len(content)}:ShieldBot.ScanFixture\n")
        address = root / "clamd.sock"
        config = root / "clamd.conf"
        config.write_text(f"Foreground yes\nDatabaseDirectory {database}\nLocalSocket {address}\n")
        daemon = subprocess.Popen([shutil.which("clamd") or "/usr/sbin/clamd", "-c", config])
        try:
            deadline = time.monotonic() + 15
            while not address.is_socket():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("fixture ClamAV daemon failed to start")
                time.sleep(0.1)
            target = root / "sample"
            for data, expected in ((content, 1), (b"another local fixture", 0)):
                target.write_bytes(data)
                result = subprocess.run(["shieldbot", "scan", target, "--clamd-socket", address],
                                        capture_output=True, text=True, timeout=15)
                records = [json.loads(line) for line in result.stdout.splitlines()]
                if (result.returncode != expected or not records or records[-1]["incomplete"]
                        or records[-1]["matches"] != expected):
                    raise RuntimeError(f"unexpected scan result: {result.stdout} {result.stderr}")
                if expected and records[1].get("signatures") != ["clamav"]:
                    raise RuntimeError(f"missing ClamAV match: {records}")
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)


if __name__ == "__main__":
    main()
