import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def check(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixture = root / "WhatsApp Video.mp4"
        with fixture.open("wb") as out:
            out.write(b"ordinary media fixture")
            out.truncate(40 * 1024 ** 2 + 13)
        command = [binary, "scan", str(fixture)]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        result = json.loads(result.stdout.splitlines()[-1])
        assert (result["files"], result["incomplete"], result["matches"], result["bytes_read"]) == (1, 0, 0, fixture.stat().st_size), result
        with fixture.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        (root / "fixtures.sha256").write_text(digest)
        result = subprocess.run(command + ["--denylist", str(root / "fixtures.sha256")], capture_output=True, text=True)
        assert result.returncode == 1, (result.stdout, result.stderr)
        match, = [r for r in map(json.loads, result.stdout.splitlines()) if r["type"] == "match"]
        assert match["sha256"] == digest
        print("Verified the packaged scanner against an independently hashed large file.")


if __name__ == "__main__":
    check(os.path.abspath(sys.argv[1]))
