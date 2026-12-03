import hashlib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path


def check(binary, fixture):
    import tempfile
    with tempfile.TemporaryDirectory() as work:
        digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
        deny = Path(work) / "fixture.sha256"
        deny.write_text(digest)
        for action in ([], ["--resume"]):
            env = {**os.environ, "LOCALAPPDATA": work, "ProgramFiles": work, "ProgramFiles(x86)": work}
            with subprocess.Popen([binary, "scan", "--device", "--denylist", str(deny), *action],
                                  stdout=subprocess.PIPE, text=True, env=env) as proc:
                timer = threading.Timer(180, proc.kill)
                timer.start()
                try:
                    for line in proc.stdout:
                        record = json.loads(line)
                        if record["type"] == "match" and record["sha256"] == digest:
                            assert Path(record["path"]).samefile(fixture), record
                            print("Verified folder-mounted volume", record["path"], flush=True)
                            break
                    else:
                        raise AssertionError("Mounted volume fixture not found")
                finally:
                    timer.cancel()
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)


if __name__ == "__main__":
    check(os.path.abspath(sys.argv[1]), Path(sys.argv[2]))
