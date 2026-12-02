import errno
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from onnx import TensorProto, helper, save


def fixture_model(path):
    outputs = [helper.make_tensor_value_info("label", TensorProto.INT64, [1]),
               helper.make_tensor_value_info("probabilities", TensorProto.FLOAT, [1, 2])]
    values = [helper.make_tensor("label", TensorProto.INT64, [1], [1]),
              helper.make_tensor("probabilities", TensorProto.FLOAT, [1, 2], [0.02, 0.98])]
    features = helper.make_tensor_value_info("features", TensorProto.FLOAT, [None, 267])
    graph = helper.make_graph([], "permission-test", [features], outputs, initializer=values)
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)], ir_version=9)
    helper.set_model_props(model, {"shieldbot.schema": "elf-v1", "shieldbot.threshold": "0.9"})
    save(model, path)


def main():
    if os.geteuid() != 0:
        raise SystemExit("run on a disposable Linux VM with mount and fanotify permission")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        mount = root / "mount"
        mount.mkdir()
        model = root / "fixture.onnx"
        fixture_model(model)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m,nosuid,nodev", "tmpfs", mount], check=True)
        try:
            if not os.path.ismount(mount) or mount.stat().st_dev == root.stat().st_dev:
                raise RuntimeError("expected a separate test filesystem")
            target = mount / "true"
            shutil.copy2("/usr/bin/true", target)
            subprocess.run([target], check=True)
            process = subprocess.Popen([sys.executable, "-m", "shieldbot", "service", "--mount", mount,
                                        "--elf-model", model, "--mode", "enforce"],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
            try:
                if not select.select([process.stdout], [], [], 20)[0]:
                    raise RuntimeError("permission gate did not start")
                line = process.stdout.readline()
                if b"monitoring started in enforce mode" not in line:
                    raise RuntimeError(f"permission gate failed to start: {line!r}")
                subprocess.run(["/usr/bin/true"], check=True)
                try:
                    subprocess.run([target], check=True)
                except PermissionError as error:
                    if error.errno != errno.EPERM:
                        raise
                else:
                    raise RuntimeError("expected the fixture executable to be denied")
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if select.select([process.stdout], [], [], 0.2)[0]:
                        line = process.stdout.readline()
                        if b'"event": "MODEL_THRESHOLD"' in line and b'"decision": "BLOCKED"' in line:
                            print("ELF model denied the fixture on the monitored mount")
                            break
                else:
                    raise RuntimeError("missing model denial receipt")
            finally:
                process.terminate()
                process.wait(timeout=10)
                process.stdout.close()
            subprocess.run([target], check=True)
        finally:
            subprocess.run(["umount", mount], check=True)


if __name__ == "__main__":
    main()
