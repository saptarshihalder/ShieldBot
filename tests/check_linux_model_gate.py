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


def wait_for_line(stream, matches, timeout, description):
    deadline = time.monotonic() + timeout
    partial = b""
    while (remaining := deadline - time.monotonic()) > 0:
        if not select.select([stream], [], [], remaining)[0]:
            break
        chunk = os.read(stream.fileno(), 4096)
        if not chunk:
            raise RuntimeError(f"permission gate exited before {description}")
        *lines, partial = (partial + chunk).split(b"\n")
        for line in lines:
            print(line.decode(errors="replace"), flush=True)
            if matches(line):
                return
    raise RuntimeError(f"timed out waiting for {description}")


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
                                       stdout=subprocess.PIPE, bufsize=0)
            try:
                wait_for_line(process.stdout, lambda line: line == b"ShieldBot monitoring started in enforce mode",
                              20, "enforcement readiness")
                subprocess.run(["/usr/bin/true"], check=True)
                try:
                    subprocess.run([target], check=True)
                except PermissionError as error:
                    if error.errno != errno.EPERM:
                        raise
                else:
                    raise RuntimeError("expected the fixture executable to be denied")
                wait_for_line(process.stdout, lambda line: b'"event": "MODEL_THRESHOLD"' in line
                              and b'"decision": "BLOCKED"' in line, 5, "model denial receipt")
                print("ELF model denied the fixture on the monitored mount")
            finally:
                process.terminate()
                process.wait(timeout=10)
                process.stdout.close()
            subprocess.run([target], check=True)
        finally:
            subprocess.run(["umount", mount], check=True)


if __name__ == "__main__":
    main()
