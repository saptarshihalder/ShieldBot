"""Verify recovery of generated files in an isolated temporary fixture."""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing
import os
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

_COUNT = 500


def _fingerprints(directory: Path) -> dict[str, str]:
    return {file.name: hashlib.sha256(file.read_bytes()).hexdigest()
            for file in directory.glob("fixture-*.txt")}


def _fixture_worker(workspace: Path, results) -> None:
    for file in sorted(workspace.glob("fixture-*.txt")):
        file.write_text("recovery drill replacement\n", encoding="ascii")
    results.send("fixture complete")
    # The drill terminates this controlled worker before restoring.
    results.recv()


def drill() -> dict:
    with TemporaryDirectory(prefix="shieldbot-recovery-drill-") as tmp:
        root = Path(tmp)
        snapshot, workspace = root / "snapshot", root / "workspace"
        workspace.mkdir()
        for index in range(_COUNT):
            (workspace / f"fixture-{index:04}.txt").write_text(f"original fixture {index}\n", encoding="ascii")
        shutil.copytree(workspace, snapshot)
        expected = _fingerprints(snapshot)

        context = multiprocessing.get_context("spawn")
        parent, child = context.Pipe()
        worker = context.Process(target=_fixture_worker, args=(workspace, child))
        try:
            worker.start()
            child.close()
            if not parent.poll(15) or parent.recv() != "fixture complete":
                raise RuntimeError("fixture worker failed")
            changed = sum(expected.get(name) != digest for name, digest in _fingerprints(workspace).items())
        finally:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=3)
                if worker.is_alive():
                    worker.kill()
                    worker.join()
            elif worker.pid is not None:
                worker.join()
            parent.close()
            child.close()
        for file in snapshot.iterdir():
            staged = workspace / (file.name + ".restore")
            shutil.copyfile(file, staged)
            os.replace(staged, workspace / file.name)
        restored = _fingerprints(workspace)
        if changed != _COUNT or restored != expected or worker.exitcode is None or worker.exitcode >= 0:
            raise RuntimeError("recovery drill did not meet its completion checks")
        return {"scope": "generated_fixture", "changed": changed, "restored": len(restored),
                "worker_terminated": True, "sha256_verified": True}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps(drill(), indent=2))


if __name__ == "__main__":
    main()
