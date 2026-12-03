"""Build an offline Python 3.12 x64 installation kit for Linux or Windows."""
import argparse
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from shieldbot.definitions import DATA
from shieldbot.explain import MODELS, digest

ROOT = DATA.parents[1]
MODEL_REPO = "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/"
LLAMA = "https://github.com/ggml-org/llama.cpp/releases/download/b7600/llama-b7600-bin-"
ARCHIVES = {
    "linux": ("ubuntu-x64.tar.gz", "8704a2a6e593592c5187f8616dadcc8d3a61ce5d4aad8583c7d0534e355a8e67"),
    "win32": ("win-cpu-x64.zip", "c96c16f15a22568819c9e968ddd3593e6346a7c69436b256041d29e7a18079a1"),
}


def download(url, path):
    with urllib.request.urlopen(url, timeout=120) as response, path.open("wb") as dest:
        shutil.copyfileobj(response, dest)


def prepare(platform, output, runtime, model):
    pins = json.loads((DATA / "explainer.json").read_bytes())[platform]
    libs = output / "runtime"
    legal = output / "licenses"
    libs.mkdir()
    legal.mkdir()
    archive, expected = ARCHIVES[platform]
    with tempfile.TemporaryDirectory() as tmp:
        if runtime is None:
            runtime = Path(tmp) / archive
            download(LLAMA + archive, runtime)
        if digest(runtime) != expected:
            raise ValueError("runtime archive digest mismatch")
        if platform == "linux":
            with tarfile.open(runtime) as tar:
                for member in tar.getmembers():
                    name = Path(member.name).name
                    if name in pins or name.startswith("LICENSE"):
                        dest = libs if name in pins else legal
                        with tar.extractfile(member) as src, (dest / name).open("wb") as out:
                            shutil.copyfileobj(src, out)
            (libs / "llama-completion").chmod(0o755)
        else:
            with zipfile.ZipFile(runtime) as z:
                for name in z.namelist():
                    if name in pins or name.startswith("LICENSE"):
                        (libs if name in pins else legal).joinpath(name).write_bytes(z.read(name))
            download("https://raw.githubusercontent.com/ggml-org/llama.cpp/be47fb9285779e900915bd8246eb9664110d4ba5/LICENSE", legal / "LICENSE")
        for name, checksum in pins.items():
            if digest(libs / name) != checksum:
                raise ValueError("extracted runtime digest mismatch")
        destination = output / "model.gguf"
        if model:
            shutil.copyfile(model, destination)
        else:
            download(MODEL_REPO + "qwen2.5-0.5b-instruct-q4_k_m.gguf", destination)
        if digest(destination) != MODELS["Qwen2.5-0.5B-Instruct"]:
            raise ValueError("model digest mismatch")
        download(MODEL_REPO + "LICENSE", legal / "Qwen-LICENSE")
        download(MODEL_REPO + "README.md", legal / "Qwen-model-card.md")
    shutil.copytree(ROOT / "definition-feed", output / "definition-feed")
    shutil.copyfile(ROOT / "LICENSE", legal / "ShieldBot-LICENSE")
    shutil.copyfile(ROOT / "docs/offline-install.md", output / "README.md")


def build(platform, destination, runtime, model):
    if destination.exists():
        raise ValueError("choose a new output filename")
    if platform != sys.platform:
        raise ValueError("build on the target OS to include platform-specific dependencies")
    if sys.version_info[:2] != (3, 12):
        raise ValueError("build with CPython 3.12")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        out = Path(temp) / "shieldbot"
        out.mkdir()
        prepare(platform, out, runtime, model)
        wheels = out / "wheels"
        wheels.mkdir()
        pip = [sys.executable, "-m", "pip"]
        subprocess.run(pip + ["wheel", "--no-deps", str(ROOT), "-w", str(wheels)], check=True)
        wheel, = wheels.glob("shieldbot-*.whl")
        subprocess.run(pip + ["download", "--only-binary=:all:", "-d", str(wheels),
                              str(wheel) + "[realtime,updates]"], check=True)
        hashes = {p.relative_to(out).as_posix(): digest(p) for p in sorted(out.rglob("*")) if p.is_file()}
        (out / "sha256.json").write_text(json.dumps(hashes, indent=2) + "\n")
        staged = Path(temp) / "offline.zip"
        with zipfile.ZipFile(staged, "w", zipfile.ZIP_STORED) as archive:
            for p in sorted(out.rglob("*")):
                if p.is_file():
                    archive.write(p, p.relative_to(out))
        staged.replace(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=ARCHIVES)
    parser.add_argument("output", type=Path)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--model", type=Path)
    args = parser.parse_args()
    build(args.platform, args.output.resolve(), args.runtime, args.model)
