"""Build redistributable ZIPs and verify a staged portable release. No network access."""
import argparse
import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXTENSION = "ShieldBot-browser-extension.zip"
MODEL = "ShieldBot-AI-Model.zip"
DOWNLOADS = ("ShieldBot.exe", "ShieldBot-linux-x64", "ShieldBot-Android.apk",
             "ShieldBot-Android-lite.apk", MODEL, EXTENSION)
WEB_FILES = (
    "manifest.json", "background.js", "phishing.js", "content.js", "brands.json",
    "cortex.json", "popup.html", "popup.js", "ui.css", "warning.html", "warning.js",
    "icons/16.png", "icons/32.png", "icons/48.png", "icons/128.png",
)
MODEL_FILES = ("LICENSE", "tokenizer.bin", "tokenizer.json", "onnx/embed_tokens_q4.onnx",
               "onnx/analyst_q4.onnx")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_version(tag, root=ROOT):
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("Expected a stable version tag, e.g. v0.8.1")
    version = tag[1:]
    checks = {
        "shieldbot/__init__.py": f'__version__ = "{version}"',
        "android/app/build.gradle": f"versionName '{version}'",
        "packaging/deb/build.sh": f"Version: {version}",
    }
    for filename, expected in checks.items():
        if not any(
            line.strip() == expected for line in (root / filename).read_text(encoding="utf-8").splitlines()
        ):
            raise ValueError(f"{filename} does not match {tag}")
    if json.loads((root / "browser-extension/manifest.json").read_bytes())["version"] != version:
        raise ValueError("Browser extension version does not match " + tag)


def archive(output, files):
    with zipfile.ZipFile(output, "w") as bundle:
        for name, path in sorted(files.items()):
            if path.is_symlink() or not path.is_file() or not path.stat().st_size:
                raise ValueError("Missing or unsafe archive entry: " + name)
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            with path.open("rb") as src, bundle.open(entry, "w") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)


def extension(output, root=ROOT):
    folder = root / "browser-extension"
    for data in ("brands.json", "cortex.json"):
        if (folder / data).read_bytes() != (root / "shieldbot/data" / data).read_bytes():
            raise ValueError("Extension and app data differ: " + data)
    files = {name: folder / name for name in WEB_FILES}
    files["LICENSE"] = root / "LICENSE"
    archive(output, files)


def model(folder, output):
    from shieldbot.research import model_pack

    spec = json.loads((folder / "manifest.json").read_bytes())
    if (spec["name"] != "qwen3.5-0.8b" or spec["source"] != model_pack.REPOSITORY
            or spec["revision"] != model_pack.REVISION or spec["license"] != "Apache-2.0"
            or spec["license_revision"] != model_pack.LICENSE_REVISION
            or spec["files"].get("LICENSE") != model_pack.SOURCES["LICENSE"]):
        raise ValueError("Model source or license does not match the release pins")
    if spec["files"] != {name: sha256(folder / name) for name in MODEL_FILES}:
        raise ValueError("Invalid model file or manifest")
    archive(output, {spec["name"] + "/" + name: folder / name for name in (*MODEL_FILES, "manifest.json")})


def verify(folder, hashes, staged):
    by_name = {}
    for row in hashes.splitlines():
        if not row:
            continue
        digest, name = row.split()
        if name in by_name or name not in DOWNLOADS or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Unexpected, malformed or duplicate build digest")
        by_name[name] = digest
    if set(by_name) != set(DOWNLOADS) or set(staged) - {"SHA256SUMS"} != set(DOWNLOADS):
        raise ValueError("Expected exactly six tested downloads and optionally SHA256SUMS")
    for name in DOWNLOADS:
        path = folder / name
        if path.is_symlink() or not path.stat().st_size or sha256(path) != by_name[name]:
            raise ValueError("Staged download differs from the tested build: " + name)
    (folder / "SHA256SUMS").write_text(
        "".join(f"{by_name[name]}  {name}\n" for name in DOWNLOADS), encoding="ascii", newline="\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("version").add_argument("tag")
    commands.add_parser("extension")
    commands.add_parser("model").add_argument("folder", type=Path)
    final = commands.add_parser("verify")
    final.add_argument("folder", type=Path)
    final.add_argument("hashes", type=Path)
    final.add_argument("staged", type=Path)
    args = parser.parse_args()
    if args.action == "version":
        check_version(args.tag)
    elif args.action == "extension":
        extension(Path(EXTENSION))
    elif args.action == "model":
        model(args.folder, Path(MODEL))
    else:
        verify(args.folder, args.hashes.read_text(), args.staged.read_text().splitlines())


if __name__ == "__main__":
    main()
