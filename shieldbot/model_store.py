from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from . import analyst

RELEASE = "https://github.com/saptarshihalder/shieldbot/releases/latest/download/ShieldBot-AI-Model.zip"


def _user_root():
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ShieldBot" / "models"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "shieldbot" / "models"
    return base / analyst.PACK


def _unpack(source, staging):
    source = Path(source)
    if source.is_dir():
        root = source if (source / "manifest.json").exists() else source / analyst.PACK
        shutil.copytree(root, staging)
        return
    with zipfile.ZipFile(source) as archive:
        names = archive.namelist()
        prefix = next((name[: -len("manifest.json")] for name in names if name.endswith("manifest.json")), None)
        if prefix is None:
            raise ValueError("This file is not a ShieldBot model pack.")
        for name in names:
            if not name.startswith(prefix) or name.endswith("/"):
                continue
            relative = Path(name[len(prefix):])
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError("The model pack contains an unsafe path.")
            target = staging / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(name) as stream, open(target, "wb") as output:
                shutil.copyfileobj(stream, output, 1 << 20)


def install(source):
    destination = _user_root()
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".install-", dir=destination.parent)) / analyst.PACK
    try:
        _unpack(source, staging)
        manifest = analyst.verify(staging)
        if destination.exists():
            shutil.rmtree(destination)
        staging.rename(destination)
    finally:
        shutil.rmtree(staging.parent, ignore_errors=True)
    analyst._SHARED.clear()
    return dict(installed=str(destination), model=manifest.get("model"), parameters=manifest.get("parameters"))


def download(url, target):
    with urllib.request.urlopen(url) as response, open(target, "wb") as output:
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            output.write(chunk)
            done += len(chunk)
            if total:
                print(f"\r{done * 100 // total:3d}% of {total >> 20} MiB", end="", file=sys.stderr, flush=True)
    print(file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Manage the on-device AI model used for scam, phishing and app checks.")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("status")
    adding = commands.add_parser("install")
    adding.add_argument("source", nargs="?", help="ShieldBot-AI-Model.zip or an unpacked model folder; downloads the latest release when left out")
    commands.add_parser("remove")
    args = parser.parse_args()
    if args.action == "status":
        print(json.dumps(analyst.status(), indent=2))
    elif args.action == "install":
        if args.source:
            print(json.dumps(install(args.source), indent=2))
        else:
            with tempfile.TemporaryDirectory() as folder:
                target = Path(folder) / "ShieldBot-AI-Model.zip"
                download(RELEASE, target)
                print(json.dumps(install(target), indent=2))
    elif args.action == "remove":
        destination = _user_root()
        if destination.exists():
            shutil.rmtree(destination)
        print(json.dumps(dict(removed=str(destination))))
