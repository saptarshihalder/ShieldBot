"""Prepare signed definition metadata in a working checkout."""
import argparse
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp

from shieldbot.definitions import DATA, Definitions, make_delta


def publish(directory, keys, pack, initialize=False):
    raw = pack.read_bytes()
    version = Definitions(raw).version
    metadata = directory / "metadata"
    targets = directory / "targets"
    roles = ("root", "targets", "snapshot", "timestamp")
    if keys.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("keep private keys outside the checkout")
    if initialize:
        if directory.exists():
            raise ValueError("choose a new feed directory")
        keys.mkdir(mode=0o700)
        for role in roles:
            key = CryptoSigner.generate_ed25519()
            with os.fdopen(os.open(keys / role, os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600), "wb") as f:
                f.write(key.private_bytes)
    now = datetime.now(timezone.utc)
    def signer(role):
        return CryptoSigner(serialization.load_pem_private_key((keys / role).read_bytes(), password=None))

    if initialize:
        metadata.mkdir(parents=True)
        targets.mkdir()
        root = Root(expires=now + timedelta(days=1095), consistent_snapshot=False)
        for role in roles:
            root.add_key(signer(role).public_key, role)
        doc = Metadata(root)
        doc.sign(signer("root"))
        (metadata / "1.root.json").write_bytes(doc.to_bytes())
        generation = 1
    else:
        previous = (targets / "pack.json").read_bytes()
        if version < Definitions(previous).version or (version == Definitions(previous).version and previous != raw):
            raise ValueError("increment the definition version for a changed pack")
        generation = Metadata.from_file(str(metadata / "timestamp.json")).signed.version + 1
    def write(role, body):
        doc = Metadata(body)
        doc.sign(signer(role))
        root_doc = Metadata.from_file(str(metadata / "1.root.json"))
        root_doc.verify_delegate(role, doc)
        encoded = doc.to_bytes()
        (metadata / (role + ".json")).write_bytes(encoded)
        return MetaFile.from_data(generation, encoded, ["sha256"])

    files = {"pack.json": raw}
    if not initialize:
        delta, canonical = make_delta(previous, raw)
        if Definitions(previous).version < version:
            files["pack.json"] = raw = canonical
            files[f"delta-{Definitions(previous).version}.json"] = delta
    entries = {name: TargetFile.from_data(name, data, ["sha256"]) for name, data in files.items()}
    targets_meta = write("targets", Targets(version=generation, expires=now + timedelta(days=180),
                                             targets=entries))
    snap = write("snapshot", Snapshot(version=generation, expires=now + timedelta(days=90),
                                      meta={"targets.json": targets_meta}))
    write("timestamp", Timestamp(version=generation, expires=now + timedelta(days=30), snapshot_meta=snap))
    for name, data in files.items():
        (targets / name).write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("keys", type=Path)
    parser.add_argument("--pack", type=Path, default=DATA / "baseline.json")
    parser.add_argument("--initialize", action="store_true")
    args = parser.parse_args()
    publish(args.directory, args.keys, args.pack, args.initialize)
