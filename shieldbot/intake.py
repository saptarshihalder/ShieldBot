from __future__ import annotations

import json
import math
import os
import ntpath
import re
import stat
import tempfile
from pathlib import Path, PureWindowsPath

from .policy import binary_identity
from .semantic_hasher import DIGEST

_DOCUMENT = {".pdf", ".txt", ".csv", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp",
             ".docx", ".xlsx", ".pptx", ".rtf", ".mp3", ".mp4"}
_ACTIVE = {"elf", "exe", "pebin", "macho", "msi", "msix", "powershell", "batch", "shell",
           "javascript", "python", "pythonbytecode", "lnk", "internetshortcut", "vba", "scriptwsf"}


class ContentReview:
    def __init__(self):
        from magika import Magika
        self.model = Magika()

    def __call__(self, name, data):
        if Path(name).suffix.lower() not in _DOCUMENT or not data:
            return None
        try:
            result = self.model.identify_bytes(data)
            if not result.ok:
                raise ValueError("no prediction")
            label = str(result.output.label)
            if label in _ACTIVE:
                return {"reason": "active_content_under_document_name", "engine": "magika",
                        "content_type": label, "score": float(result.score)}
        except Exception as error:
            raise RuntimeError("file type model unavailable") from error
        return None


class ExecutableReview:
    def __init__(self, path, kind):
        import onnxruntime as ort
        from .research.static_model import WATCH_FEATURES

        dimension, self.features = WATCH_FEATURES[kind]
        self.kind = kind
        settings = ort.SessionOptions()
        settings.intra_op_num_threads = 1
        settings.inter_op_num_threads = 1
        with path.open("rb") as stream:
            model = stream.read(64 * 1024 * 1024 + 1)
        if len(model) > 64 * 1024 * 1024:
            raise ValueError("model exceeds 64 MiB")
        self.digest = binary_identity(model)
        try:
            self.session = ort.InferenceSession(model, settings, providers=["CPUExecutionProvider"])
            meta = self.session.get_modelmeta().custom_metadata_map
            self.threshold = float(meta["shieldbot.threshold"])
            inputs = self.session.get_inputs()
            if (meta["shieldbot.schema"] != f"{kind}-v1" or not 0 <= self.threshold <= math.nextafter(1, 2)
                    or len(inputs) != 1 or inputs[0].name != "features" or inputs[0].shape[-1] != dimension):
                raise ValueError("incompatible model schema")
        except Exception as error:
            raise ValueError(f"invalid {kind} watch model: {error}") from error

    def __call__(self, name, data):
        import numpy as np

        if not data.startswith(b"MZ" if self.kind == "pe" else b"\x7fELF"):
            return None
        try:
            features = np.asarray([self.features(data)], dtype=np.float32)
            probabilities = self.session.run(None, {"features": features})[1]
            if probabilities.shape != (1, 2):
                raise ValueError("invalid probability tensor")
            score = float(probabilities[0, 1])
            if not 0 <= score <= 1:
                raise ValueError("invalid probability")
        except Exception as error:
            raise RuntimeError(f"{self.kind} model could not score the snapshot") from error
        if score >= self.threshold:
            return {"reason": "executable_model_threshold", "engine": f"{self.kind}_model",
                    "model_sha256": self.digest, "score": score, "threshold": self.threshold}
        return None


def reserved_name(name):
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(name)
    return PureWindowsPath(name).is_reserved()


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


class ReleaseFolder:
    def __init__(self, manifest, destination, root):
        self.directory = destination.resolve(strict=True)
        if (not self.directory.is_dir() or self.directory.is_relative_to(root)
                or root.is_relative_to(self.directory) or manifest.resolve().is_relative_to(root)):
            raise ValueError("use separate intake and release directories and an external manifest")

        def approvals(pairs):
            result = {}
            names = set()
            for name, digest in pairs:
                if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,127}", name)
                        or name.endswith((".", " ")) or reserved_name(name)
                        or name.casefold() in names or not isinstance(digest, str)
                        or not DIGEST.fullmatch(digest)):
                    raise ValueError("invalid or duplicate release manifest entry")
                names.add(name.casefold())
                result[name] = digest
            return result

        with manifest.open("rb") as source:
            data = source.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError("release manifest exceeds 1 MiB")
        self.approved = json.loads(data, object_pairs_hook=approvals)
        if not isinstance(self.approved, dict) or not self.approved:
            raise ValueError("expected a manifest mapping filenames to SHA-256 digests")

    def publish(self, name, content):
        if name not in self.approved or self.approved[name] != binary_identity(content):
            return "unapproved"
        target = self.directory / name
        if os.path.lexists(target):
            return "destination_exists"
        with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
                if os.name == "nt":
                    with open(str(temporary) + ":Zone.Identifier", "wb") as zone:
                        zone.write(b"[ZoneTransfer]\r\nZoneId=3\r\n")
                        zone.flush()
                        os.fsync(zone.fileno())
                try:
                    os.link(temporary, target)
                except FileExistsError:
                    return "destination_exists"
            finally:
                stream.close()
                temporary.unlink(missing_ok=True)
        return "released"
