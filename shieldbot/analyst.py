from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import sys
import threading
import time
from functools import lru_cache
from pathlib import Path

from .cortex import mask
from .definitions import DATA

PACK = "qwen3.5-0.8b"
END_TOKENS = (248044, 248046)
_LOCK = threading.Lock()
_ASK = {
    "file": ("Decide whether this file is malicious.", "File", "Is it malicious?"),
    "message": ("Decide whether this text message is a scam, phishing or fraud attempt.", "Message", "Is it a scam?"),
    "link": ("Decide whether this web address leads to a phishing or malicious site.", "Address", "Is it malicious?"),
    "app": ("Decide whether this Android app is malware, judging by the permissions it requests.", "Permissions", "Is it malware?"),
}
_NOUN = {"message": "message", "link": "link", "app": "app", "file": "file"}


def frame(text):
    return "<|im_start|>user\n" + text + "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"


def describe(kind, item):
    if kind == "app":
        names = sorted({p.rsplit(".", 1)[-1] for p in item})
        return ", ".join(names) if names else "none"
    text = mask(str(item)) if kind == "message" else str(item)
    return " ".join(text.split())[:400]


def prompt(kind, item):
    task, label, question = _ASK[kind]
    return frame("You are ShieldBot, an offline security analyst. " + task + "\n\n" + label + ": " + describe(kind, item) + "\n\n" + question)


ADVICE = {
    "message": "Do not tap its links, call its numbers or reply. If it claims to be your bank or a company, contact them through their official app or number.",
    "link": "Do not enter passwords, card details or one-time codes there. Close the page and open the real site from a bookmark or the official app.",
    "app": "Uninstall it unless you trust where it came from, and turn off any accessibility or administrator access you gave it.",
    "file": "Leave it in quarantine unless you are sure where it came from. Restore it only if you trust the sender.",
}
LEAD = "It is trying to"


def explain_prompt(kind, item, verdict, evidence):
    reasons = "; ".join(evidence) if evidence else "the overall pattern"
    return frame(
        "You are ShieldBot, an antivirus. Its detectors judged this " + _NOUN[kind] + " to be " + verdict + " because of: "
        + reasons + ".\n\n" + _ASK[kind][1] + ": " + describe(kind, item)
        + "\n\nIn one short sentence, say what it is trying to trick the user into doing.") + LEAD


def finish(text):
    text = text.replace("**", "").split("\n", 1)[0].strip()
    stop = text.find(". ")
    if stop >= 0:
        text = text[:stop]
    text = text.rstrip(" .")
    for before, after in ((" the user's ", " your "), (" the user ", " you "), (" their ", " your "), (" them ", " you ")):
        text = (" " + text + " ").replace(before, after).strip()
    return (LEAD + " " + text + ".") if text else ""


def search_roots():
    roots = []
    if os.environ.get("SHIELDBOT_MODELS"):
        roots.append(Path(os.environ["SHIELDBOT_MODELS"]))
    if getattr(sys, "frozen", False):
        roots.append(Path(sys.executable).resolve().parent / "models")
    if os.name == "nt":
        roots.append(Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ShieldBot" / "models")
    else:
        roots.append(Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "shieldbot" / "models")
        roots.append(Path("/usr/share/shieldbot/models"))
    return [root / PACK for root in roots]


def locate():
    for root in search_roots():
        if (root / "manifest.json").exists():
            return root
    return None


def verify(root):
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    stamp = root / ".verified"
    state = {name: [(root / name).stat().st_size, (root / name).stat().st_mtime_ns] for name in manifest["files"]}
    if stamp.exists():
        try:
            if json.loads(stamp.read_text(encoding="utf-8")) == state:
                return manifest
        except ValueError:
            pass
    for name, expected in manifest["files"].items():
        digest = hashlib.sha256()
        with open(root / name, "rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected:
            raise ValueError(name + " does not match the model manifest")
    try:
        stamp.write_text(json.dumps(state), encoding="utf-8")
    except OSError:
        pass
    return manifest


@lru_cache(maxsize=1)
def heads():
    path = DATA / "analyst.json"
    if not path.exists():
        return {}
    spec = json.loads(path.read_text(encoding="utf-8"))
    return {name: head for name, head in spec["heads"].items()}


class Analyst:
    def __init__(self, root, threads=None):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.np = np
        self.root = Path(root)
        self.manifest = verify(self.root)
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads or max(1, min(4, (os.cpu_count() or 2) - 1))
        options.log_severity_level = 3
        providers = ["CPUExecutionProvider"]
        self.embed = ort.InferenceSession(str(self.root / "onnx" / "embed_tokens_q4.onnx"), options, providers=providers)
        self.session = ort.InferenceSession(str(self.root / "onnx" / "analyst_q4.onnx"), options, providers=providers)
        self.outputs = [spec.name for spec in self.session.get_outputs()]
        self.tokenizer = Tokenizer.from_file(str(self.root / "tokenizer.json"))
        self.used = time.monotonic()

    def _feeds(self, session, ids, past=None, length=None):
        np = self.np
        tokens = np.asarray([ids], dtype=np.int64)
        embeds = self.embed.run(None, {"input_ids": tokens})[0]
        start = 0 if length is None else length
        total = start + tokens.shape[1]
        positions = np.broadcast_to(np.arange(start, total, dtype=np.int64), (3, 1, tokens.shape[1])).copy()
        feeds = {"inputs_embeds": embeds, "attention_mask": np.ones((1, total), dtype=np.int64), "position_ids": positions}
        for spec in session.get_inputs():
            if spec.name.startswith("past_"):
                if past is not None:
                    feeds[spec.name] = past[spec.name.replace("past_key_values", "present").replace("past_", "present_")]
                else:
                    shape = [1 if d == "batch_size" else 0 if d == "past_sequence_length" else d for d in spec.shape]
                    feeds[spec.name] = np.zeros(shape, dtype=np.float32)
        return feeds

    def features(self, kind, item):
        np = self.np
        ids = self.tokenizer.encode(prompt(kind, item)).ids[-512:]
        with _LOCK:
            hidden, middle = self.session.run(["hidden", "middle"], self._feeds(self.session, ids))
        self.used = time.monotonic()
        return np.concatenate([hidden[0, -1], middle[0, -1], middle[0].mean(axis=0)]).astype(np.float32)

    def assess(self, kind, item):
        head = heads().get(kind)
        if head is None:
            return None
        np = self.np
        vector = self.features(kind, item)
        mean = np.frombuffer(base64.b64decode(head["mean"]), dtype=np.float32)
        spread = np.frombuffer(base64.b64decode(head["scale"]), dtype=np.float32)
        weights = np.frombuffer(base64.b64decode(head["weights"]), dtype=np.float32)
        margin = float(((vector - mean) / spread) @ weights) + head["bias"]
        probability = 1 / (1 + math.exp(-max(min(margin, 40), -40)))
        level = 2 if margin >= head["block"] else 1 if margin >= head["warn"] else 0
        return dict(margin=round(margin, 3), probability=round(probability, 4), level=level)

    def explain(self, kind, item, verdict, evidence, limit=48):
        np = self.np
        session = self.session
        names = [name for name in self.outputs if name not in ("hidden", "middle")]
        ids = self.tokenizer.encode(explain_prompt(kind, item, verdict, evidence)).ids[-640:]
        produced = []
        with _LOCK:
            state = dict(zip(names, session.run(names, self._feeds(session, ids))))
            length = len(ids)
            for _ in range(limit):
                token = int(np.argmax(state["logits"][0, -1]))
                if token in END_TOKENS:
                    break
                produced.append(token)
                text = self.tokenizer.decode(produced)
                if "\n" in text or (len(produced) > 3 and text.endswith(".") and not text[-2:-1].isdigit()):
                    break
                state = dict(zip(names, session.run(names, self._feeds(session, [token], state, length))))
                length += 1
        self.used = time.monotonic()
        return finish(self.tokenizer.decode(produced))


_SHARED = {}


def shared():
    root = locate()
    if root is None:
        return None
    with _LOCK:
        analyst = _SHARED.get(root)
        if analyst is None:
            try:
                analyst = Analyst(root)
            except Exception:
                return None
            _SHARED[root] = analyst
    return analyst


def release(idle=600):
    with _LOCK:
        for root, analyst in list(_SHARED.items()):
            if time.monotonic() - analyst.used > idle:
                del _SHARED[root]


def status():
    root = locate()
    info = dict(model="Qwen3.5-0.8B", parameters=873_438_784, installed=root is not None, heads=sorted(heads()))
    if root is not None:
        info["path"] = str(root)
    for name, head in heads().items():
        info.setdefault("measured", {})[name] = head.get("metrics", {})
    return info
