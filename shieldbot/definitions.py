from __future__ import annotations

import hashlib
import json
import os
import re
from collections import deque
from pathlib import Path

DATA = Path(__file__).with_name("data")
LIMIT = 4 * 1024 * 1024


def state_dir():
    if os.name == "nt":
        return Path(os.environ["LOCALAPPDATA"]) / "ShieldBot" / "definitions"
    if os.geteuid() == 0:
        return Path("/var/lib/shieldbot/definitions")
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "shieldbot/definitions"


def file_format(data):
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ") and len(data) >= 64:
        offset = int.from_bytes(data[60:64], "little")
        if data[offset:offset + 4] == b"PE\0\0":
            return "pe"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    return "other"


class Patterns:
    def __init__(self, patterns):
        self.edges = [{}]
        self.fail = [0]
        self.outputs = [[]]
        for pattern in set(patterns):
            node = 0
            for byte in pattern:
                if byte not in self.edges[node]:
                    self.edges[node][byte] = len(self.edges)
                    self.edges.append({})
                    self.fail.append(0)
                    self.outputs.append([])
                node = self.edges[node][byte]
            self.outputs[node].append(pattern)
        pending = deque(self.edges[0].values())
        while pending:
            parent = pending.popleft()
            for byte, child in self.edges[parent].items():
                pending.append(child)
                fallback = self.fail[parent]
                while fallback and byte not in self.edges[fallback]:
                    fallback = self.fail[fallback]
                self.fail[child] = self.edges[fallback].get(byte, 0)
                self.outputs[child].extend(self.outputs[self.fail[child]])

    def find(self, data, start, end):
        offsets = {}
        node = 0
        for index in range(start, min(end, len(data))):
            byte = data[index]
            while node and byte not in self.edges[node]:
                node = self.fail[node]
            node = self.edges[node].get(byte, 0)
            for pattern in self.outputs[node]:
                offsets.setdefault(pattern, index + 1 - len(pattern))
        return offsets


class Definitions:
    def __init__(self, raw):
        if len(raw) > LIMIT:
            raise ValueError("definition pack exceeds size limit")
        doc = json.loads(raw)
        if not isinstance(doc, dict) or doc.get("schema") != "shieldbot-definitions-v1":
            raise ValueError("unknown definition schema")
        self.version = doc.get("version")
        rules = doc.get("rules")
        if (type(self.version) is not int or self.version < 1 or not isinstance(rules, list)
                or not 1 <= len(rules) <= 20000):
            raise ValueError("invalid pack version or rule count")
        revoked = doc.get("revoked", [])
        if not isinstance(revoked, list) or len(revoked) > 20000 or any(
                not isinstance(v, str) or not re.fullmatch(r"[a-z0-9_.-]{1,96}", v) for v in revoked):
            raise ValueError("invalid revoked rule list")
        self.revoked = frozenset(revoked)
        self.published = {}
        self.hashes = {}
        ids = set()
        groups = {}
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("invalid rule")
            name = rule.get("id")
            if (not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_.-]{1,96}", name) or name in ids
                    or not all(isinstance(rule.get(k), str) and 0 < len(rule[k]) <= 1024
                               for k in ("meaning", "source"))):
                raise ValueError("invalid rule identity or provenance")
            ids.add(name)
            published = rule.get("published")
            if published is not None:
                if type(published) not in (int, float) or not 0 < published < 4_102_444_800:
                    raise ValueError("invalid rule publication time")
                self.published[name] = published
            if name in self.revoked:
                continue
            if "sha256" in rule:
                digest = rule["sha256"]
                if (not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
                        or digest in self.hashes or "patterns" in rule):
                    raise ValueError("invalid or duplicate digest rule")
                self.hashes[digest] = rule
                continue
            kind, start, end = (rule.get(k) for k in ("format", "start", "end"))
            values = rule.get("patterns")
            if (kind not in ("pe", "elf", "zip", "other") or type(start) is not int or type(end) is not int
                    or not 0 <= start < end <= 65536 or not isinstance(values, list) or not 1 <= len(values) <= 8
                    or any(not isinstance(v, str) or not re.fullmatch(r"(?:[0-9a-f]{2}){4,64}", v) for v in values)):
                raise ValueError("invalid bounded content rule")
            groups.setdefault((kind, start, end), []).append((rule, tuple(bytes.fromhex(v) for v in values)))
        if len(groups) > 32 or sum(len(rs) for rs in groups.values()) > 256:
            raise ValueError("content matcher budget exceeded")
        self.groups = {key: (Patterns(p for _, ps in rs for p in ps), rs) for key, rs in groups.items()}

    @classmethod
    def load(cls, path):
        with path.open("rb") as stream:
            return cls(stream.read(LIMIT + 1))

    def match(self, data, digest):
        def evidence(rule, **details):
            return dict(rule_id=rule["id"], meaning=rule["meaning"], source=rule["source"], **details)

        if digest in self.hashes:
            return (evidence(self.hashes[digest], sha256=digest),)
        hits = []
        kind = file_format(data)
        for (fmt, start, end), (matcher, rules) in self.groups.items():
            if fmt == kind:
                offsets = matcher.find(data, start, end)
                for rule, patterns in rules:
                    if all(p in offsets for p in patterns):
                        hits.append(evidence(rule, format=fmt, offsets=[offsets[p] for p in patterns]))
        return tuple(hits)


def apply_delta(base_raw, delta_raw):
    if len(delta_raw) > LIMIT:
        raise ValueError("definition delta exceeds size limit")
    base = json.loads(base_raw)
    delta = json.loads(delta_raw)
    if not isinstance(delta, dict) or delta.get("schema") != "shieldbot-definitions-delta-v1":
        raise ValueError("unknown definition delta schema")
    if delta.get("base") != base.get("version") or type(delta.get("version")) is not int:
        raise ValueError("definition delta does not apply to the installed version")
    remove = set(delta.get("remove", []))
    added = delta.get("add", [])
    if not isinstance(added, list) or not all(isinstance(rule, dict) for rule in added):
        raise ValueError("invalid definition delta rules")
    replaced = {rule.get("id") for rule in added}
    rules = [rule for rule in base["rules"] if rule["id"] not in remove and rule["id"] not in replaced] + added
    revoked = sorted((set(base.get("revoked", [])) | set(delta.get("revoke", []))) - set(delta.get("unrevoke", [])))
    document = dict(schema="shieldbot-definitions-v1", version=delta["version"], rules=rules)
    if revoked:
        document["revoked"] = revoked
    raw = json.dumps(document, indent=1, sort_keys=True).encode() + b"\n"
    candidate = Definitions(raw)
    if hashlib.sha256(raw).hexdigest() != delta.get("result_sha256"):
        raise ValueError("definition delta produced an unexpected pack")
    return raw, candidate


def make_delta(base_raw, target_raw):
    base = json.loads(base_raw)
    target = json.loads(target_raw)
    old = {rule["id"]: rule for rule in base["rules"]}
    new = {rule["id"]: rule for rule in target["rules"]}
    document = dict(schema="shieldbot-definitions-v1", version=target["version"], rules=target["rules"])
    if target.get("revoked"):
        document["revoked"] = sorted(target["revoked"])
    canonical = json.dumps(document, indent=1, sort_keys=True).encode() + b"\n"
    delta = dict(schema="shieldbot-definitions-delta-v1", base=base["version"], version=target["version"],
                 add=[rule for key, rule in new.items() if old.get(key) != rule],
                 remove=sorted(set(old) - set(new)),
                 revoke=sorted(set(target.get("revoked", [])) - set(base.get("revoked", []))),
                 unrevoke=sorted(set(base.get("revoked", [])) - set(target.get("revoked", []))),
                 result_sha256=hashlib.sha256(canonical).hexdigest())
    return json.dumps(delta, sort_keys=True).encode(), canonical


def current(directory=None):
    path = (directory or state_dir()) / "active.json"
    baseline = Definitions.load(DATA / "baseline.json")
    try:
        active = Definitions.load(path)
    except FileNotFoundError:
        return baseline
    return active if active.version > baseline.version else baseline


class Changes:
    def __init__(self, directory=None):
        self.path = (directory or state_dir()) / "active.json"
        self.identity = None
        self.next_check = 0.0

    def poll(self, installed):
        import time
        now = time.monotonic()
        if now < self.next_check:
            return None
        self.next_check = now + 1
        try:
            info = self.path.stat()
        except FileNotFoundError:
            return None
        identity = (info.st_ino, info.st_mtime_ns, info.st_size)
        if identity != self.identity:
            self.identity = identity
            candidate = Definitions.load(self.path)
            if candidate.version > installed.version:
                return candidate
        return None
