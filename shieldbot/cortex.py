from __future__ import annotations

import base64
import json
import math
import re
from functools import lru_cache

from .definitions import DATA

_WORD = re.compile(r"<[a-z_]+>|[a-z0-9£$€₹]+(?:'[a-z]+)?")
_LINK = re.compile(r"<url>|https?://|www\.|\b[a-z0-9-]+\.(?:com|net|org|info|ly|co|in|io|xyz|top|me|link|online|site|click|vip|shop|cc|app)\b")
_PHONE = re.compile(r"<phone_number>")
_MONEY = re.compile(r"[£$€₹]|\b(?:rs|inr|usd|cash|prize|reward|won|winner|claim|refund|bonus)\b")


_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_URL = re.compile(r"(?:https?://|www\.)([^\s/?#<>]+)[^\s<>]*", re.IGNORECASE)
_PHONE_MASK = re.compile(r"(?<![\w<])\+?\d(?:[ \-()]?\d){7,14}(?![\w>])")
_NUMBER = re.compile(r"(?<![\w<])\d{5,}(?![\w>])")


def mask(text):
    text = _EMAIL.sub("<EMAIL_ADDRESS>", text)
    text = _URL.sub(lambda match: match.group(1).lower().removeprefix("www."), text)
    text = _PHONE_MASK.sub("<PHONE_NUMBER>", text)
    return _NUMBER.sub("<NUMBER>", text)


def fnv(text):
    value = 0x811C9DC5
    for byte in text.encode("utf-8"):
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def _bucket(value, step, cap):
    return str(min(value // step, cap))


def host_tokens(host):
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    tokens = {"len:" + _bucket(len(host), 6, 12), "labels:" + str(min(len(labels), 7)),
              "digits:" + _bucket(sum(c.isdigit() for c in host), 2, 6), "hyphens:" + str(min(host.count("-"), 5)),
              "tld:" + labels[-1]}
    framed = "^" + host + "$"
    for size in (3, 4, 5):
        for start in range(len(framed) - size + 1):
            tokens.add("c:" + framed[start:start + size])
    for piece in re.split(r"[.\-_]", host):
        if piece:
            tokens.add("w:" + piece)
    if len(labels) > 2:
        tokens.add("sub:" + labels[0])
        tokens.add("parent:" + ".".join(labels[-2:]))
    return tokens


def message_tokens(text):
    text = mask(text)
    lowered = text.lower()
    words = []
    for word in _WORD.findall(lowered):
        if word.isdigit():
            word = "<n" + str(min(len(word), 8)) + ">"
        words.append(word)
    tokens = {"w:" + word for word in words}
    tokens.update("b:" + a + " " + b for a, b in zip(words, words[1:]))
    letters = [c for c in text if c.isalpha()]
    upper = sum(c.isupper() for c in letters)
    tokens.add("caps:" + str(min(10 * upper // len(letters), 9) if letters else 0))
    tokens.add("size:" + _bucket(len(text), 40, 6))
    if _LINK.search(lowered):
        tokens.add("has:link")
    if _PHONE.search(lowered):
        tokens.add("has:phone")
    if _MONEY.search(lowered):
        tokens.add("has:money")
    if "!" in text:
        tokens.add("has:bang")
    return tokens


def app_tokens(permissions, vocabulary):
    present = sorted(p for p in set(permissions) if p in vocabulary)
    tokens = {"p:" + p for p in present}
    tokens.add("count:" + _bucket(len(present), 4, 8))
    for i, first in enumerate(present):
        for second in present[i + 1:]:
            tokens.add("pp:" + first + "|" + second)
    return tokens


_READABLE = ("w", "sub", "parent", "tld", "b", "p", "pp", "has")


class Head:
    def __init__(self, spec):
        self.name = spec["name"]
        self.dim = spec["dim"]
        self.bias = spec["bias"]
        self.scale = spec["scale"]
        self.warn = spec["warn"]
        self.block = spec["block"]
        self.weights = base64.b64decode(spec["weights"])
        self.vocabulary = frozenset(spec.get("vocabulary", ()))
        self.metrics = spec.get("metrics", {})
        if len(self.weights) != self.dim:
            raise ValueError("model weights do not match the declared size")

    def weight(self, token):
        value = self.weights[fnv(token) % self.dim]
        return value - 256 if value > 127 else value

    def tokens(self, item):
        if self.name == "host":
            return host_tokens(item)
        if self.name == "message":
            return message_tokens(item)
        return app_tokens(item, self.vocabulary)

    def evaluate(self, item):
        tokens = self.tokens(item)
        seen = {}
        for token in tokens:
            index = fnv(token) % self.dim
            if index not in seen or token < seen[index]:
                seen[index] = token
        raw = self.bias
        parts = []
        for index, token in seen.items():
            value = self.weights[index]
            value = value - 256 if value > 127 else value
            raw += value
            if value > 0:
                parts.append((value, token))
        parts.sort(key=lambda part: (-part[0], part[1]))
        level = 2 if raw >= self.block else 1 if raw >= self.warn else 0
        probability = 1 / (1 + math.exp(-max(min(raw * self.scale, 40), -40)))
        evidence = [token for _, token in parts if token.split(":", 1)[0] in _READABLE][:6]
        return dict(raw=raw, level=level, probability=round(probability, 4), evidence=evidence)


@lru_cache(maxsize=1)
def heads():
    path = DATA / "cortex.json"
    if not path.exists():
        return {}
    spec = json.loads(path.read_text(encoding="utf-8"))
    return {head["name"]: Head(head) for head in spec["heads"]}


def head(name):
    return heads().get(name)


def readable(evidence):
    shown = []
    for token in evidence:
        kind, _, value = token.partition(":")
        if kind == "p":
            value = value.rsplit(".", 1)[-1]
        elif kind == "pp":
            value = " + ".join(part.rsplit(".", 1)[-1] for part in value.split("|"))
        elif kind == "tld":
            value = "." + value
        elif kind == "has":
            value = {"link": "contains a link", "phone": "contains a phone number", "money": "mentions money or prizes",
                     "bang": "uses exclamation marks"}.get(value, value)
        if value not in shown:
            shown.append(value)
    return shown[:4]


def reasons(evidence):
    flags, words = [], []
    for token in evidence:
        value = readable([token])[0]
        if token.startswith("has:"):
            flags.append(value)
        elif not value.startswith("<") and '"' + value + '"' not in words:
            words.append('"' + value + '"')
    if words:
        flags.append("wording such as " + ", ".join(words[:3]))
    return flags
