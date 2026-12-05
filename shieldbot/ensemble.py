from __future__ import annotations

import argparse
import json
import math
import re
from functools import lru_cache

from . import analyst, cortex, phishing

_LEVELS = ("safe", "suspicious", "dangerous")
_SINGLE_LINK = re.compile(r"^(?:https?://)?[^\s/@]+\.[a-z]{2,}(?::\d+)?(?:[/?#]\S*)?$", re.IGNORECASE)
_LINKS = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|in|io|co|xyz|top|site|online|link|click|vip|shop|app|live|me|cc|ly)(?:/[^\s<>\"']*)?",
                    re.IGNORECASE)


@lru_cache(maxsize=1)
def fusion():
    spec = analyst.heads()
    return {kind: head["fusion"] for kind, head in spec.items() if "fusion" in head}


def fuse(kind, reflex, deep):
    plan = fusion().get(kind)
    head = cortex.head("host" if kind == "link" else kind)
    if deep is None or plan is None or head is None:
        return (reflex["level"] if reflex else 0), (reflex["probability"] if reflex else None)
    margin = plan["bias"] + plan["reflex"] * reflex["raw"] * head.scale + plan["analyst"] * deep["margin"]
    level = 2 if margin >= plan["block"] else 1 if margin >= plan["warn"] else 0
    return level, round(1 / (1 + math.exp(-max(min(margin, 40), -40))), 4)


def _model(deep, probability, level):
    info = dict(name="Qwen3.5-0.8B", parameters=873_438_784, used=deep is not None)
    if probability is not None:
        info["probability"] = probability
    info["level"] = _LEVELS[level]
    return info


def judge(text, deep=True, explain=True):
    text = text.strip()
    if not text:
        raise ValueError("Paste a link or a message to check.")
    if _SINGLE_LINK.match(text):
        return judge_link(text, deep, explain)
    return judge_message(text, deep, explain)


def _brain(deep):
    return analyst.shared() if deep else None


def judge_link(url, deep=True, explain=True):
    result = phishing.check(url)
    host = result.get("host")
    model = _brain(deep) if host else None
    official = bool(host) and phishing.registrable(host) in phishing.catalog()[1]
    if model is None or official:
        result["model"] = _model(None, None, 0)
        return result
    reflex = cortex.head("host").evaluate(host) if cortex.head("host") else None
    deep_result = model.assess("link", host)
    level, probability = fuse("link", reflex, deep_result)
    kept = [item for item in result["indicators"] if not item["indicator"].startswith("model_")]
    score = sum(item["weight"] for item in kept)
    if level:
        evidence = ", ".join(cortex.readable(reflex["evidence"])) if reflex else ""
        item = dict(indicator="model_phishing_host" if level == 2 else "model_unusual_host", weight=30 if level == 2 else 10)
        if evidence:
            item["detail"] = evidence
        kept.append(item)
        score += item["weight"]
    verdict = phishing._verdict(result["url"], host, score, kept, brand=result.get("impersonates"))
    verdict["model"] = _model(deep_result, probability, level)
    if explain and verdict["verdict"] != "safe":
        reasons = [phishing_reason(item) for item in kept][:4]
        verdict["explanation"] = model.explain("link", host, verdict["verdict"], reasons)
        verdict["advice"] = analyst.ADVICE["link"]
    return verdict


def phishing_reason(item):
    words = item["indicator"].replace("_", " ")
    return words + (" (" + item["detail"] + ")" if item.get("detail") else "")


def judge_message(text, deep=True, explain=True):
    head = cortex.head("message")
    reflex = head.evaluate(text) if head else None
    links = []
    for match in _LINKS.findall(text)[:5]:
        checked = phishing.check(match.rstrip(".,;:!?)"))
        links.append(dict(url=checked["url"], verdict=checked["verdict"], host=checked["host"], impersonates=checked["impersonates"]))
    model = _brain(deep)
    deep_result = model.assess("message", text) if model is not None else None
    level, probability = fuse("message", reflex, deep_result)
    reasons = []
    if reflex and level:
        reasons.extend(cortex.readable(reflex["evidence"]))
    worst = max((_LEVELS.index(link["verdict"]) for link in links), default=0)
    for link in links:
        if link["verdict"] != "safe":
            reasons.append("link to " + (link["host"] or link["url"]) + (" imitating " + link["impersonates"] if link["impersonates"] else ""))
    level = max(level, worst)
    result = dict(kind="message", verdict=_LEVELS[level], reasons=reasons, links=links, model=_model(deep_result, probability, level))
    if model is not None and explain and level:
        result["explanation"] = model.explain("message", text, _LEVELS[level], reasons[:4])
        result["advice"] = analyst.ADVICE["message"]
    return result


def main():
    parser = argparse.ArgumentParser(description="Check a message or link with the rules, the fast models and the on-device AI model.")
    parser.add_argument("text", nargs="+")
    parser.add_argument("--fast", action="store_true", help="skip the large model")
    parser.add_argument("--no-explain", action="store_true")
    args = parser.parse_args()
    result = judge(" ".join(args.text), deep=not args.fast, explain=not args.no_explain)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(_LEVELS.index(result["verdict"]))
