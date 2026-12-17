from __future__ import annotations

import argparse
import ipaddress
import json
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from . import cortex
from .definitions import DATA

DANGEROUS = 70
SUSPICIOUS = 40
_KEYWORDS = ("login", "signin", "sign-in", "verify", "verification", "account", "secure", "update", "confirm",
             "password", "wallet", "unlock", "suspended", "billing", "invoice", "kyc", "reward", "refund", "otp")
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"})


@lru_cache(maxsize=1)
def catalog():
    data = json.loads((DATA / "brands.json").read_text(encoding="utf-8"))
    official = {domain for domains in data["brands"].values() for domain in domains}
    return data, official


def registrable(host):
    data, _ = catalog()
    labels = host.strip(".").split(".")
    for size in (3, 2):
        if len(labels) > size and ".".join(labels[-size:]) in data["suffixes"]:
            return ".".join(labels[-size - 1:])
    return ".".join(labels[-2:])


def _distance(a, b, limit):
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _normalize(label):
    return label.translate(_LEET).replace("rn", "m").replace("vv", "w").replace("-", "")


_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d",
    "ѕ": "s", "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ո": "n", "ս": "u", "օ": "o", "ν": "v",
    "ο": "o", "α": "a", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "ε": "e", "η": "n", "ϲ": "c", "ӓ": "a",
    "ı": "i", "ł": "l", "ø": "o", "ß": "b",
})


def _skeleton(text):
    folded = unicodedata.normalize("NFKD", text.lower().translate(_CONFUSABLES))
    return "".join(c for c in folded if not unicodedata.combining(c))


def _scripts(text):
    found = set()
    for char in text:
        if char.isalpha():
            name = unicodedata.name(char, "")
            found.add(name.split(" ")[0])
    return found


def official_for(domain):
    data, official = catalog()
    for brand, domains in data["brands"].items():
        if domain in domains:
            return brand
    return None


def check(url, *, use_model=True):
    data, official = catalog()
    raw = url.strip()
    findings = []
    score = 0

    def add(name, weight, detail=None):
        nonlocal score
        score += weight
        entry = dict(indicator=name, weight=weight)
        if detail:
            entry["detail"] = detail
        findings.append(entry)

    lowered = raw.lower()
    if lowered.startswith(("javascript:", "vbscript:")):
        add("script_url", 80)
        return _verdict(raw, None, score, findings)
    if lowered.startswith("data:"):
        add("data_url", 45 if "text/html" in lowered[:40] else 20)
        return _verdict(raw, None, score, findings)
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        add("malformed_url", 30)
        return _verdict(raw, None, score, findings)
    if not host:
        add("missing_host", 30)
        return _verdict(raw, None, score, findings)
    try:
        unicode_host = host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        unicode_host = host
    ascii_host = host.encode("idna").decode("ascii") if not host.isascii() else host
    domain = registrable(ascii_host.lower())
    path = unquote(parts.path + "?" + parts.query).lower()
    for blocked in data["blocked"]:
        if "/" in blocked:
            if (ascii_host + parts.path).lower().startswith(blocked):
                add("blocklisted", 100, blocked)
        elif ascii_host == blocked or ascii_host.endswith("." + blocked):
            add("blocklisted", 100, blocked)
    if domain in official or any(ascii_host.endswith("." + o) or ascii_host == o for o in official):
        return _verdict(raw, ascii_host, score, findings, brand=official_for(domain))
    try:
        ipaddress.ip_address(host.strip("[]"))
        add("ip_address_host", 30)
    except ValueError:
        pass
    if parts.username or "@" in parts.netloc:
        add("credentials_in_url", 40)
    if unicode_host != host or not host.isascii():
        scripts = _scripts(unicode_host)
        if len(scripts) > 1 or scripts - {"LATIN"}:
            add("mixed_script_hostname", 45, unicode_host)
        skeleton = _skeleton(unicode_host)
        if registrable(skeleton) in official or any(b in skeleton for b in catalog()[0]["brands"] if len(b) >= 5):
            add("homograph_of_brand", 60, registrable(skeleton))
    labels = ascii_host.lower().split(".")
    tokens = set(re.split(r"[.\-_]", ascii_host.lower())) | set(re.split(r"[/\-_.?=&]", path))
    base_label = domain.split(".")[0]
    seen_brand = None
    for brand, domains in data["brands"].items():
        in_host = brand in tokens if len(brand) <= 4 else any(brand in label for label in labels)
        if in_host:
            seen_brand = brand
            where = "brand_in_subdomain" if brand not in domain else "brand_in_domain"
            add(where, 50 if where == "brand_in_subdomain" else 45, brand)
            break
        if len(brand) >= 5 and brand in path and any(k in path for k in _KEYWORDS):
            seen_brand = brand
            add("brand_in_path", 25, brand)
            break
    if not seen_brand and len(base_label) >= 4:
        normalized = _normalize(base_label)
        for target in official:
            label = target.split(".")[0]
            if len(label) < 4 or label == base_label:
                continue
            limit = 1 if len(label) < 8 else 2
            if normalized == label or _distance(normalized, label, limit) <= limit:
                add("lookalike_domain", 55, target)
                seen_brand = official_for(target)
                break
    if not seen_brand:
        for brand in data["brands"]:
            if len(brand) >= 5 and any(brand in _normalize(label) for label in labels):
                add("disguised_brand", 55, brand)
                seen_brand = brand
                break
    if any(word in path or word in ascii_host for word in _KEYWORDS):
        add("credential_keywords", 10 if seen_brand else 5)
    if parts.scheme == "http" and seen_brand:
        add("unencrypted_brand_page", 15)
    tld = labels[-1]
    if tld in data["risky_tlds"]:
        add("risky_tld", 10, tld)
    if any(ascii_host == h or ascii_host.endswith("." + h) for h in data["hosting"]):
        add("free_hosting", 15 if seen_brand else 5)
    if domain in data["shorteners"]:
        add("url_shortener", 10)
    if len(labels) >= 5:
        add("deep_subdomains", 10, str(len(labels)))
    if unicode_host.count("-") >= 3:
        add("many_hyphens", 10)
    if len(ascii_host) > 60:
        add("long_hostname", 10)
    if re.search(r"(?:^|\.)[a-z0-9]{25,}\.", ascii_host):
        add("random_looking_label", 10)
    model = cortex.head("host") if use_model else None
    if model is not None:
        judged = model.evaluate(ascii_host.lower())
        if judged["level"]:
            add("model_phishing_host" if judged["level"] == 2 else "model_unusual_host", 30 if judged["level"] == 2 else 10,
                ", ".join(cortex.readable(judged["evidence"])) or None)
    download = path.split("?")[0]
    if any(download.endswith(ext) for ext in data["dangerous_downloads"]):
        add("executable_download", 20 if score else 5)
    return _verdict(raw, ascii_host, score, findings, brand=seen_brand)


def _verdict(url, host, score, findings, brand=None):
    level = "dangerous" if score >= DANGEROUS else "suspicious" if score >= SUSPICIOUS else "safe"
    return dict(url=url, host=host, score=score, verdict=level, impersonates=brand if level != "safe" else None,
                indicators=findings)


def main():
    parser = argparse.ArgumentParser(description="Check a link offline for phishing and impersonation.")
    parser.add_argument("url", nargs="+")
    args = parser.parse_args()
    worst = 0
    for url in args.url:
        result = check(url)
        worst = max(worst, {"safe": 0, "suspicious": 1, "dangerous": 2}[result["verdict"]])
        print(json.dumps(result))
    raise SystemExit(worst)
