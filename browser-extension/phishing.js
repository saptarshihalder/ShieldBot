const DANGEROUS = 70;
const SUSPICIOUS = 40;
const KEYWORDS = ["login", "signin", "sign-in", "verify", "verification", "account", "secure", "update", "confirm",
  "password", "wallet", "unlock", "suspended", "billing", "invoice", "kyc", "reward", "refund", "otp"];
const LEET = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s" };
const CONFUSABLES = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d",
  "ѕ": "s", "ӏ": "l", "һ": "h", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ո": "n", "ս": "u", "օ": "o", "ν": "v",
  "ο": "o", "α": "a", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "ε": "e", "η": "n", "ϲ": "c", "ӓ": "a",
  "ı": "i", "ł": "l", "ø": "o", "ß": "b",
};

let catalog;
let model;
const READABLE = new Set(["w", "sub", "parent", "tld", "b", "p", "pp", "has"]);

function fnv(text) {
  let value = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(text)) value = Math.imul(value ^ byte, 0x01000193) >>> 0;
  return value >>> 0;
}

function hostTokens(input) {
  let host = input.toLowerCase().replace(/^\.+|\.+$/g, "");
  if (host.startsWith("www.")) host = host.slice(4);
  const labels = host.split(".");
  const bucket = (value, step, cap) => String(Math.min(Math.floor(value / step), cap));
  const tokens = new Set([
    "len:" + bucket([...host].length, 6, 12), "labels:" + Math.min(labels.length, 7),
    "digits:" + bucket((host.match(/[0-9]/g) || []).length, 2, 6), "hyphens:" + Math.min((host.match(/-/g) || []).length, 5),
    "tld:" + labels[labels.length - 1],
  ]);
  const framed = "^" + host + "$";
  for (const size of [3, 4, 5]) {
    for (let start = 0; start + size <= framed.length; start++) tokens.add("c:" + framed.slice(start, start + size));
  }
  for (const piece of host.split(/[.\-_]/)) if (piece) tokens.add("w:" + piece);
  if (labels.length > 2) {
    tokens.add("sub:" + labels[0]);
    tokens.add("parent:" + labels.slice(-2).join("."));
  }
  return tokens;
}

async function loadModel() {
  if (model !== undefined) return model;
  try {
    const response = await fetch(chrome.runtime.getURL("cortex.json"));
    const spec = (await response.json()).heads.find((head) => head.name === "host");
    const raw = atob(spec.weights);
    const weights = new Int8Array(raw.length);
    for (let i = 0; i < raw.length; i++) weights[i] = raw.charCodeAt(i) << 24 >> 24;
    model = { ...spec, weights };
  } catch (error) {
    model = null;
  }
  return model;
}

function judgeHost(head, host) {
  const seen = new Map();
  for (const token of hostTokens(host)) {
    const index = fnv(token) % head.dim;
    if (!seen.has(index) || token < seen.get(index)) seen.set(index, token);
  }
  let raw = head.bias;
  const parts = [];
  for (const [index, token] of seen) {
    raw += head.weights[index];
    if (head.weights[index] > 0) parts.push([head.weights[index], token]);
  }
  parts.sort((a, b) => b[0] - a[0] || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const evidence = parts.map((part) => part[1]).filter((token) => READABLE.has(token.split(":")[0])).slice(0, 6);
  const shown = [];
  for (const token of evidence) {
    const [kind, ...rest] = token.split(":");
    let value = rest.join(":");
    if (kind === "tld") value = "." + value;
    if (!shown.includes(value)) shown.push(value);
  }
  return { raw, level: raw >= head.block ? 2 : raw >= head.warn ? 1 : 0, evidence: shown.slice(0, 4) };
}

async function loadCatalog() {
  if (catalog) return catalog;
  const response = await fetch(chrome.runtime.getURL("brands.json"));
  const data = await response.json();
  const official = new Set(Object.values(data.brands).flat());
  catalog = { data, official };
  return catalog;
}

function registrable(host, data) {
  const labels = host.replace(/\.$/, "").split(".");
  for (const size of [3, 2]) {
    if (labels.length > size && data.suffixes.includes(labels.slice(-size).join("."))) {
      return labels.slice(-size - 1).join(".");
    }
  }
  return labels.slice(-2).join(".");
}

function distance(a, b, limit) {
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let previous = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current.push(Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)));
    }
    if (Math.min(...current) > limit) return limit + 1;
    previous = current;
  }
  return previous[b.length];
}

function normalize(label) {
  return [...label].map((c) => LEET[c] || c).join("").replaceAll("rn", "m").replaceAll("vv", "w").replaceAll("-", "");
}

function skeleton(text) {
  return [...text.toLowerCase()].map((c) => CONFUSABLES[c] || c).join("").normalize("NFKD").replace(/[̀-ͯ]/g, "");
}

function officialFor(domain, data) {
  for (const [brand, domains] of Object.entries(data.brands)) {
    if (domains.includes(domain)) return brand;
  }
  return null;
}

function decodeHost(host) {
  try {
    const url = new URL("http://" + host);
    return url.hostname;
  } catch {
    return host;
  }
}

function punycodeToUnicode(host) {
  if (!host.includes("xn--")) return host;
  return host.split(".").map((label) => {
    if (!label.startsWith("xn--")) return label;
    try {
      return decodePunycode(label.slice(4));
    } catch {
      return label;
    }
  }).join(".");
}

function decodePunycode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  let n = 128, i = 0, bias = 72;
  const output = [];
  let basic = input.lastIndexOf("-");
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) output.push(input.charCodeAt(j));
  const adapt = (delta, points, first) => {
    let k = 0;
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / points);
    for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
    return Math.floor(k + (base - tMin + 1) * delta / (delta + skew));
  };
  for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
    const oldi = i;
    for (let w = 1, k = base; ; k += base) {
      const code = input.charCodeAt(index++);
      const digit = code - 48 < 10 ? code - 22 : code - 65 < 26 ? code - 65 : code - 97 < 26 ? code - 97 : base;
      if (digit >= base) throw new Error("bad punycode");
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    bias = adapt(i - oldi, output.length + 1, oldi === 0);
    n += Math.floor(i / (output.length + 1));
    i %= output.length + 1;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

function scripts(text) {
  const found = new Set();
  for (const char of text) {
    if (/\p{Script=Latin}/u.test(char)) found.add("LATIN");
    else if (/\p{Script=Cyrillic}/u.test(char)) found.add("CYRILLIC");
    else if (/\p{Script=Greek}/u.test(char)) found.add("GREEK");
    else if (/\p{Script=Armenian}/u.test(char)) found.add("ARMENIAN");
    else if (/\p{L}/u.test(char)) found.add("OTHER");
  }
  return found;
}

function verdict(url, host, score, indicators, brand) {
  const level = score >= DANGEROUS ? "dangerous" : score >= SUSPICIOUS ? "suspicious" : "safe";
  return { url, host, score, verdict: level, impersonates: level === "safe" ? null : brand || null, indicators };
}

async function checkUrl(input) {
  const { data, official } = await loadCatalog();
  let raw = String(input).trim();
  const indicators = [];
  let score = 0;
  const add = (indicator, weight, detail) => {
    score += weight;
    indicators.push(detail ? { indicator, weight, detail } : { indicator, weight });
  };
  const lowered = raw.toLowerCase();
  if (lowered.startsWith("javascript:") || lowered.startsWith("vbscript:")) {
    add("script_url", 80);
    return verdict(raw, null, score, indicators);
  }
  if (lowered.startsWith("data:")) {
    add("data_url", lowered.slice(0, 40).includes("text/html") ? 45 : 20);
    return verdict(raw, null, score, indicators);
  }
  if (!raw.includes("://")) raw = "http://" + raw;
  let parts;
  try {
    parts = new URL(raw);
  } catch {
    add("malformed_url", 30);
    return verdict(raw, null, score, indicators);
  }
  if (!["http:", "https:"].includes(parts.protocol)) return verdict(raw, null, 0, indicators);
  const host = decodeHost(parts.hostname).replace(/\.$/, "").toLowerCase();
  if (!host) {
    add("missing_host", 30);
    return verdict(raw, null, score, indicators);
  }
  const unicodeHost = punycodeToUnicode(host);
  const domain = registrable(host, data);
  let path = parts.pathname + "?" + parts.search.slice(1);
  try {
    path = decodeURIComponent(path).toLowerCase();
  } catch {
    path = path.toLowerCase();
  }
  for (const blocked of data.blocked) {
    if (blocked.includes("/")) {
      if ((host + parts.pathname).toLowerCase().startsWith(blocked)) add("blocklisted", 100, blocked);
    } else if (host === blocked || host.endsWith("." + blocked)) {
      add("blocklisted", 100, blocked);
    }
  }
  if (official.has(domain) || [...official].some((o) => host === o || host.endsWith("." + o))) {
    return verdict(raw, host, score, indicators, officialFor(domain, data));
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) add("ip_address_host", 30);
  if (parts.username || parts.password) add("credentials_in_url", 40);
  if (unicodeHost !== host) {
    const found = scripts(unicodeHost);
    if (found.size > 1 || [...found].some((s) => s !== "LATIN")) add("mixed_script_hostname", 45, unicodeHost);
    const shape = skeleton(unicodeHost);
    if (official.has(registrable(shape, data)) || Object.keys(data.brands).some((b) => b.length >= 5 && shape.includes(b))) {
      add("homograph_of_brand", 60, registrable(shape, data));
    }
  }
  const labels = host.split(".");
  const tokens = new Set([...host.split(/[.\-_]/), ...path.split(/[/\-_.?=&]/)]);
  const baseLabel = domain.split(".")[0];
  let seenBrand = null;
  for (const brand of Object.keys(data.brands)) {
    const inHost = brand.length <= 4 ? tokens.has(brand) : labels.some((label) => label.includes(brand));
    if (inHost) {
      seenBrand = brand;
      const where = domain.includes(brand) ? "brand_in_domain" : "brand_in_subdomain";
      add(where, where === "brand_in_subdomain" ? 50 : 45, brand);
      break;
    }
    if (brand.length >= 5 && path.includes(brand) && KEYWORDS.some((k) => path.includes(k))) {
      seenBrand = brand;
      add("brand_in_path", 25, brand);
      break;
    }
  }
  if (!seenBrand && baseLabel.length >= 4) {
    const normalized = normalize(baseLabel);
    for (const target of official) {
      const label = target.split(".")[0];
      if (label.length < 4 || label === baseLabel) continue;
      const limit = label.length < 8 ? 1 : 2;
      if (normalized === label || distance(normalized, label, limit) <= limit) {
        add("lookalike_domain", 55, target);
        seenBrand = officialFor(target, data);
        break;
      }
    }
  }
  if (!seenBrand) {
    for (const brand of Object.keys(data.brands)) {
      if (brand.length >= 5 && labels.some((label) => normalize(label).includes(brand))) {
        add("disguised_brand", 55, brand);
        seenBrand = brand;
        break;
      }
    }
  }
  if (KEYWORDS.some((word) => path.includes(word) || host.includes(word))) add("credential_keywords", seenBrand ? 10 : 5);
  if (parts.protocol === "http:" && seenBrand) add("unencrypted_brand_page", 15);
  const tld = labels[labels.length - 1];
  if (data.risky_tlds.includes(tld)) add("risky_tld", 10, tld);
  if (data.hosting.some((h) => host === h || host.endsWith("." + h))) add("free_hosting", seenBrand ? 15 : 5);
  if (data.shorteners.includes(domain)) add("url_shortener", 10);
  if (labels.length >= 5) add("deep_subdomains", 10, String(labels.length));
  if ((unicodeHost.match(/-/g) || []).length >= 3) add("many_hyphens", 10);
  if (host.length > 60) add("long_hostname", 10);
  if (/(^|\.)[a-z0-9]{25,}\./.test(host)) add("random_looking_label", 10);
  const head = await loadModel();
  if (head) {
    const judged = judgeHost(head, host);
    if (judged.level) {
      add(judged.level === 2 ? "model_phishing_host" : "model_unusual_host", judged.level === 2 ? 30 : 10,
        judged.evidence.join(", ") || undefined);
    }
  }
  const download = path.split("?")[0];
  if (data.dangerous_downloads.some((ext) => download.endsWith(ext))) add("executable_download", score ? 20 : 5);
  return verdict(raw, host, score, indicators, seenBrand);
}

function dangerousFilename(name) {
  const lower = (name || "").toLowerCase();
  if (lower.includes("‮")) return "right_to_left_override_name";
  const parts = lower.split(/[\\/]/).pop().split(".");
  if (parts.length >= 3) {
    const last = "." + parts[parts.length - 1];
    const before = "." + parts[parts.length - 2];
    const executables = [".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".vbs", ".hta", ".lnk", ".ps1", ".msi"];
    const documents = [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".zip"];
    if (executables.includes(last) && documents.includes(before)) return "double_extension";
  }
  return null;
}

if (typeof globalThis !== "undefined") {
  globalThis.ShieldBotLinks = { checkUrl, dangerousFilename, loadCatalog, loadModel, judgeHost };
}
