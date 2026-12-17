const byId = (id) => document.getElementById(id);
const launch = new URLSearchParams(location.hash.slice(1)).get("session");
if (launch) {
  sessionStorage.setItem("shieldbot-session", launch);
  history.replaceState(null, "", "#shield");
}
const session = sessionStorage.getItem("shieldbot-session");
const number = new Intl.NumberFormat();
const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

const ACTIONS = {
  quarantine: ["COPY IN VAULT", "red"],
  quarantine_completed: ["QUARANTINE COMPLETED", "red"],
  quarantine_failed: ["COULD NOT ISOLATE", "red"],
  process_blocked: ["PROGRAM FLAGGED", "red"],
  ransomware_blocked: ["RANSOMWARE ALERT", "red"],
  ransomware_file_restored: ["FILE ROLLED BACK", "amber"],
  suspicious: ["SUSPICIOUS FILE", "amber"],
  link_flagged: ["LINK FLAGGED", "amber"],
  message_flagged: ["MESSAGE FLAGGED", "amber"],
  restore: ["RESTORED FROM QUARANTINE", ""],
  delete: ["DELETED FROM QUARANTINE", ""],
  definitions_updated: ["DEFINITIONS UPDATED", "on"],
  definitions_loaded: ["DEFINITIONS LOADED", "on"],
  definitions_rolled_back: ["DEFINITIONS ROLLED BACK", "amber"],
  protection_started: ["PROTECTION STARTED", "on"],
  protection_stopped: ["PROTECTION STOPPED", "amber"],
  settings_changed: ["SETTINGS CHANGED", ""],
  autostart_changed: ["STARTUP CHANGED", ""],
  shutdown_requested: ["STOP REQUESTED", "amber"],
  trust_removed: ["ALLOWANCE REMOVED", ""],
  error: ["TASK ERROR", "amber"],
};
const SCAN_EVENTS = {
  started: "SCAN STARTED", summary: "SCAN COMPLETE", match: "DETECTION", incomplete: "NOT FULLY READ",
  review: "FLAGGED BY HEURISTICS", excluded: "SKIPPED", ready: "WATCH STARTED", sweep_complete: "FOLDER SWEEP DONE",
  stopped: "WATCH STOPPED", cancelled: "SCAN CANCELLED", definitions_changed: "DEFINITIONS RELOADED",
  coverage_gap: "WATCH GAP", definition_load_error: "DEFINITION ERROR", error: "TASK FAILED",
};
const LAYERS = [
  ["realtime", "REALTIME"], ["process_gate", "PROGRAM GATE"], ["ransomware", "RANSOMWARE"],
  ["canaries", "CANARIES"], ["auto_update", "UPDATES"], ["selfguard", "WATCHDOG"],
];
const TOGGLES = [
  ["realtime", "REAL-TIME FILE SHIELD", "Check selected files in watched folders and try to quarantine flagged items."],
  ["process_gate", "PROGRAM GATE", "Check newly detected programs and try to stop flagged processes. They may already be running."],
  ["ransomware", "RANSOMWARE SHIELD", "Watch for unusual file changes and try to restore files with saved versions."],
  ["canaries", "CANARY FILES", "Place hidden decoy documents in selected folders to detect unexpected changes."],
  ["auto_update", "AUTOMATIC UPDATES", "Fetch signed definition updates in the background when online."],
];

let state = null;
let view = "shield";
let resultFilter = "attention";
let quarantineFilter = "open";
let lastFeed = "";
let lastResults = "";
let busy = false;

function text(id, value) {
  const node = byId(id);
  if (node && node.textContent !== String(value)) node.textContent = value;
}

function el(tag, className, value) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined && value !== null) node.textContent = value;
  return node;
}

function notice(message) {
  text("notice", message || "");
  byId("notice").hidden = !message;
  if (message) setTimeout(() => { if (byId("notice").textContent === message) byId("notice").hidden = true; }, 6000);
}

async function api(endpoint, data) {
  if (!session) throw new Error("Open ShieldBot from its app window or the link printed in its terminal.");
  const headers = { "X-ShieldBot-Session": session };
  const options = { headers, cache: "no-store", signal: AbortSignal.timeout(endpoint === "update" ? 60000 : 8000) };
  if (data !== undefined) {
    options.method = "POST";
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  const response = await fetch("/api/" + endpoint, options);
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "ShieldBot could not complete that request.");
  return result;
}

function ago(seconds) {
  if (seconds < 60) return Math.round(seconds) + "S";
  if (seconds < 3600) return Math.round(seconds / 60) + "M";
  if (seconds < 86400) return Math.round(seconds / 3600) + "H";
  return Math.round(seconds / 86400) + "D";
}

function shortPath(path) {
  if (!path) return "";
  const parts = String(path).split(/[\\/]/);
  return parts.length > 4 ? "…/" + parts.slice(-3).join("/") : path;
}

function describe(entry) {
  if (entry.action === "quarantine") {
    return [shortPath(entry.path), (entry.signatures || [])[0] || (entry.reasons || [])[0]].filter(Boolean).join(" · ");
  }
  if (entry.action === "process_blocked") return shortPath(entry.path);
  if (entry.action === "ransomware_blocked") return `${entry.files} files touched · ${entry.restored} restored · ${(entry.processes || []).length} stopped`;
  if (entry.action === "suspicious") return shortPath(entry.path) + " · score " + entry.score;
  if (entry.action === "message_flagged") return "message judged " + entry.verdict;
  if (entry.action === "link_flagged") return entry.host + (entry.impersonates ? " · imitates " + entry.impersonates : "");
  if (entry.action?.startsWith("definitions")) return "Pack v" + entry.definition_version;
  if (entry.action === "settings_changed") return (entry.changes || []).join(", ");
  return entry.path || entry.reason || "";
}

function feedRow(entry, full) {
  const [title, tone] = ACTIONS[entry.action] || [String(entry.action || "event").replaceAll("_", " ").toUpperCase(), ""];
  const row = el("li", "clickable");
  const what = el("span", "what");
  what.append(el("b", null, title), el("span", null, describe(entry)));
  const stamp = new Date(entry.time * 1000);
  const time = el("time", null, full ? day.format(stamp) : clock.format(stamp));
  time.dateTime = stamp.toISOString();
  row.append(el("i", "led " + tone), what, time);
  row.addEventListener("click", () => detail(title, entry.path || "", entry, []));
  return row;
}

function empty(title, body) {
  const box = el("div", "empty");
  box.append(el("strong", null, title), el("span", null, body));
  return box;
}

function detail(title, path, data, actions) {
  text("detail-title", title);
  text("detail-path", path || "");
  const reasons = (data.reasons || data.verdict?.reasons || []).map((r) => typeof r === "string" ? r : r.indicator);
  byId("detail-reasons").replaceChildren(...reasons.slice(0, 12).map((r) => el("li", null, r.replaceAll("_", " "))));
  const { id, hash, prev, ...rest } = data;
  text("detail-data", JSON.stringify(rest, null, 2));
  byId("detail-actions").replaceChildren(...actions);
  byId("detail").showModal();
}

function renderShield(guard) {
  const settings = guard?.settings || {};
  const healthy = Boolean(guard?.protected);
  const recent = (state.journal || []).find((e) => ["quarantine", "process_blocked", "ransomware_blocked"].includes(e.action)
    && Date.now() / 1000 - e.time < 300);
  const title = byId("hero-title");
  if (!guard) {
    text("hero-line-1", "SCANNER");
    text("hero-line-2", "ONLY.");
    text("hero-lead", "This window runs on-demand scans only. Start ShieldBot normally to enable background monitoring.");
  } else if (recent) {
    text("hero-line-1", "SECURITY");
    text("hero-line-2", "EVENT.");
    text("hero-lead", (ACTIONS[recent.action] || ["Security event"])[0].toLowerCase().replace(/^./, (c) => c.toUpperCase()) + ": " + describe(recent));
  } else if (healthy) {
    text("hero-line-1", "MONITOR");
    text("hero-line-2", "ACTIVE.");
    text("hero-lead", "ShieldBot watches selected folders. Files can open before a check finishes. Recovery depends on available versions, so keep separate backups.");
  } else {
    text("hero-line-1", "PROTECTION");
    text("hero-line-2", "REDUCED.");
    text("hero-lead", guard.state?.realtime_error || "One or more shields are switched off. Turn them back on in Settings.");
  }
  title.classList.toggle("ok", healthy && !recent);
  const live = byId("live");
  live.className = "live " + (!guard ? "warn" : recent ? "bad" : healthy ? "ok" : "warn");
  text("live-text", !guard ? "SCANNER" : recent ? "THREAT" : healthy ? "MONITORING" : "REDUCED");
  text("platform-code", state.platform === "win32" ? "WIN" : "LNX");
  text("uptime", guard ? "UPTIME " + ago(guard.uptime) : "NO GUARD");
  const counters = guard?.counters || {};
  text("t-scanned", number.format((counters.scanned || 0) + (state.counts.files || 0)));
  const stopped = (counters.quarantined || 0) + (counters.blocked || 0);
  text("t-blocked", number.format(stopped));
  byId("t-blocked").parentElement.classList.toggle("alert", stopped > 0);
  text("t-blocked-sub", number.format(guard?.quarantine || 0) + " IN QUARANTINE");
  text("t-defs", "V" + state.definitions);
  text("t-defs-sub", number.format(state.signatures) + " INDICATORS");
  text("t-backup", number.format(guard?.backup?.files || 0));
  text("t-backup-sub", guard ? (guard.backup.bytes / 1048576).toFixed(1) + " MB VERSIONED" : "LOCAL VERSIONS");
  const layers = LAYERS.map(([key, label]) => [label, key === "selfguard" ? Boolean(guard) : Boolean(settings[key])]);
  const active = layers.filter(([, on]) => on).length;
  text("layer-count", active);
  if (state.ai) text("ai-pill", state.ai.installed ? "QWEN3.5-0.8B · READY" : "FAST MODELS · AI PACK NOT INSTALLED");
  text("layers-summary", `${active}/${layers.length} ACTIVE`);
  const glyphs = byId("glyphs");
  if (glyphs.children.length !== 24) glyphs.replaceChildren(...Array.from({ length: 24 }, () => el("i")));
  [...glyphs.children].forEach((cell, index) => {
    const [, on] = layers[Math.floor(index / 4)];
    cell.className = on ? "on" : "off";
  });
  const legend = layers.map(([label, on]) => `${on ? "■" : "□"} ${label}`).join("   ");
  text("glyph-legend", legend);
  text("engine-mode", guard?.process_gate?.active ? "PROGRAM GATE ARMED" : "LOCAL ENGINE");
  const feed = (state.journal || []).slice(0, 8);
  const key = feed.map((e) => e.seq ?? e.time).join(",");
  if (key !== lastFeed) {
    lastFeed = key;
    byId("feed").replaceChildren(...(feed.length ? feed.map((e) => feedRow(e, false)) :
      [empty("ALL QUIET", "Detections, blocks and updates will appear here as they happen.")]));
    const chips = feed.slice(0, 6).map((e) => {
      const chip = el("span", "chip");
      chip.append(el("i", "led " + ((ACTIONS[e.action] || [])[1] || "")), el("b", null, (ACTIONS[e.action] || [e.action])[0]),
        el("time", null, ago(Date.now() / 1000 - e.time) + " AGO"));
      return chip;
    });
    byId("ticker").replaceChildren(...chips);
  }
  const watching = guard?.state?.watching || [];
  const items = watching.map((folder) => el("li", null, shortPath(folder)));
  if (byId("watching").children.length !== items.length) byId("watching").replaceChildren(...items);
  text("scope-state", state.jobs.scan ? "SCANNING" : guard?.state?.sweep === "running" ? "SWEEPING" : guard ? "WATCHING" : "IDLE");
  const count = guard?.quarantine || 0;
  text("nav-quarantine", count);
  byId("nav-quarantine").hidden = !count;
}

function renderScan() {
  const scan = state.jobs.scan;
  const watch = state.jobs.watch;
  byId("progress-line").hidden = !scan;
  byId("scan-progress").hidden = !scan;
  byId("scan-cancel").hidden = !scan;
  text("scan-progress-text", scan ? (scan.status === "stopping" ? "STOPPING… " : "SCANNING ") + scan.path : "");
  text("scan-state", scan ? "RUNNING" : watch ? "WATCHING" : "READY");
  text("watch-toggle", watch ? "STOP WATCHING" : "WATCH THIS FOLDER");
  document.querySelectorAll('[data-action="full"], [data-action="quick"]').forEach((b) => { b.disabled = Boolean(scan); });
  const counts = state.counts;
  text("s-files", number.format(counts.files || 0));
  text("s-members", number.format(counts.members || 0) + " ARCHIVE MEMBERS");
  text("s-matches", number.format(counts.matches || 0));
  text("s-reviews", number.format(counts.reviews || 0));
  text("s-incomplete", number.format(counts.incomplete || 0));
  const important = new Set(["match", "review", "error", "coverage_gap", "definition_load_error", "summary"]);
  const events = state.events.filter((e) => resultFilter === "all" || important.has(e.type)).slice(0, 150);
  const key = resultFilter + events.map((e) => e.id).join(",");
  if (key === lastResults) return;
  lastResults = key;
  if (!events.length) {
    byId("results").replaceChildren(empty("NOTHING TO REVIEW", "Run a scan to see detections here."));
    return;
  }
  byId("results").replaceChildren(...events.map((event) => {
    const row = el("li", "clickable");
    const what = el("span", "what");
    let summary = event.members?.length ? [event.path, ...event.members].join(" › ") : event.path || event.root || event.reason || "";
    if (event.type === "summary") summary = `${number.format(event.files)} files · ${event.matches} detections · ${event.incomplete} incomplete`;
    if (event.type === "review" && event.indicators) summary = shortPath(event.path) + " · " + event.indicators.slice(0, 3).join(", ");
    what.append(el("b", null, SCAN_EVENTS[event.type] || event.type), el("span", null, summary));
    const tone = event.type === "match" ? "red" : event.type === "review" ? "amber" : event.type === "summary" ? "on" : "";
    row.append(el("i", "led " + tone), what, el("time", null, clock.format(new Date(event.time * 1000))));
    row.addEventListener("click", () => {
      const actions = [];
      if ((event.type === "match" || event.type === "review") && !event.members?.length && state.guard) {
        const isolate = el("button", "button red", "QUARANTINE FILE");
        isolate.type = "button";
        isolate.addEventListener("click", async () => {
          try {
            await api("isolate", { path: event.path });
            byId("detail").close();
            notice("Copy saved. Check Quarantine for the original file’s status.");
          } catch (error) {
            notice(error.message);
          }
        });
        actions.push(isolate);
      }
      detail(SCAN_EVENTS[event.type] || event.type, event.path, event, actions);
    });
    return row;
  }));
}

async function renderQuarantine() {
  if (!state?.guard) {
    byId("quarantine-list").replaceChildren(empty("UNAVAILABLE", "Quarantine needs real-time protection running."));
    return;
  }
  const { items } = await api("quarantine", { all: quarantineFilter === "all" });
  text("q-count", items.length + (items.length === 1 ? " ITEM" : " ITEMS"));
  if (!items.length) {
    byId("quarantine-list").replaceChildren(empty("VAULT EMPTY", "Nothing has been quarantined."));
  } else {
    byId("quarantine-list").replaceChildren(...items.map((item) => {
      const card = el("article", "card" + (["quarantined", "locked"].includes(item.status) ? " threat" : ""));
      const head = el("header");
      const name = String(item.path).split(/[\\/]/).pop();
      head.append(el("span", "pill mono " + (item.status === "quarantined" ? "bad" : "ghost"), item.status.toUpperCase()),
        el("time", "mono", day.format(new Date(item.detected * 1000))));
      const tags = el("div", "tags");
      for (const sig of item.verdict.signatures || []) tags.append(el("span", "sig", sig));
      for (const reason of (item.verdict.reasons || []).slice(0, 5)) tags.append(el("span", null, reason.indicator.replaceAll("_", " ")));
      const why = el("p", "lead small", explain(item.verdict));
      const actions = el("div", "actions");
      if (["quarantined", "locked"].includes(item.status)) {
        const restore = el("button", "button small", "RESTORE");
        restore.addEventListener("click", async () => {
          if (!confirm(`Restore ${name}? ShieldBot will allow this exact file from now on.`)) return;
          try {
            const result = await api("restore", { id: item.id });
            notice("Restored to " + result.path);
            renderQuarantine();
          } catch (error) {
            notice(error.message);
          }
        });
        const remove = el("button", "button small danger", "DELETE");
        remove.addEventListener("click", async () => {
          if (!confirm(`Delete ${name} permanently?`)) return;
          try {
            await api("delete", { id: item.id });
            renderQuarantine();
          } catch (error) {
            notice(error.message);
          }
        });
        actions.append(restore, remove);
      }
      card.append(head, el("h3", null, name), el("p", "path", item.path), tags, why, el("p", "path", "SHA-256 " + item.sha256), actions);
      return card;
    }));
  }
  const allowed = await api("allowed", {});
  byId("allowed-list").replaceChildren(...(allowed.items.length ? allowed.items.map((item) => {
    const row = el("li");
    const what = el("span", "what");
    what.append(el("b", null, item.note || "ALLOWED"), el("span", null, item.sha256));
    const revoke = el("button", "button small", "REVOKE");
    revoke.addEventListener("click", async () => {
      await api("trust", { sha256: item.sha256 });
      renderQuarantine();
    });
    row.append(el("i", "led on"), what, revoke);
    return row;
  }) : [empty("NONE", "Files you restore from quarantine are listed here.")]));
}

function explain(verdict) {
  if (verdict.signatures?.length) return "Matched a known threat signature in ShieldBot's definitions.";
  const top = (verdict.reasons || []).filter((r) => r.weight > 0).sort((a, b) => b.weight - a.weight)[0];
  const words = {
    ransomware_behavior: "Flagged after a burst of changes to personal files. Check Activity for the response.",
    auto_executing_macro: "A document macro that runs on open and launches other programs.",
    process_injection: "Can write code into other running programs.",
    executable_disguised_as_document: "A program pretending to be a document or picture.",
    double_extension: "Hides a program behind a document extension.",
    download_and_execute: "Downloads and runs code from the internet.",
    amsi_bypass: "Tries to switch off Windows script scanning.",
    shadow_copy_deletion: "Deletes Windows recovery snapshots, a ransomware tactic.",
    reverse_shell: "Opens a remote control channel to another computer.",
    quarantined_by_user: "You quarantined this file.",
  };
  return words[top?.indicator] || `Scored ${verdict.score} on ShieldBot's layered analysis.`;
}

async function renderJournal() {
  if (!state?.guard) {
    byId("journal").replaceChildren(empty("UNAVAILABLE", "The journal needs real-time protection running."));
    return;
  }
  const { entries, integrity } = await api("journal", { limit: 400 });
  const badge = byId("integrity");
  badge.className = "pill mono " + (integrity.valid ? "ok" : "bad");
  badge.replaceChildren(el("i", "led " + (integrity.valid ? "on" : "red")),
    document.createTextNode(integrity.valid ? `CHAIN VERIFIED · ${number.format(integrity.entries)} ENTRIES` : `CHAIN BROKEN AT #${integrity.broken_at}`));
  byId("journal").replaceChildren(...(entries.length ? entries.map((e) => feedRow(e, true)) : [empty("EMPTY", "Nothing has been recorded yet.")]));
  byId("export").onclick = () => {
    const blob = new Blob([entries.slice().reverse().map((e) => JSON.stringify(e)).join("\n") + "\n"], { type: "application/x-ndjson" });
    const link = el("a");
    link.href = URL.createObjectURL(blob);
    link.download = "shieldbot-journal.jsonl";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
}

function renderSettings() {
  const guard = state.guard;
  text("version", "V" + state.version);
  const toggles = byId("toggles");
  if (!toggles.children.length) {
    toggles.replaceChildren(...TOGGLES.map(([key, title, body]) => {
      const label = el("label", "toggle");
      const input = el("input");
      input.type = "checkbox";
      input.dataset.setting = key;
      input.addEventListener("change", async () => {
        try {
          await api("settings", { changes: { [key]: input.checked } });
          await refresh();
        } catch (error) {
          input.checked = !input.checked;
          notice(error.message);
        }
      });
      label.append(el("b", null, title), el("span", null, body), input);
      return label;
    }));
  }
  toggles.querySelectorAll("input").forEach((input) => {
    input.disabled = !guard;
    if (guard && document.activeElement !== input) input.checked = Boolean(guard.settings[input.dataset.setting]);
  });
  const folders = guard?.settings?.protected || [];
  const list = byId("folders");
  if (list.dataset.key !== folders.join("|")) {
    list.dataset.key = folders.join("|");
    list.replaceChildren(...folders.map((folder) => {
      const row = el("li", null);
      row.append(el("span", null, folder));
      const remove = el("button", "button small", "REMOVE");
      remove.addEventListener("click", () => saveFolders(folders.filter((f) => f !== folder)));
      row.append(remove);
      return row;
    }));
  }
  const latency = guard?.latency || {};
  facts("definition-facts", [
    ["PACK", "V" + state.definitions],
    ["INDICATORS", number.format(state.signatures)],
    ["LAST CHECK", guard?.state?.last_update ? day.format(new Date(guard.state.last_update * 1000)) : "NOT YET"],
    ["LAST ERROR", guard?.state?.last_update_error || "NONE"],
    ["TIME TO PROTECTION", latency.rules ? `${ago(latency.median_seconds)} MEDIAN · ${latency.rules} RULES` : "NO DATA YET"],
  ]);
  facts("system-facts", [
    ["PLATFORM", state.platform === "win32" ? "WINDOWS" : "LINUX"],
    ["PROGRAM GATE", guard?.process_gate?.active ? `${number.format(guard.process_gate.checked)} CHECKED` : "OFF"],
    ["BACKUP STORE", guard ? `${(guard.backup.bytes / 1048576).toFixed(1)} / ${(guard.backup.quota / 1073741824).toFixed(0)} GB` : "—"],
    ["SWEEP", (guard?.state?.sweep || "—").toUpperCase()],
    ["WATCHING", number.format((guard?.state?.watching || []).length) + " FOLDERS"],
  ]);
}

function facts(id, rows) {
  const key = JSON.stringify(rows);
  const node = byId(id);
  if (node.dataset.key === key) return;
  node.dataset.key = key;
  node.replaceChildren(...rows.flatMap(([k, v]) => [el("dt", null, k), el("dd", null, v)]));
}

async function saveFolders(folders) {
  try {
    await api("settings", { changes: { protected: folders } });
    await refresh();
  } catch (error) {
    notice(error.message);
  }
}

function route() {
  const wanted = location.hash.slice(1);
  view = ["shield", "scan", "quarantine", "activity", "web", "settings"].includes(wanted) ? wanted : "shield";
  document.querySelectorAll(".view").forEach((section) => { section.hidden = section.id !== "view-" + view; });
  document.querySelectorAll("[data-view]").forEach((link) => {
    if (link.dataset.view === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  if (view === "quarantine") renderQuarantine().catch((error) => notice(error.message));
  if (view === "activity") renderJournal().catch((error) => notice(error.message));
  window.scrollTo({ top: 0 });
}

async function refresh() {
  try {
    state = await api("state");
    byId("notice").dataset.offline = "";
    renderShield(state.guard);
    renderScan();
    renderSettings();
  } catch (error) {
    byId("live").className = "live bad";
    text("live-text", "OFFLINE");
    notice(session ? "Reconnecting to ShieldBot…" : error.message);
  }
}

async function run(endpoint, data, success) {
  if (busy) return;
  busy = true;
  try {
    const result = await api(endpoint, data);
    if (success) notice(success(result));
    await refresh();
  } catch (error) {
    notice(error.message);
  } finally {
    busy = false;
  }
}

document.querySelectorAll("[data-action]").forEach((button) => {
  button.addEventListener("click", () => {
    const action = button.dataset.action;
    if (action === "full") run("full", {}, () => "Full scan started.");
    if (action === "quick") {
      location.hash = "#scan";
      run("scan", { path: state?.default_path || "" }, () => "Scanning " + (state?.default_path || "") + ".");
    }
    if (action === "update") run("update", {}, (r) => "Definitions are at version " + r.definition_version + ".");
  });
});
document.querySelectorAll("[data-goto]").forEach((button) => {
  button.addEventListener("click", () => { location.hash = "#" + button.dataset.goto; });
});
byId("scan-form").addEventListener("submit", (event) => {
  event.preventDefault();
  run("scan", { path: byId("scan-path").value.trim() }, () => "Scan started.");
});
byId("scan-cancel").addEventListener("click", () => run("cancel", {}));
byId("watch-toggle").addEventListener("click", () => {
  if (state?.jobs.watch) run("stop", {});
  else run("watch", { path: byId("scan-path").value.trim() || state?.default_path }, () => "Watching folder.");
});
document.querySelectorAll("[data-filter]").forEach((button) => {
  button.addEventListener("click", () => {
    resultFilter = button.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
    lastResults = "";
    renderScan();
  });
});
document.querySelectorAll("[data-qfilter]").forEach((button) => {
  button.addEventListener("click", () => {
    quarantineFilter = button.dataset.qfilter;
    document.querySelectorAll("[data-qfilter]").forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
    renderQuarantine().catch((error) => notice(error.message));
  });
});
byId("link-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = byId("ask-button");
  button.disabled = true;
  button.textContent = "THINKING…";
  try {
    const result = await api("ask", { text: byId("link").value });
    const box = byId("link-result");
    box.hidden = false;
    box.className = "link-result " + result.verdict;
    text("link-verdict", result.verdict.toUpperCase() + ".");
    if (result.kind === "message") {
      text("link-host", "MESSAGE" + (result.links.length ? " · " + result.links.length + " LINK" + (result.links.length > 1 ? "S" : "") + " CHECKED" : ""));
    } else {
      text("link-host", (result.host || result.url) + (result.impersonates ? " · imitates " + result.impersonates.toUpperCase() : "") + " · score " + result.score);
    }
    const model = result.model || {};
    const risk = { safe: "LOW", suspicious: "ELEVATED", dangerous: "HIGH" }[result.verdict];
    text("ai-line", (model.used ? "QWEN3.5-0.8B ON THIS DEVICE" : "FAST MODELS ONLY · INSTALL THE AI MODEL FOR A DEEPER CHECK") + " · RISK " + risk);
    byId("ai-explanation").hidden = !result.explanation;
    text("ai-explanation", result.explanation || "");
    byId("ai-advice").hidden = !result.advice;
    text("ai-advice", result.advice || "");
    const reasons = result.kind === "message"
      ? result.reasons.map((reason) => ({ indicator: reason }))
      : result.indicators;
    byId("link-reasons").replaceChildren(...(reasons.length ? reasons : [{ indicator: "no_warning_signs" }])
      .map((i) => el("li", null, i.indicator.replaceAll("_", " ") + (i.detail ? " — " + i.detail : ""))));
  } catch (error) {
    notice(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "CHECK ↗";
  }
});
byId("folder-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = byId("folder").value.trim();
  if (!value || !state?.guard) return;
  byId("folder").value = "";
  saveFolders([...state.guard.settings.protected, value]);
});
byId("rollback").addEventListener("click", () => {
  if (confirm("Roll back to the previous definition pack? The current version will not be installed again.")) {
    run("rollback", {}, (r) => `Rolled back v${r.rolled_back}. Now on v${r.definition_version}.`);
  }
});
byId("autostart").addEventListener("click", async () => {
  try {
    const current = await api("autostart", {});
    await api("autostart", { enabled: !current.enabled });
    notice(current.enabled ? "ShieldBot will no longer start with this device." : "ShieldBot will start when you sign in.");
    updateAutostart();
  } catch (error) {
    notice(error.message);
  }
});
async function updateAutostart() {
  if (!state?.guard) return;
  try {
    const current = await api("autostart", {});
    text("autostart", current.enabled ? "STARTS WITH DEVICE ✓" : "START WITH THIS DEVICE");
  } catch {}
}
byId("quit").addEventListener("click", () => {
  if (confirm("Stop ShieldBot monitoring? Start ShieldBot again to resume background checks.")) {
    run("quit", {}, () => "Protection stopped.");
  }
});

function drawScope(time) {
  const canvas = byId("scope");
  const { width, height } = canvas.getBoundingClientRect();
  if (width && height && !byId("view-shield").hidden) {
    const ratio = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(width * ratio)) {
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const cx = width / 2;
    const cy = height / 2;
    const radius = Math.min(width, height) * 0.44;
    const sweep = (time / 2600) % 1 * Math.PI * 2;
    const alert = byId("live").classList.contains("bad");
    for (let ring = 1; ring <= 7; ring++) {
      const r = radius * ring / 7;
      const count = Math.round(r / 5);
      for (let i = 0; i < count; i++) {
        const angle = i / count * Math.PI * 2;
        let delta = (sweep - angle) % (Math.PI * 2);
        if (delta < 0) delta += Math.PI * 2;
        const glow = Math.max(0, 1 - delta / 1.6);
        ctx.fillStyle = glow > 0.02 ? (alert ? `rgba(255,45,45,${0.2 + glow * 0.8})` : `rgba(255,255,255,${0.15 + glow * 0.85})`) : "#1e1e1e";
        ctx.beginPath();
        ctx.arc(cx + Math.cos(angle) * r, cy + Math.sin(angle) * r, ring === 7 ? 1.6 : 1.3, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.fillStyle = alert ? "#ff2d2d" : "#fff";
    ctx.beginPath();
    ctx.arc(cx, cy, 4, 0, Math.PI * 2);
    ctx.fill();
  }
  requestAnimationFrame(drawScope);
}

window.addEventListener("hashchange", route);
route();
requestAnimationFrame(drawScope);
(async function poll() {
  await refresh();
  if (view === "settings") updateAutostart();
  if (session) setTimeout(poll, 1000);
}());
