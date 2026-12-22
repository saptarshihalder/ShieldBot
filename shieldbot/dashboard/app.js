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

function resultRow() {
  const row = el("li", "clickable");
  row.tabIndex = 0;
  row.setAttribute("role", "button");
  row.addEventListener("keydown", event => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      row.click();
    }
  });
  return row;
}

function feedRow(entry) {
  const [title, tone] = ACTIONS[entry.action] || [String(entry.action || "event").replaceAll("_", " ").toUpperCase(), ""];
  const row = resultRow();
  const what = el("span", "what");
  what.append(el("b", null, title), el("span", null, describe(entry)));
  const stamp = new Date(entry.time * 1000);
  const time = el("time", null, day.format(stamp));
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

function updateTheme() {
  const hour = new Date().getHours();
  const night = hour < 7 || hour >= 19;
  document.documentElement.dataset.theme = night ? "night" : "day";
  document.querySelector('meta[name="theme-color"]').content = night ? "#101e24" : "#f9faf7";
}

function scanSummary(event) {
  const files = event.files === 1 ? "file" : "files";
  const matches = event.matches === 1 ? "detection" : "detections";
  return `${number.format(event.files)} ${files} · ${event.matches} ${matches} · ${event.incomplete} incomplete`;
}

function renderToday() {
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  const scans = state.events.filter(e => ["summary", "match", "cancelled", "error", "review"].includes(e.type));
  const entries = [...scans, ...(state.journal || [])]
    .filter(e => e.time >= midnight.getTime() / 1000)
    .sort((a, b) => b.time - a.time).slice(0, 3);
  const key = JSON.stringify(entries.map(e => [e.time, e.type || e.action]));
  if (lastFeed === key) return;
  lastFeed = key;
  const rows = entries.map(e => {
    const row = el("li");
    const date = new Date(e.time * 1000);
    const time = el("time", null, date.toLocaleTimeString(undefined, {hour: "numeric", minute: "2-digit"}));
    time.dateTime = date.toISOString();
    const name = (e.path || "").split(/[\\/]/).pop();
    let description;
    if (e.type === "summary") description = [name, scanSummary(e)].filter(Boolean).join(" · ");
    else if (e.type === "match") description = "Signature match in " + name;
    else if (e.type === "review") description = "Review requested for " + name;
    else {
      const label = (SCAN_EVENTS[e.type] || ACTIONS[e.action]?.[0] || e.action || "Activity").replaceAll("_", " ").toLowerCase();
      description = label[0].toUpperCase() + label.slice(1) + (name ? " · " + name : "");
    }
    row.append(time, el("span", null, description));
    return row;
  });
  byId("feed").replaceChildren(...(rows.length ? rows : [el("li", null, "No activity recorded today.")]));
}

function renderShield(guard) {
  const settings = guard?.settings || {};
  const healthy = Boolean(guard?.protected);
  const recent = (state.journal || []).find(e => ACTIONS[e.action]?.[1] === "red" && Date.now() / 1000 - e.time < 300);
  const counts = state.counts;
  let headline, description, status, tone;
  if (recent || counts.matches || counts.reviews) {
    headline = "Take a look.";
    description = recent ? "A security event was recorded. Open History to see what happened." : "A file was flagged in this session. Open the scan results to review it.";
    status = "Needs attention";
    tone = "bad";
  } else if (state.jobs.scan) {
    headline = "Checking now.";
    description = "Your scan is running. You can follow its progress in Scan files.";
    status = "Scan in progress";
    tone = "ok";
  } else if (!guard) {
    headline = "Ready to check.";
    description = "Choose a file or folder to scan. Background monitoring is off in this session.";
    status = "On-demand scanner";
    tone = "warn";
  } else if (!healthy) {
    headline = "Check your shields.";
    description = guard.state?.realtime_error || "Monitoring is reduced. Open Settings to review your protection.";
    status = "Reduced protection";
    tone = "warn";
  } else if (counts.incomplete || state.events.some(e => ["error", "coverage_gap", "definition_load_error", "cancelled"].includes(e.type))) {
    headline = "Check the results.";
    description = "A check did not finish or had a coverage gap. Open Scan files for details.";
    status = "Partial coverage";
    tone = "warn";
  } else {
    headline = "All quiet.";
    description = "ShieldBot is watching your selected folders. You can run a quick check now or take a closer look at one file.";
    status = "Monitoring";
    tone = "ok";
  }
  text("hero-title", headline);
  text("hero-lead", description);
  text("live-text", status);
  byId("live").className = "live " + tone;
  text("quick-check", state.events.some(e => e.type === "summary") ? "Check again" : "Quick check");
  byId("quick-check").title = "Check " + state.default_path;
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
  renderToday();
  const watching = guard?.state?.watching || [];
  const list = byId("watching");
  if (list.dataset.folders !== JSON.stringify(watching)) {
    list.dataset.folders = JSON.stringify(watching);
    list.replaceChildren(...watching.map(folder => el("li", null, shortPath(folder))));
  }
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
  const important = new Set(["match", "review", "incomplete", "cancelled", "error", "coverage_gap", "definition_load_error", "summary"]);
  const events = state.events.filter((e) => resultFilter === "all" || important.has(e.type)).slice(0, 150);
  const key = resultFilter + events.map((e) => e.id).join(",");
  if (key === lastResults) return;
  lastResults = key;
  if (!events.length) {
    byId("results").replaceChildren(empty("NOTHING TO REVIEW", "Run a scan to see detections here."));
    return;
  }
  byId("results").replaceChildren(...events.map((event) => {
    const row = resultRow();
    const what = el("span", "what");
    let summary = event.members?.length ? [event.path, ...event.members].join(" › ") : event.path || event.root || event.reason || "";
    if (event.type === "summary") summary = scanSummary(event);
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
  const scans = (state?.events || []).filter(e => ["summary", "error", "cancelled"].includes(e.type) && e.job === "scan");
  byId("scan-history").replaceChildren(...(scans.length ? scans.map(e => {
    const row = el("li");
    const what = el("span", "what");
    what.append(el("b", null, e.type === "summary" ? scanSummary(e) : SCAN_EVENTS[e.type]), el("span", null, e.path));
    row.append(el("i", "led"), what, el("time", null, day.format(new Date(e.time * 1000))));
    return row;
  }) : [empty("No scans yet", "Completed checks will appear here.")]));
  byId("export").disabled = !state?.guard;
  byId("integrity").hidden = !state?.guard;
  if (!state?.guard) {
    byId("journal").replaceChildren(empty("UNAVAILABLE", "The journal needs real-time protection running."));
    return;
  }
  const { entries, integrity } = await api("journal", { limit: 400 });
  const badge = byId("integrity");
  badge.className = "pill mono " + (integrity.valid ? "ok" : "bad");
  badge.replaceChildren(el("i", "led " + (integrity.valid ? "on" : "red")),
    document.createTextNode(integrity.valid ? `CHAIN VERIFIED · ${number.format(integrity.entries)} ENTRIES` : `CHAIN BROKEN AT #${integrity.broken_at}`));
  byId("journal").replaceChildren(...(entries.length ? entries.map((e) => feedRow(e)) : [empty("EMPTY", "Nothing has been recorded yet.")]));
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

function loadView() {
  if (!state) return;
  if (view === "quarantine") renderQuarantine().catch(error => notice(error.message));
  if (view === "activity") renderJournal().catch(error => notice(error.message));
}

function route() {
  const wanted = location.hash.slice(1);
  view = ["shield", "scan", "quarantine", "activity", "web", "settings"].includes(wanted) ? wanted : "shield";
  document.body.dataset.view = view;
  byId("tools-menu").open = false;
  document.querySelectorAll(".view").forEach((section) => { section.hidden = section.id !== "view-" + view; });
  document.querySelectorAll("a[data-view]").forEach((link) => {
    if (link.dataset.view === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  loadView();
  window.scrollTo({ top: 0 });
}

async function refresh() {
  try {
    const previous = state;
    state = await api("state");
    if (byId("notice").dataset.offline) {
      notice("");
      delete byId("notice").dataset.offline;
    }
    renderShield(state.guard);
    renderScan();
    renderSettings();
    const journalChanged = previous?.journal?.[0]?.seq !== state.journal?.[0]?.seq;
    const scanChanged = previous?.events[0]?.id !== state.events[0]?.id;
    if (!previous || journalChanged || (view === "activity" && scanChanged)) loadView();
  } catch (error) {
    byId("live").className = "live bad";
    text("live-text", "Disconnected");
    text("hero-title", "Connection lost.");
    text("hero-lead", "Live protection status is unavailable while the dashboard reconnects.");
    byId("notice").dataset.offline = "true";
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

document.addEventListener("click", event => {
  if (!byId("tools-menu").contains(event.target) || event.target.closest(".tool-links a")) byId("tools-menu").open = false;
});
document.addEventListener("keydown", event => {
  const menu = byId("tools-menu");
  if (event.key === "Escape" && menu.open) {
    menu.open = false;
    menu.querySelector("summary").focus();
  }
});
updateTheme();
setInterval(updateTheme, 30000);
document.addEventListener("visibilitychange", updateTheme);
window.addEventListener("hashchange", route);
route();

(async function poll() {
  await refresh();
  if (view === "settings") updateAutostart();
  if (session) setTimeout(poll, 1000);
}());
