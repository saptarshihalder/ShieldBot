const byId = (id) => document.getElementById(id);
const launchToken = new URLSearchParams(location.hash.slice(1)).get("session");
if (launchToken) {
  sessionStorage.setItem("shieldbot-session", launchToken);
  history.replaceState(null, "", "#overview");
}
const session = sessionStorage.getItem("shieldbot-session");
const number = new Intl.NumberFormat();
const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const eventTitles = {
  started: "Scan started",
  summary: "Scan completed",
  match: "Signature match",
  incomplete: "Incomplete inspection",
  review: "Review requested",
  excluded: "Object skipped",
  ready: "Folder watch started",
  sweep_complete: "Folder sweep completed",
  stopped: "Folder watch stopped",
  cancelled: "Scan cancelled",
  definitions_changed: "Definitions reloaded",
  coverage_gap: "Watch coverage gap",
  definition_load_error: "Definition reload failed",
  error: "Task failed",
};
const attention = new Set(["match", "incomplete", "review", "coverage_gap", "definition_load_error", "error"]);
let state;
let section;
let filter = "all";
let rendered = "";
let action;
let watchRequest = false;

function text(id, value) {
  byId(id).textContent = value;
}

function element(tag, className, value) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined) node.textContent = value;
  return node;
}

async function request(endpoint, data) {
  if (!session) throw new Error("Open the dashboard using the URL from the ShieldBot terminal.");
  const headers = { "X-ShieldBot-Session": session };
  const options = { headers, cache: "no-store", signal: AbortSignal.timeout(5000) };
  if (data !== undefined) {
    options.method = "POST";
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  const response = await fetch("/api/" + endpoint, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "The dashboard request failed.");
  return result;
}

function description(event) {
  if (event.type === "summary") {
    return [
      event.matches === 1 ? "1 match" : number.format(event.matches) + " matches",
      number.format(event.files) + " files inspected",
      number.format(event.incomplete) + " incomplete",
    ].join(" · ");
  }
  if (event.members?.length) return [event.path, ...event.members].join(" → ");
  return event.path || event.root || event.reason || (
    event.definition_version ? "Pack v" + event.definition_version : ""
  );
}

function inspect(event) {
  text("receipt-title", eventTitles[event.type] || event.type);
  text("receipt-description", description(event));
  const { id, job, time, ...receipt } = event;
  text("receipt-data", JSON.stringify(receipt, null, 2));
  byId("receipt-dialog").showModal();
}

function renderEvents() {
  const events = (state?.events || []).filter((event) => (
    filter === "all" || event.type === filter || (filter === "attention" && attention.has(event.type))
  )).slice(0, section === "activity" ? 200 : 5);
  const key = section + ":" + filter + ":" + events.map((event) => event.id).join(",");
  if (key === rendered) return;
  rendered = key;
  const focusedId = document.activeElement?.dataset.event;
  const target = byId("events");
  if (!events.length) {
    const empty = element("div", "empty");
    const title = filter === "match" ? "NO MATCHES" : filter === "attention" ? "NO ITEMS TO REVIEW" : "NO ACTIVITY YET";
    empty.append(element("strong", null, title), element("span", null,
      filter === "all" ? "Run a scan or start a folder watch to see activity here." : "Matching events will appear here."));
    target.replaceChildren(empty);
    return;
  }
  const rows = events.map((event) => {
    const row = element("button", "event");
    row.type = "button";
    row.dataset.event = event.id;
    const body = element("span");
    body.append(element("span", "event-title", eventTitles[event.type] || event.type),
      element("span", "event-path", description(event)));
    const timestamp = new Date(event.time * 1000);
    const time = element("time", null, clock.format(timestamp));
    time.dateTime = timestamp.toISOString();
    const arrow = element("span", "chevron", "↗");
    arrow.setAttribute("aria-hidden", "true");
    row.append(element("i", event.type), body, time, arrow);
    row.addEventListener("click", () => inspect(event));
    return row;
  });
  target.replaceChildren(...rows);
  if (focusedId) rows.find((row) => row.dataset.event === focusedId)?.focus({ preventScroll: true });
}

function route() {
  section = ["activity", "settings"].includes(location.hash.slice(1)) ? location.hash.slice(1) : "overview";
  byId("overview-view").hidden = section !== "overview";
  byId("settings-view").hidden = section !== "settings";
  byId("activity-view").hidden = section === "settings";
  byId("activity-link").hidden = section !== "overview";
  byId("export").hidden = section !== "activity";
  text("activity-title", section === "activity" ? "Activity" : "Recent activity");
  document.querySelectorAll("nav a").forEach((link) => {
    if (link.hash === "#" + section) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  renderEvents();
}

function renderState() {
  const { jobs, counts } = state;
  const scan = jobs.scan;
  const scanning = Boolean(scan);
  const watch = jobs.watch;
  const status = watch?.status || "inactive";
  text("scan-button-label", scanning ? "Scanning…" : "Scan this device");
  document.querySelector('[data-action="scan"]').disabled = scanning;
  document.querySelector('[data-action="full"]').disabled = scanning;
  document.querySelector('[data-action="resume"]').hidden = scanning || !state.resumable;
  byId("scan-progress").hidden = !scanning;
  byId("cancel-scan").disabled = scan?.status === "stopping";
  text("scan-progress-title", scan?.status === "stopping" ? "Cancelling scan…" : scan?.full ? "Full scan in progress" : "Scan in progress");
  text("scan-progress-path", scan ? [scan.volume, scan.path, number.format(scan.files || 0) + " files", number.format(scan.bytes_read || 0) + " bytes"].filter(Boolean).join(" · ") : "");
  const watchButton = document.querySelector('[data-action="watch"]');
  watchButton.disabled = status === "stopping" || watchRequest;
  text("watch-button-label", status === "stopping" ? "Stopping…" : watch ? "Stop watching" : "Watch a folder");
  text("watch-description", watch?.path || "Choose a folder to inspect new and changed files.");
  const chip = byId("watch-status");
  chip.classList.toggle("active", status === "running");
  chip.lastElementChild.textContent = { running: "Watching", starting: "Starting", stopping: "Stopping", inactive: "Inactive" }[status];
  byId("scope-status").lastChild.nodeValue = scanning ? " SCAN RUNNING" : watch ? " FOLDER WATCH" : " ENGINE READY";
  text("platform", state.platform === "win32" ? "WINDOWS" : "LINUX");
  for (const key of ["files", "matches", "incomplete"]) text(key, number.format(counts[key] || 0));
  text("members", number.format(counts.members || 0) + " archive members");
  text("definitions", "V" + state.definitions);
  text("signatures", number.format(state.signatures) + " exact indicators");
  text("app-version", state.version);
  text("footer-version", "V" + state.version);
  text("pack-setting", "Version " + state.definitions);
  text("default-setting", state.default_path);
  text("backend-setting", state.watch_available ? "Filesystem notifications" : "Install the realtime extra");
  byId("export").disabled = !state.events.length;
  renderEvents();
}

async function refresh() {
  try {
    state = await request("state");
    byId("connection").hidden = true;
    renderState();
  } catch {
    text("connection", session ? "Connecting to ShieldBot’s local dashboard…" :
      "Open the dashboard using the URL from the ShieldBot terminal.");
    byId("connection").hidden = false;
  }
}

const pathDialog = byId("path-dialog");
document.querySelectorAll("[data-action]").forEach((button) => {
  button.addEventListener("click", async () => {
    action = button.dataset.action;
    if (action === "watch" && state?.jobs.watch) {
      watchRequest = true;
      renderState();
      try {
        await request("stop", {});
      } catch (error) {
        text("connection", error.message);
        byId("connection").hidden = false;
      } finally {
        watchRequest = false;
        await refresh();
      }
      return;
    }
    if (action === "full" || action === "resume") {
      button.disabled = true;
      try { await request(action, {}); }
      catch (error) { text("connection", error.message); byId("connection").hidden = false; }
      await refresh();
      return;
    }
    const scan = action === "scan";
    const full = action === "full";
    byId("target").required = !full;
    byId("target").hidden = full;
    document.querySelector('label[for="target"]').hidden = full;
    text("path-title", full ? "Full scan" : scan ? "Run a scan" : "Watch a folder");
    text("path-help", full ? "Scan files on readable local drives. Protected locations and inspection limits appear in activity." : scan ? "Enter the full path to a file or folder to inspect." : "Enter the full path to the folder you want to monitor.");
    text("path-submit", scan || full ? "Start scan" : "Start watch");
    byId("target").value = state?.default_path || "";
    byId("path-error").hidden = true;
    pathDialog.showModal();
    if (!full) byId("target").select();
  });
});

byId("cancel-scan").addEventListener("click", async () => {
  try {
    await request("cancel", {});
  } catch {
    await refresh();
  }
});

byId("path-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  byId("path-submit").disabled = true;
  try {
    await request(action, { path: byId("target").value });
    if (pathDialog.open) pathDialog.close();
    await refresh();
  } catch (error) {
    text("path-error", error.message);
    byId("path-error").hidden = false;
  } finally {
    byId("path-submit").disabled = false;
  }
});

document.querySelectorAll("[data-close]").forEach((button) => {
  button.addEventListener("click", () => byId(button.dataset.close).close());
});
document.querySelectorAll("[data-filter]").forEach((button) => {
  button.addEventListener("click", () => {
    filter = button.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((other) => {
      other.setAttribute("aria-pressed", String(other === button));
    });
    renderEvents();
  });
});
byId("export").addEventListener("click", () => {
  const rows = state.events.slice().reverse().map((event) => JSON.stringify(event));
  const url = URL.createObjectURL(new Blob([rows.join("\n") + "\n"], { type: "application/x-ndjson" }));
  const link = element("a");
  link.href = url;
  link.download = "shieldbot-activity.jsonl";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

const shape = [[0,-1.03],[.88,-.68],[.82,.18],[.66,.5],[.39,.79],[0,1.03],[-.39,.79],[-.66,.5],[-.82,.18],[-.88,-.68]];
const tick = [[-.37,-.02],[-.12,.24],[.4,-.31]];
function plot(context, coordinates) {
  context.beginPath();
  coordinates.forEach(([x, y], index) => index ? context.lineTo(x, y) : context.moveTo(x, y));
}

function shield(context, x, y, scale, color, spacing, dot) {
  context.save();
  context.translate(x, y);
  context.scale(scale, scale);
  plot(context, shape);
  context.closePath();
  context.clip();
  context.lineCap = "round";
  const step = spacing / scale;
  const ratio = context.canvas.width / context.canvas.clientWidth;
  for (let col = -Math.floor(1 / step); col <= Math.floor(1 / step); col++) {
    for (let row = -Math.floor(1.06 / step); row <= Math.floor(1.06 / step); row++) {
      const dx = col * step;
      const dy = row * step;
      plot(context, tick);
      context.lineWidth = .17;
      const check = context.isPointInStroke((x + dx * scale) * ratio, (y + dy * scale) * ratio);
      context.globalAlpha = check ? 1 : .65 + .35 * Math.sin((row + col * 2) * .38) ** 2;
      context.fillStyle = check ? "#fff5f3" : color;
      context.beginPath();
      context.arc(dx, dy, dot / scale, 0, 2 * Math.PI);
      context.fill();
    }
  }
  context.restore();
}

const brand = byId("brand-glyph").getContext("2d");
plot(brand, shape.map(([x, y]) => [12 + 10 * x, 12 + 10 * y]));
brand.fillStyle = "#191010";
brand.fill();
plot(brand, tick.map(([x, y]) => [12 + 12 * x, 12 + 12 * y]));
brand.lineWidth = 1.6;
brand.strokeStyle = "#ff635e";
brand.stroke();

function drawRadar() {
  const radar = byId("radar");
  const { width, height } = radar.getBoundingClientRect();
  if (!width || !height) return;
  const ratio = window.devicePixelRatio || 1;
  radar.width = Math.round(width * ratio);
  radar.height = Math.round(height * ratio);
  const ctx = radar.getContext("2d");
  ctx.scale(radar.width / width, radar.width / width);
  const x = width / 2;
  const y = height / 2;
  const radius = Math.min(height * .42, width * .36);
  ctx.fillStyle = "#323032";
  for (let i = x % 11; i < width; i += 11) {
    for (let j = y % 11; j < height; j += 11) ctx.fillRect(i, j, 1, 1);
  }
  ctx.save();
  ctx.translate(x, y);
  const sweep = ctx.createConicGradient(-1.05, 0, 0);
  sweep.addColorStop(0, "#ff413d36");
  sweep.addColorStop(.21, "#ff413d00");
  sweep.addColorStop(1, "#ff413d00");
  ctx.beginPath();
  ctx.arc(0, 0, radius, 0, Math.PI * 2);
  ctx.fillStyle = sweep;
  ctx.fill();
  ctx.strokeStyle = "#443235";
  for (const factor of [.34, .57, .79, 1]) {
    ctx.beginPath();
    ctx.arc(0, 0, radius * factor, 0, Math.PI * 2);
    ctx.stroke();
  }
  for (let i = 0; i < 48; i++) {
    const a = i / 24 * Math.PI;
    const length = i % 6 ? 3 : 7;
    plot(ctx, [[Math.cos(a) * (radius - length), Math.sin(a) * (radius - length)],
      [Math.cos(a) * radius, Math.sin(a) * radius]]);
    ctx.strokeStyle = i % 6 ? "#754347" : "#b96165";
    ctx.stroke();
  }
  ctx.strokeStyle = "#6c3032";
  plot(ctx, [[0, -radius - 10], [0, radius + 10]]);
  ctx.stroke();
  plot(ctx, [[-radius - 10, 0], [radius + 10, 0]]);
  ctx.stroke();
  ctx.restore();
  shield(ctx, x, y, radius * .59, "#ff423d", Math.max(3.6, radius * .043), Math.max(1, radius * .016));
}

new ResizeObserver(drawRadar).observe(byId("radar"));
window.addEventListener("hashchange", route);
route();
(async function poll() {
  await refresh();
  if (session) setTimeout(poll, 800);
}());
