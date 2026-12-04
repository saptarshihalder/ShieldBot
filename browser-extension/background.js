if (typeof importScripts === "function" && !globalThis.ShieldBotLinks) importScripts("phishing.js");

const links = globalThis.ShieldBotLinks;
const cache = new Map();

async function settings() {
  const stored = await chrome.storage.local.get({ enabled: true, downloads: true, trusted: [], blocked: 0, warned: 0 });
  return stored;
}

async function verdictFor(url) {
  if (cache.has(url)) return cache.get(url);
  const result = await links.checkUrl(url);
  cache.set(url, result);
  if (cache.size > 500) cache.delete(cache.keys().next().value);
  return result;
}

async function trusted(host) {
  const { trusted } = await settings();
  return Boolean(host) && trusted.includes(host);
}

async function count(key) {
  const current = await chrome.storage.local.get({ [key]: 0 });
  await chrome.storage.local.set({ [key]: current[key] + 1 });
}

function badge(tabId, result) {
  const colors = { dangerous: "#ff2a2a", suspicious: "#ffb020" };
  chrome.action.setBadgeText({ tabId, text: result.verdict === "safe" ? "" : result.verdict === "dangerous" ? "!" : "?" });
  if (colors[result.verdict]) chrome.action.setBadgeBackgroundColor({ tabId, color: colors[result.verdict] });
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !/^https?:/.test(details.url)) return;
  const { enabled } = await settings();
  if (!enabled) return;
  const result = await verdictFor(details.url);
  badge(details.tabId, result);
  if (result.verdict !== "dangerous" || await trusted(result.host)) return;
  const target = chrome.runtime.getURL("warning.html") + "?" + new URLSearchParams({
    u: details.url, b: result.impersonates || "", r: result.indicators.map((i) => i.indicator).join(","),
  });
  chrome.tabs.update(details.tabId, { url: target });
});

chrome.storage.onChanged.addListener((changes) => {
  if (changes.trusted || changes.enabled) cache.clear();
});

chrome.downloads.onCreated.addListener(async (item) => {
  const { enabled, downloads } = await settings();
  if (!enabled || !downloads) return;
  const source = item.finalUrl || item.url || "";
  const result = /^https?:/.test(source) ? await verdictFor(source) : { verdict: "safe", indicators: [] };
  const named = links.dangerousFilename(item.filename);
  const risky = result.verdict === "dangerous" || named ||
    (result.verdict === "suspicious" && result.indicators.some((i) => i.indicator === "executable_download"));
  if (!risky || await trusted(result.host)) return;
  try {
    await chrome.downloads.cancel(item.id);
  } catch {
    return;
  }
  await count("blocked");
  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/128.png",
    title: "ShieldBot blocked a download",
    message: named ? "The file name hides an executable behind a document extension." :
      `The file came from a site that ${result.impersonates ? "impersonates " + result.impersonates : "looks malicious"}.`,
    priority: 2,
  });
});

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  (async () => {
    if (message.type === "check") {
      const { enabled } = await settings();
      const result = enabled ? await verdictFor(message.url) : { verdict: "safe", indicators: [] };
      if (result.host && await trusted(result.host)) result.verdict = "safe";
      if (sender.tab && result.verdict) badge(sender.tab.id, result);
      reply(result);
    } else if (message.type === "trust") {
      const { trusted } = await settings();
      if (message.host && !trusted.includes(message.host)) trusted.push(message.host);
      await chrome.storage.local.set({ trusted: trusted.slice(-500) });
      cache.clear();
      reply({ ok: true });
    } else if (message.type === "blocked") {
      await count("blocked");
      reply({ ok: true });
    } else if (message.type === "warned") {
      await count("warned");
      reply({ ok: true });
    } else if (message.type === "lookup") {
      reply(await links.checkUrl(message.url));
    }
  })();
  return true;
});
