const byId = (id) => document.getElementById(id);

function render(result) {
  const level = result?.verdict || "safe";
  byId("state").textContent = level.toUpperCase();
  byId("led").className = "led " + (level === "safe" ? "green" : level === "dangerous" ? "red" : "amber");
  byId("host").textContent = result?.host || "—";
  byId("reasons").replaceChildren(...(result?.indicators || []).slice(0, 4).map((item) => {
    const row = document.createElement("li");
    row.textContent = item.indicator.replaceAll("_", " ");
    return row;
  }));
}

chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  if (tab?.url && /^https?:/.test(tab.url)) {
    chrome.runtime.sendMessage({ type: "check", url: tab.url }, render);
  } else {
    render(null);
  }
});

chrome.storage.local.get({ enabled: true, downloads: true, blocked: 0, warned: 0 }, (stored) => {
  byId("enabled").checked = stored.enabled;
  byId("downloads").checked = stored.downloads;
  byId("blocked").textContent = stored.blocked;
  byId("warned").textContent = stored.warned;
});
for (const key of ["enabled", "downloads"]) {
  byId(key).addEventListener("change", (event) => chrome.storage.local.set({ [key]: event.target.checked }));
}
byId("check").addEventListener("submit", async (event) => {
  event.preventDefault();
  const result = await ShieldBotLinks.checkUrl(byId("url").value);
  byId("result").textContent = `${result.verdict.toUpperCase()} · score ${result.score}` +
    (result.impersonates ? ` · imitates ${result.impersonates}` : "");
});
