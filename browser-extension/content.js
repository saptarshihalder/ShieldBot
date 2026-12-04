(() => {
  let verdict = null;
  let acknowledged = false;
  let overlay = null;

  async function ask(url) {
    const stored = await chrome.storage.local.get({ enabled: true, trusted: [] });
    if (!stored.enabled) return null;
    const result = await globalThis.ShieldBotLinks.checkUrl(url);
    if (result.host && stored.trusted.includes(result.host)) return null;
    return result;
  }

  function block(result) {
    chrome.runtime.sendMessage({ type: "blocked" }).catch(() => {});
    location.replace(chrome.runtime.getURL("warning.html") + "?" + new URLSearchParams({
      u: location.href, b: result.impersonates || "", r: result.indicators.map((i) => i.indicator).join(","),
    }));
  }

  function show(field) {
    if (overlay || acknowledged) return;
    chrome.runtime.sendMessage({ type: "warned" }).catch(() => {});
    const host = document.createElement("shieldbot-guard");
    const root = host.attachShadow({ mode: "closed" });
    const brand = verdict.impersonates ? verdict.impersonates.toUpperCase() : null;
    root.innerHTML = `
      <style>
        :host { all: initial; }
        .veil { position: fixed; inset: 0; z-index: 2147483647; background: rgba(0,0,0,.82); display: grid; place-items: center;
          font: 15px/1.5 system-ui, sans-serif; color: #f2f2f2; backdrop-filter: blur(6px); }
        .card { width: min(440px, calc(100vw - 32px)); background: #0b0b0b; border: 1px solid #2a2a2a; border-radius: 22px; padding: 26px;
          background-image: radial-gradient(#ffffff14 1px, transparent 1px); background-size: 9px 9px; }
        .tag { font: 600 11px/1 ui-monospace, monospace; letter-spacing: .18em; color: #ff3b30; display: flex; gap: 8px; align-items: center; }
        .dot { width: 8px; height: 8px; border-radius: 50%; background: #ff3b30; box-shadow: 0 0 12px #ff3b30; }
        h1 { font: 700 26px/1.1 ui-monospace, monospace; letter-spacing: .04em; margin: 16px 0 10px; text-transform: uppercase; }
        p { margin: 0 0 18px; color: #b5b5b5; }
        .row { display: flex; gap: 10px; flex-wrap: wrap; }
        button { flex: 1; border-radius: 999px; padding: 12px 16px; font: 600 13px ui-monospace, monospace; letter-spacing: .08em;
          text-transform: uppercase; cursor: pointer; border: 1px solid #333; background: transparent; color: #eee; }
        button.primary { background: #fff; color: #000; border-color: #fff; }
      </style>
      <div class="veil" role="alertdialog" aria-modal="true" aria-labelledby="t">
        <div class="card">
          <div class="tag"><span class="dot"></span>SHIELDBOT // CREDENTIAL GUARD</div>
          <h1 id="t">Stop before you type.</h1>
          <p>${brand ? `This page is not on any of ${brand}'s real domains, but it looks like it.` : "This page shows signs of a phishing site."}
          Passwords entered here could be stolen.</p>
          <div class="row">
            <button class="primary" data-leave>Leave this page</button>
            <button data-stay>I trust this site</button>
          </div>
        </div>
      </div>`;
    root.querySelector("[data-leave]").addEventListener("click", () => {
      location.replace("about:blank");
    });
    root.querySelector("[data-stay]").addEventListener("click", () => {
      acknowledged = true;
      chrome.storage.local.get({ trusted: [] }).then(({ trusted }) => {
        if (!trusted.includes(verdict.host)) chrome.storage.local.set({ trusted: [...trusted, verdict.host].slice(-500) });
      });
      host.remove();
      overlay = null;
      field?.focus();
    });
    overlay = host;
    document.documentElement.appendChild(host);
    root.querySelector("[data-leave]").focus();
  }

  function sensitive(target) {
    if (!(target instanceof HTMLInputElement)) return false;
    const hint = (target.name + " " + target.id + " " + target.autocomplete + " " + target.placeholder).toLowerCase();
    return target.type === "password" || /(otp|pin|cvv|card|aadhaar|pan|ssn|passcode)/.test(hint);
  }

  function guard(event) {
    if (!verdict || verdict.verdict === "safe" || acknowledged) return;
    if (sensitive(event.target)) {
      event.preventDefault();
      event.stopImmediatePropagation();
      event.target.blur();
      show(event.target);
    }
  }

  function guardSubmit(event) {
    if (!verdict || verdict.verdict === "safe" || acknowledged) return;
    const form = event.target;
    if (form instanceof HTMLFormElement && form.querySelector("input[type=password]")) {
      event.preventDefault();
      event.stopImmediatePropagation();
      show(null);
    }
  }

  document.addEventListener("focusin", guard, true);
  document.addEventListener("keydown", guard, true);
  document.addEventListener("paste", guard, true);
  document.addEventListener("submit", guardSubmit, true);
  ask(location.href).then((result) => {
    verdict = result;
    if (verdict && verdict.verdict === "dangerous") {
      block(verdict);
      return;
    }
    const active = document.activeElement;
    if (verdict && verdict.verdict !== "safe" && active && sensitive(active)) show(active);
  });
})();
