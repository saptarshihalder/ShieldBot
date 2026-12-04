const params = new URLSearchParams(location.search);
const target = params.get("u") || "";
const brand = params.get("b");
const labels = {
  brand_in_subdomain: "A brand name is used on a domain the brand does not own",
  brand_in_domain: "The domain borrows a brand name",
  lookalike_domain: "The domain is a lookalike spelling of a real site",
  homograph_of_brand: "Letters from other alphabets imitate a real domain",
  mixed_script_hostname: "The address mixes alphabets",
  credentials_in_url: "The address hides a login inside it",
  blocklisted: "The site is on the blocklist",
  free_hosting: "A login page on free hosting",
  risky_tld: "A domain ending often used for scams",
  credential_keywords: "Login or account wording in the address",
  ip_address_host: "A raw IP address instead of a name",
  unencrypted_brand_page: "A brand login page without encryption",
  executable_download: "The link downloads a program",
  url_shortener: "A shortened link hides the destination",
  script_url: "The link runs a script",
};
let host = "";
try {
  host = new URL(target).hostname;
} catch {}
document.getElementById("target").textContent = target;
document.getElementById("summary").textContent = brand
  ? `This page pretends to be ${brand.toUpperCase()} but is not on any of its domains.`
  : "This page shows several signs of a phishing or malware site.";
const list = document.getElementById("reasons");
for (const reason of (params.get("r") || "").split(",").filter(Boolean)) {
  const item = document.createElement("li");
  item.textContent = labels[reason] || reason.replaceAll("_", " ");
  list.append(item);
}
document.getElementById("back").addEventListener("click", () => {
  if (history.length > 2) history.go(-2);
  else location.replace("about:blank");
});
document.getElementById("proceed").addEventListener("click", () => {
  if (!confirm("Open this page anyway? ShieldBot will stop warning you about " + host + ".")) return;
  chrome.storage.local.get({ trusted: [] }).then(({ trusted }) => {
    if (!trusted.includes(host)) trusted.push(host);
    return chrome.storage.local.set({ trusted: trusted.slice(-500) });
  }).then(() => location.replace(target));
});
