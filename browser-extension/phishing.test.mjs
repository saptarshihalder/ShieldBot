import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

const here = new URL(".", import.meta.url);
globalThis.chrome = { runtime: { getURL: (name) => name } };
globalThis.fetch = async (name) => ({ json: async () => JSON.parse(fs.readFileSync(new URL(name, here), "utf8")) });
(0, eval)(fs.readFileSync(new URL("phishing.js", here), "utf8"));
const { checkUrl, dangerousFilename } = globalThis.ShieldBotLinks;

test("impersonation pages are dangerous", async () => {
  for (const url of ["https://paypal.com.secure-login.xyz/verify", "http://paypa1.com/login", "https://xn--pypal-4ve.com/",
    "https://hdfcbank-netbanking.web.app/login", "https://instagram.com.verify-account.top", "javascript:alert(1)"]) {
    assert.equal((await checkUrl(url)).verdict, "dangerous", url);
  }
});

test("real brand domains and ordinary sites are safe", async () => {
  for (const url of ["https://www.paypal.com/signin", "https://accounts.google.com/", "https://groups.google.com",
    "https://onlinesbi.sbi/", "https://github.com/", "https://en.wikipedia.org/wiki/Phishing", "https://upsales.com"]) {
    assert.equal((await checkUrl(url)).verdict, "safe", url);
  }
});

test("disguised executables are caught by name", () => {
  assert.equal(dangerousFilename("invoice.pdf.exe"), "double_extension");
  assert.equal(dangerousFilename("photo‮gpj.exe"), "right_to_left_override_name");
  assert.equal(dangerousFilename("setup.exe"), null);
});
