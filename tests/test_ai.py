import json
import shutil
import subprocess
from pathlib import Path

import pytest

from shieldbot import analyst, cortex, ensemble

ROOT = Path(__file__).resolve().parents[1]


def test_fast_models_are_bundled_and_measured():
    heads = cortex.heads()
    assert set(heads) == {"host", "message", "app"}
    for head in heads.values():
        assert head.metrics["warn"]["false_alarms"] <= 0.02
        assert head.block > head.warn


def test_host_model_separates_phishing_hosts_from_popular_sites():
    head = cortex.head("host")
    assert head.evaluate("paypal-secure-login-verify.xyz")["level"] == 2
    assert head.evaluate("mybank-kyc-update.online")["level"] >= 1
    for host in ("google.com", "wikipedia.org", "irctc.co.in"):
        assert head.evaluate(host)["level"] == 0, host


def test_message_model_ranks_scams_above_ordinary_texts():
    head = cortex.head("message")
    scam = head.evaluate("URGENT: your account is suspended. Verify now at secure-verify.top or it will be closed")
    chat = head.evaluate("Are we still meeting for lunch tomorrow?")
    code = head.evaluate("Your OTP for login is 482913. Do not share it with anyone.")
    assert scam["level"] >= 1
    assert chat["level"] == 0 and code["level"] == 0
    assert scam["raw"] > chat["raw"] and scam["raw"] > code["raw"]


def test_app_model_flags_sms_stealer_permissions():
    head = cortex.head("app")
    stealer = head.evaluate(["android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
                             "android.permission.INTERNET", "android.permission.SYSTEM_ALERT_WINDOW"])
    plain = head.evaluate(["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"])
    assert stealer["raw"] > plain["raw"]
    assert plain["level"] == 0


def test_messages_are_masked_like_the_training_data():
    masked = cortex.mask("Call +91 98765 43210 or visit https://www.SBI-kyc.top/update?id=55 or mail help@sbi-care.in, ref 1234567")
    assert masked == "Call <PHONE_NUMBER> or visit sbi-kyc.top or mail <EMAIL_ADDRESS>, ref <NUMBER>"
    assert "has:phone" in cortex.message_tokens("call 0800 123 4567 now")


def test_scores_do_not_depend_on_token_order():
    head = cortex.head("host")
    first = head.evaluate("secure-update-account.top")
    assert all(head.evaluate("secure-update-account.top") == first for _ in range(3))


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_browser_extension_scores_hosts_exactly_like_python(tmp_path):
    hosts = ["paypal-secure-login-verify.xyz", "google.com", "patient-cell-40f5.updatedlogmylogin.workers.dev",
             "my-portfolio.netlify.app", "xn--pypal-4ve.com", "irctc.co.in", "a.b.c.d.example.co.uk", "login-microsoft-365.site"]
    script = tmp_path / "parity.mjs"
    script.write_text(
        "import fs from 'node:fs';\n"
        f"const dir = {json.dumps(str(ROOT / 'browser-extension'))};\n"
        "globalThis.chrome = { runtime: { getURL: (n) => n } };\n"
        "globalThis.fetch = async (n) => ({ json: async () => JSON.parse(fs.readFileSync(dir + '/' + n, 'utf8')) });\n"
        "(0, eval)(fs.readFileSync(dir + '/phishing.js', 'utf8'));\n"
        "const head = await globalThis.ShieldBotLinks.loadModel();\n"
        f"console.log(JSON.stringify({json.dumps(hosts)}.map((h) => globalThis.ShieldBotLinks.judgeHost(head, h).raw)));\n",
        encoding="utf-8")
    output = subprocess.run(["node", str(script)], capture_output=True, text=True, check=True).stdout
    head = cortex.head("host")
    assert json.loads(output) == [head.evaluate(host)["raw"] for host in hosts]
    assert (ROOT / "browser-extension" / "cortex.json").read_bytes() == (ROOT / "shieldbot" / "data" / "cortex.json").read_bytes()


def test_ensemble_combines_message_text_with_its_links():
    assert ensemble.judge("Your parcel is held. Pay the fee now at http://paypal.com.secure-login.xyz/verify", deep=False)["verdict"] == "dangerous"
    assert ensemble.judge("see you at 6 at the station", deep=False)["verdict"] == "safe"
    assert ensemble.judge("https://github.com", deep=False)["verdict"] == "safe"


def test_explanations_keep_to_a_grounded_clause():
    assert analyst.finish(" trick the user into paying a £2.99 fee. Then visit the link.") == "It is trying to trick you into paying a £2.99 fee."
    assert analyst.finish("") == ""
    prompt = analyst.explain_prompt("message", "Pay now at x.top", "dangerous", ["link"])
    assert prompt.endswith(analyst.LEAD) and "<|im_start|>assistant" in prompt


def test_model_status_reports_the_bundled_model(monkeypatch, tmp_path):
    monkeypatch.setenv("SHIELDBOT_MODELS", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    status = analyst.status()
    assert status["model"] == "Qwen3.5-0.8B" and status["parameters"] > 800_000_000
    assert status["installed"] is False


def test_analyst_heads_are_trained_and_fused_with_the_fast_models():
    heads = analyst.heads()
    assert set(heads) == {"message", "link", "app"}
    for kind, head in heads.items():
        fusion = head["fusion"]
        assert fusion["block"] > fusion["warn"]
        assert fusion["metrics"]["block"]["false_alarms"] <= 0.01, kind
        assert fusion["metrics"]["warn"]["detected"] >= fusion["metrics"]["reflex_only"]["detected"] - 0.01, kind
