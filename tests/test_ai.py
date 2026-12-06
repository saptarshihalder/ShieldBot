import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from shieldbot import analyst, cortex, ensemble

ROOT = Path(__file__).resolve().parents[1]


class FastModelTests(unittest.TestCase):
    def test_fast_models_are_bundled_and_measured(self):
        heads = cortex.heads()
        self.assertEqual(set(heads), {"host", "message", "app"})
        for head in heads.values():
            self.assertLessEqual(head.metrics["warn"]["false_alarms"], 0.02)
            self.assertGreater(head.block, head.warn)

    def test_host_model_separates_phishing_hosts_from_popular_sites(self):
        head = cortex.head("host")
        self.assertEqual(head.evaluate("paypal-secure-login-verify.xyz")["level"], 2)
        self.assertGreaterEqual(head.evaluate("mybank-kyc-update.online")["level"], 1)
        for host in ("google.com", "wikipedia.org", "irctc.co.in"):
            self.assertEqual(head.evaluate(host)["level"], 0, host)

    def test_message_model_ranks_scams_above_ordinary_texts(self):
        head = cortex.head("message")
        scam = head.evaluate("URGENT: your account is suspended. Verify now at secure-verify.top or it will be closed")
        chat = head.evaluate("Are we still meeting for lunch tomorrow?")
        code = head.evaluate("Your OTP for login is 482913. Do not share it with anyone.")
        self.assertGreaterEqual(scam["level"], 1)
        self.assertEqual((chat["level"], code["level"]), (0, 0))
        self.assertGreater(scam["raw"], chat["raw"])
        self.assertGreater(scam["raw"], code["raw"])

    def test_app_model_flags_sms_stealer_permissions(self):
        head = cortex.head("app")
        stealer = head.evaluate(["android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
                                 "android.permission.INTERNET", "android.permission.SYSTEM_ALERT_WINDOW"])
        plain = head.evaluate(["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"])
        self.assertGreater(stealer["raw"], plain["raw"])
        self.assertEqual(plain["level"], 0)

    def test_messages_are_masked_like_the_training_data(self):
        masked = cortex.mask("Call +91 98765 43210 or visit https://www.SBI-kyc.top/update?id=55 or mail help@sbi-care.in, ref 1234567")
        self.assertEqual(masked, "Call <PHONE_NUMBER> or visit sbi-kyc.top or mail <EMAIL_ADDRESS>, ref <NUMBER>")
        self.assertIn("has:phone", cortex.message_tokens("call 0800 123 4567 now"))

    def test_scores_do_not_depend_on_token_order(self):
        head = cortex.head("host")
        first = head.evaluate("secure-update-account.top")
        for _ in range(3):
            self.assertEqual(head.evaluate("secure-update-account.top"), first)

    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_browser_extension_scores_hosts_exactly_like_python(self):
        hosts = ["paypal-secure-login-verify.xyz", "google.com", "patient-cell-40f5.updatedlogmylogin.workers.dev",
                 "my-portfolio.netlify.app", "xn--pypal-4ve.com", "irctc.co.in", "a.b.c.d.example.co.uk", "login-microsoft-365.site"]
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "parity.mjs"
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
        self.assertEqual(json.loads(output), [head.evaluate(host)["raw"] for host in hosts])
        self.assertEqual((ROOT / "browser-extension" / "cortex.json").read_bytes(),
                         (ROOT / "shieldbot" / "data" / "cortex.json").read_bytes())


class AnalystTests(unittest.TestCase):
    def test_ensemble_combines_message_text_with_its_links(self):
        self.assertEqual(ensemble.judge("Your parcel is held. Pay the fee now at http://paypal.com.secure-login.xyz/verify", deep=False)["verdict"], "dangerous")
        self.assertEqual(ensemble.judge("see you at 6 at the station", deep=False)["verdict"], "safe")
        self.assertEqual(ensemble.judge("https://github.com", deep=False)["verdict"], "safe")

    def test_explanations_keep_to_a_grounded_clause(self):
        self.assertEqual(analyst.finish(" trick the user into paying a £2.99 fee. Then visit the link."),
                         "It is trying to trick you into paying a £2.99 fee.")
        self.assertEqual(analyst.finish(""), "")
        prompt = analyst.explain_prompt("message", "Pay now at x.top", "dangerous", ["link"])
        self.assertTrue(prompt.endswith(analyst.LEAD))
        self.assertIn("<|im_start|>assistant", prompt)

    def test_model_status_reports_the_bundled_model(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"SHIELDBOT_MODELS": folder, "XDG_DATA_HOME": folder}):
            status = analyst.status()
        self.assertEqual(status["model"], "Qwen3.5-0.8B")
        self.assertGreater(status["parameters"], 800_000_000)
        self.assertFalse(status["installed"])

    def test_analyst_heads_are_trained_and_fused_with_the_fast_models(self):
        heads = analyst.heads()
        self.assertEqual(set(heads), {"message", "link", "app"})
        for kind, head in heads.items():
            fusion = head["fusion"]
            self.assertGreater(fusion["block"], fusion["warn"])
            self.assertLessEqual(fusion["metrics"]["block"]["false_alarms"], 0.01, kind)
            self.assertGreaterEqual(fusion["metrics"]["warn"]["detected"], fusion["metrics"]["reflex_only"]["detected"] - 0.01, kind)


if __name__ == "__main__":
    unittest.main()
