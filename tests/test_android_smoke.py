import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import check_android_release as smoke


def screen(package, text):
    root = ET.Element("hierarchy")
    ET.SubElement(root, "node", package=package, text=text)
    return root


class AndroidSmokeTests(unittest.TestCase):
    def test_reject_real_device_before_uninstall(self):
        with patch.object(smoke, "adb", return_value="phone123") as adb, patch("subprocess.run") as run:
            with self.assertRaisesRegex(RuntimeError, "disposable"):
                smoke.run(None, None)
            adb.assert_called_once_with("get-serialno")
            run.assert_not_called()

    def test_wait_for_new_app_not_legacy_ready(self):
        layouts = [screen("org.shieldbot.mobile", "Ready"), screen(smoke.PACKAGE, "Ready")]
        with patch.object(smoke, "layout", side_effect=layouts), patch.object(smoke, "adb", return_value=""), \
                patch("time.sleep"):
            self.assertEqual(smoke.text("Ready").get("package"), smoke.PACKAGE)

    def test_crash_explains_missing_ready(self):
        crash = f"Process: {smoke.PACKAGE}, PID: 123\nExceptionInInitializerError"
        with patch.object(smoke, "layout", return_value=screen("android", "Close app")), \
                patch.object(smoke, "adb", return_value=crash):
            with self.assertRaisesRegex(AssertionError, "ExceptionInInitializerError"):
                smoke.text("Ready")

    def test_wrong_or_incomplete_scan_is_not_a_pass(self):
        layouts = [screen(smoke.PACKAGE, "Scan complete"),
                   screen(smoke.PACKAGE, "2 THREATS · 0 SUSPICIOUS · 1 INCOMPLETE")]
        with patch.object(smoke, "layout", side_effect=layouts), \
                patch.object(smoke, "check_crash", side_effect=AssertionError("still waiting")):
            with self.assertRaisesRegex(AssertionError, "still waiting"):
                smoke.completed(2)
