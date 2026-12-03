"""Exercise the signed ShieldBot Android release on a disposable emulator."""
import hashlib
import sqlite3
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

PACKAGE = "org.shieldbot.mobile"
DOWNLOAD = "/sdcard/Download"
LAYOUT = "/data/local/tmp/shieldbot-layout.xml"
EICAR = bytes.fromhex(
    "58354f2150254041505b345c505a58353428505e2937434329377d244549434152"
    "2d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a"
)


def adb(*args, binary=False):
    return subprocess.check_output(["adb", *map(str, args)], text=not binary, timeout=35)


def layout():
    adb("shell", "uiautomator", "dump", LAYOUT)
    return ET.fromstring(adb("exec-out", "cat", LAYOUT))


def await_node(predicate, description, timeout=45):
    latest = None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            latest = layout()
            for node in latest.iter("node"):
                if predicate(node):
                    return node
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ET.ParseError):
            pass
        time.sleep(.6)
    contents = ET.tostring(latest, encoding="unicode") if latest is not None else "No view hierarchy"
    raise AssertionError(f"Missing {description}. Last layout:\n{contents}")


def text(value):
    return await_node(lambda node: node.get("text", "").casefold() == value.casefold(), value)


def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node.get("bounds", "")))
    adb("shell", "input", "tap", (x1 + x2) // 2, (y1 + y2) // 2)


def begin():
    tap(text("Scan this device"))


def completed(matches):
    await_node(lambda n: n.get("text") == "Scan completed", "completed device scan", timeout=450)
    seen = await_node(
        lambda node: re.search(rf"\b{matches} matches · \d+ incomplete", node.get("text", "")),
        f"{matches} matches",
    )
    print(seen.get("text"), flush=True)


def run(apk, evidence):
    adb("root")
    adb("wait-for-device")
    adb("install", "-g", apk)
    adb("shell", "appops", "set", PACKAGE, "MANAGE_EXTERNAL_STORAGE", "deny")
    adb("shell", "mkdir", "-p", DOWNLOAD)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "shieldbot-benign.txt").write_text("ShieldBot emulator text document.", encoding="utf-8")
        (root / "shieldbot-eicar.txt").write_bytes(EICAR)
        with ZipFile(root / "shieldbot-archive.zip", "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("test-fixture.txt", EICAR)
        adb("push", root / "shieldbot-benign.txt", DOWNLOAD + "/shieldbot-benign.txt")
        video_dir = "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Video/Sent"
        adb("shell", "mkdir -p '" + video_dir + "'")
        sizes = [8 * 1024**2 + 1, 32 * 1024**2 + 1, 2 * 1024**3 + 17]
        for size in sizes:
            adb("shell", f"truncate -s {size} '{video_dir}/VID-{size}.mp4'")
        print(adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity"), flush=True)
        text("Ready")

        begin()
        await_node(
            lambda node: node.get("package") == "com.android.settings" and
            node.get("checkable") == "true" and node.get("checked") == "false",
            "Android all-files permission switch",
        )
        adb("shell", "input", "keyevent", "KEYCODE_BACK")
        text("All-files access is required for a full scan.")
        print("Declining all-files access leaves the scan idle.", flush=True)
        begin()
        switch = await_node(
            lambda node: node.get("package") == "com.android.settings" and
            node.get("checkable") == "true" and node.get("checked") == "false",
            "Android all-files permission switch",
        )
        tap(switch)
        await_node(
            lambda node: node.get("package") == "com.android.settings" and
            node.get("checkable") == "true" and node.get("checked") == "true",
            "enabled Android all-files permission",
        )
        adb("shell", "input", "keyevent", "KEYCODE_BACK")
        text("Cancel scan")
        adb("shell", "input", "keyevent", "KEYCODE_HOME")
        time.sleep(2)
        adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity")
        tap(text("Cancel scan"))
        text("Scan cancelled")
        tap(text("Resume scan"))
        completed(0)
        db_path = root / "scan.sqlite"
        db_path.write_bytes(adb("exec-out", "cat", f"/data/data/{PACKAGE}/databases/device.sqlite", binary=True))
        with sqlite3.connect(db_path) as db:
            for size in sizes:
                expected = hashlib.sha256()
                block = bytes(1024**2)
                for _ in range(size // len(block)):
                    expected.update(block)
                expected.update(block[:size % len(block)])
                row = db.execute("select bytes,sha256,results from files where path like ?",
                                 (f"%/VID-{size}.mp4",)).fetchone()
                assert row == (size, expected.hexdigest(), "[]"), (size, row)
            assert db.execute("select count(*) from files where path like '%/base.apk'").fetchone()[0] > 0
        print("Verified streamed media digests, installed APKs, backgrounding, cancellation and resume.", flush=True)

        adb("push", root / "shieldbot-eicar.txt", DOWNLOAD + "/shieldbot-eicar.txt")
        adb("push", root / "shieldbot-archive.zip", DOWNLOAD + "/shieldbot-archive.zip")
        begin()
        completed(2)
        findings = ET.tostring(layout(), encoding="unicode")
        if "Signature match" not in findings:
            adb("shell", "input", "swipe", "520", "1250", "520", "450", "300")
            text("Signature match")
        (evidence / "android-full-scan.png").write_bytes(adb("exec-out", "screencap", "-p", binary=True))
        print("Full scan permission, benign file, raw EICAR and ZIP EICAR checks passed.", flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
