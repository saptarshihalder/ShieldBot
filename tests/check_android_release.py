"""Exercise the signed ShieldBot Android release on a disposable emulator."""
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

PACKAGE = "org.shieldbot.mobile.next"
ACTIVITY = f"{PACKAGE}/org.shieldbot.mobile.MainActivity"
DOWNLOAD = "/sdcard/ShieldBotSmoke"
LAYOUT = "/data/local/tmp/shieldbot-layout.xml"
EICAR = bytes.fromhex(
    "58354f2150254041505b345c505a58353428505e2937434329377d244549434152"
    "2d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a"
)


def adb(*args, binary=False):
    return subprocess.check_output(["adb", *map(str, args)], text=not binary, timeout=180)


def layout():
    adb("shell", "uiautomator", "dump", LAYOUT)
    return ET.fromstring(adb("exec-out", "cat", LAYOUT))


def check_crash():
    crash = adb("logcat", "-b", "crash", "-d")
    if f"Process: {PACKAGE}," in crash or f">>> {PACKAGE} <<<" in crash:
        raise AssertionError(f"{PACKAGE} crashed:\n{crash}")


def await_node(predicate, description, timeout=45):
    latest = None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            latest = layout()
            nodes = list(latest.iter("node"))
            if any(n.get("text") == "Pixel Launcher isn't responding" for n in nodes):
                close = next((n for n in nodes if n.get("text") == "Close app" and n.get("package") == "android"), None)
                if close is not None:
                    tap(close)
                    continue
            for node in nodes:
                if predicate(node):
                    return node
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ET.ParseError):
            pass
        check_crash()
        time.sleep(.6)
    contents = ET.tostring(latest, encoding="unicode") if latest is not None else "No view hierarchy"
    raise AssertionError(f"Missing {description}. Last layout:\n{contents}")


def text(value):
    return await_node(
        lambda node: node.get("package") == PACKAGE and node.get("text", "").casefold() == value.casefold(), value,
    )


def tap(node):
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node.get("bounds", "")))
    adb("shell", "input", "tap", (x1 + x2) // 2, (y1 + y2) // 2)


def begin():
    tap(text("FULL SCAN · ALL STORAGE"))
    tap(text("Start scan"))


def completed(matches):
    text("Scan complete")
    seen = await_node(
        lambda node: node.get("package") == PACKAGE and
        re.search(rf"\b{matches} THREATS · 0 SUSPICIOUS · 0 INCOMPLETE", node.get("text", "")),
        f"{matches} matches",
    )
    print(seen.get("text"), flush=True)


def run(apk, evidence):
    if not re.fullmatch(r"emulator-\d+", adb("get-serialno").strip()):
        raise RuntimeError("Only run this destructive smoke test on a disposable Android emulator")
    subprocess.run(["adb", "uninstall", PACKAGE], capture_output=True, timeout=60)
    adb("install", "-g", apk)
    adb("shell", "rm", "-rf", DOWNLOAD)
    adb("logcat", "-c")
    adb("shell", "mkdir", "-p", DOWNLOAD)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "shieldbot-benign.txt").write_text("ShieldBot emulator text document.", encoding="utf-8")
        (root / "shieldbot-eicar.txt").write_bytes(EICAR)
        with ZipFile(root / "shieldbot-archive.zip", "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("test-fixture.txt", EICAR)
        adb("push", root / "shieldbot-benign.txt", DOWNLOAD + "/shieldbot-benign.txt")
        launch = adb("shell", "am", "start", "-W", "-n", ACTIVITY, "--es", "tab", "scan")
        print(launch, flush=True)
        if "Status: ok" not in launch:
            check_crash()
            raise AssertionError(f"Failed to launch {ACTIVITY}: {launch}")
        text("Ready")

        begin()
        await_node(
            lambda node: node.get("package") == "com.android.settings" and
            node.get("checkable") == "true" and node.get("checked") == "false",
            "Android all-files permission switch",
        )
        adb("shell", "input", "keyevent", "KEYCODE_BACK")
        text("Ready")
        assert "allow" not in adb("shell", "appops", "get", PACKAGE, "MANAGE_EXTERNAL_STORAGE")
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
        begin()
        completed(0)

        adb("push", root / "shieldbot-eicar.txt", DOWNLOAD + "/shieldbot-eicar.txt")
        adb("push", root / "shieldbot-archive.zip", DOWNLOAD + "/shieldbot-archive.zip")
        begin()
        completed(2)
        (evidence / (apk.stem + "-scan.png")).write_bytes(adb("exec-out", "screencap", "-p", binary=True))
        pid = adb("shell", "pidof", PACKAGE).strip()
        adb("shell", "am", "start", "-W", "-n", ACTIVITY, "-a",
            "android.intent.action.SEND", "-t", "text/plain", "--es", "android.intent.extra.TEXT",
            "'Lunch is at noon tomorrow.'")
        engine = "FAST MODELS" if "lite" in apk.name else "QWEN3.5-0.8B ON THIS PHONE"
        await_node(
            lambda n: n.get("package") == PACKAGE and n.get("text", "").startswith(engine + " · RISK "),
            f"{engine} message verdict", timeout=180,
        )
        assert adb("shell", "pidof", PACKAGE).strip() == pid
        adb("shell", "am", "start", "-W", "-n", ACTIVITY, "--es", "tab", "apps")
        tap(text("CHECK ALL APPS NOW"))
        count = "0" if "lite" in apk.name else "[1-9][0-9]*"
        receipt = await_node(
            lambda n: n.get("package") == PACKAGE and
            re.fullmatch(r"Apps checked with Qwen on the last audit: " + count, n.get("text", "")),
            f"{engine} app permission audit", timeout=180,
        )
        print(receipt.get("text"), flush=True)
        check_crash()
        print(f"{apk.name}: Android 15, benign file, raw and archived EICAR, {engine} message verdict", flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
