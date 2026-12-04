from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from .guard import launcher

_UNIT = """[Unit]
Description=ShieldBot real-time protection
After=graphical-session.target

[Service]
ExecStart={command}
Restart=always
RestartSec=3
Nice=5
IOSchedulingClass=idle
CPUWeight=20
MemoryHigh=400M

[Install]
WantedBy=default.target
"""

_DESKTOP = """[Desktop Entry]
Type=Application
Name=ShieldBot
Comment=Real-time protection
Exec={command}
X-GNOME-Autostart-enabled=true
NoDisplay=true
"""


def _command():
    return launcher() + ["guard", "--background"]


def _unit_path():
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "systemd/user/shieldbot-guard.service"


def _desktop_path():
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart/shieldbot-guard.desktop"


def enable():
    command = _command()
    if os.name == "nt":
        import winreg

        line = subprocess.list2cmdline(command)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            winreg.SetValueEx(key, "ShieldBot", 0, winreg.REG_SZ, line)
        return dict(method="registry", command=line)
    text = " ".join(shlex.quote(part) for part in command)
    unit = _unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(_UNIT.format(command=text), encoding="utf-8")
    try:
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True, capture_output=True, timeout=15)
        subprocess.run(["systemctl", "--user", "enable", "shieldbot-guard.service"], check=True,
                       capture_output=True, timeout=15)
        return dict(method="systemd", command=text)
    except (OSError, subprocess.SubprocessError):
        unit.unlink(missing_ok=True)
    desktop = _desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text(_DESKTOP.format(command=text), encoding="utf-8")
    return dict(method="xdg-autostart", command=text)


def disable():
    if os.name == "nt":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                                winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, "ShieldBot")
        except FileNotFoundError:
            pass
        return dict(enabled=False)
    if _unit_path().exists():
        try:
            subprocess.run(["systemctl", "--user", "disable", "shieldbot-guard.service"], capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
        _unit_path().unlink(missing_ok=True)
    _desktop_path().unlink(missing_ok=True)
    return dict(enabled=False)


def status():
    if os.name == "nt":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
                value, _ = winreg.QueryValueEx(key, "ShieldBot")
            return dict(enabled=True, method="registry", command=value)
        except FileNotFoundError:
            return dict(enabled=False)
    if _unit_path().exists():
        return dict(enabled=True, method="systemd")
    if _desktop_path().exists():
        return dict(enabled=True, method="xdg-autostart")
    return dict(enabled=False)


def main():
    parser = argparse.ArgumentParser(description="Start ShieldBot protection when you sign in.")
    parser.add_argument("action", choices=("enable", "disable", "status"))
    args = parser.parse_args()
    if sys.platform not in ("linux", "win32"):
        parser.error("autostart supports Windows and Linux")
    print(json.dumps({"enable": enable, "disable": disable, "status": status}[args.action]()))
