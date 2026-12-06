"""ShieldBot command-line entry point."""
from __future__ import annotations

import importlib
import sys

_COMMANDS = {
    "gui": "gui", "definitions": "definition_update", "explain": "explain",
    "watch": "realtime", "scan": "scan", "password-check": "password_check",
    "demo": "daemon", "alerts": "alerts", "prevalence": "prevalence", "witness-demo": "witness_demo", "review": "reality_sandbox", "preexec": "preexec",
    "service": "service", "trust-distro": "distro_trust", "static-model": "research.static_model", "recovery-drill": "research.recovery_drill", "restore": "vault", "benchmark": "benchmark", "relay": "relay",
    "export-onnx": "quantized", "updates": "updates", "windows-scan": "windows",
    "guard": "guard", "sentinel": "guard", "autostart": "autostart", "link-check": "phishing",
    "quarantine": "quarantine_cli", "ask": "ensemble", "model": "model_store",
}
_ENTRY = {"sentinel": "sentinel_main"}


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] in {"-h", "--help"}:
        print("ShieldBot commands: " + ", ".join(_COMMANDS))
        return
    if sys.argv[1] == "--version":
        from . import __version__

        print(__version__)
        return
    command = sys.argv.pop(1)
    module = _COMMANDS.get(command)
    if module is None:
        raise SystemExit(f"Unknown ShieldBot command: {command}")
    if command in {"scan", "preexec", "service"} and any(
            arg.split("=")[0] in {"--clamav", "--clamd-socket", "--use-default-clamd"} for arg in sys.argv[1:]):
        raise SystemExit("Remove legacy ClamAV options. ShieldBot loads its native definitions automatically.")
    getattr(importlib.import_module(f".{module}", __package__), _ENTRY.get(command, "main"))()


if __name__ == "__main__":
    main()
