"""ShieldBot command-line entry point."""
from __future__ import annotations

import importlib
import sys

_COMMANDS = {
    "demo": "daemon", "witness-demo": "witness_demo", "review": "reality_sandbox", "preexec": "preexec",
    "restore": "vault", "benchmark": "benchmark", "relay": "relay",
    "export-onnx": "quantized", "updates": "updates", "windows-scan": "windows",
}


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] in {"-h", "--help"}:
        print("ShieldBot commands: " + ", ".join(_COMMANDS))
        return
    command = sys.argv.pop(1)
    module = _COMMANDS.get(command)
    if module is None:
        raise SystemExit(f"Unknown ShieldBot command: {command}")
    importlib.import_module(f".{module}", __package__).main()


if __name__ == "__main__":
    main()
