"""Explain one scan receipt offline."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from .definitions import DATA

MODELS = {
    "Qwen2.5-0.5B-Instruct": "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db",
    "VibeThinker-3B": "9782b918cc220fb81d59e21be3e45c3ae027e5d86fb56ce7c6d537a347c80d79",
}
MESSAGES = {
    "match": "The scanned bytes matched a configured signature.",
    "review": "A local inspection flagged this file for review.",
    "incomplete": "At least one object could not be fully inspected.",
    "no_match": "The configured checks found no match in the inspected objects.",
    "TRUSTED_HASH": "The snapshot matched an explicitly trusted digest.",
    "CONTAINMENT_REQUIRED": "This executable still requires supervised containment.",
    "CONTAINED_EXECUTION_COMPLETE": "The supervised execution completed.",
    "MODEL_THRESHOLD": "The executable reached the configured model threshold.",
    "DEADLINE": "Execution was allowed when the decision deadline elapsed.",
    "OVERLOADED": "The scanner had no capacity to inspect this execution on time.",
    "LATE_SIGNATURE_MATCH": "A signature matched after the permission decision.",
    "LATE_MODEL_THRESHOLD": "The model threshold was reached after the permission decision.",
}


def finding(receipt):
    if not isinstance(receipt, dict):
        raise ValueError("expected a receipt object")
    kind = receipt.get("type") or receipt.get("status") or receipt.get("event")
    if kind in ("inspected", "summary"):
        for key, result in (("matches", "match"), ("incomplete", "incomplete"), ("reviews", "review")):
            value = receipt.get(key, 0 if key == "reviews" else None)
            if type(value) is not int or value < 0:
                raise ValueError("invalid scan totals")
            if value:
                return result
        return "no_match"
    kind = {"SIGNATURE_MATCH": "match", "BLOCKED_SIGNATURE": "match",
            "SCAN_UNAVAILABLE": "incomplete"}.get(kind, kind)
    if kind not in MESSAGES:
        raise ValueError("unrecognized receipt")
    return kind


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def limit_child():
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (5 << 30, 5 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def generate(summary, bundle, vibe):
    if os.name == "nt":
        import ctypes
        elevated = ctypes.windll.shell32.IsUserAnAdmin()
    else:
        elevated = os.geteuid() == 0
    if elevated:
        raise ValueError("local inference requires an unprivileged account")
    runtime = (bundle / "runtime").resolve(strict=True)
    pins = json.loads((DATA / "explainer.json").read_bytes())[sys.platform]
    if set(p.name for p in runtime.iterdir()) != set(pins):
        raise ValueError("runtime file list differs from the pinned build")
    for name, expected in pins.items():
        path = runtime / name
        if path.is_symlink() or digest(path) != expected:
            raise ValueError("runtime verification failed")
    name = "VibeThinker-3B" if vibe else "Qwen2.5-0.5B-Instruct"
    model = (vibe or bundle / "model.gguf").resolve(strict=True)
    if digest(model) != MODELS[name]:
        raise ValueError("model verification failed")
    prompt = ("<|im_start|>system\nRestate the supplied scan finding in one short sentence. "
              "Use only the facts supplied. Give no advice.<|im_end|>\n<|im_start|>user\n"
              + summary + "<|im_end|>\n<|im_start|>assistant\n")
    if vibe:
        prompt += "<think>\n\n</think>\n\n"
    executable = runtime / ("llama-completion.exe" if os.name == "nt" else "llama-completion")
    env = {key: os.environ[key] for key in ("SystemRoot", "TEMP", "TMP", "LANG") if key in os.environ}
    env["PATH"] = str(runtime) + os.pathsep + os.defpath
    result = subprocess.run([str(executable), "-m", str(model), "--offline", "--no-conversation",
                             "--no-display-prompt", "--no-warmup", "--simple-io",
                             "-ngl", "0", "-t", "2", "-c", "512", "-n", "64", "--temp", "0", "-p", prompt],
                            cwd=runtime, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=40, check=True,
                            preexec_fn=limit_child if sys.platform == "linux" else None)
    answer = result.stdout.decode("utf-8").split("<|im_end|>")[0].replace("[end of text]", "").strip()
    if "</think>" in answer:
        answer = answer.split("</think>")[-1].strip()
    if not answer or "<" in answer or len(answer) > 800:
        raise ValueError("model produced no usable explanation")
    return name, answer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--vibethinker", type=Path, help="separately provisioned VibeThinker-3B Q4_K_M GGUF")
    args = parser.parse_args()
    if args.vibethinker and not args.bundle:
        parser.error("--vibethinker requires the runtime from --bundle")
    try:
        with args.receipt.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("receipt exceeds 64 KiB")
        receipt = json.loads(raw)
        kind = finding(receipt)
        result = dict(finding=kind, explanation=MESSAGES[kind])
        if receipt.get("decision") in ("ALLOWED", "BLOCKED", "WOULD_BLOCK", "ALERT"):
            result["decision"] = receipt["decision"]
        if type(receipt.get("definition_version")) is int:
            result["definition_version"] = receipt["definition_version"]
        if args.bundle:
            try:
                result["model"], result["model_note"] = generate(MESSAGES[kind], args.bundle, args.vibethinker)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                result["model_status"] = "unavailable"
                print(f"Local inference unavailable ({type(error).__name__})", file=sys.stderr)
        print(json.dumps(result))
    except (OSError, ValueError, TypeError) as error:
        parser.exit(2, f"explain: {error}\n")
