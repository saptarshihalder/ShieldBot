"""Owner-run bootstrap for a durable Android signing key. Never logs secret values."""
import argparse
import base64
import getpass
import hashlib
import os
import subprocess
import sys
from pathlib import Path

REPO = "saptarshihalder/ShieldBot"
ALIAS = "shieldbot-next"
PIN = "ANDROID_RELEASE_CERT_SHA256"


def keytool(action, store, password, *extra):
    cmd = [
        "keytool", action, "-alias", ALIAS, "-keystore", str(store),
        "-storetype", "PKCS12", "-storepass:env", "SHIELDBOT_STORE_PASSWORD", *extra,
    ]
    return subprocess.run(cmd, env={**os.environ, "SHIELDBOT_STORE_PASSWORD": password},
                          stdout=subprocess.PIPE, check=True).stdout


def create(store, password):
    if store.exists() or store.is_symlink():
        raise SystemExit("Won't replace an existing key. Use configure to reuse your key.")
    if len(password) < 20 or not password.isascii() or not password.isprintable() or password != password.strip():
        raise SystemExit("Use a password manager to generate at least 20 printable ASCII characters without outer whitespace.")
    previous = os.umask(0o077)
    try:
        keytool("-genkeypair", store, password, "-keyalg", "RSA", "-keysize", "4096",
                "-validity", "12000", "-dname", "CN=ShieldBot Android")
    finally:
        os.umask(previous)


def fingerprint(store, password):
    return hashlib.sha256(keytool("-exportcert", store, password)).hexdigest()


def configure(store, password, digest):
    check = subprocess.run(["gh", "api", f"repos/{REPO}/actions/variables/{PIN}", "--jq", ".value"],
                           capture_output=True, text=True)
    if check.returncode and "HTTP 404" not in check.stderr:
        raise SystemExit("Could not verify the repository pin. Check gh authentication and admin permissions.")
    if not check.returncode and check.stdout.strip() != digest:
        raise SystemExit("Repository already pins another certificate. Recover the original key instead.")
    if input(f"Type BACKED UP to confirm secure backups and configure {REPO}: ") != "BACKED UP":
        raise SystemExit("Cancelled. No secrets were uploaded.")
    for name, value in (
        ("ANDROID_KEYSTORE_BASE64", base64.b64encode(store.read_bytes())),
        ("ANDROID_KEYSTORE_PASSWORD", password.encode("ascii")),
        ("ANDROID_KEY_ALIAS", ALIAS.encode("ascii")),
    ):
        subprocess.run(["gh", "secret", "set", name, "-R", REPO], input=value, check=True)
    subprocess.run(["gh", "variable", "set", PIN, "-R", REPO], input=digest.encode("ascii"), check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "configure"))
    parser.add_argument("keystore", type=Path)
    args = parser.parse_args()
    store = args.keystore.expanduser().absolute()
    if store.resolve().is_relative_to(Path(__file__).resolve().parents[1]) or store.is_symlink():
        raise SystemExit("Keep the keystore outside the repository and do not use a symlink.")
    if not sys.stdin.isatty():
        raise SystemExit("Use an interactive terminal. Never supply the password as an argument.")
    password = getpass.getpass("Keystore password: ")
    if args.action == "create":
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("Passwords did not match.")
        create(store, password)
    digest = fingerprint(store, password)
    print("Android certificate SHA-256:", digest)
    if args.action == "configure":
        configure(store, password, digest)
    else:
        print("Back up the encrypted keystore and password separately before running configure.")


if __name__ == "__main__":
    main()
