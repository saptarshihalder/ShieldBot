# Releasing ShieldBot

The `v0.8.0` tag is historical. Its run did not publish a complete release.
Do not move that tag or use an unrelated signing key for the old Android ID.
Starting with **v0.8.1**, full and Lite share `org.shieldbot.mobile.next` and
the same signing key. These are fresh installations relative to the older app.
See [installation and upgrade guidance](install-apps.md).

## One-time Android signing setup

Use a trusted owner-controlled machine with Python 3.11+, a JDK with
`keytool`, and GitHub CLI authenticated to **github.com** as an administrator
of `saptarshihalder/ShieldBot`. Review release workflows and restrict tag
creation, Actions access and repository writes to trusted maintainers before
storing signing credentials. Do not use a shared runner to generate the key.

From this checkout, with a private directory outside Git:

```sh
mkdir -m 700 "$HOME/shieldbot-signing"
python3 tools/android_signing.py create "$HOME/shieldbot-signing/next.p12"
```

Enter a unique password-manager-generated password (at least 20 printable
ASCII characters). The script prints only the **public certificate SHA-256**.
Make and verify a durable backup of the encrypted PKCS12 file, store the
password separately, and retain the fingerprint for future releases. Losing
this key again prevents normal Android updates. Never commit the file,
paste credentials in a chat, or attach the keystore to a release.

```sh
gh auth status --hostname github.com
python3 tools/android_signing.py configure "$HOME/shieldbot-signing/next.p12"
```

Compare the fingerprint to your backup. The `BACKED UP` prompt authorizes
writing the repository's Actions secrets `ANDROID_KEYSTORE_BASE64`,
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and the public variable
`ANDROID_RELEASE_CERT_SHA256` (64 lowercase hex digits, no separators).
The script supplies secret values to GitHub CLI on stdin and refuses a
conflicting pin. If configuration was interrupted, rerun **configure** with
the same key. Do not generate new keys for subsequent releases.

## Validate and publish

1. Keep the Python package, extension manifest, Debian package, and Android
   version name synchronized. Increment Android's version code. Run:

   ```sh
   python3 tools/release_assets.py version v0.8.1
   python3 -m unittest discover -s tests -p test_release_assets.py -v
   ```

2. Review the exact commit and confirm its CI and **Portable apps** branch
   checks. Branch builds use a disposable Android test key and cannot stage
   releases. A maintainer pushes a **new** matching `vX.Y.Z` tag only after
   the production signing setup is complete. This requests **automatic
   publication** if checks pass.
3. The tag workflow calls CI, tests both desktop executables, tests the
   unpacked extension, checks that Qwen really ran, verifies Android package,
   version and certificate, then smoke-tests the same full and Lite APKs on
   Android 15. Workers stage their tested files directly in a GitHub draft,
   not Actions artifact storage. The final job checks the six staged files
   against the builders' SHA-256 values and verifies the uploaded
   `SHA256SUMS` before promoting the draft to latest.
4. Confirm the public [latest release](https://github.com/saptarshihalder/ShieldBot/releases/latest)
   shows the intended tag, both Android variants, both desktop binaries, the
   model and extension ZIPs, and `SHA256SUMS`. **Never publish a partial draft.**
   For a transient issue rerun the same tag's Portable workflow. A code
   change requires a new patch version; do not overwrite released assets.

## Rebuild the ZIPs without publishing

In a clean, isolated environment at the tagged checkout:

```sh
python3 -m pip install . 'onnx>=1.17,<2'
python3 -m shieldbot.research.model_pack --fetch --source dist/source dist/model/qwen3.5-0.8b
python3 tools/release_assets.py model dist/model/qwen3.5-0.8b
python3 tools/release_assets.py extension
```

The converter checks the pinned [ONNX export](https://huggingface.co/onnx-community/Qwen3.5-0.8B-ONNX/tree/8fe9dbe3fb39fe902e18df9be84b6a0ac77ae0f6)
and [Qwen license](https://huggingface.co/Qwen/Qwen3.5-0.8B/blob/2fc06364715b967f1860aea9cf38778875588b17/LICENSE).
The manifest records the conversion changes, source revisions and SHA-256
values for both graphs, tokenizer files and Apache-2.0 license. The browser
ZIP contains only runtime files and the project license. Rebuilding with a
different toolchain may produce different bytes; use the matching release's
checksums for downloaded files.
