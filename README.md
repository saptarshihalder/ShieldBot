# ShieldBot

ShieldBot is an on-device endpoint security project for Windows, Linux and Android. It scans files and archives, monitors selected folders, and checks suspicious links and messages locally. The Linux demo shows an ordinary document passing a watched-folder check and the harmless EICAR test file being held.

![Linux screen recording showing notes.txt released and eicar-test.txt held after a signature match](docs/media/realtime-detection-demo.gif)

[Release downloads](https://github.com/saptarshihalder/ShieldBot/releases/latest) · [Installation guide](docs/install-apps.md) · [Demo video](docs/media/realtime-detection-demo.mp4?raw=true) · [CI](https://github.com/saptarshihalder/ShieldBot/actions/workflows/ci.yml)

## Implemented features and compatibility

This table describes the **0.8.0 source tree**. Match the tag and asset list on the downloads page to the version you install. The earlier 0.6.0 release contains the desktop launchers and one Android APK.

| Platform | Install | Coverage |
|---|---|---|
| Windows x64 | `ShieldBot.exe` | Local drive scans, folder monitoring, process checks, quarantine and restore. The executable is unsigned. |
| Ubuntu 24.04 x64 | `ShieldBot-linux-x64` | Local filesystem scans, folder monitoring and quarantine. The separately installed privileged Linux service supports pre-execution decisions on configured mounts. |
| Android 8+ | `ShieldBot-Android.apk` or `ShieldBot-Android-lite.apk` | Readable shared storage and archives, installed-app checks, and optional message notification checks. Android permissions determine coverage. |
| Chromium browsers and Firefox | `ShieldBot-browser-extension.zip` | Local link and impersonation checks. Install unpacked in Chromium or temporarily in Firefox. |

Full scans stream regular files. Archive expansion and nesting have separate inspection budgets. Reports record incomplete checks when an object is inaccessible or an archive reaches a budget. Verified detections and heuristic warnings have different meanings. [Scan coverage and permissions](docs/install-apps.md)

## On-device models

The fast classifiers score message text, hostnames and Android permission lists. The optional 4-bit Qwen3.5-0.8B ONNX model supplies features to task-specific classifiers and can explain a flagged message. The full APK bundles the model. Desktop and Android Lite users can install `ShieldBot-AI-Model.zip` separately.

```mermaid
flowchart LR
    Files[Files and archives] --> Inspect[Signatures and format checks]
    Text[Links, messages and app permissions] --> Fast[Rules and fast classifiers]
    Text --> Qwen[Optional local Qwen model]
    Fast --> Assess[Risk assessment]
    Qwen --> Assess
    Inspect --> Result[Finding with evidence]
    Assess --> Result
    Result --> Action[Alert, review or quarantine]
```

## Run from source

```sh
python -m pip install '.[realtime]'
shieldbot gui
```

For a single check, use `shieldbot scan PATH` or `shieldbot ask --fast "Lunch at noon tomorrow?"`. Open the installation guide for packaged downloads, model installation and checksum verification.

## Research and roadmap

**Experimental.** The repository includes behavior-model experiments, witnessed artifact release, and trained security heads. Internal classifier measurements describe specific datasets and thresholds. End-to-end antivirus effectiveness requires separate evaluation. [Evaluation methods and results](docs/evaluation.md) · [Technical guide](docs/technical-guide.md)

**Planned validation.** Independent endpoint testing, larger external datasets, and measured false-alarm and resource costs on physical Android devices.

[Real-time monitoring](docs/realtime.md) · [Definition updates](docs/definitions.md) · [Linux deployment](docs/linux-deployment.md) · [User-space license](LICENSE) · [Kernel license](ebpf/COPYING)
