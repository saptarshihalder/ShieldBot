# ShieldBot

ShieldBot checks files, links, messages and Android apps on the device. In this Linux desktop recording, ShieldBot reports zero detections for `notes.txt` and identifies the harmless EICAR antivirus test file. The recording ends with the test file in Quarantine.

![ShieldBot desktop walkthrough showing a scan of notes.txt with zero detections, an EICAR signature match, and the test file in Quarantine](docs/media/desktop-scan.gif)

[Downloads](https://github.com/saptarshihalder/ShieldBot/releases/latest) · [Install and verify](docs/install-apps.md) · [Watch the demo (MP4)](docs/media/desktop-scan.mp4?raw=true) · [Evaluation](docs/evaluation.md) · [CI](https://github.com/saptarshihalder/ShieldBot/actions/workflows/ci.yml)

## Try it from source

From the repository root in a Python 3.11 or 3.12 virtual environment:

```sh
python -m pip install '.[realtime]'
shieldbot scan README.md
shieldbot ask --fast "Lunch at noon tomorrow?"
```

The scan leaves the file in place. Check the summary for matches, incomplete checks and exclusions. A clean result covers only what was inspected. `shieldbot gui --no-protection` opens just the scanner. `shieldbot gui` also starts a background monitor that can quarantine files automatically.

## Implemented features and compatibility

This table describes the **0.8.1 source tree**. Check the release tag and assets before installing. The [0.6.0 release](https://github.com/saptarshihalder/ShieldBot/releases/tag/portable-v0.6.0) includes two desktop launchers and one Android scanner. **ShieldBot Next is a separate Android install**, not an update to that scanner.

| Platform | What it checks | Notes |
|---|---|---|
| Windows x64 | Files, ZIP contents, watched folders and processes | Unsigned executable. Folder checks follow filesystem changes. |
| Ubuntu 24.04 x64 | Files, watched folders and processes | The privileged [pre-execution service](docs/linux-deployment.md) is separate and allows execution on timeout. |
| Android 8+ | Readable shared storage, apps and optional message notifications | Access depends on permissions. Full includes Qwen; Lite can add it later. |
| Chromium browsers, Firefox 121+ | Links, brand impersonation and download URLs | Load unpacked in Chromium or temporarily in Firefox. |

## On-device models

```mermaid
flowchart LR
    Files[Files and archives] --> Scan[Signatures and format checks]
    Scan --> Report[Report, hold or quarantine]
    Input[Messages, hosts and app permissions] --> Fast[Fast classifier]
    Input --> Qwen[Optional Qwen features]
    Fast --> Score[Risk score]
    Qwen --> Score
    Score --> Review[Warning or review]
    Input --> Rules[Rules]
    Rules --> Review
```

The optional 4-bit Qwen3.5-0.8B ONNX model feeds task-specific classifiers and can explain flagged messages. It is not required for file scanning.

## Evidence and limits

At an interpolated 1% false-positive rate, the combined message classifier caught **75%** of scams on Scam Shield (95% CI: 56–97%) and **5%** on MOZ-Smishing (0–20%). Each test had 100 positive and 100 negative samples. These are classifier results, not overall antivirus detection rates. [Curves, confidence intervals, frozen thresholds and reproduction steps](docs/evaluation.md)

**Experimental:** behavioral prediction, file recovery and witnessed release of generated artifacts. [Technical guide](docs/technical-guide.md)

**Planned validation:** independent endpoint tests, larger external datasets and battery, memory and false-alarm measurements on physical phones.

[Folder monitoring](docs/realtime.md) · [Definition updates](docs/definitions.md) · [User-space license](LICENSE) · [Kernel license](ebpf/COPYING)
