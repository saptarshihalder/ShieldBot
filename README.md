# ShieldBot

ShieldBot checks files, links, messages and Android apps on the device. In this Linux demo, both files are on an approved list, but only `notes.txt` reaches the release folder. A signature match holds back the harmless EICAR test file.

![ShieldBot's watched folder releases notes.txt and holds eicar-test.txt](docs/media/realtime-detection-demo.gif)

[Downloads](https://github.com/saptarshihalder/ShieldBot/releases/latest) · [Install and verify](docs/install-apps.md) · [Demo video](docs/media/realtime-detection-demo.mp4?raw=true) · [Evaluation](docs/evaluation.md) · [CI](https://github.com/saptarshihalder/ShieldBot/actions/workflows/ci.yml)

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

## Classifier results

The 0.8.0 model heads were tested on **100 positive and 100 negative examples per cohort**. Scam Shield, PhiUSIIL and NATICUSdroid use held-out samples from datasets used to train the heads. MOZ-Smishing is an external Portuguese message test; its frozen threshold was calibrated on Scam Shield without refitting.

| Task / test cohort | Fast recall at 1% FPR | Fused recall at 1% FPR (95% CI) | Fused ROC-AUC | Fused AP | Frozen threshold: recall / FPR |
|---|---:|---:|---:|---:|---:|
| Messages · Scam Shield | 67% | 75% (56–97%) | 0.985 | 0.985 | 84% / 3% |
| Messages · MOZ-Smishing | 3% | 5% (0–20%) | 0.737 | 0.709 | 1% / 0% |
| Hosts · PhiUSIIL | 53% | 56% (37–65%) | 0.875 | 0.897 | 52% / 1% |
| App permissions · NATICUSdroid | 92% | 92% (71–98%) | 0.993 | 0.994 | 64% / 0% |

FPR means false-positive rate; AP means average precision. The matched 1% column interpolates the test ROC. The frozen threshold column shows what happened when the calibration threshold was applied as-is. All four paired confidence intervals for the fusion gain include zero. At the frozen threshold, only **1%** of scams were caught in the external message test. These results measure classifiers on sampled data, not overall antivirus coverage.

### ROC and precision–recall curves

Each figure compares rules, the fast classifier, Qwen alone, fusion and rules plus fusion.

**Scam Shield · messages**

![Scam Shield test: ROC on the left and precision–recall on the right for five message classifiers](docs/evaluation/message/scam-shield.png)

**MOZ-Smishing · external Portuguese messages**

![MOZ-Smishing transfer test: ROC and precision–recall curves show weaker message classification than on Scam Shield](docs/evaluation/message/moz-smishing.png)

**PhiUSIIL · hostnames**

![PhiUSIIL test: ROC and precision–recall curves for five hostname classifiers](docs/evaluation/link/phiusiil.png)

**NATICUSdroid · Android permissions**

![NATICUSdroid test: ROC and precision–recall curves from declared app permissions, without runtime behavior](docs/evaluation/app/naticusdroid.png)

### Reproduce

The recorded two-thread ONNX CPU runs took **255–710 ms median** per example across cohorts (p95: 288–1,366 ms). Peak process memory was **1,136–1,188 MiB**. These are Linux inference measurements, excluding explanation generation, not phone benchmarks.

To regenerate the plots and metrics from the archived scores, run this from the repository root with NumPy and Matplotlib installed:

```sh
python -m shieldbot.research.evaluate --replay docs/evaluation --output /tmp/shieldbot-replay
```

[Full ablations, CPU timings, datasets and fresh inference instructions](docs/evaluation.md)

## Experimental work and planned validation

**Experimental:** behavioral prediction, file recovery and witnessed release of generated artifacts. [Technical guide](docs/technical-guide.md)

**Planned validation:** independent endpoint tests, larger external datasets and battery, memory and false-alarm measurements on physical phones.

[Folder monitoring](docs/realtime.md) · [Definition updates](docs/definitions.md) · [User-space license](LICENSE) · [Kernel license](ebpf/COPYING)
