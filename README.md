# ShieldBot

**On-device AI for endpoint security**

## Abstract

ShieldBot combines a file scanner with local classifiers for scam messages, phishing hosts and Android permission patterns. The research question is whether representations from **Qwen3.5-0.8B** improve detection over a lightweight linear classifier at the same false-positive rate. On four balanced test cohorts, adding Qwen changed recall by 0 to 8 percentage points at a 1% false-positive rate. All four paired confidence intervals include zero. Performance varies substantially across datasets.

The desktop dashboard follows your local clock. Its day scene starts at 7 AM and its night scene starts at 7 PM.

In the Linux walkthrough, ShieldBot reports zero detections for `notes.txt`, flags the harmless EICAR antivirus test file, and moves it to Quarantine. The recording switches the browser’s time zone to show both scenes.

![ShieldBot switches from its sunlit dashboard to its night scene, flags the EICAR test file, and shows it in Quarantine](docs/media/desktop-scan.gif)

[Run from source](#try-it-from-source) · [Downloads](https://github.com/saptarshihalder/ShieldBot/releases/latest) · [Install and verify](docs/install-apps.md) · [Watch the demo (MP4)](docs/media/desktop-scan.mp4?raw=true) · [Evaluation](docs/evaluation.md) · [CI](https://github.com/saptarshihalder/ShieldBot/actions/workflows/ci.yml)

## On-device models

![Three local inference paths. Files go through signature and format checks. Messages and hosts use Cortex, optional Qwen features and link rules. Android apps use package checks plus Cortex and optional Qwen permission scores.](docs/media/inference-architecture.svg)

**Figure 1. Inference and decision paths in the source tree.** The dashed branch shows where a local model pack adds evidence to a message or host check. Eligible Android app audits reuse that fusion mechanism with a separate permission head. The file scan in the demo follows the top row. [Open the full-size figure](docs/media/inference-architecture.svg)

### Methods

**Inputs and fast classifiers.** Cortex is a family of three logistic regression classifiers with signed 8-bit weights. The message head uses masked words, adjacent word pairs and indicators such as currency or phone numbers. The host head uses character sequences of length 3–5 and domain structure. The app head uses individual permissions and permission pairs from its training vocabulary. Each head hashes its features, sums the corresponding weights and applies its own warning thresholds. This path also works without the Qwen pack. [Feature extraction and inference](shieldbot/cortex.py) · [Training recipe](shieldbot/research/cortex_train.py)

**Language model and fusion.** ShieldBot runs a frozen Qwen3.5-0.8B decoder locally with ONNX Runtime, 4-bit weights and float32 activations. For each task prompt, it joins three 1,024-value vectors from the final token of the last layer, the final token of layer 16, and the mean across tokens at layer 16. A trained logistic regression head scores the resulting 3,072 features. A second logistic regression combines the Cortex and Qwen margins. Task-specific thresholds turn this combined score into a risk level. For flagged messages and links, Qwen can then generate a short explanation from the verdict and its evidence. [Pinned model and graph export](shieldbot/research/model_pack.py) · [Feature extraction](shieldbot/analyst.py) · [Head and fusion training](shieldbot/research/analyst_train.py)

**Decision policy.** A message can inherit a higher risk level from any of its first five extracted links. For a standalone URL, the hostname model contributes one signal alongside phishing rules. The deep pass skips recognized official domains. On Android, the app audit checks package signatures and trust, then scores eligible apps using permissions and available device evidence. The fused permission level contributes 0, 10 or 25 points to that report. A missing model pack or failed Qwen assessment leaves the fast permission score available. The Apps screen reports how many packages actually used Qwen in the last audit. [Message and link policy](shieldbot/ensemble.py) · [Android fusion](android/app/src/main/java/org/shieldbot/mobile/Brain.java) · [App audit policy](android/app/src/main/java/org/shieldbot/mobile/AppRisk.java)

### Other models and their roles

| Component | Where it runs | What its output means |
|---|---|---|
| Magika | Desktop watched-folder intake with file-type checks enabled | Predicts content type. A mismatch with the filename can trigger review. |
| Optional static executable classifier | Configured PE or ELF inspection | Scores executable features using a trained model. The repository includes a LightGBM-to-ONNX training and export recipe. |
| Qwen2.5-0.5B-Instruct | Offline kit, through llama.cpp | Explains an existing scan receipt. The receipt already contains the finding. VibeThinker-3B is a separately supplied alternative for this command. |
| Latent behavior predictor and advisory language-model jury | Experimental trace and containment tooling | A fitted predictor scores a trace. Optional jury escalation uses operator-configured models. These experiments have separate evidence and evaluation requirements. |

[File-type review](shieldbot/intake.py) · [Static model training](shieldbot/research/static_model.py) · [Receipt explainer](docs/offline-install.md) · [Behavioral research](docs/technical-guide.md)

## Evaluation

**Protocol.** The archived CPU runs use the 0.8.0 model heads. Each test cohort contains 100 positive and 100 negative examples. The comparison below interpolates each ROC curve at the same 1% false-positive rate (FPR). Confidence intervals use 500 paired, class-stratified bootstrap draws. A separate deployment-style experiment freezes the threshold on benign calibration examples and measures the resulting test FPR. The two protocols answer different questions. [Datasets, splits and thresholds](docs/evaluation.md)

| Test cohort and input | Cortex recall | Cortex + Qwen recall | Change in percentage points (95% CI) |
|---|---:|---:|---:|
| Scam Shield · message | 67% | 75% | +8 (−12 to +23) |
| MOZ-Smishing · external message | 3% | 5% | +2 (−6 to +15.5) |
| PhiUSIIL · hostname | 53% | 56% | +3 (−5 to +7) |
| NATICUSdroid · permission set | 92% | 92% | 0 (−9 to +7) |

**Interpretation.** On Scam Shield the frozen threshold yielded 84% recall at 3% observed FPR. Applying that same threshold to the Portuguese MOZ-Smishing sample yielded 1% recall at 0% observed FPR. With only 100 negatives per cohort, a single false alarm moves the observed FPR by one percentage point. The permission experiment measures classification of declared permission sets. It does not establish an improvement in end-to-end Android malware detection. [ROC and precision–recall curves, ablations and timing](docs/evaluation.md)

### Reproducibility

To recompute the table from the published scores, run the following from the repository root with NumPy installed. This replays 800 test and 300 calibration scores. For a fresh CPU inference run, the evaluation guide includes the model build, pinned datasets, thread count and output format. [Fresh inference and resource measurements](docs/evaluation.md#run-fresh-inference)

```sh
python -m shieldbot.research.evaluate --replay docs/evaluation --output ./shieldbot-replay --no-plots
```

## Scope and limitations

File coverage depends on read permissions and supported formats. Mobile app scores depend on the packages and metadata Android exposes. The evaluation covers messages, hosts and permission sets. Independent endpoint-level protection tests and physical-phone battery measurements remain open.

**Experimental:** behavioral prediction, file recovery and witnessed release of generated artifacts. [Technical guide](docs/technical-guide.md)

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

[Folder monitoring](docs/realtime.md) · [Definition updates](docs/definitions.md) · [User-space license](LICENSE) · [Kernel license](ebpf/COPYING)
