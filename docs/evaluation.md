# Evaluating ShieldBot’s on-device classifiers

The unit of evaluation is a message, hostname, or declared permission set. These measurements describe classifier performance. They do not measure a complete malware infection, ransomware recovery, or the effectiveness of the desktop background service.

## Replay the published scores offline

From the repository root, run the following with Python 3.11+, NumPy and Matplotlib. Add `--no-plots` to use just NumPy.

```sh
python -m shieldbot.research.evaluate --replay docs/evaluation --output /tmp/shieldbot-replay
```

This reads 1,100 scored examples (800 test, 300 calibration) and regenerates four ROC/PR plots and `metrics.json`. The report includes the input SHA-256 digests and marks the run as `score_replay`. It recomputes latency percentiles from recorded timings; it **does not** rerun Qwen, remeasure RAM or validate the original labels. The regression test compares the replay with the archived scikit-learn results:

```sh
python -m unittest discover -s tests -p test_evaluation_metrics.py -v
```

## Run fresh inference

Use a Linux x64 machine, Python 3.12, and several gigabytes of free disk. The first two commands install research dependencies and build the pinned 4-bit model. The evaluation downloads checksum-pinned datasets, runs local CPU inference, and writes per-example scores, ROC and precision–recall curves, aggregate metrics and timings.

```sh
python -m pip install '.[evaluation]'
python -m shieldbot.research.model_pack --fetch --source /tmp/shieldbot-source /tmp/shieldbot-model
OPENBLAS_NUM_THREADS=1 python -m shieldbot.research.evaluate \
  --data /tmp/shieldbot-data --model /tmp/shieldbot-model \
  --output /tmp/shieldbot-results --threads 2 --per-class 100 --bootstrap 500
```

The full command measures peak RSS across all tasks in one process. For per-task memory measurements, run each of `--task message`, `--task link` and `--task app` separately, using distinct output folders. The source manifest records each dataset URL and SHA-256. The scorer reads labeled text and CSV features locally. The host evaluation never visits any URL in the corpus. [Pinned sources](../shieldbot/research/evaluation_sources.json)

## Design

- **Messages.** Sample the published Scam Shield validation and test splits. Count scam as positive and retain the original training convention that treats spam as negative. Exclude normalized message duplicates seen in training or earlier partitions. Apply the Scam Shield calibration threshold unchanged to Portuguese MOZ-Smishing messages. Exact deduplication cannot rule out paraphrases or overlap with foundation-model pretraining.
- **Hosts.** Use the PhiUSIIL URL field, strip the path, and apply the same registrable-domain split as training. Keep at most one hostname per group and exclude conflicting labels. These results cover the PhiUSIIL portion of the training distribution.
- **Apps.** Use NATICUSdroid permission vectors, group and split by the training permission signature, and exclude conflicting labels. This measures permissions alone. Package contents, runtime grants and app behavior require separate testing.
- **Sampling.** Order each eligible class by SHA-256 of its group identifier. Use the first 100 distinct groups per test class and 100 benign calibration groups per task. Balanced test prevalence affects precision and PR area. It does not represent prevalence on a user's device.
- **Ablations.** Evaluate rules alone (only links for the message baseline), the shipped integer linear classifier, the Qwen security head, and the trained classical–Qwen fusion. A fifth research combination takes the larger of the rule score divided by 100 and the fusion probability. The Android rules baseline uses only declared features available from this dataset. Runtime service, installer and device-admin information is unavailable in the CSV.
- **Operating points.** For deployment-style results, choose a threshold on benign calibration scores at a 1% false-positive budget, freeze it, and report the observed test FPR and recall together. Separately interpolate each test ROC at exactly 1% FPR for a matched comparison. Interpolation permits a randomized boundary for tied scores and does not imply a deterministic deployment threshold.
- **Area metrics.** ROC and precision–recall curves group tied scores. The PR step plot corresponds to average precision (AP). The JSON also includes linearly interpolated PR area (`pr_auc_trapezoid`). For a constant score on a balanced cohort, AP is 0.50 but trapezoidal area is 0.75 because the curve starts at precision 1 with zero recall. Prefer AP for sparse rule scores.
- **Uncertainty.** Report 95% percentile intervals using 500 paired, class-stratified bootstrap draws over evaluation groups with seed 801. Intervals condition on the fitted model, calibration sample and curated cohorts. With 100 negatives, one observation changes the empirical FPR by one percentage point. A bootstrap FPR interval of [0, 0] after zero observed errors does not exclude unseen false positives. The fusion training recipe fits its stacker on calibration rows; these are not an independent test set.
- **Resource measurements.** Report scoring wall-clock and process CPU time per example, median and p95, and peak process RSS. Fresh runs now make one untimed warm-up call per task; the archived runs included the first call. The Qwen stage includes computing the fusion margin. Exclude pack installation and explanation generation from per-example latency. End-to-end responsiveness and battery use on a physical phone remain separate measurements.

Earlier README percentages were repository-reported operating points with differing realized false-positive rates. The released head parameters retain the original aggregate measurements. A CV description supported by the implementation is “Built local endpoint scanning and combined quantized Qwen features with lightweight classifiers for threat assessment.” Quote performance with its dataset, threshold, uncertainty and evaluation conditions.

## Measured results

The following runs used the 0.8.0 source model heads and a two-thread ONNX CPU session. Each test cohort has 100 positive and 100 negative examples. The intervals below are 95% bootstrap intervals for fused recall at a matched 1% FPR. The linked JSON includes intervals for all five variants, the frozen calibration thresholds, wall-clock and CPU latency, peak RSS and dependency versions. [Evaluation run](https://github.com/saptarshihalder/ShieldBot/actions/runs/50029742222)

| Test cohort | Classical recall at 1% FPR | Fused recall at 1% FPR (95% CI) | Fused ROC-AUC | Fused average precision | Frozen threshold, recall / FPR |
|---|---:|---:|---:|---:|---:|
| [PhiUSIIL](evaluation/link/phiusiil.png) | 53% | 56% (37%–65%) | 0.875 | 0.897 | 52% / 1% |
| [NATICUSdroid](evaluation/app/naticusdroid.png) | 92% | 92% (71%–98%) | 0.993 | 0.994 | 64% / 0% |
| [MOZ-Smishing](evaluation/message/moz-smishing.png) | 3% | 5% (0%–20%) | 0.737 | 0.709 | 1% / 0% |
| [Scam Shield](evaluation/message/scam-shield.png) | 67% | 75% (56%–97%) | 0.985 | 0.985 | 84% / 3% |

### Ablations and uncertainty

Replay of the same scores, not a second inference run. Recall is interpolated at a common 1% FPR. The change is fusion minus classical in percentage points (pp); its interval uses the difference **within each paired draw**, not subtraction of separate interval endpoints.

| Cohort | Rules | Classical | Qwen | Fusion | Rules + fusion | Change, pp (95% CI) | Fused trapezoidal PR area (95% CI) |
|---|---:|---:|---:|---:|---:|---:|---:|
| PhiUSIIL | 7% | 53% | 40% | 56% | 56% | +3 (−5 to +7) | 0.897 (0.860–0.931) |
| NATICUSdroid | 1.1% | 92% | 59% | 92% | 92% | 0 (−9 to +7) | 0.994 (0.985–0.999) |
| MOZ-Smishing | 1% | 3% | 9% | 5% | 5% | +2 (−6 to +15.5) | 0.704 (0.630–0.788) |
| Scam Shield | 2.0% | 67% | 60% | 75% | 75% | +8 (−12 to +23) | 0.985 (0.972–0.995) |

**All four paired intervals include zero.** These samples do not establish that fusion improves recall over the classical classifier at this operating point. On the external message cohort, Qwen alone had higher observed recall than fusion.

### Recorded inference cost

| Cohort | Wall time p50 / p95 | CPU time p50 / p95 | Peak process RSS | Evidence |
|---|---:|---:|---:|---|
| PhiUSIIL | 255 / 288 ms | 510 / 576 ms | 1136 MiB | [metrics](evaluation/link/metrics.json) · [scores](evaluation/link/scores.jsonl) |
| NATICUSdroid | 598 / 789 ms | 1631 / 2013 ms | 1188 MiB | [metrics](evaluation/app/metrics.json) · [scores](evaluation/app/scores.jsonl) |
| MOZ-Smishing | 672 / 1063 ms | 1394 / 2176 ms | 1165 MiB | [metrics](evaluation/message/metrics.json) · [scores](evaluation/message/scores.jsonl) |
| Scam Shield | 710 / 1366 ms | 1471 / 2783 ms | 1165 MiB | [metrics](evaluation/message/metrics.json) · [scores](evaluation/message/scores.jsonl) |

CPU time sums work across threads. Peak RSS includes the model, scoring runtime and dataset preparation. Intervals do not capture dependence between related campaigns, alternate training splits, or label errors. The external message test transfers a threshold calibrated on Scam Shield without refitting.

At the interpolated 1% FPR, message fusion reached 75% recall on the Scam Shield sample and 5% on MOZ-Smishing. Transferring the actual Scam Shield threshold yielded 1% recall on MOZ-Smishing. This result limits how broadly the internal message score can be used in a CV or product description.
