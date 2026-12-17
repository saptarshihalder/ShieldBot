# Evaluating ShieldBot’s on-device classifiers

The unit of evaluation is a message, hostname, or declared permission set. These measurements describe classifier performance. They do not measure a complete malware infection, ransomware recovery, or the effectiveness of the desktop background service.

## Reproduce the evaluation

Use a Linux x64 machine, Python 3.12, and several gigabytes of free disk. The first two commands install research dependencies and build the pinned 4-bit model. The evaluation downloads checksum-pinned datasets, runs local CPU inference, and writes per-example scores, ROC and precision–recall curves, aggregate metrics and timings.

```sh
python -m pip install '.[evaluation]'
python -m shieldbot.research.model_pack --fetch --source /tmp/shieldbot-source /tmp/shieldbot-model
OPENBLAS_NUM_THREADS=1 python -m shieldbot.research.evaluate \
  --data /tmp/shieldbot-data --model /tmp/shieldbot-model \
  --output /tmp/shieldbot-results --threads 2 --per-class 100 --bootstrap 500
```

The source manifest records each dataset URL and SHA-256. The scorer reads labeled text and CSV features locally. The host evaluation never visits any URL in the corpus. [Pinned sources](../shieldbot/research/evaluation_sources.json)

## Design

- **Messages.** Sample the published Scam Shield validation and test splits. Count scam as positive and retain the original training convention that treats spam as negative. Exclude normalized message duplicates seen in training or earlier partitions. Apply the Scam Shield calibration threshold unchanged to Portuguese MOZ-Smishing messages. Exact deduplication cannot rule out paraphrases or overlap with foundation-model pretraining.
- **Hosts.** Use the PhiUSIIL URL field, strip the path, and apply the same registrable-domain split as training. Keep at most one hostname per group and exclude conflicting labels. These results cover the PhiUSIIL portion of the training distribution.
- **Apps.** Use NATICUSdroid permission vectors, group and split by the training permission signature, and exclude conflicting labels. This measures permissions alone. Package contents, runtime grants and app behavior require separate testing.
- **Sampling.** Order each eligible class by SHA-256 of its group identifier. Use the first 100 distinct groups per test class and 100 benign calibration groups per task. Balanced test prevalence affects precision and PR area. It does not represent prevalence on a user's device.
- **Ablations.** Evaluate rules alone, the shipped integer linear classifier, the Qwen security head, and the trained classical–Qwen fusion. A fifth research combination takes the larger of the rule score divided by 100 and the fusion probability. The Android rules baseline uses only declared features available from this dataset. Runtime service, installer and device-admin information is unavailable in the CSV.
- **Operating points.** For deployment-style results, choose a threshold on benign calibration scores at a 1% false-positive budget, freeze it, and report the observed test FPR and recall together. Separately interpolate each test ROC at exactly 1% FPR for a matched comparison. Interpolation permits a randomized boundary for tied scores and does not imply a deterministic deployment threshold.
- **Uncertainty.** Report 95% percentile intervals using 500 paired, class-stratified bootstrap draws over independent evaluation groups with seed 801. Intervals condition on the fitted model, calibration sample and curated cohorts. With 100 negatives, one observation changes the empirical FPR by one percentage point.
- **Resource measurements.** Report warm scoring wall-clock and process CPU time per example, median and p95, and peak process RSS. Exclude pack installation and explanation generation from per-example latency. End-to-end responsiveness and battery use on a physical phone remain separate measurements.

Earlier README percentages were repository-reported operating points with differing realized false-positive rates. The released head parameters retain the original aggregate measurements. A CV description supported by the implementation is “Built local endpoint scanning and combined quantized Qwen features with lightweight classifiers for threat assessment.” Quote performance with its dataset, threshold, uncertainty and evaluation conditions.
