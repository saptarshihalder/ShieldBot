# Linux deployment and validation

## Install and inspect

Use Ubuntu 24.04 or another systemd-based distribution with Linux fanotify execution permission support. Start in a disposable VM when validating the package.

```bash
packaging/deb/build.sh shieldbot_0.3.0_all.deb
sudo apt install ./shieldbot_0.3.0_all.deb
sudo systemctl status shieldbot
sudo journalctl -u shieldbot -b
```

The package creates a root-owned vault key and three inert decoys beneath `/var/lib/shieldbot`. A normal APT install recommends ClamAV and freshclam. ShieldBot uses the local ClamAV socket if it exists at startup. Restart the service after ClamAV first becomes ready. The exact EICAR test digest is built in. The package also includes a YARA rule. For a deployment with YARA-X available, pass `--yara-rules /usr/share/shieldbot/default.yar` using an operator-maintained systemd drop-in.

The root service marks the filesystem containing `/`. Additional filesystems require additional `--mount` options. Fanotify grants or denies an execution permission event. The scanner budgets 200 ms from userspace receipt, then allows execution if scanning cannot complete. If a scan is already running at the deadline and subsequently returns a signature match, the journal records a separate `LATE_SIGNATURE_MATCH` alert for the scanned snapshot. The original execution permission was granted. Host scheduling, kernel queueing, and filesystem latency can add delay. A short-lived cache uses device, inode, change time, modification time, and size. A cache hit never establishes package provenance. Operators can configure preverified SHA-256 digests with `--trusted-hashes`. A local deny digest takes precedence. The permission gate does not mediate interpreter reads as execution, move a task into a cgroup, or approve it for future probation. [Linux fanotify](https://man7.org/linux/man-pages/man7/fanotify.7.html)

The decoys are ordinary local text files and their events generate alerts. ShieldBot does not place actual key material in the decoys. The service avoids process-wide stops for decoy access. This prevents stopping an unrelated legitimate program that opened a decoy, such as an indexer.

The optional vault CLI accepts `SHIELDBOT_VAULT_KEY` or an operator-owned private key file. Pass `--vault-key-file /var/lib/shieldbot/vault.key` with a deliberate `preexec --vault` operation. For that vault, list IDs with `shieldbot restore VAULT --list --key-file KEY`, or restore an authenticated copy with `shieldbot restore VAULT RECORD DESTINATION --key-file KEY`. Keep the packaged key file root-only. An execution denial emits a reason. It does not automatically copy every denied executable into the vault.

## Ubuntu VM smoke test

On a disposable Ubuntu VM, run `tests/check_ubuntu_service.sh shieldbot_0.3.0_all.deb`. The script installs the package, requires the non-malicious EICAR test file's execution attempt to return `EPERM`, checks for a signature-block receipt and an enrolled-decoy alert, then switches the disposable VM into shadow mode to check the allow and would-block paths. EICAR is a scanner test, and the smoke test makes no claim about unknown malware. [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)

## Measurement and operations

Set `SHIELDBOT_MODE=shadow` in `/etc/default/shieldbot` and restart the service before a consented pilot. Shadow mode records would-block events without enforcing them. Export the allowlisted local fields with `journalctl -u shieldbot.service --output=cat | shieldbot alerts` and open the JSON in the receipt viewer. Add `--counts` to export aggregate counts. A false-positive estimate needs a denominator and independent benign labels. The current export reports events and counts. It does not compute a fleet false-positive rate.

`shieldbot recovery-drill` uses a temporary workspace, terminates the fixture worker, and verifies recovery of 500 synthetic files by hash. Live ransomware detection, eBPF event correlation, and a journal for an arbitrary running process each require additional implementation.

The offline static model CLI consumes separately labeled EMBER PE features or locally extracted ELF features. Each JSONL record contains `split`, `group`, `sha256`, `features`, and binary `label`, with optional Boolean `packed_clean`. Keep all builds and packed variants of a package in the same group and split. The `pack-clean-fixture` command checks the original against a separately supplied SHA-256 digest and requires locally installed UPX. The trainer calibrates to at most 0.1% observed false positives on held-out clean calibration data and reports the separately observed test rate, test detection rate, and packed-clean results. It requires `requirements-training.txt` and independently labeled data. [EMBER dataset](https://github.com/elastic/ember)

The nightly metadata workflow requires an abuse.ch Auth-Key and a clean hash manifest. It builds unsigned exact-hash candidates and rejects clean-corpus collisions. Provide a separate trusted TUF publishing service before promotion into production. ShieldBot's TUF client can fetch verified targets for review. [MalwareBazaar API](https://bazaar.abuse.ch/api/) · [TUF repository specification](https://theupdateframework.github.io/specification/latest/)

For Windows, the current path is the on-demand AMSI command. Driver implementation, driver certification and signing, third-party benchmark submissions, and any deployment to other people's computers are independent milestones.

## Optional prevalence collection

The Cloudflare Worker example aggregates submissions by day and 12-hex SHA-256 prefix in D1. Create a D1 database, apply `cloudflare-worker/schema.sql`, bind it as `DB`, and configure a strong `SHIELDBOT_REPORT_TOKEN` Worker secret. Deploy `cloudflare-worker/worker.mjs` in an account you control. No downloader or monitor submits reports automatically.

A single report requires `shieldbot prevalence https://YOUR_WORKER/v1/report SHA256 --consent` and a matching local token. The Worker stores only a day, prefix, and count. The provider can still observe connection metadata, and reporting a rare prefix can reveal a likely file. Counts represent submissions, including possible repeated submissions. [D1 Worker bindings](https://developers.cloudflare.com/d1/worker-api/)

## Optional signed-distribution trust pins

On Debian or Ubuntu, install `python3-apt` for the packaged system interpreter. Refresh your authenticated APT indices and use `shieldbot trust-distro --origin Ubuntu bash coreutils` to print executable SHA-256 pins from the exact installed versions. The command requires an approved trusted APT origin, downloads the archives through APT with unauthenticated downloads disabled, and verifies each archive against the index SHA-256 before reading its executable contents. Package scripts never run. Review the digests, install the manifest as a root-owned `/var/lib/shieldbot/trusted.sha256`, and restart the scanner. Repeat after package versions change. CIRCL's known-file catalog can supply prevalence evidence for review. Presence in a known-file catalog does not establish that a file should be allowed. [APT package API](https://apt-team.pages.debian.net/python-apt/library/apt.package.html) · [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/)
