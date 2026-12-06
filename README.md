# ShieldBot 0.8.0

[![CI](https://github.com/saptarshihalder/ShieldBot/actions/workflows/ci.yml/badge.svg)](https://github.com/saptarshihalder/ShieldBot/actions/workflows/ci.yml)

ShieldBot is an offline antivirus for Windows, Linux and Android. It checks files, programs, downloads and links on the device before they can do anything, and it keeps working with no account and no network connection.

## What it protects against

- **Malware on arrival.** New and changed files in Downloads, Desktop, Documents and other protected folders are scanned the moment they land. Confirmed threats go straight into an encrypted quarantine.
- **Programs that start.** On Windows and Linux every new process is held while its file is checked and is stopped if it is malicious.
- **Ransomware.** Personal files are versioned in a local backup store. A process that starts rewriting them with encrypted data, or touches a hidden canary document, is suspended and killed, and the damaged files are rolled back. Photo imports and other bulk copies do not trigger it.
- **Phishing.** The browser extension for Chrome, Edge, Brave and Firefox replaces impersonation pages with a warning, covers password fields on suspicious sites and cancels dangerous downloads. The same checks run in the desktop console and in the Android app.
- **Risky Android apps.** Every app you install or update is checked for known hashes and for the permission combinations used by banking trojans, SMS stealers and spyware.
- **Scam messages.** On Android, incoming SMS, WhatsApp, Telegram and email notifications are checked as they arrive for fake delivery fees, KYC and OTP fraud, and bank impersonation. On the desktop, paste any message into the console.

## On-device AI

ShieldBot runs its AI on the device. Nothing is sent to a server.

| Layer | What it is | Where it runs | Speed |
|---|---|---|---|
| Rules | Signatures, file-format checks, brand and lookalike-domain checks | Everywhere | Microseconds |
| Reflex models | Integer linear models for links, messages and Android permissions, trained on public security datasets | Desktop, Android and the browser extension, with identical results | Under a millisecond |
| Analyst | Qwen3.5-0.8B (873 million parameters, Apache-2.0), 4-bit ONNX, with security heads trained on its hidden states | Desktop and Android | About half a second per check, a few seconds for an explanation |

Every message and link goes through the rules and the reflex models. Anything that looks unusual is passed to the analyst. The analyst reads the content in context, in any language it knows, and its score is fused with the reflex score using weights fitted on held-out data. When something is flagged, the analyst writes one sentence on what the scam is trying to make you do. The advice shown next to it is fixed wording, so a small model can never tell anyone to click a link.

Measured on held-out data, with the warning threshold set on a separate calibration split:

| Check | Fast models alone | Fast models with Qwen3.5-0.8B | Strict level with Qwen3.5-0.8B |
|---|---|---|---|
| Scam messages (real smishing reports) | 74.3% caught at 1.6% | 76.4% caught at 1.9% | 46.7% caught at 0.17% |
| Phishing hosts (before the rule checks) | 61.7% caught at 0.6% | 65.4% caught at 0.8% | 52.7% caught with no false alarms in the sample |
| Android malware by permissions | 76.3% caught at 0.7% | 77.0% caught at 0.7% | 75.6% caught at 0.37% |

At a 1% false-alarm budget the gain on messages is larger: 66.0% caught with the analyst against 54.8% without it. Pasted messages warn at the 2% budget. The message shield on Android only raises an alert at the strict level. The rules add brand, lookalike and link checks on top of these figures.

Each model is measured on data it never saw during training, at a fixed false-alarm budget. The current figures are stored in `shieldbot/data/cortex.json` and `shieldbot/data/analyst.json` and are shown by `shieldbot model status`. Training is reproducible with `python -m shieldbot.research.cortex_train` and `python -m shieldbot.research.analyst_train`. The data comes from the PhiUSIIL phishing URL dataset, the Tranco list, the Scam Shield message collection (IMC 2025 smishing reports, Mishra and Soni, NCSU, Nazario and Enron-Spam) and the NATICUSdroid Android permissions dataset.

The full Android APK bundles the model and the lite APK adds it from Downloads. On Windows and Linux, put `ShieldBot-AI-Model.zip` next to the app or in Downloads and it is installed on the next start, or run `shieldbot model install`. `shieldbot ask "message or link"` checks something from a terminal. The pack is built by `python -m shieldbot.research.model_pack --fetch` from a pinned commit of the published ONNX export, and every file is checked against a SHA-256 manifest before it is loaded.

Detection is layered: exact signatures from signed definition packs, file-format analysis of executables, scripts, Office documents, PDFs, shortcuts and archives, local file reputation and Authenticode trust, and behaviour. Quarantined files can be restored with one click, and every action is written to a signed, append-only journal. Definition updates are signed, arrive as small deltas and can be rolled back if a rule misbehaves.

## Open the desktop app

Run `ShieldBot.exe` on Windows or `ShieldBot-linux-x64` on Ubuntu 24.04, or `shieldbot gui` from a Python install. Protection starts immediately and the console opens in its own window. From **Settings** turn on **Start with this device** and ShieldBot comes back after every sign-in. A watchdog restarts it if it is killed, and only **Stop protection** in the console shuts it down cleanly.

Install `".[realtime]"` from the checkout for folder watching. `shieldbot guard --background` runs protection without opening the console, `shieldbot quarantine list` manages the vault from a terminal and `shieldbot link-check URL` checks a link.

Download **ShieldBot.exe**, **ShieldBot-linux-x64**, **ShieldBot-Android.apk** (or the 47 MB **ShieldBot-Android-lite.apk**), **ShieldBot-AI-Model.zip** and **ShieldBot-browser-extension.zip** from the releases page. [Downloads](https://github.com/saptarshihalder/ShieldBot/releases/latest) · [Installation and coverage](docs/install-apps.md)

## Real-time detection demo

This Linux desktop recording shows both files arriving in the watched folder after startup. ShieldBot releases the ordinary `notes.txt` and detects the built-in SHA-256 signature of `eicar-test.txt`, keeping it out of the release folder. Both filenames and hashes were preapproved for release. EICAR is a harmless test file designed to verify antivirus detection. [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)

![Terminal screen recording showing notes.txt released with zero matches and eicar-test.txt held after a signature match](docs/media/realtime-detection-demo.gif)

[Download the screen recording (MP4)](docs/media/realtime-detection-demo.mp4?raw=true) · [Configure folder watch and controlled release](docs/realtime.md)

## Witnessed release demo

This demo catches a one-value change that produced clean-looking telemetry.

```bash
python -m pip install .
shieldbot witness-demo --divergent
```

![ShieldBot compares a matching artifact with one changed by a workload](docs/media/witness-demo.gif)

User-space code is Apache-2.0. The eBPF and kernel code is GPL-2.0-only. [User-space license](LICENSE) · [Kernel license](ebpf/COPYING)

To try execution monitoring on a disposable Ubuntu VM, build with `packaging/deb/build.sh shieldbot_0.8.0_all.deb` and install with `sudo apt install ./shieldbot_0.8.0_all.deb`. The install starts a systemd service in enforcement mode. See the [Linux deployment and validation guide](docs/linux-deployment.md) and [release completion checks](docs/milestones.md).

## Run locally

Use Python 3.11 or later. The demo, benchmark smoke test, and unit tests run without credentials. The relay integration test uses an ephemeral TLS server on loopback.

```bash
python -m pip install -r requirements.txt
python -m shieldbot demo
python -m shieldbot demo --json
python -m shieldbot benchmark
python -m shieldbot benchmark --int8
python -m unittest discover -s tests -v
```

The demo uses synthetic traces and local replay fixtures. It stages compiler and updater artifacts for explicit review and withholds the document and browser credential examples. The benchmark compares a fitted next-embedding predictor and a smoothed transition baseline. Its four fixture cases validate the reporting path and have no value as accuracy estimates.

To keep the demo plans, run `python -m shieldbot.daemon --artifact-db demo.sqlite3` and copy a plan ID from the output. Inspect the encoded contents and hashes with `python -m shieldbot.reality_sandbox --db demo.sqlite3 inspect PLAN_ID`. Use `approve` or `discard` in place of `inspect` to record your decision.

## Watch a folder on Windows or Linux

Install the realtime extra with `python -m pip install ".[realtime]"` from this checkout. Run `shieldbot watch ~/Downloads` on Linux or `shieldbot watch "$env:USERPROFILE\Downloads"` in PowerShell. ShieldBot scans existing files, then inspects writes and renames as they arrive. It checks nested ZIP members, runs local file-type inference for disguised executables and uses the configured AMSI provider on Windows. An optional release folder admits only reviewed filenames and exact digests that passed inspection. The guide covers startup at sign-in, operating limits and optional trained PE and ELF models. [Real-time folder protection](docs/realtime.md)

## Scan a file or directory

`shieldbot scan PATH` uses ShieldBot's bundled definitions on Windows and Linux. No external scanner, network account or API key is required. Version 2 includes 44 exact SHA-256 indicators covering EICAR, CISA’s Play ransomware advisory and ESET’s Emotet, Kobalos, Industroyer and Lumma Stealer investigations. Each native match records the rule, source, definition version and the digest or byte offsets supporting it. A zero-match receipt describes the objects and rules inspected. It is not a guarantee that a file is safe. [CISA advisory](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-352a)

```sh
shieldbot scan .
shieldbot scan . --denylist denied.sha256
shieldbot definitions status
```

Install the updates extra with `python -m pip install ".[updates]"` to use `shieldbot definitions update`. The watcher reloads a newer signed pack, reopens likely matches and ZIP containers, and sweeps the rest of the folder. The Linux execution service also reloads definitions and starts a fresh verdict cache. [Signed definitions](docs/definitions.md)

## Which models run locally?

The reflex models and Qwen3.5-0.8B are described under [On-device AI](#on-device-ai). Magika identifies file types in watched folders. A renamed executable can trigger a review. Optional trained ONNX classifiers score PE and ELF snapshots. The offline kit includes Qwen2.5-0.5B-Instruct for explaining a saved receipt with `shieldbot explain receipt.json --bundle .`. No hosted language model participates in scanning. [Offline installation and model licenses](docs/offline-install.md)

The scanner reads stable regular-file snapshots, including files without an executable bit. It inspects stored and deflated ZIP members in memory, including one ZIP inside another. A match identifies the outer file, the chain of member names, the matched content's SHA-256 and the engine. Source files stay in place. Symlinks, special files and other filesystems are counted as exclusions. Select another mounted filesystem directly to scan it.

JSON Lines output ends with totals for files, inspected ZIP members, matches, incomplete inspections and exclusions. Exit status is `1` for any match, `2` for a configuration error or an incomplete scan without a match, and `0` for a completed scan with no matches among the inspected objects. A run can contain both matches and gaps. Encrypted members, unsupported ZIP compression, scanner failures and size limits produce incomplete records. ShieldBot reads up to 32 MiB per file or member, 64 MiB of expanded data and 1,024 ZIP entries per outer file, and 100,000 filesystem entries per run. Other container formats receive the inspection provided by the configured engine.

## Check a password offline

Use the hash-ordered SHA-1 text export of Pwned Passwords, with one `HASH:count` pair per line. Build an index once per corpus version. A build needs roughly 28 bytes of free disk space per row and publishes to a new filename only after validating the entire input. [Pwned Passwords downloads](https://haveibeenpwned.com/Passwords)

```bash
shieldbot password-check build pwned-passwords-sha1.txt breaches.idx
shieldbot password-check check breaches.idx
```

Enter the password at the hidden terminal prompt. ShieldBot looks it up locally and prints the occurrence count. Exit status is `1` for a known exposure, `0` for absence from this corpus and `2` for an error. An absent password can still be weak, reused or present in a newer breach. The command needs no account, network connection or vault export.

## How decisions and effects move

```mermaid
flowchart TD
    A["Pre-launch boundary"] --> B["Offline workload"]
    A --> C["Normalized evidence"]
    C --> D{"Signed intent covers trace?"}
    D -->|Yes| F["Local scope check"]
    D -->|No| E["Predictive embedding gate"]
    E -->|Escalate| J["Asynchronous jury"]
    E -->|Low score| F
    J --> F
    B --> G["Staged effects and late telemetry"]
    G --> F
    F --> H{"Local policy and completion"}
    H -->|Hold| X["Discard effects"]
    H -->|Eligible| I["Explicit review"]
    I --> K["Atomic artifact publication"]
    I --> L["Optional fixed HTTPS request"]
```

- **Evidence.** A closed vocabulary preserves useful facts such as `WRITES_USER_DOCS` and `READS_BROWSER_CREDS`. The cloud payload contains action transitions, bounded counts, and enum tags. Raw process names, paths, addresses, arguments, and file contents are excluded. A process can still shape the behavior that determines these features. Unknown classifications and visible trace loss mark the result incomplete. The adapter that supplies resource classes and declares completeness belongs inside the trusted boundary.
- **Local filter.** Reviewed Ed25519 intent manifests match exact executable digests, permitted telemetry tags, and expiration times. A matching manifest skips the fitted predictor and cloud escalation for in-scope evidence. Observations through process exit still undergo local checks. An unsigned or out-of-scope workload needs a local anomaly score. The predictor uses ridge regression over fixed target embeddings and requires separate training and calibration traces. It is a reproducible latent prediction baseline for evaluating the JEPA idea.
- **Jury.** Prosecutor and defense run in parallel. The judge receives their closed-vocabulary findings and the original sanitized evidence. The entire jury has one deadline. A timeout, provider error, malformed answer, or exhausted quota produces abstention. Each escalation reserves up to three provider calls in a persistent SQLite budget. By default the relay allows 20 calls per rolling minute and 50 per rolling day. Check current limits for the configured account and models. Model IDs are operator configuration. [OpenRouter free models](https://openrouter.ai/collections/free-models/)
- **File effects.** SQLite records proposed bytes, exact target paths, and the generation of every declared input and output. Reviewers inspect by plan ID and approve or discard through `ArtifactStore`. A concurrent edit, including a create-delete cycle, leaves the whole plan pending and returns the conflicting paths. Re-run from a fresh snapshot after resolving the conflict. Publication is transactional within the artifact store. The native runner exports only declared regular-file creates and updates.
- **Network effects.** The native guest has its own network namespace with no uplink. The offline replay module serves bounded recorded fixtures to cooperating workloads and can compress fixture delays. Optional approved egress issues a fresh `HEAD` to a preconfigured HTTPS URL after a benign jury result and explicit review. It holds route names only, with no guest packets, URLs, headers, credentials, or payloads. The original guest stays isolated.
- **Research controls.** Binary-scoped audit rules have a maximum 24-hour lifetime. Export needs explicit reviewer approval and signatures from at least three distinct trusted peer keys. A rule can report a matching operation as a hypothetical denial. The eBPF source is a scoped ring-buffer collector with a drop counter. It has no policy loader, generated code, signaling hook, or peer distribution. Recorded traffic can be replayed offline from bounded fixtures without connecting to the original server.

## Linux containment backend

`shieldbot.native.LinuxBubble` is an opt-in backend for a dedicated Linux research VM. It requires unprivileged namespaces, a Bubblewrap build with overlay support, an operator-provisioned read-only root filesystem with `/usr/bin/prlimit` and real `/dev`, `/proc`, `/tmp`, and `/work` directories, plus separate quota-backed scratch space. Provision a restricted VM account and apply cgroup memory/process limits and a scratch disk quota. Bubblewrap isolation depends on its configuration and the kernel. [Bubblewrap](https://github.com/containers/bubblewrap) · [Linux OverlayFS](https://docs.kernel.org/filesystems/overlayfs.html)

Create the runner with `LinuxBubble(rootfs, scratch)` and call `await runner.run(guest_argv, snapshot, declared_outputs)`. It launches with private user, network, PID, and other namespaces, drops capabilities, clears the environment, attaches no terminal, and mounts the declared workspace as an overlay. A failure or timeout yields no collected output. Keep the root filesystem and scratch controlled by the VM operator. Never use the host's root filesystem as the guest image. Use a dedicated isolated VM for any untrusted sample.

The native runner, optional kernel collector, and trace scorer are separate components. Production work includes a privileged collector loader, stable launch identity and FD-based resource classification, and a trusted adapter that supplies complete pre- and post-verdict events to the pipeline. The fixture replay can advance a logical clock over long delays. Native process time follows the host kernel. Linux time-namespace offsets are fixed before the first process enters the namespace, and the feature does not supply per-sleep time control. [Linux time namespaces](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)

## Router or Pi relay

Provision a dedicated CA, a server certificate with the relay's numeric IP in its subject alternative name, and client certificates for authorized brokers. Run this on the relay and provide `OPENROUTER_API_KEY` through its service environment.

```bash
python -m shieldbot.relay --bind 192.168.1.10 --port 9443 \
  --ca ca.pem --cert relay.pem --key relay.key --budget-db jury.sqlite3 \
  --models PROSECUTOR_MODEL DEFENSE_MODEL JUDGE_MODEL
```

Configure the trusted endpoint broker with `RelayJury(address, port, ca=..., cert=..., key=...)`. Certificates are checked in both directions. The fixed address removes the endpoint broker's need to resolve the relay or the provider. The relay still depends on its own internet access and on a path from the broker to the device. Surviving loss of the endpoint NIC requires a physically independent management link. Endpoint kernel compromise is outside the host-side trust model.

## Research experiment

Run `python -m shieldbot.benchmark --train train.jsonl --calibration calibration.jsonl --evaluation evaluation.jsonl` on authorized, pre-recorded traces. Each line contains `name`, `group`, Boolean `malicious`, and `events` matching the `SyscallEvent` fields. Keep workloads or malware families in disjoint groups, and fit and calibrate on normal traces. Compare the latent predictor with the transition baseline on false-positive rate, true-positive rate, unscored rate, and scoring latency. Measure classification and containment outcomes separately.

A systems evaluation should also measure time to verdict, provider-call cost, containment startup, telemetry loss, conflicting publications, and attempted outbound effects. Compare local-only and jury-escalated configurations with identical input traces. Include compilers, package upgrades, browser/JIT workloads, and delayed behavior in the benign and robustness sets. [Forrest et al., 1996](https://www.cs.unm.edu/~forrest/publications/ieee-sp-96-unix.pdf) · [Wagner and Soto, 2002](https://www.cs.purdue.edu/homes/ninghui/readings/AccessControl/wagner_soto_ccs02.pdf)

SOREL-20M provides a Windows PE cohort with static features and coarse behavioral tags. Treat it as a separate static baseline. A Linux runtime experiment needs its own labeled system-call sequences. [SOREL-20M](https://github.com/sophos/SOREL-20M)


## Pre-execution scanning and quarantine

`python -m shieldbot preexec ./program --denylist denied.sha256` checks a bounded regular-file snapshot against operator-supplied exact digests. The native definitions and optional `--yara-rules rules.yar` (install `yara-x`) inspect the same bytes locally. An unavailable configured scanner keeps the program on hold. A scan without a signature match still requires containment. To launch explicitly, add `--rootfs ROOTFS --scratch SCRATCH` and create an empty regular file at `ROOTFS/run/shieldbot-executable` beforehand. The supervised command launches the scanned snapshot through Bubblewrap. It does not intercept other processes. For execution checks on a mounted Linux filesystem, use the packaged fanotify service. The trusted syscall adapter remains deployment work. [YARA-X Python API](https://virustotal.github.io/yara-x/docs/api/python/) · [Linux fanotify](https://man7.org/linux/man-pages/man7/fanotify.7.html)

Use `--vault PRIVATE_DIRECTORY` to seal a blocked snapshot with an operator-supplied 32-byte key from `SHIELDBOT_VAULT_KEY` in hex. `python -m shieldbot restore PRIVATE_DIRECTORY RECORD_ID NEW_DESTINATION` authenticates the record and writes a new non-executable copy. Recovery works on artifacts explicitly sealed by ShieldBot.

## Receipts and conflict review

Run `python -m shieldbot demo --json > receipts.json` and open that JSON from `tray-ui/index.html`. The viewer runs locally and renders text without making network requests. Receipts list the local decision, supporting observations, jury provenance when applicable, and review IDs.

Run `python -m shieldbot review --db demo.sqlite3 rebase PLAN_ID` to prepare a new plan from non-overlapping equal-length edits. Overlapping changes, conflicting deletions or length changes, and altered read-only dependencies still require manual resolution. Inspect and approve the **new** plan ID. SQLite checks generations again at approval.

Trusted telemetry adapters can supply `provenance.TraceFrame` objects to `slice_trace`. Each frame identifies a process instance and optionally a resolved object instance. The slicer collapses a small allowlist of metadata-only events, preserves unresolved operations for review, and records coarse sensitive-source-to-sink associations. This is a replayable provenance heuristic. An operator-classified `FILE_DECOY` resource adds an explicit review signal.

## Windows companion, packaging, and updates

`python -m shieldbot windows-scan FILE` calls the Windows AMSI scanner for an explicitly supplied file. The configured provider handles classification, and its own policies may govern cloud lookups. This is a client command intended to coexist with the active provider. The `watch` command also uses AMSI for live folder inspections. System-wide Windows execution interception and rollback remain platform work. [AmsiScanBuffer](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer)

`packaging/deb/build.sh shieldbot_0.8.0_all.deb` builds a Debian CLI package without installing it. The optional TUF command `python -m shieldbot updates --help` verifies and downloads a named target for manual review. Bootstrap a dedicated metadata cache with the operator's trusted root, and serialize updater calls against that cache. Use your own published TUF repository and the optional `tuf` dependency. The repository contains no release signing keys. [TUF client API](https://theupdateframework.readthedocs.io/en/latest/api/tuf.ngclient.updater.html)

## Benchmark provenance

The CLI counts cases and elapsed time from the traces it actually evaluates, including a separate semantic policy score. `--int8` fits and calibrates the integer projection using the selected splits. `python -m shieldbot export-onnx --help` exports a trained projection graph with the optional `onnx` dependency. Trace preparation, embeddings, scoring thresholds, and the eBPF loader are outside that graph. Example results are smoke tests. VB100 certification requires the external evaluation. [Virus Bulletin VB100](https://virusbulletin.com/testing/vb100/)

## Witnessed release

ShieldBot can require independent evidence of the exact files a job proposes to publish. This mode fits reproducible builds, deterministic reports, and data exports with a small reference implementation. Useful initial candidates are jobs whose output can be derived independently from a frozen input snapshot. The [Reproducible Builds definition](https://reproducible-builds.org/docs/definition/) describes the underlying byte-for-byte criterion.

```bash
python -m shieldbot witness-demo
python -m shieldbot witness-demo --divergent
```

Both demos produce the same clean-looking telemetry. In the second demo the candidate changes one total. The replay and the reference independently calculate the original total. ShieldBot publishes the matching report and withholds the changed one. Demo witnesses run locally with ephemeral keys.

```mermaid
flowchart TD
    A["Frozen inputs and recipe"] --> B["Candidate run"]
    A --> C["Clean replay"]
    A --> D["Independent reference"]
    B --> E["Proposed effects"]
    C --> F["Signed output digests"]
    D --> F
    E --> G["Verify exact match"]
    F --> G
    G -->|Match| H["Reviewer approval"]
    G -->|Divergence| I["Hold plan"]
    H --> J["Atomic publication"]
```

1. Pin two distinct Ed25519 public keys when creating a fresh protected database with `python -m shieldbot review --db witnessed.sqlite3 init-witnessed --replay-key PUBLIC_HEX --reference-key PUBLIC_HEX`. The policy persists for subsequent clients. Treat the SQLite file and its directory as trusted broker state.
2. Supply a `RunIdentity` when staging. It binds the executable digest, operator-reviewed recipe digest, and complete output scope. The recipe should commit to any environment and toolchain settings needed to reproduce the result. The broker binds the challenge to the plan nonce, file generations, and input bytes. Scope includes unchanged outputs and explicitly missing outputs.
3. Get the challenge with `python -m shieldbot review --db witnessed.sqlite3 challenge PLAN_ID`. The challenge contains the input snapshot digests and output paths, without the candidate output digests. Give both lanes the challenge and frozen inputs. The replay lane repeats the job in a separately provisioned offline environment. The reference lane computes the expected files using a reviewed implementation or trusted precomputed output. Each signs its own result with `Challenge.attest` after checking the bytes and the independently established run identity. Keep private keys outside the workload and provision the lanes separately.
4. Submit the array of two signed statements with `python -m shieldbot review --db witnessed.sqlite3 approve PLAN_ID --proof proofs.json`. The broker verifies both signatures and matches every output against the staged bytes. It records the accepted proof and publishes in one SQLite transaction. Changed dependencies require a fresh run and signed proof. Brokered network release stays disabled for witnessed workspaces.

The current implementation supplies the protocol, release gate, and local demo. Deployment supplies the independent workers, pinned identities, input acquisition, and key custody. The guarantee covers the declared bytes and their recorded inputs. Shared compromised inputs, keys, or toolchains can produce agreeing but unsafe results. Keep nondeterministic desktop jobs in the existing supervised containment workflow.
