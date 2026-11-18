# ShieldBot

ShieldBot is a Linux containment research prototype. It runs a workload speculatively while a local filter and, when needed, an asynchronous model jury review normalized behavior. The design treats the process and its effects separately. A favorable verdict can put a particular batch of effects in front of a reviewer. The process itself stays in its original containment session until it exits.

## Run locally

Use Python 3.11 or later. The demo, benchmark smoke test, and unit tests run without credentials. The relay integration test uses an ephemeral TLS server on loopback.

```bash
python -m pip install -r requirements.txt
python -m shieldbot.daemon
python -m shieldbot.daemon --json
python -m shieldbot.benchmark
python -m unittest discover -s tests -v
```

The demo uses synthetic traces and local replay fixtures. It stages compiler and updater artifacts for explicit review and withholds the document and browser credential examples. The benchmark compares a fitted next-embedding predictor and a smoothed transition baseline. Its four fixture cases validate the reporting path and have no value as accuracy estimates.

To keep the demo plans, run `python -m shieldbot.daemon --artifact-db demo.sqlite3` and copy a plan ID from the output. Inspect the encoded contents and hashes with `python -m shieldbot.reality_sandbox --db demo.sqlite3 inspect PLAN_ID`. Use `approve` or `discard` in place of `inspect` to record your decision.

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
- **Research controls.** Binary-scoped audit rules have a maximum 24-hour lifetime. Export needs explicit reviewer approval and signatures from at least two distinct trusted peer keys. A rule can report a matching operation as a hypothetical denial. The eBPF source is a scoped ring-buffer collector with a drop counter. It has no policy loader, generated code, signaling hook, or peer distribution. Recorded traffic can be replayed offline from bounded fixtures without connecting to the original server.

## Linux containment backend

`shieldbot.native.LinuxBubble` is an opt-in backend for a dedicated Linux research VM. It requires unprivileged namespaces, a Bubblewrap build with overlay support, an operator-provisioned read-only root filesystem with `/usr/bin/prlimit` and real `/dev`, `/proc`, `/tmp`, and `/work` directories, plus separate quota-backed scratch space. Provision a restricted VM account and apply cgroup memory/process limits and a scratch disk quota. Bubblewrap isolation depends on its configuration and the kernel. [Bubblewrap](https://github.com/containers/bubblewrap) · [Linux OverlayFS](https://docs.kernel.org/filesystems/overlayfs.html)

Create the runner with `LinuxBubble(rootfs, scratch)` and call `await runner.run(guest_argv, snapshot, declared_outputs)`. It launches with private user, network, PID, and other namespaces, drops capabilities, clears the environment, attaches no terminal, and mounts the declared workspace as an overlay. A failure or timeout yields no collected output. Keep the root filesystem and scratch controlled by the VM operator. Never use the host's root filesystem as the guest image. Use a dedicated isolated VM for any untrusted sample.

The native runner, optional kernel collector, and trace scorer are separate components. Production work includes a privileged collector loader, stable launch identity and FD-based resource classification, and a trusted adapter that supplies complete pre- and post-verdict events to the pipeline. The prototype clock acceleration applies to fixture replay. Native process time follows the host kernel. There is no Windows containment backend. [Microsoft ProjFS overview](https://learn.microsoft.com/en-us/windows/win32/projfs/projected-file-system)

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
