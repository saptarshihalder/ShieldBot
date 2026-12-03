# ShieldBot 0.4.0 completion checks

| Phase | Shipped in 0.4.0 | Completion check still needed |
| --- | --- | --- |
| 0 · Project | Apache-2.0 user-space license, GPL-2.0-only kernel license, CI, versioned wheel and Debian package, research package, introduction and demo GIF | Check the CI badge on the intended release commit. |
| 1 · Linux | Fanotify execution permission gate, local hash cache, 200 ms fail-open decision budget, systemd install, decoy alerts, native definitions and optional YARA-X, authenticated APT trust pins | Verify every protected mount on representative Ubuntu desktops and measure tail latency. Distro pin generation, CIRCL evidence ingestion, and managed process containment require their own checks. |
| 2 · Local detection | Packed-clean fixture command, grouped split validation, fixed-FPR training and ONNX export code, synthetic recovery drill | Train and validate PE and ELF models on labeled corpora. Integrate real-time process identity, eBPF inference, and an isolated journal. The recovery drill validates only its fixture. |
| 3 · Threat lab | Nightly candidate workflow, clean-hash collision rejection, TUF review client, local shadow receipts and aggregate export | Provision feed access and a representative clean set. Validate and sign updates through a trusted TUF publisher. Arrange consent, retention, and labeling before a real two-week pilot. Schedule weekly training on the chosen VM after datasets and model gates are available. |
| 4 · Product | Local receipt viewer, actionable local reasons, explicit sealed-copy restore, and opt-in Worker source | Deploy the Worker with operator credentials. Build an authenticated local Tauri tray with alert streaming and explicit permissions for restore and rollback. Validate it with a first-time user. |
| 5 · Windows and trials | Portable CLI smoke and existing on-demand AMSI client | Implement and test the Windows agent and signed driver before enrolling in third-party certification. Publish corpus provenance, operating point, performance, and recovery methodology before submitting results to labs. |

The privileged Ubuntu smoke test belongs in a disposable VM. Install the package, check the EICAR execution denial and enrolled decoy receipt, and test shadow mode before any participant deployment.

## External gates

- Enroll the driver publisher with Microsoft, obtain the required EV certificate and altitude assignment, and test the driver with the appropriate Microsoft tooling. [Attestation signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation) · [Altitude requests](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/minifilter-altitude-request)
- Obtain the lab owner's approval and individual informed consent for shadow mode. Treat labels and measured execution denominators as prerequisites for a false-positive estimate.
- Collect a real benchmark on a pinned release and environment. Publish the selected FPR budget, the independently observed rates, sample counts, confidence intervals, protection coverage, enforcement latency, and recovery verification. Apply separately for [VB100](https://www.virusbulletin.com/testing/vb100/) and [AV-Comparatives testing](https://www.av-comparatives.org/).
