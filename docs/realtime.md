# Real-time folder protection

Install from the ShieldBot checkout with Python 3.11 or 3.12 in a virtual environment. The realtime extra installs the native notification backend and Google's pretrained Magika file-type model. The model runs on CPU. ShieldBot makes no remote API calls on this path. Windows passes the selected bytes to the configured AMSI provider, whose own cloud policies still apply. [Magika](https://github.com/google/magika) · [Microsoft AMSI](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal)

```sh
python -m pip install ".[realtime]"
```

On Windows, start with a user's Downloads directory in PowerShell.

```powershell
python -m shieldbot watch "$env:USERPROFILE\Downloads"
```

On Linux, the same command runs without root.

```sh
python -m shieldbot watch "$HOME/Downloads"
```

The watcher subscribes before sweeping existing files. New writes and renames enter a bounded queue while the sweep runs. A queue overflow requests another sweep. The watcher rereads the tree every five minutes by default and retries incomplete inspections after short delays. `--reconcile-seconds` controls the sweep interval. Use a local disk, with procfs available on Linux. Keep logs outside the watched directory. A watcher that loses its backend exits with an error.

## What a receipt means

Each inspected regular file gets a JSON Lines receipt with its SHA-256 and counts of signatures, model reviews, archive members and incomplete checks. Match and review records include the names of any enclosing ZIP members. A type review identifies active content, such as a Windows executable or shell script, presented with a document or media extension. Its score describes confidence in the inferred file type. A legitimate executable can trigger this review.

Windows also checks nonempty snapshots with AMSI. Both platforms support `--denylist FILE` and optional `--yara-rules FILE` (install `yara-x`). Bundled exact signatures include the EICAR test digest and CISA file indicators. Use `--no-amsi` and `--no-filetype-model` for native-only inspection. Detection breadth on Linux depends on the rules, denylist and models supplied. The watcher includes stored and deflated ZIP entries under the same bounds as `shieldbot scan`. It skips links, Windows reparse points, other volumes and special files. It inspects the unnamed Windows data stream. Oversized snapshots and unsupported ZIP entries generate incomplete records.

Notifications arrive after the filesystem change. A short-lived file may disappear before inspection. Applications can open files in the intake folder before a verdict. Keep the endpoint's native real-time protection active. The separate Linux fanotify service can deny matching execution requests on monitored filesystems. Its optional `--elf-model FILE` checks untrusted executables against the calibrated ELF threshold before granting execution. Shadow mode records a would-block event. Enforce mode denies an on-time model hit. The service retains its 200 ms fail-open budget and records late hits separately.

## Release only approved bytes

For a build handoff or download intake, give consumers access to a separate release folder and restrict their access to intake using operating-system permissions. Create the release directory on a local filesystem with hard-link support (NTFS on Windows). Keep the release folder, its parent directories and the manifest under operator control.

The manifest is a JSON object mapping each approved destination filename to the exact lowercase SHA-256 digest from your trusted build or publisher. Save it outside both folders. This example shows the format.

```json
{"report.csv":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

```sh
python -m shieldbot watch incoming --release-to reviewed --release-manifest approvals.json
```

ShieldBot publishes a new file only when its name and digest match the manifest and all applicable checks finish without a signature hit or model review. It publishes the scanned bytes atomically, refuses to overwrite an existing destination, and adds the Internet zone mark to released copies on Windows. Linux copies start with owner-only read and write permissions. The receipt records the release decision. Restart the watcher after changing its manifest, signatures or models. Files in the intake folder remain available to users who already have access there.

## Use a trained malware classifier

`--pe-model FILE` and `--elf-model FILE` score the corresponding executable format, including archive members, regardless of filename. Supply operator-trusted ONNX exports from `static-model train --watch-format pe` or `--watch-format elf`. Each export carries its feature schema and calibrated threshold. The watcher records the model digest and emits a review when the malware-class score meets that threshold. Scoring errors hold a release.

Install training dependencies with `python -m pip install -r requirements-training.txt`. Prepare labeled JSONL records as described in the Linux deployment guide. Use `shieldbot static-model pe-features FILE` or `elf-features FILE` for the corresponding feature vectors. Train one file format at a time, using independent training, calibration and test groups. The trainer calibrates and measures the exported ONNX graph on the supplied corpus. Synthetic CI fixtures verify the integration. An operator needs representative labeled data to measure detection quality. [Corpus format](linux-deployment.md)

```sh
shieldbot static-model train pe.jsonl pe.onnx --watch-format pe
shieldbot watch incoming --pe-model pe.onnx
```

## Run at sign-in

For a Windows logon task, use the Python virtual environment that has the realtime extra installed. The following PowerShell commands register a task for the current interactive user. Events rotate locally at 5 MiB with three backups.

```powershell
$pythonw = Join-Path (Split-Path (Get-Command python).Source) 'pythonw.exe'
$state = Join-Path $env:LOCALAPPDATA 'ShieldBot'
New-Item -ItemType Directory -Force $state | Out-Null
$arguments = '-m shieldbot watch "{0}\Downloads" --log-file "{1}\watch.jsonl"' -f $env:USERPROFILE, $state
$action = New-ScheduledTaskAction -Execute $pythonw -Argument $arguments
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'ShieldBot Folder Watch' -Action $action -Trigger $trigger -Settings $settings -User $user
Start-ScheduledTask -TaskName 'ShieldBot Folder Watch'
```

Use `Stop-ScheduledTask -TaskName 'ShieldBot Folder Watch'` to stop it and `Unregister-ScheduledTask -TaskName 'ShieldBot Folder Watch'` to remove it. On Linux, a systemd user unit can run the virtual environment's absolute `shieldbot watch` command with `Restart=on-failure` and capture JSON Lines in the user journal.
