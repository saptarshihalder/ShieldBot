# Install ShieldBot

These instructions describe **0.8.1**. On [GitHub Releases](https://github.com/saptarshihalder/ShieldBot/releases), check the tag and expand **Assets**. Only the files listed there are available for that release. The [portable-v0.6.0 build](https://github.com/saptarshihalder/ShieldBot/releases/tag/portable-v0.6.0) predates the Lite APK, model pack and extension downloads. If a package is missing, don't substitute a file from another release. You can [try the desktop checks from source](../README.md#try-it-from-source).

## Verify downloads

Download `SHA256SUMS` from the **same release**. In the download directory, calculate the hash of each file you plan to use and compare it to the line with that exact filename.

Windows PowerShell:

```powershell
Get-FileHash .\ShieldBot.exe -Algorithm SHA256
Get-Content .\SHA256SUMS
```

Linux:

```sh
sha256sum ShieldBot-linux-x64
cat SHA256SUMS
```

Substitute the APK or ZIP filename as needed. The 64 hexadecimal characters must match, ignoring case. If a line is missing or the hash differs, stop. A match confirms file integrity against the list, not the identity of the publisher.

## Windows and Linux

- **Windows x64:** open `ShieldBot.exe`. It has no Authenticode signature, so Windows may report an unknown publisher.
- **Ubuntu 24.04 x64:** run `chmod +x ShieldBot-linux-x64` and then `./ShieldBot-linux-x64` from the download directory. Desktop alerts use `notify-send`. The [privileged Linux service](linux-deployment.md) is a separate installation.

The launcher opens a local dashboard and starts background monitoring. For a scanner-only session, run `./ShieldBot-linux-x64 gui --no-protection` or `.\ShieldBot.exe gui --no-protection`. Review **Settings → Protected folders** before relying on it. **Start with this device** enables startup at sign-in. Closing the window leaves monitoring active; choose **Settings → Stop protection** to stop it.

**Scan coverage.** Full scans inspect readable regular files on detected local volumes. Check the incomplete and excluded counts: permissions, unsupported compression and archive limits can leave gaps. Background checks cover selected file types and paths. Changes can be read or executed before a check finishes. Keep native endpoint protection and independent backups enabled. [Monitoring details](realtime.md)

**Local data.** The monitor can create hidden decoy documents, keep local versions of eligible personal files and quarantine flagged files. A locked original may remain until removal succeeds. Review the quarantine status before restoring: the dashboard also adds restored content to the allowlist. Saved versions have size and storage limits.

**Optional model.** Verify `ShieldBot-AI-Model.zip` before running the launcher. If no model is installed, the launcher looks for that filename beside the executable and in your Downloads folder. With the Python package installed, you can instead run:

```sh
shieldbot model install ShieldBot-AI-Model.zip
shieldbot model status
```

Without the pack, **Ask ShieldBot** still checks links and messages using rules and lightweight classifiers. Inference runs locally. Definition updates can use the network; the Windows AMSI provider may also apply its own cloud policies.

## Android

**Moving from 0.6.0?** Install **ShieldBot Next** (`org.shieldbot.mobile.next`) as a new app. It has a different signing key and application ID from ShieldBot (`org.shieldbot.mobile`). The apps can coexist, but settings, permissions and private data do not transfer. If an earlier build runs a monitor, stop it before starting the new one. Review any stored items in that app before uninstalling it. Uninstalling deletes its private data.

Choose **one** APK on Android 8 or later. Full and Lite share the same application ID and cannot be installed side by side with each other.

| File | Model |
|---|---|
| `ShieldBot-Android.apk` | Includes Qwen3.5-0.8B. |
| `ShieldBot-Android-lite.apk` | Uses fast checks by default. The model pack is optional. |

If you have Android SDK Build Tools, run `apksigner verify --print-certs ShieldBot-Android.apk` (or use the Lite filename) and compare the signer’s SHA-256 fingerprint with the matching release notes. Open the verified APK on the phone and review Android's installation prompt.

### Permissions and scope

- **All-files access** lets the app check readable shared storage, including downloads and supported media folders. It does not grant access to other apps' private storage.
- **Notifications** lets ShieldBot Next display alerts. **Run unrestricted** can reduce background interruptions at a battery cost.
- **Apps** checks visible installed packages. A warning about requested permissions is a reason to review the app, not proof of malware.
- **Ask** checks a message or link you paste or share. **Turn on message shield** separately grants access to notification content. Only enable this if you want the service to read notifications. The Android app itself does not request Internet permission.

### Add Qwen to Lite

Get `ShieldBot-AI-Model.zip` from the matching release and verify it. **Ask → AI model → Download in browser** opens the latest release's pack, which may differ from your installed version. Keep at least 720 MiB free in addition to the download. Choose **Install from Downloads** if shown, or **Choose model file** to select the ZIP. The app checks the model files against the pack manifest. **Remove model** removes the separately installed model without disabling the fast checks.

## Browser extension

Extract `ShieldBot-browser-extension.zip`. The extension requests access to pages, tabs and downloads. Review the [manifest](../browser-extension/manifest.json) before enabling it.

- **Chrome, Edge or Brave:** open the extensions page, enable Developer mode, choose **Load unpacked** and select the directory containing `manifest.json`.
- **Firefox 121+:** open `about:debugging`, choose **This Firefox → Load Temporary Add-on**, then select `manifest.json`. This installation lasts until the browser restarts.

Maintainers: see [release signing and publication checks](releasing.md).
