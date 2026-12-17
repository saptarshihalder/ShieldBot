# Install ShieldBot

## Windows

Download `ShieldBot.exe` and double-click it. Protection starts and the console opens in an app window. Windows may warn that the file is from an unknown publisher because the build has no Authenticode signature; check its SHA-256 against `SHA256SUMS` from the same release first.

Open **Settings** and choose **Start with this device** so protection returns after each sign-in. Programs, downloads and changes in your protected folders are checked from then on. Use **Stop protection** in Settings to turn it off; closing the window leaves protection running.

For the AI model, download `ShieldBot-AI-Model.zip` (about 600 MB) and keep it next to `ShieldBot.exe` or in Downloads. ShieldBot checks the files against their manifest and installs the model on the next start. **Ask ShieldBot** in the console then shows **QWEN3.5-0.8B · READY**. Without the pack, links and messages are still checked by the rules and the fast models.

## Linux

On Ubuntu 24.04 x64, run these commands in the download folder.

```sh
chmod +x ShieldBot-linux-x64
./ShieldBot-linux-x64
```

**Start with this device** installs a systemd user unit, or an XDG autostart entry where systemd is not available. Desktop alerts use `notify-send`.

Install the AI model the same way as on Windows, or with `shieldbot model install ShieldBot-AI-Model.zip`. It goes to `~/.local/share/shieldbot/models`.

**Full scan** reads every regular file on fixed and removable drives, whatever its size. Archive members are unpacked within limits on size, nesting and entry count, and anything that cannot be fully read is listed as incomplete. **Cancel scan** stops at the next file.

## Android

Android 8 or later can install `ShieldBot-Android.apk`. Open it on the phone and allow installs from the app that opened it if Android asks. It includes the Qwen3.5-0.8B model and is about 670 MB.

`ShieldBot-Android-lite.apk` is the same app without the model, at 47 MB. To add the model later, open **Ask**, choose **Download in browser** under **AI model**, then come back and choose **Install from Downloads**. **Choose model file** installs `ShieldBot-AI-Model.zip` from anywhere else. The pack is unpacked into the app's private storage, every file is checked against its SHA-256 manifest before it is used, and the zip in Downloads can be deleted afterwards. It needs about 700 MB of free space, and **Remove model** frees it again.

On first launch ShieldBot turns on real-time protection and asks for three things:

- **All-files access**, so it can check new files in Downloads, Documents, Bluetooth and the WhatsApp, Telegram, Discord and Slack media folders as they arrive.
- **Notifications**, so it can warn you about a threat or a risky app.
- **Run unrestricted**, so Android does not pause protection to save battery. Idle monitoring and scan activity have different battery costs.

Protection shows as a quiet status notification and restarts after a reboot. Confirmed threats are moved into a vault encrypted with an Android Keystore key, and suspicious files raise an alert so you can quarantine or allow them. Files of any size are hashed in full, and app packages and archives are opened and checked inside.

ShieldBot monitors visible package installation and update events, and **Apps** checks everything already installed. Flagged apps show why they were flagged and offer **Uninstall**.

Share a link or a message from any app to ShieldBot, or paste it into **Ask**, to have it checked by the rules, the fast models and the Qwen3.5-0.8B model. When something is flagged, ShieldBot says in one sentence what the scam is after and what to do. The app has no internet permission.

**Turn on message shield** under **Ask** lets ShieldBot read message notifications. The service checks message text made available by supported apps through Android notifications. A likely scam raises an alert that explains it. The notification journal records the app name and verdict. The AI model loads only when a message needs a closer look and is unloaded again after two minutes.

## Browser extension

Unzip `ShieldBot-browser-extension.zip`. In Chrome, Edge or Brave, open the extensions page, turn on developer mode, choose **Load unpacked** and select the unzipped folder. In Firefox, open `about:debugging`, choose **This Firefox** and load `manifest.json`.

## Verify downloads

Compare each file with `SHA256SUMS` from the same release. [Releases](https://github.com/saptarshihalder/ShieldBot/releases/latest)

## Release signing

Both APK variants use the same application ID. An in-place upgrade from the 0.6.0 release requires its original signing key. The release workflow checks the certificate SHA-256 fingerprint of both tested APKs before uploading them to the draft.

```text
4aa7dfc60369d4b309bf584e5858686ad8e6f1c633856786e0eb880a0db4e47a
```

Maintainers configure the original keystore using the repository Actions secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEY_ALIAS` and `ANDROID_KEYSTORE_PASSWORD`. If signing is unavailable, restore these secrets and rerun the failed Android and publication jobs for the existing release tag. The workflow publishes after verifying all six downloads and producing `SHA256SUMS`.
