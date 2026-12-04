# Install ShieldBot

## Windows

Download `ShieldBot.exe` and double-click it. Protection starts and the console opens in an app window. Windows may warn that the file is from an unknown publisher because the build has no Authenticode signature; check its SHA-256 against `SHA256SUMS` from the same release first.

Open **Settings** and choose **Start with this device** so protection returns after each sign-in. Programs, downloads and changes in your protected folders are checked from then on. Use **Stop protection** in Settings to turn it off; closing the window leaves protection running.

## Linux

On Ubuntu 24.04 x64, run these commands in the download folder.

```sh
chmod +x ShieldBot-linux-x64
./ShieldBot-linux-x64
```

**Start with this device** installs a systemd user unit, or an XDG autostart entry where systemd is not available. Desktop alerts use `notify-send`.

**Full scan** reads every regular file on fixed and removable drives, whatever its size. Archive members are unpacked within limits on size, nesting and entry count, and anything that cannot be fully read is listed as incomplete. **Cancel scan** stops at the next file.

## Android

Android 8 or later can install `ShieldBot-Android.apk`. Open it on the phone and allow installs from the app that opened it if Android asks.

On first launch ShieldBot turns on real-time protection and asks for three things:

- **All-files access**, so it can check new files in Downloads, Documents, Bluetooth and the WhatsApp, Telegram, Discord and Slack media folders as they arrive.
- **Notifications**, so it can warn you about a threat or a risky app.
- **Run unrestricted**, so Android does not pause protection to save battery. It uses no power while nothing is happening.

Protection shows as a quiet status notification and restarts after a reboot. Confirmed threats are moved into a vault encrypted with a key held in the phone's secure hardware, and suspicious files raise an alert so you can quarantine or allow them. Files of any size are hashed in full, and app packages and archives are opened and checked inside.

Every app you install or update is checked automatically, and **Apps** checks everything already installed. Flagged apps show why they were flagged and offer **Uninstall**.

Share a link from any app to ShieldBot, or paste it into **Links**, to check it for brand impersonation without sending it anywhere. The app has no internet permission.

## Browser extension

Unzip `ShieldBot-browser-extension.zip`. In Chrome, Edge or Brave, open the extensions page, turn on developer mode, choose **Load unpacked** and select the unzipped folder. In Firefox, open `about:debugging`, choose **This Firefox** and load `manifest.json`.

## Verify downloads

Compare each file with `SHA256SUMS` from the same release. [Releases](https://github.com/saptarshihalder/ShieldBot/releases/latest)
