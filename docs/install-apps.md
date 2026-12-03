# Install ShieldBot

## Windows

Download `ShieldBot.exe` and double-click it. Keep the ShieldBot terminal open while using the local browser dashboard. Windows may ask for confirmation because the launcher has no Authenticode signature. Verify the SHA-256 against the release's `SHA256SUMS` before opening the file.

## Linux

Download `ShieldBot-linux-x64` on an Ubuntu 24.04 Intel or AMD machine and run these commands in the download directory.

```sh
chmod +x ShieldBot-linux-x64
./ShieldBot-linux-x64
```

**Scan this device** scans mounted local volumes and prioritizes installed programs and startup targets. File and folder scans remain available. Device scans stream readable files of any size, show bytes processed, and keep a local SQLite checkpoint. **Resume scan** inventories the volumes again, reuses completed checks for unchanged files and rechecks changed files. Protected locations and archive inspection budgets appear in coverage details.

## Android

Android 8 or later can run the sideloaded `ShieldBot-Android.apk`. Open the downloaded file on the phone and approve installation from the app that opened it in Android settings if prompted.

**Scan this device** inspects shared storage, exposed SD cards, and the base and split APKs of visible installed apps. Android 11 and later require all-files access for shared storage. Earlier versions use the storage permission. Android protects private app data. The foreground scan continues when you leave the app. Use the scan notification to return or cancel. **Resume scan** continues an interrupted device scan. **Choose a file** uses Android's document picker. Ordinary files, including large videos, are streamed through the local engine. Archive expansion, entry and nesting budgets are reported separately from detections.

Verify downloads with `SHA256SUMS` from the same GitHub release. [Release downloads](https://github.com/saptarshihalder/ShieldBot/releases/tag/portable-v0.7.0)
