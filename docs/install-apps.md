# Install ShieldBot

## Windows

Download `ShieldBot.exe` and double-click it. Keep the ShieldBot terminal open while using the local browser dashboard. Windows may ask for confirmation because the launcher has no Authenticode signature. Verify the SHA-256 against the release's `SHA256SUMS` before opening the file.

## Linux

Download `ShieldBot-linux-x64` on an Ubuntu 24.04 Intel or AMD machine and run these commands in the download directory.

```sh
chmod +x ShieldBot-linux-x64
./ShieldBot-linux-x64
```

**Full scan** inspects readable files on Windows fixed and removable drives with drive letters, and on Linux's root and block-device mounts. It leaves links, special files, and network mounts outside the scan. It reports permission and scan limits as incomplete checks. Files and individual archive members have a 32 MiB limit. **Cancel scan** stops at the next file boundary.

## Android

Android 8 or later can run the sideloaded `ShieldBot-Android.apk`. Open the downloaded file on the phone and approve installation from the app that opened it in Android settings if prompted.

**Choose a file** uses Android's file picker. **Full scan** checks readable files in shared storage and on Android 11 or newer includes mounted removable storage that Android exposes. A full scan needs all-files access on Android 11 or later, or the storage permission on supported earlier releases. Android isolates private app and system data. ShieldBot runs the scan while its app is open. The APK checks the bundled SHA-256 indicators and reads ZIP members within its size, nesting and entry limits. Files and members larger than 8 MiB appear as incomplete. Files stay on the device.

Verify downloads with `SHA256SUMS` from the same GitHub release. [Release downloads](https://github.com/saptarshihalder/ShieldBot/releases/tag/portable-v0.6.0)
