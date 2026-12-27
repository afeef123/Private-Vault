<div align="center">

# Private Vault

**Organize personal records offline in one Android app.**

100% Offline · Zero `INTERNET` Permission · Source `v5.10.1` (`versionCode 78`)

[![Download Android preview APK](https://img.shields.io/badge/Download_APK-v1.6.2_Preview-087D83?style=for-the-badge&logo=android&logoColor=white)](https://github.com/afeef123/Private-Vault/releases/download/v1.6.2-preview/PrivateVault-v1.6.2-preview.apk)

[Release notes](https://github.com/afeef123/Private-Vault/releases/tag/v1.6.2-preview) · [Build history](https://github.com/afeef123/Private-Vault/actions/workflows/build-apk.yml) · [Report a bug](https://github.com/afeef123/Private-Vault/issues/new)

</div>

An Android project for organizing personal documents, identity records, login details, and card information completely offline on one device.

## Key Security Features
- **Zero Network Exposure**: No `INTERNET` or `ACCESS_NETWORK_STATE` permission; `blockNetworkLoads = true`.
- **Encrypted Local Storage**: Android Keystore `AES-256-GCM` atomic writes (`.tmp` + `fsync` + decrypt verify + `.bak`).
- **Portable Encrypted Backups**: WebCrypto `AES-256-GCM` (`.pvault`, `PBKDF2-SHA256` 600k iterations, backward-compatible with 150k) including isolated Share-Sheet attachments.
- **Credential Hardening**: Salted `PBKDF2-SHA256` hashing for PIN, Master Password, Decoy PIN, and Recovery Key with progressive brute-force lockout and optional `.pvkey` Keyfile 2FA.
- **Privacy Controls**: `FLAG_SECURE` enabled by default (with an optional session-only **Allow Screenshots** toggle inside *Advanced Security* that auto-resets on lock, screen-off, and app switching), `HIDE_OVERLAY_WINDOWS`, and SHA-256 verified clipboard auto-clear.
- **Offline Live Scanner**: CameraX + bundled ML Kit OCR (no CVV extraction, Luhn & Verhoeff validation).

## Build & Test Locally

Open this repository directly in Android Studio, or run from the command line (JDK 21 + Gradle 8.10.2+):

```bash
gradle testDebugUnitTest assembleDebug --no-daemon
```

## Optional Signed Release Build (CI)

To produce signed release APKs in GitHub Actions, configure these repository secrets:
- `PV_KEYSTORE_BASE64` — Base64-encoded `.jks` keystore
- `PV_KEYSTORE_PASSWORD`
- `PV_KEY_ALIAS`
- `PV_KEY_PASSWORD`

When these secrets are absent, CI builds and uploads the debug APK after passing unit tests.

## Test data and privacy

Use fictional records while evaluating debug previews. Keep real IDs, credentials, and payment details out of test builds, screenshots, and public issues.

---

[More apps by Muhammed Afeef](https://github.com/afeef123) · [Report an issue](https://github.com/afeef123/Private-Vault/issues)
