# Security Policy

## Security Architecture
- **Zero Network Exposure**: The app declares neither `INTERNET` nor `ACCESS_NETWORK_STATE`. All WebView network loading is blocked via `blockNetworkLoads = true`.
- **WebView Hardening**: `WebView.setWebContentsDebuggingEnabled(false)`, `allowFileAccessFromFileURLs = false`, `allowUniversalAccessFromFileURLs = false`, `setGeolocationEnabled(false)`, and `MIXED_CONTENT_NEVER_ALLOW`.
- **OS-Level Protections**: `FLAG_SECURE` prevents screenshots/recents leakage, `HIDE_OVERLAY_WINDOWS` (API 31+) + `filterTouchesWhenObscured = true` blocks tapjacking, and `android:allowBackup="false"` disables cloud backup extraction.
- **Cryptographic Storage**: Native envelope encryption uses Android Keystore `AES-256-GCM`; portable `.pvault` backups use WebCrypto `AES-256-GCM`. Random recovery keys and passphrases use `crypto.getRandomValues` / `SecureRandom`.
- **First-Time Setup Hygiene**: No hardcoded usable credentials ship in the Android build (`setupComplete: false` enforces user-defined Master Password, PIN, and Recovery Key).
- **Offline Integrity Check**: Checks root indicators, USB debugging (`ADB_ENABLED`), active debugger attachment, OS screen lock (`KeyguardManager.isDeviceSecure`), and Android Keystore Hardware Key Attestation (`StrongBox` / `TEE`).

## Known Limitations
- Because Private Vault has zero `INTERNET` permission, cloud-based Google Play Integrity verdicts are intentionally unsupported.
- On a rooted device or device with an unlocked bootloader, local software protections cannot fully resist a privileged attacker.

## Reporting a Vulnerability
Please report security issues privately through GitHub Security Advisories on the repository instead of opening a public issue.
