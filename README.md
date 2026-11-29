<p align="center"><img src="assets/logo.svg" width="120" height="120" alt="Sealchest logo" /></p>

# Sealchest · 匿匣

Open and manage VeraCrypt file containers on Android without root.

[中文说明](README.zh-CN.md) · [Downloads](https://github.com/Henglie/Sealchest/releases) · [Report an issue](https://github.com/Henglie/Sealchest/issues)

Android 6.0+ (API 23). Architectures: arm64-v8a, armeabi-v7a and x86_64. Use an APK from the project's release page, or [build a debug APK](CONTRIBUTING.md). Check the release entry for its own version and validation details; development changes below are not a new published release.

## Get started

1. Back up the container and keep a desktop VeraCrypt installation available for interoperability checks.
2. Install the APK, choose the container through Android's file picker, then enter its password and any PIM, PRF or keyfiles.
3. Browse files in the built-in browser. Enable writable access only when the source grants write permission.
4. Lock the container when finished. Verify important changes in desktop VeraCrypt before relying on them.

If an external drive is missing from the picker, try “Other file manager” or select “Open with / Share → Sealchest” in a manager that can access it. Temporary access and read-only sources are handled separately. MatePad Air 2025 with HarmonyOS 6.0/7.0 through 卓易通 remains a device-validation target; see the [storage access guide](docs/storage-access.md).

<p align="center">
<img src="演示图片/主界面.jpg" width="24%" alt="Container selection screen" />
<img src="演示图片/解锁.jpg" width="24%" alt="Password and container unlock screen" />
<img src="演示图片/容器内.jpg" width="24%" alt="Built-in file browser" />
</p>

## Capabilities and limits

| Area | Current implementation |
|---|---|
| File systems | FAT12/16/32, exFAT and NTFS, with browsing and file operations in the built-in browser |
| Container management | Creation, password/PIM/PRF/keyfile changes, header backup/recovery and expansion; hidden-volume creation requires a FAT outer volume |
| Cryptography | Upstream VeraCrypt core; creation UI exposes AES, Serpent, Twofish, Camellia and Kuznyechik, with five PRF choices |
| System file picker | Read-only SAF DocumentsProvider; writes use the built-in browser |
| App access | PIN gate with Argon2id, panic action, biometric gate and automatic locking; these do not replace the container password |
| Interface | Compose Material 3, dynamic colors, light/dark/system modes; 16 existing language resources, English fallback and Arabic RTL |
| Optional root features | Experimental block-device access and plaintext file exposure; normal file-container use requires no root |

The native core also includes cascades and Argon2id container derivation code. Inclusion does not prove every combination works through the UI; PIN Argon2id is a separate feature. See [upstream scope](docs/upstream.md) and the [validation matrix](docs/testing.md).

NTFS support is bounded by the implemented on-disk features; compressed/encrypted files, deeper indexes and other unsupported structures must not be treated as general Windows NTFS compatibility. The current implementation starts with 256 MFT records and has limits on index depth.

Direct TrueCrypt-format compatibility is not established by the current volume-header path. Convert and verify such containers with desktop tooling before use. System encryption, hidden operating systems and non-root kernel mounts are outside the app's scope.

## Plaintext and privacy

Normal browsing and SAF reads decrypt sectors on demand; Sealchest does not unpack the entire container for those paths. Media playback and “open with another app” create temporary plaintext in the app cache. Closing views or locking attempts to remove that cache, but deletion is not a secure-erasure guarantee.

Explicit exports and root file exposure create plaintext at the selected destination. A receiving app can retain its own copy. The Android manifest requests no Internet permission; a document provider selected by the user may itself access remote storage.

Use disposable container copies to test write compatibility. Historical device results do not establish compatibility on every Android version, device or container layout.

## Development update

Unreleased: external open/share and alternative file pickers; corrected temporary write access, strict keyfile reads, and a PIN gate that stays closed on storage errors. See [CHANGELOG](CHANGELOG.md) for the complete record.

[Contributing](CONTRIBUTING.md) · [Development SOP](docs/development.md) · [Release manifest](docs/release.md)

## License

Sealchest's own code uses [Apache License 2.0](LICENSE). Bundled components retain their own licenses; see [NOTICE](NOTICE) and the [VeraCrypt license text](app/src/main/assets/licenses/veracrypt-LICENSE.txt). Sealchest is an independent project, not an official VeraCrypt or TrueCrypt product.

Author: 恒烈 / Henglie / EternalBlaze.
