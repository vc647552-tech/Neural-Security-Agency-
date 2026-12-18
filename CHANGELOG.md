# Changelog

## [1.3.0] - 2026-12-18
### Neural AI Calibration, High-Speed Engine & Three-Option Threat Control
- **Strict 3-Option Threat Remediation (`Delete`, `Block`, `Cancel`):** Standardized post-detection actions across CLI, Android, and Browser Scanner so users only choose Delete (verified removal), Block (vault isolation), or Cancel (keep untouched).
- **Calibrated Offline Neural Classifier (`nsa-mlp-v1.3-calibrated`):** Refined neuron weights and expanded protected system paths across Android, Windows, Linux, and macOS so clean compiled programs and media never suffer false positives while true malware is decisively flagged.
- **High-Speed Scan Pipeline (`-O3`):** Added branchless ASCII pattern matching, NUL-guarded UTF-16LE wide scanning, and 64 KB media/font header fast-paths for significantly faster device sweeps.
- **Android JNI Remediation & Sync:** Fixed native scan bindings and wired native `Delete` and `Block` directly to Android SAF & private app vault storage.

## [1.2.0] - 2026-12-18
### All-Device Scan, Archive Inspection & x86/ARM Support
- **All-Device Scan Mode:** Added full-device sweep (`--all-device` on CLI, All-Device Scan on Android and Desktop/Mobile workflows) covering mounted drives and primary storage roots rather than single uploaded files alone.
- **DEFLATE & Archive Inspection:** Added bounded RFC 1951 decompression to inspect compressed and stored `.zip` and `.gz` archive members—catching compressed payloads and disguised double-extension entries while keeping legitimate archives `CLEAN`.
- **Compiled Binary Accuracy (FP & FN Fixes):** Added UTF-16LE wide-string scanning for Windows PE binaries, ELF/PE W^X (`RWX`) segment/section checks, packer section detection (`UPX0`, `.themida`, `.vmp0`), and guarded dual-use APIs/compiler padding so legitimate compiled tools are never falsely flagged.
- **Separate x86 & ARM Architecture Support:** Added dedicated architecture detection and standalone build targets for `x86`, `x86_64`, `ARM`, and `ARM64` (`AArch64`) processors across Desktop and Mobile.

## [1.1.0] - 2026-12-17
### Security & Reliability
- **Transaction-Safe Quarantine:** Added exclusive file creation (`O_EXCL`), `fsync`/`_commit` flushing, post-write vault SHA-256 verification, atomic manifest replacement, automatic backup crash recovery, and original-file rollback on error.
- **Restore Safety:** Refuses to overwrite existing destination files unless `--overwrite` is explicitly passed; verifies vault and restored SHA-256 before committing.
- **TOCTOU Protections:** Records file identity (size, mtime, device, inode) before scanning and re-verifies identity/SHA-256 before quarantine or deletion.
- **Honest Hash Reporting:** Separated `full_sha256` from `partial_sha256` in Fast/Balanced scan modes.

## [1.0.0] - 2026-12-17
- Initial release of Neural Security Agency — Secure offline endpoint scanner.
