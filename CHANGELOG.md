# Changelog

## [1.1.0] - 2026-12-17
### Security & Reliability (P0)
- **Transaction-Safe Quarantine:** Added exclusive file creation (`O_EXCL`), `fsync`/`_commit` flushing, post-write vault SHA-256 verification, atomic manifest replacement (`manifest.tmp` -> `manifest.dat`), automatic backup (`manifest.bak`) crash recovery, and original-file rollback on error.
- **Restore Safety:** Refuses to overwrite existing destination files unless `--overwrite` is explicitly passed; verifies vault and restored SHA-256 before committing; rejects invalid IDs (`0`, malformed strings).
- **TOCTOU Protections:** Records `NsaFileIdentity` (size, mtime, dev, inode) before scanning and re-verifies identity/SHA-256 before quarantine or deletion.
- **Honest Hash Reporting:** Separated `full_sha256` (`has_full_sha256`) from `partial_sha256` in Fast/Balanced scan modes; added `read_error` and `modified_during_scan` integrity flags.
- **Audit Logging:** Added `.nsa_quarantine/audit.log` recording quarantine, restore, verify, purge, and deletion outcomes.

### Detection, Scanner & CLI (P1/P2)
- **Modular Detection Engine:** Split `detector.c` (signatures, format inspection, entropy, sliding-window heuristics, central risk aggregator) from `neural_ai.c` (versioned MLP inference).
- **Cross-Chunk Boundary Detection:** Added 128-byte overlap sliding window across 64 KB chunks so signatures spanning chunk boundaries are caught.
- **Scanner Hardening:** Added visited-directory deduplication, path truncation detection, FIFO/special-file skipping, wall-clock monotonic timing, and `SIGINT` cancellation handling.
- **CLI & Reporting:** Added `--json`, `--full-hash`, `--quarantine-verify`, `--quarantine-delete`, `--overwrite`, `--model-info`, and standardized exit codes (`0`..`4`).
- **Build & QA:** Added `Makefile`, `CMakeLists.txt`, GitHub Actions CI, expanded `tests.c` QA suite, and documentation.

## [1.0.0] - 2026-12-17
- Initial release of Neural Security Agency - Secure in 100% C17.
