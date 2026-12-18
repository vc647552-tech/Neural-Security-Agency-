# Secure Architecture Overview

## Module Dependency Graph

```
src/main.c  (CLI, Interactive Menu, JSON/Text Reporting, Signal Handling)
   ├── src/scanner.c      (4-Level Recursive & All-Device Traversal, Cycle Guard)
   │      └── src/detector.c  (Modular Evidence Extraction & Risk Aggregation)
   │             ├── src/archive.c    (Bounded RFC 1951 DEFLATE & ZIP/GZIP Unpacker)
   │             ├── src/sha256.c     (FIPS 180-4 SHA-256 & File Integrity)
   │             └── src/neural_ai.c  (Versioned Offline Classifier)
   ├── src/quarantine.c   (Transaction-Safe NSAQ1 Vault, Manifest, Audit Log)
   └── src/tests.c        (Self-Contained Unit & Integration QA Suite — 7 Suites)
```

## Implemented Capabilities (v1.3.0)
- Read-only 4-level scanner (`Quick`, `Deep / Full`, `Custom`, `All-Device`) with `Fast`/`Balanced`/`Deep` profiles and pure media fast-path
- FIPS 180-4 SHA-256 hashing with explicit partial vs. complete file hash tracking
- High-speed NUL-guarded ASCII/UTF-16LE heuristic and signature inspection across chunk boundaries
- Calibrated `nsa-mlp-v1.3-calibrated` neural scorer with OS protected-path and benign-binary immunity
- Strict 3-option post-detection remediation (`Delete`, `Block`, `Cancel`) backed by transaction-safe `NSAQ1` vaulting and audit log
- Structured `--json` reporting and automation exit codes (`0..4`)
