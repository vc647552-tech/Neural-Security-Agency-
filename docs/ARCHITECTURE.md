# Secure Architecture Overview

## Module Dependency Graph

```
src/main.c  (CLI, Interactive Menu, JSON/Text Reporting, Signal Handling)
   ├── src/scanner.c      (3-Level Recursive Traversal, Cycle Guard, Skip Stats)
   │      └── src/detector.c  (Modular Evidence Extraction & Risk Aggregation)
   │             ├── src/sha256.c     (FIPS 180-4 SHA-256 & File Integrity)
   │             └── src/neural_ai.c  (Versioned Tiny MLP Classifier)
   ├── src/quarantine.c   (Transaction-Safe NSAQ1 Vault, Manifest, Audit Log)
   └── src/tests.c        (Self-Contained C17 Unit & Integration QA Suite)
```

## Implemented vs. Planned Roadmap

### Implemented (v1.1.0)
- Read-only 3-level scanner (`Quick`, `Full`, `Custom`) with `Fast`/`Balanced`/`Deep` profiles
- FIPS 180-4 SHA-256 hashing with explicit partial vs. complete file hash tracking
- Sliding-window (128-byte overlap) heuristic and signature inspection across chunk boundaries
- Versioned offline Tiny-MLP (`nsa-mlp-v1.1-heuristic-baseline`) with numerical validation and configurable thresholds
- Transaction-safe quarantine (`NSAQ1`), FNV-1a checksummed manifest, `manifest.bak` recovery, TOCTOU checks, and audit log
- Structured `--json` reporting and automation exit codes (`0..4`)

### Planned Roadmap (P3 - Not Yet Implemented)
The following capabilities are architectural roadmap targets and are **not** present in the current binary:
1. Real-time filesystem monitoring (fanotify on Linux / ReadDirectoryChangesW on Windows) with explicit user consent
2. Signed offline threat-intelligence signature bundle updater
3. Separate offline ML training & calibration pipeline (see `docs/ML_TRAINING_PLAN.md`)
4. Modular dynamic plugin ABI for third-party read-only analyzers
5. Performance micro-benchmark suite and desktop/web dashboard integration
