================================================================================
SECURE - Offline Tiny-AI Antivirus & Defensive Security Platform
Organization : Neural Security Agency
Version      : 1.1.0
License      : MIT License (see LICENSE)
Language     : 100% Standard C (C17) - Zero External APIs
================================================================================

OVERVIEW
--------
Secure is a lightweight, offline-first defensive security scanner written in
standard C17 by Neural Security Agency. It inspects files in read-only mode
using modular detection layers:
  1. Hash & Signature Detection (pure C FIPS 180-4 SHA-256 + EICAR signature)
  2. File-Format & Masquerading Inspection (ELF/PE/Mach-O/Shebang vs extension)
  3. Shannon Entropy & Chunk Variance Analysis
  4. Sliding-Window Static Heuristic Indicators (handles 64 KB chunk boundaries)
  5. Versioned Offline Tiny-MLP Classifier (heuristic baseline weights, v1.1)
  6. Central Risk Aggregation Layer (separates deterministic & ML scores)

SAFETY & QUARANTINE NOTICE
--------------------------
- Non-Destructive Scanning: Scans NEVER delete or modify files automatically.
- Transaction-Safe Quarantine: Files are verified before and after writing to
  ".nsa_quarantine/" inside an NSAQ1 container with atomic manifest updates,
  automatic manifest.bak crash recovery, TOCTOU checks, and an audit.log.
- NOT CRYPTOGRAPHIC ENCRYPTION: Quarantined payloads use restricted file
  permissions (0700/0600 on POSIX) and execution-neutralizing XOR 0xA7 byte
  masking so they cannot run. They are NOT encrypted.
- Honest Hash Reporting: Fast and Balanced modes report a partial prefix hash
  clearly labeled as partial; Deep mode (or --full-hash) computes and reports
  the complete file SHA-256.

BUILD INSTRUCTIONS
------------------
Using Make (Linux / macOS / Unix):
  make
  make test
  make sanitize

Using CMake:
  cmake -B build && cmake --build build
  ctest --test-dir build --output-on-failure

Direct GCC (Linux / MinGW Windows):
  gcc -std=c17 -O2 -Wall -Wextra -Werror src/*.c -lm -o secure

CLI USAGE & EXIT CODES
----------------------
  ./secure                              Interactive menu
  ./secure --quick                      Quick Scan (high-risk user/temp paths)
  ./secure --full                       Full System Scan
  ./secure --custom <path>              Custom File/Folder Scan
  ./secure --speed fast|balanced|deep   Override inspection depth/speed
  ./secure --full-hash                  Force complete SHA-256 on all files
  ./secure --json                       Emit structured JSON scan report
  ./secure --no-prompt                  Print findings without remediation prompt
  ./secure --quarantine-list            List quarantined entries
  ./secure --quarantine-verify          Verify SHA-256 integrity of vault files
  ./secure --restore <id> [--overwrite] Restore quarantined file safely
  ./secure --quarantine-delete <id>     Permanently delete a quarantined item
  ./secure --model-info                 Show ML model version and provenance
  ./secure --self-test                  Run built-in C QA & security tests

Exit Codes:
  0 = Clean scan / success
  1 = Threats detected
  2 = Scan error / incomplete operation
  3 = Invalid CLI arguments
  4 = Scan cancelled (SIGINT)
================================================================================
