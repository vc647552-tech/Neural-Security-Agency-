================================================================================
SECURE - Offline Endpoint Security & Malware Scanner
Organization : Neural Security Agency
Version      : 1.3.0
License      : MIT License (see LICENSE)
Architectures: x86 (32-bit), x86_64 (64-bit), ARM (32-bit), ARM64 (AArch64)
================================================================================

OVERVIEW
--------
Secure is a lightweight, offline-first defensive security scanner developed by
Neural Security Agency. It inspects files, archives, and device storage in
read-only mode using modular detection layers:
  1. Hash & Signature Detection (FIPS 180-4 SHA-256 + known threat signatures)
  2. File-Format, Architecture & W^X Inspection (ELF / PE / Mach-O on x86 & ARM)
  3. Bounded DEFLATE Archive Inspection (ZIP & GZIP member decompression)
  4. Shannon Entropy & Chunk Variance Analysis
  5. High-Speed ASCII & UTF-16LE Heuristic Indicators (+ x86/ARM NOP sleds)
  6. Offline Neural Classifier v1.3 & Central Risk Aggregator

SAFETY & REMEDIATION NOTICE
---------------------------
- Non-Destructive Scanning: Scans NEVER delete or modify files automatically.
- Strictly 3 Post-Detection Actions: When malware is detected, only 3 choices
  appear: [1] Delete, [2] Block (quarantine vault), or [3] Cancel.
- Protected OS Paths Guard: System binaries and signed installers stay safe.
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

Cross-Architecture Targets (x86 & ARM):
  make linux-x86_64   # 64-bit x86_64 static-pie
  make linux-x86      # 32-bit x86 (-m32)
  make linux-arm64    # 64-bit ARM64 / AArch64
  make linux-armhf    # 32-bit ARM hard-float
  make windows-x64    # Windows 64-bit x86_64
  make windows-x86    # Windows 32-bit x86
  make windows-arm64  # Windows ARM64

Using CMake:
  cmake -B build && cmake --build build
  ctest --test-dir build --output-on-failure

CLI USAGE & EXIT CODES
----------------------
  ./secure                              Interactive menu
  ./secure --quick                      Quick Scan (high-risk user/temp paths)
  ./secure --full                       Deep / Full System Scan
  ./secure --custom <path>              Custom File or Folder Scan
  ./secure --all-device                 All-Device Scan (mounted drives & system roots)
  ./secure --speed fast|balanced|deep   Override inspection depth/speed
  ./secure --full-hash                  Force complete SHA-256 on all files
  ./secure --json                       Emit structured JSON scan report
  ./secure --no-prompt                  Print findings without remediation prompt
  ./secure --quarantine-list            List quarantined entries
  ./secure --quarantine-verify          Verify SHA-256 integrity of vault files
  ./secure --restore <id> [--overwrite] Restore quarantined file safely
  ./secure --quarantine-delete <id>     Permanently delete a quarantined item
  ./secure --model-info                 Show neural classifier calibration status
  ./secure --self-test                  Run all 7 built-in security verification checks

Exit Codes:
  0 = Clean scan / success
  1 = Threats detected
  2 = Scan error / incomplete operation
  3 = Invalid CLI arguments
  4 = Scan cancelled (SIGINT)
================================================================================
