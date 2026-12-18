================================================================================
SECURE - Offline Tiny-AI Antivirus & Behavioral Scanner
Organization : Neural Security Agency
License      : MIT License (see LICENSE)
Language     : 100% Standard C (C17) - Zero External APIs, Zero Scripts
Platforms    : Linux, Windows (MinGW/MSVC), Unix/macOS
================================================================================

OVERVIEW
--------
Secure is a lightweight, fully offline security scanner built in pure C by
Neural Security Agency. It detects viruses, malware, obfuscated payloads,
suspicious behavioral patterns, and disguised executables using an embedded
tiny neural network classifier combined with Shannon entropy analysis,
binary header inspection, and pure-C SHA-256 signature checks.

Safety First (Non-Destructive):
Secure NEVER deletes or modifies files automatically. Every detected threat
is clearly explained with its risk level, confidence score, and behavioral
reasons. You choose for each item whether to Delete, Quarantine, or Ignore.

THREE SCAN LEVELS
-----------------
1. Quick Scan  (--quick)
   Fast inspection of high-risk user/system locations (Downloads, Temp,
   Desktop, Startup paths, and shallow directory levels) using fast header
   and initial-chunk neural analysis.

2. Full Scan   (--full)
   Comprehensive recursive scan across the system/drive (safely skipping
   virtual kernel filesystems such as /proc, /sys, /dev, /run on Linux)
   with deep chunk-by-chunk inspection and SHA-256 hashing.

3. Custom Scan (--custom <path>)
   Scan any specific file or directory of your choice, with selectable
   depth/speed profiles.

SPEED & DEPTH PROFILES
----------------------
- Fast     (--speed fast)     : Header + first 64 KB inspection, shallow depth
- Balanced (--speed balanced) : Multi-chunk inspection (up to 4 MB), standard
- Deep     (--speed deep)     : Full-file byte stream + entropy variance + SHA-256

BUILD INSTRUCTIONS (100% C Compiler Only)
-----------------------------------------
Linux / macOS / Unix:
  gcc -std=c17 -O2 -Wall -Wextra src/*.c -lm -o secure

Windows (MinGW-w64 / GCC):
  gcc -std=c17 -O2 -Wall -Wextra src\*.c -lm -o secure.exe

USAGE
-----
Interactive Menu:
  ./secure

Command-Line Options:
  ./secure --quick [--speed fast|balanced|deep]
  ./secure --full  [--speed fast|balanced|deep]
  ./secure --custom <file_or_dir> [--speed fast|balanced|deep]
  ./secure --quarantine-list
  ./secure --restore <quarantine_id>
  ./secure --self-test
  ./secure --help

NOTES
-----
- Operates 100% offline with zero network calls or external APIs.
- Quarantined files are safely isolated inside ".nsa_quarantine/" with
  obfuscated storage and non-executable permissions so they cannot run.
- Original files remain untouched unless you explicitly confirm deletion
  or quarantine.
================================================================================
