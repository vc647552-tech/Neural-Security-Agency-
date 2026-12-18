# Security Policy

## Project Scope
**Secure** by **Neural Security Agency** is an offline-first C17 defensive file scanner and quarantine utility. It performs read-only inspection and never executes scanned files or transmits telemetry over a network.

## Security Guarantees & Honest Boundaries
- **Non-Destructive Scanning:** Scanning never deletes, truncates, or modifies target files. Removal or quarantine only occurs after explicit user confirmation.
- **Quarantine Storage Notice:** Files isolated in `.nsa_quarantine/` are placed inside a versioned `NSAQ1` container with execution-neutralizing byte masking (`XOR 0xA7`), SHA-256 integrity checks, and restricted filesystem permissions (`0700`/`0600` on POSIX). **This is NOT cryptographic encryption.** Do not treat the quarantine directory as confidential encrypted storage.
- **TOCTOU Mitigations:** File identity (size, modification time, device, inode on POSIX) and SHA-256 hashes are re-verified before quarantine or permanent deletion.
- **Symlink & Special File Safety:** Symbolic links, Windows reparse points, FIFOs, sockets, and device nodes are never followed or opened during normal scans.

## Reporting a Vulnerability
If you discover a memory safety issue, path handling bypass, manifest corruption vector, or privilege concern:
1. Do not open a public issue with exploit payloads targeting end users.
2. Provide a minimal reproduction test case, compiler version, OS target, and sanitizer output (AddressSanitizer / UBSan) to the project maintainers.
3. Critical P0 data-loss and integrity issues take top triage priority.
