/*
 * Neural Security Agency - Secure
 * Transaction-Safe Quarantine & Audit Manager
 *
 * SECURITY NOTICE:
 * Quarantined payloads are stored inside a permission-restricted vault
 * (.nsa_quarantine, mode 0700/0600 on POSIX) inside a versioned NSAQ container
 * with execution-neutralizing byte masking (XOR 0xA7) and full SHA-256
 * integrity verification. This is NOT cryptographic encryption.
 *
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_QUARANTINE_H
#define NSA_QUARANTINE_H

#include "scanner.h"

#define NSA_QUARANTINE_DIR        ".nsa_quarantine"
#define NSA_QUARANTINE_NEUT_MASK  0xA7U
#define NSA_MANIFEST_MAGIC        0x4E53414DU  /* "NSAM" */
#define NSA_MANIFEST_ENTRY_MAGIC  0x4E534145U  /* "NSAE" */
#define NSA_MANIFEST_VERSION      1U
#define NSA_VAULT_MAGIC           "NSAQ1\0\0\0"

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t entry_count;
} NsaManifestHeader;

typedef struct {
    uint32_t magic;
    uint64_t id;
    char original_path[NSA_MAX_PATH];
    char vault_filename[128];
    char sha256[65];
    uint64_t original_size;
    double risk_percent;
    long long timestamp;
    uint64_t checksum; /* FNV-1a integrity checksum over record fields */
} NsaQuarantineEntry;

/* Configure custom quarantine/block vault directory path */
bool nsa_quarantine_set_dir(const char *dir_path);

/* Display report & prompt with 3 actions: Delete, Block, or Cancel */
void nsa_interactive_remediate(const NsaScanReport *report);

/*
 * Transaction-safe quarantine:
 * 1. Verifies TOCTOU identity (if expected_id != NULL)
 * 2. Computes full SHA-256 of source file
 * 3. Writes exclusive NSAQ vault file with neutralized payload + fsync
 * 4. Independently verifies vault payload SHA-256 & size
 * 5. Atomically updates manifest.dat (+ manifest.bak)
 * 6. Only then removes original file (rolling back if unlink fails)
 */
bool nsa_quarantine_file_tx(const char *filepath,
                            const NsaFileIdentity *expected_id,
                            double risk_percent,
                            uint64_t *out_id,
                            char *err_buf,
                            size_t err_sz);

/* Backward-compatible wrapper (still performs full SHA-256 & atomic transaction) */
bool nsa_quarantine_file(const char *filepath,
                         const char *expected_sha256,
                         double risk_percent,
                         uint64_t *out_id);

/* TOCTOU-checked permanent deletion */
bool nsa_delete_file_verified(const char *filepath,
                              const NsaFileIdentity *expected_id,
                              const char *expected_full_sha256);

bool nsa_delete_file_safe(const char *filepath);

/* List quarantined items (returns count via optional out_count) */
bool nsa_quarantine_list(size_t *out_count);

/* Verify SHA-256 & header integrity of every item in the quarantine vault */
bool nsa_quarantine_verify_all(size_t *out_ok, size_t *out_bad);

/*
 * Safe restore:
 * - Rejects invalid ID (0) or missing entry
 * - Refuses to overwrite existing destination unless overwrite == true
 * - Verifies vault SHA-256 before and after restoring via temp file + atomic rename
 */
bool nsa_quarantine_restore_ex(uint64_t id,
                               bool overwrite,
                               char *err_buf,
                               size_t err_sz);

bool nsa_quarantine_restore(uint64_t id);

/* Permanently delete an entry from quarantine vault + manifest */
bool nsa_quarantine_purge(uint64_t id, char *err_buf, size_t err_sz);

#endif /* NSA_QUARANTINE_H */
