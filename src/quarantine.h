/*
 * Neural Security Agency - Secure
 * Interactive Threat Remediation & Reversible Quarantine Manager
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_QUARANTINE_H
#define NSA_QUARANTINE_H

#include "scanner.h"

#define NSA_QUARANTINE_DIR ".nsa_quarantine"
#define NSA_QUARANTINE_KEY 0xA7U

typedef struct {
    uint64_t id;
    char original_path[NSA_MAX_PATH];
    char vault_filename[128];
    char sha256[65];
    double risk_percent;
    long long timestamp;
} NsaQuarantineEntry;

/* Display report & ask user before deleting/quarantining/ignoring any threat */
void nsa_interactive_remediate(const NsaScanReport *report);

/* Isolate a single file into safe obfuscated non-executable quarantine */
bool nsa_quarantine_file(const char *filepath,
                         const char *sha256,
                         double risk_percent,
                         uint64_t *out_id);

/* Permanently delete a single file safely */
bool nsa_delete_file_safe(const char *filepath);

/* List quarantined items */
void nsa_quarantine_list(void);

/* Restore a quarantined item back to its original path */
bool nsa_quarantine_restore(uint64_t id);

#endif /* NSA_QUARANTINE_H */
