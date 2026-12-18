/*
 * Neural Security Agency - Secure
 * Cross-Platform File & Directory Scanner
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_SCANNER_H
#define NSA_SCANNER_H

#include "detector.h"

typedef enum {
    NSA_LEVEL_QUICK = 1,
    NSA_LEVEL_FULL = 2,
    NSA_LEVEL_CUSTOM = 3,
    NSA_LEVEL_ALL_DEVICE = 4
} NsaScanLevel;

typedef struct {
    char path[NSA_MAX_PATH];
    uint32_t duplicate_count;
    NsaDetectionResult result;
} NsaThreatFinding;

typedef struct {
    NsaThreatFinding *items;
    size_t count;
    size_t capacity;
    bool findings_truncated;

    uint64_t files_scanned;
    uint64_t dirs_visited;
    uint64_t files_skipped;
    uint64_t skipped_symlinks;
    uint64_t skipped_permissions;
    uint64_t skipped_truncated_paths;
    uint64_t duplicate_findings_skipped;
    uint64_t read_errors;
    uint64_t bytes_read;
    uint64_t bytes_inspected;
    int max_depth_reached;

    bool cancelled;
    bool fatal_error;
    double elapsed_sec;
} NsaScanReport;

typedef struct {
    NsaScanLevel level;
    NsaScanSpeed speed;
    const char *custom_path;
    bool force_full_hash;
    bool quiet;
    NsaAiThresholds thresholds;
} NsaScanOptions;

void nsa_report_init(NsaScanReport *report);
void nsa_report_free(NsaScanReport *report);

/* Execute scan non-destructively (read-only; never modifies or deletes files) */
bool nsa_run_scan(const NsaScanOptions *opts, NsaScanReport *report);

const char *nsa_level_str(NsaScanLevel level);
const char *nsa_speed_str(NsaScanSpeed speed);

#endif /* NSA_SCANNER_H */
