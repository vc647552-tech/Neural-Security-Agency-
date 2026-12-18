/*
 * Neural Security Agency - Secure
 * Cross-Platform File & Directory Scanner
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_SCANNER_H
#define NSA_SCANNER_H

#include "neural_ai.h"

typedef enum {
    NSA_LEVEL_QUICK = 1,
    NSA_LEVEL_FULL = 2,
    NSA_LEVEL_CUSTOM = 3
} NsaScanLevel;

typedef struct {
    char path[NSA_MAX_PATH];
    char sha256[65];
    uint64_t size_bytes;
    NsaNeuralResult ai;
} NsaThreatFinding;

typedef struct {
    NsaThreatFinding *items;
    size_t count;
    size_t capacity;
    uint64_t files_scanned;
    uint64_t dirs_visited;
    uint64_t files_skipped;
    uint64_t bytes_inspected;
    double elapsed_sec;
} NsaScanReport;

typedef struct {
    NsaScanLevel level;
    NsaScanSpeed speed;
    const char *custom_path;
    bool quiet;
} NsaScanOptions;

void nsa_report_init(NsaScanReport *report);
void nsa_report_free(NsaScanReport *report);

/* Execute scan non-destructively (never modifies or deletes files) */
bool nsa_run_scan(const NsaScanOptions *opts, NsaScanReport *report);

const char *nsa_level_str(NsaScanLevel level);
const char *nsa_speed_str(NsaScanSpeed speed);

#endif /* NSA_SCANNER_H */
