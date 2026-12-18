/*
 * Neural Security Agency - Secure
 * Modular Defensive Detection Engine & Central Risk Aggregator
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_DETECTOR_H
#define NSA_DETECTOR_H

#include "neural_ai.h"

typedef enum {
    NSA_SPEED_FAST = 0,      /* Shallow depth, 64 KB inspection limit */
    NSA_SPEED_BALANCED = 1,  /* Standard depth, 4 MB inspection limit */
    NSA_SPEED_DEEP = 2       /* Full stream, forensic entropy & full SHA-256 */
} NsaScanSpeed;

typedef struct {
    bool matched;
    bool eicar_test_sig;
    bool known_hash_match;
    char detail[128];
} NsaSignatureEvidence;

typedef struct {
    bool is_elf;
    bool is_pe;
    bool is_macho;
    bool is_shebang;
    bool is_zip_or_archive;
    bool is_pdf;
    bool extension_mismatch;
    bool double_extension;
    bool hidden_executable;
    double format_risk; /* 0.0 to 1.0 */
} NsaFormatEvidence;

typedef struct {
    double overall_entropy;   /* 0.0 to 8.0 bits/byte */
    double max_chunk_entropy;
    double min_chunk_entropy;
    double spike_score;       /* 0.0 to 1.0 */
} NsaEntropyEvidence;

typedef struct {
    double behavioral_score;  /* 0.0 to 1.0 */
    double obfuscation_score; /* 0.0 to 1.0 */
    double persistence_score; /* 0.0 to 1.0 */
    int indicator_count;
} NsaHeuristicEvidence;

typedef struct {
    NsaFileIdentity identity_before;
    NsaFileIdentity identity_after;
    uint64_t actual_file_size;
    uint64_t bytes_read;
    uint64_t bytes_inspected;
    uint64_t bytes_hashed;
    bool has_full_sha256;
    char full_sha256[65];     /* Populated ONLY when complete file was hashed */
    char partial_sha256[65];  /* Hash of inspected prefix when partial */
    bool read_error;
    bool modified_during_scan;
} NsaIntegrityEvidence;

typedef struct {
    NsaSignatureEvidence signature;
    NsaFormatEvidence format;
    NsaEntropyEvidence entropy;
    NsaHeuristicEvidence heuristic;
    NsaIntegrityEvidence integrity;
    NsaMlPrediction ml;

    double heuristic_risk_score;  /* 0.0 to 100.0 deterministic score */
    double aggregated_risk_score; /* 0.0 to 100.0 combined score */
    NsaThreatVerdict final_verdict;
    char reasons[NSA_MAX_REASON];
} NsaDetectionResult;

/* Compute Shannon entropy [0.0, 8.0] from a 256-entry byte histogram */
double nsa_entropy_from_hist(const uint64_t hist[256], uint64_t total_bytes);

/* Independent read-only modular file analysis & central risk aggregation */
bool nsa_inspect_file(const char *filepath,
                      NsaScanSpeed speed,
                      bool force_full_hash,
                      const NsaAiThresholds *thresholds,
                      NsaDetectionResult *out_result);

#endif /* NSA_DETECTOR_H */
