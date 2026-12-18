/*
 * Neural Security Agency - Secure
 * Offline Tiny Neural Network & Behavioral Heuristic Engine
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_NEURAL_AI_H
#define NSA_NEURAL_AI_H

#include "common.h"

#define NSA_NUM_FEATURES 8
#define NSA_HIDDEN_NODES 10
#define NSA_OUTPUT_NODES 3

typedef enum {
    NSA_VERDICT_CLEAN = 0,
    NSA_VERDICT_SUSPICIOUS = 1,
    NSA_VERDICT_MALICIOUS = 2
} NsaThreatVerdict;

typedef enum {
    NSA_SPEED_FAST = 0,      /* Shallow depth, fast initial scan */
    NSA_SPEED_BALANCED = 1,  /* Standard multi-chunk depth */
    NSA_SPEED_DEEP = 2       /* Full stream, forensic entropy & SHA-256 */
} NsaScanSpeed;

typedef struct {
    double features[NSA_NUM_FEATURES];
    double prob_clean;
    double prob_suspicious;
    double prob_malicious;
    double risk_percent;        /* 0.0 to 100.0 */
    double shannon_entropy;     /* 0.0 to 8.0 bits/byte */
    double max_chunk_entropy;   /* Peak entropy observed across chunks */
    NsaThreatVerdict verdict;
    char reasons[NSA_MAX_REASON];
} NsaNeuralResult;

/* Compute Shannon entropy [0.0, 8.0] from a 256-entry byte histogram */
double nsa_entropy_from_hist(const uint64_t hist[256], uint64_t total_bytes);

/* Run pure-C feed-forward MLP neural network on normalized feature vector */
void nsa_neural_classify(const double features[NSA_NUM_FEATURES], NsaNeuralResult *out);

/* Full offline inspection of a file stream (read-only, constant memory) */
bool nsa_analyze_file(const char *filepath,
                      NsaScanSpeed speed,
                      uint64_t *out_size,
                      char out_sha256[65],
                      NsaNeuralResult *out_result);

const char *nsa_verdict_str(NsaThreatVerdict v);

#endif /* NSA_NEURAL_AI_H */
