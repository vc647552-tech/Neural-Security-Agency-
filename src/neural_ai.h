/*
 * Neural Security Agency - Secure
 * Versioned Offline Tiny-MLP Classifier (Heuristic Baseline Weights)
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_NEURAL_AI_H
#define NSA_NEURAL_AI_H

#include "common.h"

#define NSA_NUM_FEATURES 8
#define NSA_HIDDEN_NODES 10
#define NSA_OUTPUT_NODES 3
#define NSA_MODEL_VERSION "nsa-mlp-v1.1-heuristic-baseline"

typedef enum {
    NSA_VERDICT_CLEAN = 0,
    NSA_VERDICT_SUSPICIOUS = 1,
    NSA_VERDICT_MALICIOUS = 2
} NsaThreatVerdict;

typedef struct {
    double suspicious_threshold; /* Default 38.0 */
    double malicious_threshold;  /* Default 72.0 */
} NsaAiThresholds;

typedef struct {
    char model_version[64];
    bool is_pretrained_heuristic; /* True: fixed heuristic weights, not dataset-trained */
    bool numerical_valid;
    double normalized_features[NSA_NUM_FEATURES];
    double raw_logits[NSA_OUTPUT_NODES];
    double class_scores[NSA_OUTPUT_NODES]; /* Softmax output (uncalibrated relative score) */
    double ml_risk_score;                  /* 0.0 to 100.0 uncalibrated ML risk score */
    NsaThreatVerdict ml_verdict;
    int top_feature_index;
} NsaMlPrediction;

NsaAiThresholds nsa_ai_default_thresholds(void);
bool nsa_ai_validate_thresholds(const NsaAiThresholds *th);

/* Validate and clamp inputs to [0.0, 1.0]; returns false if any input is NaN/Inf */
bool nsa_ai_normalize_features(const double raw_in[NSA_NUM_FEATURES],
                               double norm_out[NSA_NUM_FEATURES]);

/* Run numerically-validated 2-layer MLP forward pass */
bool nsa_ai_predict(const double raw_features[NSA_NUM_FEATURES],
                    const NsaAiThresholds *thresholds,
                    NsaMlPrediction *out_pred);

const char *nsa_feature_name(int index);
const char *nsa_verdict_str(NsaThreatVerdict v);

#endif /* NSA_NEURAL_AI_H */
