/*
 * Neural Security Agency - Secure
 * Versioned Offline Tiny-MLP Classifier (Calibrated Heuristic Baseline Weights)
 *
 * NOTE ON MODEL PROVENANCE:
 * These weights are calibrated heuristic baseline weights (v1.3), engineered
 * to eliminate false positives on compiled clean binaries/compressed archives
 * while sharpening confidence on multi-signal malware behaviors.
 *
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "neural_ai.h"

static inline bool nsa_is_finite_d(double x) {
    uint64_t bits = 0;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL;
}

/* Predefined 8 -> 10 (ReLU) -> 3 weights (Clean, Suspicious, Malicious) */
static const double W_IH[NSA_HIDDEN_NODES][NSA_NUM_FEATURES] = {
    /* h0: Low-risk baseline detector (stronger FP shield for clean software) */
    {-0.55, -0.75, -1.05, -1.75, -1.55, -1.05, -1.80, -2.80},
    /* h1: High entropy + chunk spike (packer / crypter) */
    { 1.40,  1.80,  0.45,  0.35,  0.85,  0.25,  0.25,  0.00},
    /* h2: Disguised executable / format mismatch */
    { 0.25,  0.15,  2.25,  0.60,  0.40,  1.85,  0.35,  0.00},
    /* h3: Behavioral shell / memory injection */
    { 0.15,  0.10,  0.40,  2.55,  0.90,  0.35,  1.35,  0.00},
    /* h4: Obfuscated script / shellcode */
    { 0.50,  0.70,  0.25,  0.95,  2.35,  0.40,  0.45,  0.00},
    /* h5: Ransomware / persistence behavior */
    { 0.35,  0.45,  0.30,  1.30,  0.55,  0.45,  2.60,  0.00},
    /* h6: Stealth executable anomaly */
    { 0.20,  0.10,  1.15,  0.65,  0.50,  2.05,  0.60,  0.00},
    /* h7: Signature / exact match amplifier */
    { 0.00,  0.00,  0.10,  0.30,  0.20,  0.10,  0.30,  4.10},
    /* h8: Standard compiled binary & archive tolerance neuron */
    { 1.05, -0.60,  0.55, -1.50, -1.35, -1.00, -1.50, -2.20},
    /* h9: Multi-signal compound risk detector */
    { 0.45,  0.65,  1.25,  1.65,  1.45,  1.15,  1.70,  2.25}
};

static const double B_H[NSA_HIDDEN_NODES] = {
    1.25, -1.55, -0.90, -0.60, -0.75, -0.60, -0.85, -0.25, 0.35, -1.35
};

static const double W_HO[NSA_OUTPUT_NODES][NSA_HIDDEN_NODES] = {
    /* Clean */
    { 2.35, -1.15, -1.40, -1.95, -1.55, -2.00, -1.25, -2.75,  1.65, -2.25},
    /* Suspicious */
    {-1.10,  1.35,  1.25,  0.90,  1.35,  0.80,  1.30, -0.35, -0.65,  0.45},
    /* Malicious */
    {-1.80,  0.95,  1.35,  2.00,  1.40,  2.10,  1.10,  3.10, -1.35,  2.45}
};

static const double B_O[NSA_OUTPUT_NODES] = {
    0.55, -0.60, -1.25
};

NsaAiThresholds nsa_ai_default_thresholds(void) {
    NsaAiThresholds th;
    th.suspicious_threshold = 38.0;
    th.malicious_threshold = 72.0;
    return th;
}

bool nsa_ai_validate_thresholds(const NsaAiThresholds *th) {
    if (!th) return false;
    if (!nsa_is_finite_d(th->suspicious_threshold) || !nsa_is_finite_d(th->malicious_threshold)) return false;
    if (th->suspicious_threshold < 1.0 || th->suspicious_threshold >= th->malicious_threshold) return false;
    if (th->malicious_threshold > 99.9) return false;
    return true;
}

bool nsa_ai_normalize_features(const double raw_in[NSA_NUM_FEATURES],
                               double norm_out[NSA_NUM_FEATURES]) {
    if (!raw_in || !norm_out) return false;
    for (int i = 0; i < NSA_NUM_FEATURES; i++) {
        if (!nsa_is_finite_d(raw_in[i])) return false;
        double v = raw_in[i];
        if (v < 0.0) v = 0.0;
        if (v > 1.0) v = 1.0;
        norm_out[i] = v;
    }
    return true;
}

bool nsa_ai_predict(const double raw_features[NSA_NUM_FEATURES],
                    const NsaAiThresholds *thresholds,
                    NsaMlPrediction *out_pred) {
    if (!raw_features || !out_pred) return false;
    memset(out_pred, 0, sizeof(*out_pred));
    nsa_strlcpy(out_pred->model_version, NSA_MODEL_VERSION, sizeof(out_pred->model_version));
    out_pred->is_pretrained_heuristic = true;

    NsaAiThresholds th = thresholds ? *thresholds : nsa_ai_default_thresholds();
    if (!nsa_ai_validate_thresholds(&th)) {
        th = nsa_ai_default_thresholds();
    }

    if (!nsa_ai_normalize_features(raw_features, out_pred->normalized_features)) {
        out_pred->numerical_valid = false;
        return false;
    }

    double hidden[NSA_HIDDEN_NODES];
    for (int h = 0; h < NSA_HIDDEN_NODES; h++) {
        double sum = B_H[h];
        for (int i = 0; i < NSA_NUM_FEATURES; i++) {
            sum += W_IH[h][i] * out_pred->normalized_features[i];
        }
        if (!nsa_is_finite_d(sum)) {
            out_pred->numerical_valid = false;
            return false;
        }
        hidden[h] = (sum > 0.0) ? sum : 0.0; /* ReLU */
    }

    double max_logit = -1e30;
    for (int o = 0; o < NSA_OUTPUT_NODES; o++) {
        double sum = B_O[o];
        for (int h = 0; h < NSA_HIDDEN_NODES; h++) {
            sum += W_HO[o][h] * hidden[h];
        }
        if (!nsa_is_finite_d(sum)) {
            out_pred->numerical_valid = false;
            return false;
        }
        out_pred->raw_logits[o] = sum;
        if (sum > max_logit) max_logit = sum;
    }

    double exp_sum = 0.0;
    for (int o = 0; o < NSA_OUTPUT_NODES; o++) {
        double e = exp(out_pred->raw_logits[o] - max_logit);
        if (!nsa_is_finite_d(e)) {
            out_pred->numerical_valid = false;
            return false;
        }
        out_pred->class_scores[o] = e;
        exp_sum += e;
    }

    if (exp_sum <= 0.0 || !nsa_is_finite_d(exp_sum)) {
        out_pred->numerical_valid = false;
        return false;
    }
    for (int o = 0; o < NSA_OUTPUT_NODES; o++) {
        out_pred->class_scores[o] /= exp_sum;
    }

    double risk = (out_pred->class_scores[1] * 0.55 + out_pred->class_scores[2] * 1.00) * 100.0;
    if (risk < 0.0) risk = 0.0;
    if (risk > 100.0) risk = 100.0;
    out_pred->ml_risk_score = risk;

    if (risk >= th.malicious_threshold) {
        out_pred->ml_verdict = NSA_VERDICT_MALICIOUS;
    } else if (risk >= th.suspicious_threshold) {
        out_pred->ml_verdict = NSA_VERDICT_SUSPICIOUS;
    } else {
        out_pred->ml_verdict = NSA_VERDICT_CLEAN;
    }

    /* Identify top contributing input feature */
    int top_idx = 0;
    double top_val = -1.0;
    for (int i = 0; i < NSA_NUM_FEATURES; i++) {
        if (out_pred->normalized_features[i] > top_val) {
            top_val = out_pred->normalized_features[i];
            top_idx = i;
        }
    }
    out_pred->top_feature_index = top_idx;
    out_pred->numerical_valid = true;
    return true;
}

const char *nsa_feature_name(int index) {
    switch (index) {
        case 0: return "normalized_shannon_entropy";
        case 1: return "chunk_entropy_spike";
        case 2: return "format_extension_mismatch";
        case 3: return "behavioral_api_indicators";
        case 4: return "obfuscation_shellcode";
        case 5: return "stealth_double_extension";
        case 6: return "persistence_ransom_markers";
        case 7: return "signature_match";
        default: return "unknown_feature";
    }
}

const char *nsa_verdict_str(NsaThreatVerdict v) {
    switch (v) {
        case NSA_VERDICT_CLEAN:      return "CLEAN";
        case NSA_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case NSA_VERDICT_MALICIOUS:  return "MALICIOUS";
        default:                     return "UNKNOWN";
    }
}
