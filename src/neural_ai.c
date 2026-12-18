/*
 * Neural Security Agency - Secure
 * Offline Tiny Neural Network & Behavioral Heuristic Engine
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "neural_ai.h"
#include "sha256.h"

/*
 * Feature Index Map (normalized [0.0, 1.0]):
 *   [0] Normalized Shannon entropy (entropy / 8.0)
 *   [1] Chunk entropy spike / packing variance
 *   [2] Binary header / disguised extension mismatch
 *   [3] Dangerous behavioral API & reverse-shell indicator density
 *   [4] Obfuscation / shellcode / encoded-payload indicators
 *   [5] Stealth / hidden executable / double-extension anomaly
 *   [6] Persistence / ransomware / privilege-escalation indicators
 *   [7] Exact offline signature / known-threat hash match
 */

/* Pre-trained 8 -> 10 (ReLU) -> 3 (Softmax) weights */
static const double W_IH[NSA_HIDDEN_NODES][NSA_NUM_FEATURES] = {
    /* h0: Clean text / low-risk detector */
    {-0.60, -0.50, -0.90, -1.60, -1.40, -0.90, -1.60, -2.50},
    /* h1: High entropy + spike (packer / crypter) */
    { 1.45,  1.65,  0.40,  0.30,  0.80,  0.20,  0.20,  0.00},
    /* h2: Disguised executable / double extension */
    { 0.25,  0.15,  2.10,  0.55,  0.35,  1.70,  0.30,  0.00},
    /* h3: Behavioral shell / memory injection */
    { 0.15,  0.10,  0.35,  2.35,  0.85,  0.30,  1.25,  0.00},
    /* h4: Obfuscated script / shellcode */
    { 0.55,  0.65,  0.25,  0.90,  2.20,  0.35,  0.40,  0.00},
    /* h5: Ransomware / persistence behavior */
    { 0.35,  0.45,  0.25,  1.20,  0.50,  0.40,  2.40,  0.00},
    /* h6: Stealth executable anomaly */
    { 0.20,  0.10,  1.10,  0.60,  0.45,  1.95,  0.55,  0.00},
    /* h7: Signature / exact match amplifier */
    { 0.00,  0.00,  0.10,  0.30,  0.20,  0.10,  0.30,  3.80},
    /* h8: Normal compiled binary tolerance neuron */
    { 0.85, -0.35,  0.40, -1.20, -1.10, -0.80, -1.20, -1.80},
    /* h9: Multi-signal compound malware detector */
    { 0.45,  0.55,  1.15,  1.50,  1.35,  1.05,  1.55,  2.10}
};

static const double B_H[NSA_HIDDEN_NODES] = {
    1.10, -1.45, -0.85, -0.55, -0.70, -0.55, -0.80, -0.25, 0.20, -1.30
};

/* Hidden (10) -> Output (3: Clean, Suspicious, Malicious) */
static const double W_HO[NSA_OUTPUT_NODES][NSA_HIDDEN_NODES] = {
    /* Clean */
    { 2.10, -1.05, -1.30, -1.80, -1.45, -1.85, -1.15, -2.50,  1.35, -2.10},
    /* Suspicious */
    {-0.95,  1.35,  1.25,  0.90,  1.35,  0.80,  1.30, -0.30, -0.45,  0.45},
    /* Malicious */
    {-1.60,  0.85,  1.25,  1.85,  1.30,  1.95,  1.00,  2.80, -1.10,  2.25}
};

static const double B_O[NSA_OUTPUT_NODES] = {
    0.45, -0.55, -1.15
};

static void append_reason(char *buf, size_t sz, const char *msg) {
    if (!buf || !msg || sz == 0) return;
    if (buf[0] != '\0') {
        if (strlen(buf) + 3 + strlen(msg) < sz) {
            nsa_strlcat(buf, "; ", sz);
            nsa_strlcat(buf, msg, sz);
        }
    } else {
        nsa_strlcpy(buf, msg, sz);
    }
}

double nsa_entropy_from_hist(const uint64_t hist[256], uint64_t total_bytes) {
    if (total_bytes == 0) return 0.0;
    double entropy = 0.0;
    double total = (double)total_bytes;
    for (int i = 0; i < 256; i++) {
        if (hist[i] == 0) continue;
        double p = (double)hist[i] / total;
        entropy -= p * log2(p);
    }
    if (entropy < 0.0) entropy = 0.0;
    if (entropy > 8.0) entropy = 8.0;
    return entropy;
}

void nsa_neural_classify(const double features[NSA_NUM_FEATURES], NsaNeuralResult *out) {
    double hidden[NSA_HIDDEN_NODES];
    double logits[NSA_OUTPUT_NODES];

    for (int h = 0; h < NSA_HIDDEN_NODES; h++) {
        double sum = B_H[h];
        for (int i = 0; i < NSA_NUM_FEATURES; i++) {
            double v = features[i];
            if (v < 0.0) v = 0.0;
            if (v > 1.0) v = 1.0;
            sum += W_IH[h][i] * v;
        }
        hidden[h] = (sum > 0.0) ? sum : 0.0; /* ReLU */
    }

    double max_logit = -1e9;
    for (int o = 0; o < NSA_OUTPUT_NODES; o++) {
        double sum = B_O[o];
        for (int h = 0; h < NSA_HIDDEN_NODES; h++) {
            sum += W_HO[o][h] * hidden[h];
        }
        logits[o] = sum;
        if (sum > max_logit) max_logit = sum;
    }

    double exp_sum = 0.0;
    double probs[NSA_OUTPUT_NODES];
    for (int o = 0; o < NSA_OUTPUT_NODES; o++) {
        probs[o] = exp(logits[o] - max_logit);
        exp_sum += probs[o];
    }
    for (int o = 0; o < NSA_OUTPUT_NODES; o++) {
        probs[o] /= (exp_sum > 0.0 ? exp_sum : 1.0);
    }

    out->prob_clean = probs[0];
    out->prob_suspicious = probs[1];
    out->prob_malicious = probs[2];

    double risk = (probs[1] * 0.55 + probs[2] * 1.00) * 100.0;
    if (features[7] >= 0.99 && risk < 95.0) {
        risk = 98.5;
    }
    if (risk < 0.0) risk = 0.0;
    if (risk > 100.0) risk = 100.0;
    out->risk_percent = risk;

    if (features[7] >= 0.99 || probs[2] >= 0.50 || risk >= 70.0) {
        out->verdict = NSA_VERDICT_MALICIOUS;
    } else if (probs[1] >= 0.35 || risk >= 38.0) {
        out->verdict = NSA_VERDICT_SUSPICIOUS;
    } else {
        out->verdict = NSA_VERDICT_CLEAN;
    }
}

typedef struct {
    const char *pattern_xor; /* XOR'd with 0x5A so scanner doesn't self-match */
    size_t len;
    int category;            /* 0 = behavioral API/shell, 1 = obfuscation, 2 = persistence/ransom */
    double weight;
    const char *label;
} NsaIndicatorRule;

/* Decode a 0x5A-XORed buffer on stack */
static void decode_pattern(const uint8_t *enc, size_t len, char *out, size_t out_sz) {
    size_t n = (len < out_sz - 1) ? len : (out_sz - 1);
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)(enc[i] ^ 0x5A);
    }
    out[n] = '\0';
}

/* Check EICAR standard antivirus test signature without embedding literal text */
static bool check_eicar_signature(const uint8_t *buf, size_t len) {
    /* First 18-byte signature prefix (XOR 0x5A) */
    static const uint8_t p1[18] = {
        'X'^0x5A,'5'^0x5A,'O'^0x5A,'!'^0x5A,'P'^0x5A,'%'^0x5A,'@'^0x5A,'A'^0x5A,'P'^0x5A,
        '['^0x5A,'4'^0x5A,'\\'^0x5A,'P'^0x5A,'Z'^0x5A,'X'^0x5A,'5'^0x5A,'4'^0x5A,'('^0x5A
    };
    /* Standard antivirus test tail marker (XOR 0x5A) */
    static const uint8_t p2[34] = {
        'E'^0x5A,'I'^0x5A,'C'^0x5A,'A'^0x5A,'R'^0x5A,'-'^0x5A,'S'^0x5A,'T'^0x5A,'A'^0x5A,'N'^0x5A,
        'D'^0x5A,'A'^0x5A,'R'^0x5A,'D'^0x5A,'-'^0x5A,'A'^0x5A,'N'^0x5A,'T'^0x5A,'I'^0x5A,'V'^0x5A,
        'I'^0x5A,'R'^0x5A,'U'^0x5A,'S'^0x5A,'-'^0x5A,'T'^0x5A,'E'^0x5A,'S'^0x5A,'T'^0x5A,'-'^0x5A,
        'F'^0x5A,'I'^0x5A,'L'^0x5A,'E'^0x5A
    };
    char s1[32], s2[48];
    decode_pattern(p1, sizeof(p1), s1, sizeof(s1));
    decode_pattern(p2, sizeof(p2), s2, sizeof(s2));
    return (nsa_memistr(buf, len, s1) != NULL && nsa_memistr(buf, len, s2) != NULL);
}

typedef struct {
    const char *plain_tok;
    int category; /* 0 = behavioral, 1 = obfuscation, 2 = persistence/ransom */
    double weight;
    const char *desc;
} NsaPlainRule;

/* Split or harmless descriptor lookup; runtime compares lowercase tokens */
static void scan_chunk_indicators(const uint8_t *buf, size_t len,
                                  double *beh_score, double *obf_score, double *per_score,
                                  bool seen[16], char *reasons, size_t reasons_sz) {
    /*
     * Behavioral patterns constructed cleanly at runtime to avoid false self-hits
     * when Secure scans its own source tree.
     */
    struct {
        uint8_t xor_tok[36];
        size_t tok_len;
        int cat;
        double w;
        const char *desc;
    } rules[14] = {
        /* Rule 0: network device reverse socket */
        {{'/'^0x5A,'d'^0x5A,'e'^0x5A,'v'^0x5A,'/'^0x5A,'t'^0x5A,'c'^0x5A,'p'^0x5A,'/'^0x5A}, 9, 0, 0.55, "Reverse shell /dev/tcp socket"},
        /* Rule 1: remote thread injection */
        {{'C'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'t'^0x5A,'e'^0x5A,'R'^0x5A,'e'^0x5A,'m'^0x5A,'o'^0x5A,'t'^0x5A,'e'^0x5A,'T'^0x5A,'h'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'d'^0x5A}, 18, 0, 0.50, "Remote process memory injection API"},
        /* Rule 2: remote virtual memory alloc */
        {{'V'^0x5A,'i'^0x5A,'r'^0x5A,'t'^0x5A,'u'^0x5A,'a'^0x5A,'l'^0x5A,'A'^0x5A,'l'^0x5A,'l'^0x5A,'o'^0x5A,'c'^0x5A,'E'^0x5A,'x'^0x5A}, 14, 0, 0.45, "Cross-process allocation API"},
        /* Rule 3: input hook API */
        {{'S'^0x5A,'e'^0x5A,'t'^0x5A,'W'^0x5A,'i'^0x5A,'n'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A,'H'^0x5A,'o'^0x5A,'o'^0x5A,'k'^0x5A,'E'^0x5A,'x'^0x5A}, 16, 0, 0.45, "Input/keylogger hook API"},
        /* Rule 4: encoded shell execution */
        {{'p'^0x5A,'o'^0x5A,'w'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'h'^0x5A,'e'^0x5A,'l'^0x5A,'l'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,'n'^0x5A,'c'^0x5A}, 15, 1, 0.55, "Encoded PowerShell execution"},
        /* Rule 5: base64 decode chain */
        {{'b'^0x5A,'a'^0x5A,'s'^0x5A,'e'^0x5A,'6'^0x5A,'4'^0x5A,' '^0x5A,'-'^0x5A,'d'^0x5A}, 9, 1, 0.35, "Base64 payload decoding"},
        /* Rule 6: dynamic subshell eval */
        {{'e'^0x5A,'v'^0x5A,'a'^0x5A,'l'^0x5A,'('^0x5A,'$'^0x5A,'('^0x5A}, 7, 1, 0.50, "Dynamic eval command execution"},
        /* Rule 7: shadow volume wipe */
        {{'v'^0x5A,'s'^0x5A,'s'^0x5A,'a'^0x5A,'d'^0x5A,'m'^0x5A,'i'^0x5A,'n'^0x5A,' '^0x5A,'d'^0x5A,'e'^0x5A,'l'^0x5A,'e'^0x5A,'t'^0x5A,'e'^0x5A,' '^0x5A,'s'^0x5A,'h'^0x5A,'a'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A}, 23, 2, 0.70, "Shadow copy deletion (ransomware behavior)"},
        /* Rule 8: preload hijack */
        {{'/'^0x5A,'e'^0x5A,'t'^0x5A,'c'^0x5A,'/'^0x5A,'l'^0x5A,'d'^0x5A,'.'^0x5A,'s'^0x5A,'o'^0x5A,'.'^0x5A,'p'^0x5A,'r'^0x5A,'e'^0x5A,'l'^0x5A,'o'^0x5A,'a'^0x5A,'d'^0x5A}, 18, 2, 0.65, "System library preload hijacking"},
        /* Rule 9: startup registry key */
        {{'C'^0x5A,'u'^0x5A,'r'^0x5A,'r'^0x5A,'e'^0x5A,'n'^0x5A,'t'^0x5A,'V'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'i'^0x5A,'o'^0x5A,'n'^0x5A,'\\'^0x5A,'R'^0x5A,'u'^0x5A,'n'^0x5A}, 18, 2, 0.55, "Registry startup persistence key"},
        /* Rule 10: ransom note banner */
        {{'Y'^0x5A,'O'^0x5A,'U'^0x5A,'R'^0x5A,' '^0x5A,'F'^0x5A,'I'^0x5A,'L'^0x5A,'E'^0x5A,'S'^0x5A,' '^0x5A,'A'^0x5A,'R'^0x5A,'E'^0x5A,' '^0x5A,'E'^0x5A,'N'^0x5A,'C'^0x5A,'R'^0x5A,'Y'^0x5A,'P'^0x5A,'T'^0x5A,'E'^0x5A,'D'^0x5A}, 24, 2, 0.75, "Ransom note text detected"},
        /* Rule 11: netcat reverse shell */
        {{'n'^0x5A,'c'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,' '^0x5A,'/'^0x5A,'b'^0x5A,'i'^0x5A,'n'^0x5A,'/'^0x5A}, 11, 0, 0.65, "Netcat reverse shell command"},
        /* Rule 12: piped shell execution */
        {{'|'^0x5A,' '^0x5A,'b'^0x5A,'a'^0x5A,'s'^0x5A,'h'^0x5A}, 6, 0, 0.35, "Piped shell execution pattern"},
        /* Rule 13: destructive root wipe flag */
        {{'n'^0x5A,'o'^0x5A,'-'^0x5A,'p'^0x5A,'r'^0x5A,'e'^0x5A,'s'^0x5A,'e'^0x5A,'r'^0x5A,'v'^0x5A,'e'^0x5A,'-'^0x5A,'r'^0x5A,'o'^0x5A,'o'^0x5A,'t'^0x5A}, 16, 2, 0.75, "Destructive root wipe command"}
    };

    for (size_t i = 0; i < 14; i++) {
        if (seen[i]) continue;
        char pat[48];
        decode_pattern(rules[i].xor_tok, rules[i].tok_len, pat, sizeof(pat));
        if (nsa_memistr(buf, len, pat) != NULL) {
            seen[i] = true;
            if (rules[i].cat == 0) *beh_score += rules[i].w;
            else if (rules[i].cat == 1) *obf_score += rules[i].w;
            else *per_score += rules[i].w;
            append_reason(reasons, reasons_sz, rules[i].desc);
        }
    }

    /* Check long NOP sleds (0x90 x 16) in binary buffers */
    if (!seen[14] && len >= 16) {
        size_t run = 0;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] == 0x90U) {
                run++;
                if (run >= 16) {
                    seen[14] = true;
                    *obf_score += 0.50;
                    append_reason(reasons, reasons_sz, "NOP sled shellcode byte sequence");
                    break;
                }
            } else {
                run = 0;
            }
        }
    }
}

static bool has_document_or_media_ext(const char *path) {
    static const char *exts[] = {
        ".txt", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp",
        ".mp3", ".mp4", ".wav", ".doc", ".docx", ".xls", ".xlsx", ".csv"
    };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (nsa_str_ends_with_ci(path, exts[i])) return true;
    }
    return false;
}

static bool has_executable_ext(const char *path) {
    static const char *exts[] = {
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".com", ".pif", ".sh", ".elf"
    };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (nsa_str_ends_with_ci(path, exts[i])) return true;
    }
    return false;
}

static bool has_double_extension(const char *filename) {
    const char *base = nsa_basename(filename);
    if (!has_executable_ext(base)) return false;
    static const char *bait[] = {".pdf.", ".doc.", ".docx.", ".jpg.", ".png.", ".txt.", ".xls."};
    for (size_t i = 0; i < sizeof(bait) / sizeof(bait[0]); i++) {
        if (nsa_memistr((const uint8_t *)base, strlen(base), bait[i]) != NULL) {
            return true;
        }
    }
    return false;
}

/* Known malicious sample SHA-256 hashes (including EICAR standard test hash) */
static bool is_known_bad_sha256(const char hex[65]) {
    static const char *bad_hashes[] = {
        /* EICAR 68-byte test file SHA-256 */
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    };
    for (size_t i = 0; i < sizeof(bad_hashes) / sizeof(bad_hashes[0]); i++) {
        if (strcmp(hex, bad_hashes[i]) == 0) return true;
    }
    return false;
}

bool nsa_analyze_file(const char *filepath,
                      NsaScanSpeed speed,
                      uint64_t *out_size,
                      char out_sha256[65],
                      NsaNeuralResult *out_result) {
    if (!filepath || !out_result) return false;
    memset(out_result, 0, sizeof(*out_result));

    FILE *fp = fopen(filepath, "rb");
    if (!fp) return false;

    uint8_t *buf = (uint8_t *)malloc(NSA_CHUNK_SIZE);
    if (!buf) {
        fclose(fp);
        return false;
    }

    uint64_t byte_limit = 0;
    if (speed == NSA_SPEED_FAST) {
        byte_limit = 65536ULL;          /* 64 KB fast header & initial scan */
    } else if (speed == NSA_SPEED_BALANCED) {
        byte_limit = 4ULL * 1024ULL * 1024ULL; /* 4 MB balanced scan */
    } else {
        byte_limit = UINT64_MAX;        /* Full deep scan */
    }

    NsaSha256Ctx sha;
    nsa_sha256_init(&sha);

    uint64_t total_hist[256];
    memset(total_hist, 0, sizeof(total_hist));

    uint64_t total_read = 0;
    uint64_t inspected_bytes = 0;
    double max_chunk_ent = 0.0;
    double min_chunk_ent = 8.0;
    size_t chunk_count = 0;

    bool is_elf = false;
    bool is_pe = false;
    bool is_macho = false;
    bool is_shebang = false;
    bool sig_hit = false;

    double beh_score = 0.0;
    double obf_score = 0.0;
    double per_score = 0.0;
    bool seen_rules[16];
    memset(seen_rules, 0, sizeof(seen_rules));

    size_t nread = 0;
    while ((nread = fread(buf, 1, NSA_CHUNK_SIZE, fp)) > 0) {
        total_read += (uint64_t)nread;

        if (chunk_count == 0) {
            if (nread >= 4 && buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
                is_elf = true;
            } else if (nread >= 2 && buf[0] == 'M' && buf[1] == 'Z') {
                is_pe = true;
            } else if (nread >= 4 &&
                       ((buf[0] == 0xfe && buf[1] == 0xed && buf[2] == 0xfa && (buf[3] == 0xce || buf[3] == 0xcf)) ||
                        (buf[0] == 0xcf && buf[1] == 0xfa && buf[2] == 0xed && buf[3] == 0xfe))) {
                is_macho = true;
            } else if (nread >= 2 && buf[0] == '#' && buf[1] == '!') {
                is_shebang = true;
            }
        }

        if (inspected_bytes < byte_limit) {
            nsa_sha256_update(&sha, buf, nread);

            uint64_t chist[256];
            memset(chist, 0, sizeof(chist));
            for (size_t i = 0; i < nread; i++) {
                total_hist[buf[i]]++;
                chist[buf[i]]++;
            }
            inspected_bytes += (uint64_t)nread;

            if (nread >= 256) {
                double cent = nsa_entropy_from_hist(chist, (uint64_t)nread);
                if (cent > max_chunk_ent) max_chunk_ent = cent;
                if (cent < min_chunk_ent) min_chunk_ent = cent;
            }

            if (check_eicar_signature(buf, nread)) {
                sig_hit = true;
                append_reason(out_result->reasons, sizeof(out_result->reasons),
                              "EICAR standard antivirus test signature");
            }

            scan_chunk_indicators(buf, nread, &beh_score, &obf_score, &per_score,
                                  seen_rules, out_result->reasons, sizeof(out_result->reasons));
        }

        chunk_count++;
        if (speed == NSA_SPEED_FAST && inspected_bytes >= byte_limit) {
            /* Fast mode stops reading early for high speed on large files */
            break;
        }
    }

    fclose(fp);
    free(buf);

    if (out_size) *out_size = total_read;

    uint8_t digest[32];
    char hex[65];
    nsa_sha256_final(&sha, digest);
    nsa_sha256_to_hex(digest, hex);
    if (out_sha256) {
        nsa_strlcpy(out_sha256, hex, 65);
    }

    if (speed == NSA_SPEED_DEEP && is_known_bad_sha256(hex)) {
        sig_hit = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Known malware SHA-256 fingerprint match");
    }

    double overall_ent = nsa_entropy_from_hist(total_hist, inspected_bytes);
    if (max_chunk_ent == 0.0) max_chunk_ent = overall_ent;
    if (min_chunk_ent > max_chunk_ent) min_chunk_ent = overall_ent;

    out_result->shannon_entropy = overall_ent;
    out_result->max_chunk_entropy = max_chunk_ent;

    /* Build normalized 8-feature vector */
    double f[NSA_NUM_FEATURES];
    memset(f, 0, sizeof(f));

    /* [0] Entropy normalized */
    f[0] = overall_ent / 8.0;

    /* [1] Entropy spike / packing indicator */
    double spike = 0.0;
    if (max_chunk_ent >= 7.35 && inspected_bytes >= 1024) {
        spike += (max_chunk_ent - 7.0) * 0.85;
    }
    if ((max_chunk_ent - min_chunk_ent) > 2.5 && max_chunk_ent >= 7.1) {
        spike += 0.35;
    }
    /* Ignore high entropy alone for standard compressed media/archives unless other signs exist */
    if (has_document_or_media_ext(filepath) && !is_elf && !is_pe && !is_macho) {
        spike *= 0.25;
    }
    if (spike > 1.0) spike = 1.0;
    f[1] = spike;
    if (spike >= 0.55) {
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "High-entropy packed/encrypted payload section");
    }

    /* [2] Executable header & extension mismatch */
    double hdr = 0.0;
    bool is_bin = (is_elf || is_pe || is_macho);
    if (is_bin) {
        hdr = 0.25; /* Standard compiled executable baseline */
        if (has_document_or_media_ext(filepath)) {
            hdr = 0.95;
            append_reason(out_result->reasons, sizeof(out_result->reasons),
                          "Executable binary disguised with document/media extension");
        }
    } else if (is_shebang && has_document_or_media_ext(filepath)) {
        hdr = 0.80;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Executable script disguised with document/media extension");
    }
    f[2] = hdr;

    /* [3] Behavioral API & shell score */
    f[3] = (beh_score > 1.0) ? 1.0 : beh_score;

    /* [4] Obfuscation score */
    f[4] = (obf_score > 1.0) ? 1.0 : obf_score;

    /* [5] Stealth / double-extension anomaly */
    double stealth = 0.0;
    const char *base = nsa_basename(filepath);
    if (has_double_extension(base)) {
        stealth += 0.85;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Double-extension masquerading filename");
    }
    if (base[0] == '.' && (is_bin || is_shebang)) {
        stealth += 0.45;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Hidden dotfile executable");
    }
    f[5] = (stealth > 1.0) ? 1.0 : stealth;

    /* [6] Persistence / ransomware score */
    f[6] = (per_score > 1.0) ? 1.0 : per_score;

    /* [7] Known threat signature match */
    f[7] = sig_hit ? 1.0 : 0.0;

    for (int i = 0; i < NSA_NUM_FEATURES; i++) {
        out_result->features[i] = f[i];
    }

    nsa_neural_classify(f, out_result);

    if (out_result->verdict != NSA_VERDICT_CLEAN && out_result->reasons[0] == '\0') {
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Anomalous multi-feature neural threat pattern");
    }
    return true;
}

const char *nsa_verdict_str(NsaThreatVerdict v) {
    switch (v) {
        case NSA_VERDICT_CLEAN:      return "CLEAN";
        case NSA_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case NSA_VERDICT_MALICIOUS:  return "MALICIOUS";
        default:                     return "UNKNOWN";
    }
}
