/*
 * Neural Security Agency - Secure
 * Modular Defensive Detection Engine & Central Risk Aggregator
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "detector.h"
#include "sha256.h"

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
    if (!hist || total_bytes == 0) return 0.0;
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

static void decode_xor5a(const uint8_t *enc, size_t len, char *out, size_t out_sz) {
    size_t n = (len < out_sz - 1) ? len : (out_sz - 1);
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)(enc[i] ^ 0x5A);
    }
    out[n] = '\0';
}

/* Module 1: Hash & Known Signature Detection */
static bool detect_eicar_bytes(const uint8_t *buf, size_t len) {
    static const uint8_t p1[18] = {
        'X'^0x5A,'5'^0x5A,'O'^0x5A,'!'^0x5A,'P'^0x5A,'%'^0x5A,'@'^0x5A,'A'^0x5A,'P'^0x5A,
        '['^0x5A,'4'^0x5A,'\\'^0x5A,'P'^0x5A,'Z'^0x5A,'X'^0x5A,'5'^0x5A,'4'^0x5A,'('^0x5A
    };
    static const uint8_t p2[34] = {
        'E'^0x5A,'I'^0x5A,'C'^0x5A,'A'^0x5A,'R'^0x5A,'-'^0x5A,'S'^0x5A,'T'^0x5A,'A'^0x5A,'N'^0x5A,
        'D'^0x5A,'A'^0x5A,'R'^0x5A,'D'^0x5A,'-'^0x5A,'A'^0x5A,'N'^0x5A,'T'^0x5A,'I'^0x5A,'V'^0x5A,
        'I'^0x5A,'R'^0x5A,'U'^0x5A,'S'^0x5A,'-'^0x5A,'T'^0x5A,'E'^0x5A,'S'^0x5A,'T'^0x5A,'-'^0x5A,
        'F'^0x5A,'I'^0x5A,'L'^0x5A,'E'^0x5A
    };
    char s1[32], s2[48];
    decode_xor5a(p1, sizeof(p1), s1, sizeof(s1));
    decode_xor5a(p2, sizeof(p2), s2, sizeof(s2));
    return (nsa_memistr(buf, len, s1) != NULL && nsa_memistr(buf, len, s2) != NULL);
}

static bool is_known_bad_sha256(const char hex[65]) {
    static const char *bad_hashes[] = {
        /* Standard 68-byte EICAR test signature SHA-256 */
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    };
    for (size_t i = 0; i < sizeof(bad_hashes) / sizeof(bad_hashes[0]); i++) {
        if (strcmp(hex, bad_hashes[i]) == 0) return true;
    }
    return false;
}

/* Module 2: File-Format & Extension Helpers */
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

/* Module 4: Static Heuristic Scanner (operates on sliding overlap window) */
static void scan_window_heuristics(const uint8_t *buf, size_t len,
                                   NsaHeuristicEvidence *hev,
                                   bool seen[16],
                                   char *reasons, size_t reasons_sz) {
    struct {
        uint8_t xor_tok[36];
        size_t tok_len;
        int cat; /* 0 = behavioral, 1 = obfuscation, 2 = persistence/ransom */
        double w;
        const char *desc;
    } rules[14] = {
        {{'/'^0x5A,'d'^0x5A,'e'^0x5A,'v'^0x5A,'/'^0x5A,'t'^0x5A,'c'^0x5A,'p'^0x5A,'/'^0x5A}, 9, 0, 0.55, "Reverse shell socket path"},
        {{'C'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'t'^0x5A,'e'^0x5A,'R'^0x5A,'e'^0x5A,'m'^0x5A,'o'^0x5A,'t'^0x5A,'e'^0x5A,'T'^0x5A,'h'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'d'^0x5A}, 18, 0, 0.50, "Remote process memory injection API"},
        {{'V'^0x5A,'i'^0x5A,'r'^0x5A,'t'^0x5A,'u'^0x5A,'a'^0x5A,'l'^0x5A,'A'^0x5A,'l'^0x5A,'l'^0x5A,'o'^0x5A,'c'^0x5A,'E'^0x5A,'x'^0x5A}, 14, 0, 0.45, "Cross-process allocation API"},
        {{'S'^0x5A,'e'^0x5A,'t'^0x5A,'W'^0x5A,'i'^0x5A,'n'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A,'H'^0x5A,'o'^0x5A,'o'^0x5A,'k'^0x5A,'E'^0x5A,'x'^0x5A}, 16, 0, 0.45, "Input/keylogger hook API"},
        {{'p'^0x5A,'o'^0x5A,'w'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'h'^0x5A,'e'^0x5A,'l'^0x5A,'l'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,'n'^0x5A,'c'^0x5A}, 15, 1, 0.55, "Encoded shell execution command"},
        {{'b'^0x5A,'a'^0x5A,'s'^0x5A,'e'^0x5A,'6'^0x5A,'4'^0x5A,' '^0x5A,'-'^0x5A,'d'^0x5A}, 9, 1, 0.35, "Base64 payload decoding"},
        {{'e'^0x5A,'v'^0x5A,'a'^0x5A,'l'^0x5A,'('^0x5A,'$'^0x5A,'('^0x5A}, 7, 1, 0.50, "Dynamic eval command execution"},
        {{'v'^0x5A,'s'^0x5A,'s'^0x5A,'a'^0x5A,'d'^0x5A,'m'^0x5A,'i'^0x5A,'n'^0x5A,' '^0x5A,'d'^0x5A,'e'^0x5A,'l'^0x5A,'e'^0x5A,'t'^0x5A,'e'^0x5A,' '^0x5A,'s'^0x5A,'h'^0x5A,'a'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A}, 23, 2, 0.70, "Shadow copy deletion indicator"},
        {{'/'^0x5A,'e'^0x5A,'t'^0x5A,'c'^0x5A,'/'^0x5A,'l'^0x5A,'d'^0x5A,'.'^0x5A,'s'^0x5A,'o'^0x5A,'.'^0x5A,'p'^0x5A,'r'^0x5A,'e'^0x5A,'l'^0x5A,'o'^0x5A,'a'^0x5A,'d'^0x5A}, 18, 2, 0.65, "System preload hijack path"},
        {{'C'^0x5A,'u'^0x5A,'r'^0x5A,'r'^0x5A,'e'^0x5A,'n'^0x5A,'t'^0x5A,'V'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'i'^0x5A,'o'^0x5A,'n'^0x5A,'\\'^0x5A,'R'^0x5A,'u'^0x5A,'n'^0x5A}, 18, 2, 0.55, "Startup persistence registry key"},
        {{'Y'^0x5A,'O'^0x5A,'U'^0x5A,'R'^0x5A,' '^0x5A,'F'^0x5A,'I'^0x5A,'L'^0x5A,'E'^0x5A,'S'^0x5A,' '^0x5A,'A'^0x5A,'R'^0x5A,'E'^0x5A,' '^0x5A,'E'^0x5A,'N'^0x5A,'C'^0x5A,'R'^0x5A,'Y'^0x5A,'P'^0x5A,'T'^0x5A,'E'^0x5A,'D'^0x5A}, 24, 2, 0.75, "Ransom note text marker"},
        {{'n'^0x5A,'c'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,' '^0x5A,'/'^0x5A,'b'^0x5A,'i'^0x5A,'n'^0x5A,'/'^0x5A}, 11, 0, 0.65, "Netcat reverse shell command"},
        {{'|'^0x5A,' '^0x5A,'b'^0x5A,'a'^0x5A,'s'^0x5A,'h'^0x5A}, 6, 0, 0.35, "Piped shell execution pattern"},
        {{'n'^0x5A,'o'^0x5A,'-'^0x5A,'p'^0x5A,'r'^0x5A,'e'^0x5A,'s'^0x5A,'e'^0x5A,'r'^0x5A,'v'^0x5A,'e'^0x5A,'-'^0x5A,'r'^0x5A,'o'^0x5A,'o'^0x5A,'t'^0x5A}, 16, 2, 0.75, "Destructive root wipe flag"}
    };

    for (size_t i = 0; i < 14; i++) {
        if (seen[i]) continue;
        char pat[48];
        decode_xor5a(rules[i].xor_tok, rules[i].tok_len, pat, sizeof(pat));
        if (nsa_memistr(buf, len, pat) != NULL) {
            seen[i] = true;
            hev->indicator_count++;
            if (rules[i].cat == 0) hev->behavioral_score += rules[i].w;
            else if (rules[i].cat == 1) hev->obfuscation_score += rules[i].w;
            else hev->persistence_score += rules[i].w;
            append_reason(reasons, reasons_sz, rules[i].desc);
        }
    }

    if (!seen[14] && len >= 16) {
        size_t run = 0;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] == 0x90U) {
                run++;
                if (run >= 16) {
                    seen[14] = true;
                    hev->indicator_count++;
                    hev->obfuscation_score += 0.50;
                    append_reason(reasons, reasons_sz, "NOP sled shellcode byte sequence");
                    break;
                }
            } else {
                run = 0;
            }
        }
    }
}

bool nsa_inspect_file(const char *filepath,
                      NsaScanSpeed speed,
                      bool force_full_hash,
                      const NsaAiThresholds *thresholds,
                      NsaDetectionResult *out_result) {
    if (!filepath || !out_result) return false;
    memset(out_result, 0, sizeof(*out_result));

    bool is_sym = false;
    if (!nsa_stat_regular_nofollow(filepath, &out_result->integrity.identity_before, &is_sym) || is_sym) {
        return false;
    }
    out_result->integrity.actual_file_size = out_result->integrity.identity_before.size_bytes;

    FILE *fp = fopen(filepath, "rb");
    if (!fp) return false;

    /* Allocate sliding window buffer: NSA_OVERLAP_SIZE + NSA_CHUNK_SIZE */
    uint8_t *win_buf = (uint8_t *)malloc(NSA_OVERLAP_SIZE + NSA_CHUNK_SIZE);
    if (!win_buf) {
        fclose(fp);
        return false;
    }
    memset(win_buf, 0, NSA_OVERLAP_SIZE);

    uint64_t analysis_limit = UINT64_MAX;
    if (speed == NSA_SPEED_FAST) {
        analysis_limit = 65536ULL;                /* 64 KB */
    } else if (speed == NSA_SPEED_BALANCED) {
        analysis_limit = 4ULL * 1024ULL * 1024ULL; /* 4 MB */
    }
    bool need_full_hash = (speed == NSA_SPEED_DEEP) || force_full_hash;

    NsaSha256Ctx sha_full;
    NsaSha256Ctx sha_partial;
    nsa_sha256_init(&sha_full);
    nsa_sha256_init(&sha_partial);

    uint64_t total_hist[256];
    memset(total_hist, 0, sizeof(total_hist));

    uint64_t bytes_read = 0;
    uint64_t bytes_inspected = 0;
    uint64_t bytes_hashed_full = 0;
    uint64_t bytes_hashed_partial = 0;
    double max_chunk_ent = 0.0;
    double min_chunk_ent = 8.0;
    size_t overlap_len = 0;
    size_t chunk_idx = 0;

    bool seen_rules[16];
    memset(seen_rules, 0, sizeof(seen_rules));

    for (;;) {
        if (g_nsa_cancelled) {
            break;
        }
        uint8_t *chunk = win_buf + NSA_OVERLAP_SIZE;
        size_t nread = fread(chunk, 1, NSA_CHUNK_SIZE, fp);
        if (nread == 0) {
            if (ferror(fp)) {
                out_result->integrity.read_error = true;
            }
            break;
        }

        bytes_read += (uint64_t)nread;

        if (chunk_idx == 0) {
            if (nread >= 4 && chunk[0] == 0x7f && chunk[1] == 'E' && chunk[2] == 'L' && chunk[3] == 'F') {
                out_result->format.is_elf = true;
            } else if (nread >= 2 && chunk[0] == 'M' && chunk[1] == 'Z') {
                out_result->format.is_pe = true;
            } else if (nread >= 4 &&
                       ((chunk[0] == 0xfe && chunk[1] == 0xed && chunk[2] == 0xfa && (chunk[3] == 0xce || chunk[3] == 0xcf)) ||
                        (chunk[0] == 0xcf && chunk[1] == 0xfa && chunk[2] == 0xed && chunk[3] == 0xfe))) {
                out_result->format.is_macho = true;
            } else if (nread >= 2 && chunk[0] == '#' && chunk[1] == '!') {
                out_result->format.is_shebang = true;
            } else if (nread >= 4 && chunk[0] == 'P' && chunk[1] == 'K' && chunk[2] == 0x03 && chunk[3] == 0x04) {
                out_result->format.is_zip_or_archive = true;
            } else if (nread >= 4 && chunk[0] == '%' && chunk[1] == 'P' && chunk[2] == 'D' && chunk[3] == 'F') {
                out_result->format.is_pdf = true;
            }
        }

        if (need_full_hash) {
            nsa_sha256_update(&sha_full, chunk, nread);
            bytes_hashed_full += (uint64_t)nread;
        }

        if (bytes_inspected < analysis_limit) {
            uint64_t rem = analysis_limit - bytes_inspected;
            size_t inspect_n = (nread <= rem) ? nread : (size_t)rem;

            nsa_sha256_update(&sha_partial, chunk, inspect_n);
            bytes_hashed_partial += (uint64_t)inspect_n;

            uint64_t chist[256];
            memset(chist, 0, sizeof(chist));
            for (size_t i = 0; i < inspect_n; i++) {
                total_hist[chunk[i]]++;
                chist[chunk[i]]++;
            }
            bytes_inspected += (uint64_t)inspect_n;

            if (inspect_n >= 256) {
                double cent = nsa_entropy_from_hist(chist, (uint64_t)inspect_n);
                if (cent > max_chunk_ent) max_chunk_ent = cent;
                if (cent < min_chunk_ent) min_chunk_ent = cent;
            }

            /* Scan across [previous overlap tail + current chunk] to catch split signatures */
            const uint8_t *win_ptr = chunk - overlap_len;
            size_t win_len = overlap_len + inspect_n;

            if (!out_result->signature.eicar_test_sig && detect_eicar_bytes(win_ptr, win_len)) {
                out_result->signature.matched = true;
                out_result->signature.eicar_test_sig = true;
                nsa_strlcpy(out_result->signature.detail,
                            "EICAR standard antivirus test signature",
                            sizeof(out_result->signature.detail));
                append_reason(out_result->reasons, sizeof(out_result->reasons),
                              out_result->signature.detail);
            }

            scan_window_heuristics(win_ptr, win_len,
                                   &out_result->heuristic,
                                   seen_rules,
                                   out_result->reasons, sizeof(out_result->reasons));

            /* Preserve up to NSA_OVERLAP_SIZE tail bytes for next iteration */
            size_t next_ov = (inspect_n < NSA_OVERLAP_SIZE) ? inspect_n : NSA_OVERLAP_SIZE;
            memmove(win_buf + (NSA_OVERLAP_SIZE - next_ov), chunk + (inspect_n - next_ov), next_ov);
            overlap_len = next_ov;
        }

        chunk_idx++;

        /* Stop reading early once analysis limit is satisfied unless full hash requested */
        if (!need_full_hash && bytes_inspected >= analysis_limit) {
            break;
        }
        if (nread < NSA_CHUNK_SIZE) {
            if (ferror(fp)) {
                out_result->integrity.read_error = true;
            }
            break;
        }
    }

    fclose(fp);
    free(win_buf);

    /* Post-scan file identity check to detect concurrent modification during scan */
    if (!nsa_stat_regular_nofollow(filepath, &out_result->integrity.identity_after, &is_sym) ||
        !nsa_identity_matches(&out_result->integrity.identity_before, &out_result->integrity.identity_after)) {
        out_result->integrity.modified_during_scan = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "File modified or replaced during inspection");
    }

    out_result->integrity.bytes_read = bytes_read;
    out_result->integrity.bytes_inspected = bytes_inspected;

    uint8_t digest[32];
    if (need_full_hash && !out_result->integrity.read_error && !g_nsa_cancelled &&
        bytes_read == out_result->integrity.actual_file_size) {
        nsa_sha256_final(&sha_full, digest);
        nsa_sha256_to_hex(digest, out_result->integrity.full_sha256);
        nsa_strlcpy(out_result->integrity.partial_sha256, out_result->integrity.full_sha256, 65);
        out_result->integrity.has_full_sha256 = true;
        out_result->integrity.bytes_hashed = bytes_hashed_full;

        if (is_known_bad_sha256(out_result->integrity.full_sha256)) {
            out_result->signature.matched = true;
            out_result->signature.known_hash_match = true;
            nsa_strlcpy(out_result->signature.detail,
                        "Known threat SHA-256 fingerprint match",
                        sizeof(out_result->signature.detail));
            append_reason(out_result->reasons, sizeof(out_result->reasons),
                          out_result->signature.detail);
        }
    } else {
        nsa_sha256_final(&sha_partial, digest);
        nsa_sha256_to_hex(digest, out_result->integrity.partial_sha256);
        out_result->integrity.full_sha256[0] = '\0';
        out_result->integrity.has_full_sha256 = false;
        out_result->integrity.bytes_hashed = bytes_hashed_partial;
    }

    /* If read error prevented complete inspection, bail out cleanly */
    if (out_result->integrity.read_error) {
        return false;
    }

    /* Module 3: Entropy evidence */
    double overall_ent = nsa_entropy_from_hist(total_hist, bytes_inspected);
    if (max_chunk_ent == 0.0) max_chunk_ent = overall_ent;
    if (min_chunk_ent > max_chunk_ent) min_chunk_ent = overall_ent;

    out_result->entropy.overall_entropy = overall_ent;
    out_result->entropy.max_chunk_entropy = max_chunk_ent;
    out_result->entropy.min_chunk_entropy = min_chunk_ent;

    double spike = 0.0;
    if (max_chunk_ent >= 7.35 && bytes_inspected >= 1024) {
        spike += (max_chunk_ent - 7.0) * 0.85;
    }
    if ((max_chunk_ent - min_chunk_ent) > 2.5 && max_chunk_ent >= 7.1) {
        spike += 0.35;
    }
    bool is_bin = (out_result->format.is_elf || out_result->format.is_pe || out_result->format.is_macho);
    if ((has_document_or_media_ext(filepath) || out_result->format.is_zip_or_archive) && !is_bin) {
        spike *= 0.25;
    }
    if (spike > 1.0) spike = 1.0;
    out_result->entropy.spike_score = spike;
    if (spike >= 0.55) {
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "High-entropy packed/encrypted section");
    }

    /* Module 2: Format & stealth evaluation */
    double fmt = 0.0;
    if (is_bin) {
        fmt = 0.25;
        if (has_document_or_media_ext(filepath)) {
            fmt = 0.95;
            out_result->format.extension_mismatch = true;
            append_reason(out_result->reasons, sizeof(out_result->reasons),
                          "Executable binary disguised with document/media extension");
        }
    } else if (out_result->format.is_shebang && has_document_or_media_ext(filepath)) {
        fmt = 0.80;
        out_result->format.extension_mismatch = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Executable script disguised with document/media extension");
    }
    out_result->format.format_risk = fmt;

    double stealth = 0.0;
    const char *base = nsa_basename(filepath);
    if (has_double_extension(base)) {
        stealth += 0.85;
        out_result->format.double_extension = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Double-extension masquerading filename");
    }
    if (base[0] == '.' && (is_bin || out_result->format.is_shebang)) {
        stealth += 0.45;
        out_result->format.hidden_executable = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Hidden dotfile executable");
    }
    if (stealth > 1.0) stealth = 1.0;

    if (out_result->heuristic.behavioral_score > 1.0) out_result->heuristic.behavioral_score = 1.0;
    if (out_result->heuristic.obfuscation_score > 1.0) out_result->heuristic.obfuscation_score = 1.0;
    if (out_result->heuristic.persistence_score > 1.0) out_result->heuristic.persistence_score = 1.0;

    /* Module 5: ML feature vector & inference */
    double features[NSA_NUM_FEATURES];
    features[0] = overall_ent / 8.0;
    features[1] = spike;
    features[2] = fmt;
    features[3] = out_result->heuristic.behavioral_score;
    features[4] = out_result->heuristic.obfuscation_score;
    features[5] = stealth;
    features[6] = out_result->heuristic.persistence_score;
    features[7] = out_result->signature.matched ? 1.0 : 0.0;

    if (!nsa_ai_predict(features, thresholds, &out_result->ml)) {
        return false;
    }

    /* Module 6: Central Risk Aggregation Layer */
    double det_score = 0.0;
    if (out_result->signature.matched) det_score += 98.0;
    if (out_result->format.extension_mismatch) det_score += 55.0;
    if (out_result->format.double_extension) det_score += 48.0;
    if (out_result->format.hidden_executable) det_score += 25.0;
    det_score += out_result->heuristic.behavioral_score * 45.0;
    det_score += out_result->heuristic.obfuscation_score * 40.0;
    det_score += out_result->heuristic.persistence_score * 50.0;
    det_score += spike * 35.0;
    if (det_score > 100.0) det_score = 100.0;
    out_result->heuristic_risk_score = det_score;

    double combined = (0.55 * det_score) + (0.45 * out_result->ml.ml_risk_score);
    if (out_result->signature.matched && combined < 98.0) {
        combined = 98.5;
    }
    if (combined > 100.0) combined = 100.0;
    out_result->aggregated_risk_score = combined;

    NsaAiThresholds th = thresholds ? *thresholds : nsa_ai_default_thresholds();
    if (!nsa_ai_validate_thresholds(&th)) th = nsa_ai_default_thresholds();

    /*
     * Single-indicator safeguard:
     * Unless an exact signature matched OR multiple independent signals agree
     * (or high-confidence format masquerading), cap a lone weak indicator at SUSPICIOUS.
     */
    int independent_signals = 0;
    if (out_result->signature.matched) independent_signals += 2;
    if (out_result->format.extension_mismatch || out_result->format.double_extension) independent_signals++;
    if (out_result->heuristic.indicator_count >= 1) independent_signals++;
    if (out_result->heuristic.indicator_count >= 2) independent_signals++;
    if (spike >= 0.55) independent_signals++;
    if (out_result->format.hidden_executable) independent_signals++;

    if (out_result->signature.matched ||
        (combined >= th.malicious_threshold && independent_signals >= 2)) {
        out_result->final_verdict = NSA_VERDICT_MALICIOUS;
    } else if (combined >= th.suspicious_threshold || independent_signals >= 1) {
        if (combined >= th.suspicious_threshold) {
            out_result->final_verdict = NSA_VERDICT_SUSPICIOUS;
        } else {
            out_result->final_verdict = NSA_VERDICT_CLEAN;
        }
    } else {
        out_result->final_verdict = NSA_VERDICT_CLEAN;
    }

    if (out_result->final_verdict != NSA_VERDICT_CLEAN && out_result->reasons[0] == '\0') {
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Multi-feature heuristic & neural risk threshold exceeded");
    }
    return true;
}
