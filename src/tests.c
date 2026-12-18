/*
 * Neural Security Agency - Secure
 * Comprehensive Pure-C Unit & Integration QA Suite
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "tests.h"
#include "detector.h"
#include "neural_ai.h"
#include "quarantine.h"
#include "scanner.h"
#include "sha256.h"

#define TEST_DIR ".nsa_qa_sandbox"

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            printf("  %s[FAIL]%s %s (line %d)\n", CLR_RED, CLR_RESET, (msg), __LINE__); \
            return 1; \
        } \
    } while (0)

static void remove_tree_recursive(const char *path) {
#if NSA_OS_WINDOWS
    char pat[NSA_MAX_PATH];
    if (!nsa_join_path(pat, sizeof(pat), path, "*")) return;
    WIN32_FIND_DATAA ffd;
    HANDLE h = FindFirstFileA(pat, &ffd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) continue;
            char sub[NSA_MAX_PATH];
            if (nsa_join_path(sub, sizeof(sub), path, ffd.cFileName)) {
                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    remove_tree_recursive(sub);
                } else {
                    SetFileAttributesA(sub, FILE_ATTRIBUTE_NORMAL);
                    _unlink(sub);
                }
            }
        } while (FindNextFileA(h, &ffd) != 0);
        FindClose(h);
    }
    _rmdir(path);
#else
    DIR *dp = opendir(path);
    if (!dp) {
        unlink(path);
        return;
    }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[NSA_MAX_PATH];
        if (nsa_join_path(sub, sizeof(sub), path, de->d_name)) {
            struct stat st;
            if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
                remove_tree_recursive(sub);
            } else {
                chmod(sub, 0600);
                unlink(sub);
            }
        }
    }
    closedir(dp);
    rmdir(path);
#endif
}

static void qa_cleanup(void) {
    remove_tree_recursive(TEST_DIR);
}

static int test_sha256_comprehensive(void) {
    char hex[65];

    /* 1. Empty vector */
    nsa_sha256_bytes((const uint8_t *)"", 0, hex);
    TEST_ASSERT(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
                "SHA-256 empty vector");

    /* 2. "abc" */
    nsa_sha256_bytes((const uint8_t *)"abc", 3, hex);
    TEST_ASSERT(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                "SHA-256 'abc' vector");

    /* 3. NIST multi-block 448-bit test vector */
    const char *mb = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    nsa_sha256_bytes((const uint8_t *)mb, strlen(mb), hex);
    TEST_ASSERT(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
                "SHA-256 448-bit multi-block vector");

    /* 4. NIST 1,000,000 'a's large-input streaming vector */
    NsaSha256Ctx ctx;
    nsa_sha256_init(&ctx);
    uint8_t block[1000];
    memset(block, 'a', sizeof(block));
    for (int i = 0; i < 1000; i++) {
        nsa_sha256_update(&ctx, block, sizeof(block));
    }
    uint8_t digest[32];
    nsa_sha256_final(&ctx, digest);
    nsa_sha256_to_hex(digest, hex);
    TEST_ASSERT(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0,
                "SHA-256 1,000,000 'a's vector");

    printf("  %s[PASS]%s SHA-256 NIST vectors (empty, abc, multi-block, 1M stream)\n", CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_entropy_and_ai_math(void) {
    uint64_t hist[256];
    memset(hist, 0, sizeof(hist));
    hist[0] = 1024;
    TEST_ASSERT(fabs(nsa_entropy_from_hist(hist, 1024) - 0.0) < 1e-6, "Zero entropy");

    for (int i = 0; i < 256; i++) hist[i] = 4;
    TEST_ASSERT(fabs(nsa_entropy_from_hist(hist, 1024) - 8.0) < 1e-6, "Max 8.0 entropy");

    /* Numerical validation: reject NaN/Inf features */
    double bad_f[NSA_NUM_FEATURES] = {0};
    bad_f[0] = NAN;
    NsaMlPrediction pred;
    TEST_ASSERT(!nsa_ai_predict(bad_f, NULL, &pred), "Reject NaN input in MLP");

    bad_f[0] = INFINITY;
    TEST_ASSERT(!nsa_ai_predict(bad_f, NULL, &pred), "Reject Inf input in MLP");

    /* Threshold validation */
    NsaAiThresholds bad_th = { 80.0, 50.0 };
    TEST_ASSERT(!nsa_ai_validate_thresholds(&bad_th), "Reject inverted thresholds");

    printf("  %s[PASS]%s Entropy & AI numerical stability checks\n", CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_path_and_integer_validation(void) {
    char small[12];
    TEST_ASSERT(!nsa_join_path(small, sizeof(small), "/some/long/dir", "file.txt"),
                "Detect path truncation cleanly");

    TEST_ASSERT(!nsa_validate_path_str(""), "Reject empty path");
    TEST_ASSERT(!nsa_validate_path_str("bad\npath"), "Reject control char in path");
    TEST_ASSERT(nsa_validate_path_str("/tmp/ok_file.txt"), "Accept valid path");

    uint64_t v = 0;
    TEST_ASSERT(!nsa_parse_u64("0", false, &v), "Reject zero ID");
    TEST_ASSERT(!nsa_parse_u64("-5", false, &v), "Reject negative ID");
    TEST_ASSERT(!nsa_parse_u64("123abc", false, &v), "Reject trailing junk");
    TEST_ASSERT(nsa_parse_u64("42", false, &v) && v == 42ULL, "Accept valid ID");

    printf("  %s[PASS]%s Path truncation, path validation, and strict integer parsing\n", CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_detection_edge_cases(void) {
    nsa_mkdir(TEST_DIR);

    char empty_p[NSA_MAX_PATH];
    char clean_p[NSA_MAX_PATH];
    char boundary_p[NSA_MAX_PATH];
    char large_p[NSA_MAX_PATH];
    char mismatch_p[NSA_MAX_PATH];
    char dbl_ext_p[NSA_MAX_PATH];
    char eicar_p[NSA_MAX_PATH];
    char perm_p[NSA_MAX_PATH];
    char sym_p[NSA_MAX_PATH];

    nsa_join_path(empty_p, sizeof(empty_p), TEST_DIR, "empty.txt");
    nsa_join_path(clean_p, sizeof(clean_p), TEST_DIR, "clean.c");
    nsa_join_path(boundary_p, sizeof(boundary_p), TEST_DIR, "boundary_split.sh");
    nsa_join_path(large_p, sizeof(large_p), TEST_DIR, "large_clean.bin");
    nsa_join_path(mismatch_p, sizeof(mismatch_p), TEST_DIR, "report.pdf");
    nsa_join_path(dbl_ext_p, sizeof(dbl_ext_p), TEST_DIR, "invoice.pdf.exe");
    nsa_join_path(eicar_p, sizeof(eicar_p), TEST_DIR, "eicar.com");
    nsa_join_path(perm_p, sizeof(perm_p), TEST_DIR, "locked.txt");
    nsa_join_path(sym_p, sizeof(sym_p), TEST_DIR, "link_to_clean");

    /* 1. Empty 0-byte file */
    FILE *fp = fopen(empty_p, "wb");
    TEST_ASSERT(fp != NULL, "Create empty file");
    fclose(fp);

    /* 2. Clean C file */
    fp = fopen(clean_p, "wb");
    TEST_ASSERT(fp != NULL, "Create clean C file");
    fprintf(fp, "#include <stdio.h>\nint main(void) { return 0; }\n");
    fclose(fp);

    /* 3. Chunk-boundary split pattern: place EICAR right across byte 65536! */
    fp = fopen(boundary_p, "wb");
    TEST_ASSERT(fp != NULL, "Create chunk-boundary test file");
    uint8_t *pad = (uint8_t *)calloc(1, 65520);
    TEST_ASSERT(pad != NULL, "Allocate boundary padding");
    memset(pad, 'A', 65520);
    fwrite(pad, 1, 65520, fp);
    free(pad);
    static const uint8_t eicar_xor[68] = {
        'X'^0x5A,'5'^0x5A,'O'^0x5A,'!'^0x5A,'P'^0x5A,'%'^0x5A,'@'^0x5A,'A'^0x5A,'P'^0x5A,'['^0x5A,
        '4'^0x5A,'\\'^0x5A,'P'^0x5A,'Z'^0x5A,'X'^0x5A,'5'^0x5A,'4'^0x5A,'('^0x5A,'P'^0x5A,'^'^0x5A,
        ')'^0x5A,'7'^0x5A,'C'^0x5A,'C'^0x5A,')'^0x5A,'7'^0x5A,'}'^0x5A,'$'^0x5A,'E'^0x5A,'I'^0x5A,
        'C'^0x5A,'A'^0x5A,'R'^0x5A,'-'^0x5A,'S'^0x5A,'T'^0x5A,'A'^0x5A,'N'^0x5A,'D'^0x5A,'A'^0x5A,
        'R'^0x5A,'D'^0x5A,'-'^0x5A,'A'^0x5A,'N'^0x5A,'T'^0x5A,'I'^0x5A,'V'^0x5A,'I'^0x5A,'R'^0x5A,
        'U'^0x5A,'S'^0x5A,'-'^0x5A,'T'^0x5A,'E'^0x5A,'S'^0x5A,'T'^0x5A,'-'^0x5A,'F'^0x5A,'I'^0x5A,
        'L'^0x5A,'E'^0x5A,'!'^0x5A,'$'^0x5A,'H'^0x5A,'+'^0x5A,'H'^0x5A,'*'^0x5A
    };
    for (size_t i = 0; i < sizeof(eicar_xor); i++) fputc(eicar_xor[i] ^ 0x5A, fp);
    fclose(fp);

    /* 4. Large clean file (200 KB) to verify Fast vs Deep hash & byte limits */
    fp = fopen(large_p, "wb");
    TEST_ASSERT(fp != NULL, "Create 200KB clean file");
    for (int i = 0; i < 200 * 1024; i++) fputc('B', fp);
    fclose(fp);

    /* 5. Format mismatch (ELF inside .pdf) */
    fp = fopen(mismatch_p, "wb");
    TEST_ASSERT(fp != NULL, "Create disguised ELF");
    uint8_t elf[64];
    memset(elf, 0x20, sizeof(elf));
    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    fwrite(elf, 1, sizeof(elf), fp);
    fclose(fp);

    /* 6. Double extension + behavioral indicator */
    fp = fopen(dbl_ext_p, "wb");
    TEST_ASSERT(fp != NULL, "Create double-extension file");
    const uint8_t beh_xor[] = {
        'v'^0x5A,'s'^0x5A,'s'^0x5A,'a'^0x5A,'d'^0x5A,'m'^0x5A,'i'^0x5A,'n'^0x5A,' '^0x5A,
        'd'^0x5A,'e'^0x5A,'l'^0x5A,'e'^0x5A,'t'^0x5A,'e'^0x5A,' '^0x5A,'s'^0x5A,'h'^0x5A,'a'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A
    };
    for (size_t i = 0; i < sizeof(beh_xor); i++) fputc(beh_xor[i] ^ 0x5A, fp);
    fclose(fp);

    /* 7. Standalone EICAR */
    fp = fopen(eicar_p, "wb");
    TEST_ASSERT(fp != NULL, "Create EICAR file");
    for (size_t i = 0; i < sizeof(eicar_xor); i++) fputc(eicar_xor[i] ^ 0x5A, fp);
    fclose(fp);

    /* Verify Fast mode stops reading early and sets has_full_sha256 == false on 200KB file */
    NsaAiThresholds th = nsa_ai_default_thresholds();
    NsaDetectionResult r_fast, r_deep;
    TEST_ASSERT(nsa_inspect_file(large_p, NSA_SPEED_FAST, false, &th, &r_fast), "Fast inspect 200KB");
    TEST_ASSERT(r_fast.final_verdict == NSA_VERDICT_CLEAN, "200KB clean file is CLEAN");
    TEST_ASSERT(r_fast.integrity.actual_file_size == 204800ULL, "Actual size reported accurately");
    TEST_ASSERT(r_fast.integrity.bytes_inspected == 65536ULL, "Fast mode stops at 64KB");
    TEST_ASSERT(!r_fast.integrity.has_full_sha256, "Fast mode marks partial hash, not full SHA-256");

    TEST_ASSERT(nsa_inspect_file(large_p, NSA_SPEED_DEEP, false, &th, &r_deep), "Deep inspect 200KB");
    TEST_ASSERT(r_deep.integrity.has_full_sha256, "Deep mode computes complete SHA-256");
    TEST_ASSERT(r_deep.integrity.bytes_inspected == 204800ULL, "Deep mode inspects entire 200KB");

    /* Verify chunk-boundary detection catches EICAR split across 65536 */
    NsaDetectionResult r_bound;
    TEST_ASSERT(nsa_inspect_file(boundary_p, NSA_SPEED_DEEP, false, &th, &r_bound), "Inspect boundary file");
    TEST_ASSERT(r_bound.final_verdict == NSA_VERDICT_MALICIOUS, "Detect pattern crossing 64KB chunk boundary");

    /* Verify empty file */
    NsaDetectionResult r_empty;
    TEST_ASSERT(nsa_inspect_file(empty_p, NSA_SPEED_DEEP, false, &th, &r_empty), "Inspect empty file");
    TEST_ASSERT(r_empty.final_verdict == NSA_VERDICT_CLEAN, "Empty file is CLEAN");
    TEST_ASSERT(r_empty.integrity.has_full_sha256, "Empty file has full SHA-256");

#if !NSA_OS_WINDOWS
    /* Permission & symlink tests on POSIX */
    fp = fopen(perm_p, "wb");
    TEST_ASSERT(fp != NULL, "Create permission test file");
    fprintf(fp, "secret\n");
    fclose(fp);
    chmod(perm_p, 0000);

    TEST_ASSERT(symlink("clean.c", sym_p) == 0, "Create symlink in sandbox");
#endif

    /* Full directory custom scan on sandbox */
    NsaScanOptions opts = {
        .level = NSA_LEVEL_CUSTOM,
        .speed = NSA_SPEED_DEEP,
        .custom_path = TEST_DIR,
        .force_full_hash = false,
        .quiet = true,
        .thresholds = th
    };
    NsaScanReport rep;
    TEST_ASSERT(nsa_run_scan(&opts, &rep), "Sandbox custom deep scan succeeds");
#if !NSA_OS_WINDOWS
    TEST_ASSERT(rep.skipped_symlinks >= 1, "Symlink skipped safely without following");
    /* If running as root (uid=0), chmod 0000 may still be readable by root; check accordingly */
    if (geteuid() != 0) {
        TEST_ASSERT(rep.files_skipped >= 2, "Unreadable file and symlink skipped");
    }
#endif
    /* Clean: empty.txt, clean.c, large_clean.bin (+ maybe locked.txt if root). Threats: boundary_split.sh, report.pdf, invoice.pdf.exe, eicar.com */
    TEST_ASSERT(rep.count == 4, "Exactly 4 threat fixtures flagged; clean files stayed CLEAN");

    /* Verify non-destructive guarantee */
    fp = fopen(eicar_p, "rb");
    TEST_ASSERT(fp != NULL, "Non-destructive scan preserved EICAR file");
    fclose(fp);

    nsa_report_free(&rep);
    printf("  %s[PASS]%s Detection edge cases (empty, 200KB fast/deep, 64KB boundary, symlinks, non-destructive)\n",
           CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_quarantine_transactions_and_recovery(void) {
    /* Verify quarantine, overwrite protection, TOCTOU rejection, manifest recovery, and restore */
    char target_p[NSA_MAX_PATH];
    nsa_join_path(target_p, sizeof(target_p), TEST_DIR, "q_sample.sh");

    FILE *fp = fopen(target_p, "wb");
    TEST_ASSERT(fp != NULL, "Create quarantine test sample");
    fprintf(fp, "#!/bin/sh\necho harmless_qa_payload\n");
    fclose(fp);

    char orig_sha[65];
    TEST_ASSERT(nsa_sha256_file(target_p, orig_sha, NULL), "Compute original SHA-256");

    NsaFileIdentity id;
    bool is_sym = false;
    TEST_ASSERT(nsa_stat_regular_nofollow(target_p, &id, &is_sym), "Capture file identity");

    /* TOCTOU check: passing mismatched size must abort quarantine without deleting file */
    NsaFileIdentity bad_id = id;
    bad_id.size_bytes += 99;
    uint64_t qid = 0;
    char err[128];
    TEST_ASSERT(!nsa_quarantine_file_tx(target_p, &bad_id, 88.0, &qid, err, sizeof(err)),
                "TOCTOU mismatch aborts quarantine");
    fp = fopen(target_p, "rb");
    TEST_ASSERT(fp != NULL, "Original file preserved on TOCTOU abort");
    fclose(fp);

    /* Valid transaction quarantine */
    TEST_ASSERT(nsa_quarantine_file_tx(target_p, &id, 88.0, &qid, err, sizeof(err)),
                "Transaction quarantine succeeds");
    TEST_ASSERT(qid != 0, "Valid non-zero quarantine ID assigned");
    fp = fopen(target_p, "rb");
    TEST_ASSERT(fp == NULL, "Original removed only after vault + manifest commit");

    /* Verify vault integrity */
    size_t vok = 0, vbad = 0;
    TEST_ASSERT(nsa_quarantine_verify_all(&vok, &vbad) && vok >= 1 && vbad == 0,
                "Quarantine vault SHA-256 integrity verified");

    /* Invalid ID restore rejected */
    TEST_ASSERT(!nsa_quarantine_restore_ex(0, false, err, sizeof(err)), "Reject ID 0 restore");
    TEST_ASSERT(!nsa_quarantine_restore_ex(999999999999ULL, false, err, sizeof(err)), "Reject unknown ID");

    /* Destination conflict protection: place decoy file at target_p and confirm restore refuses overwrite */
    fp = fopen(target_p, "wb");
    TEST_ASSERT(fp != NULL, "Create destination conflict decoy");
    fprintf(fp, "important user file\n");
    fclose(fp);
    TEST_ASSERT(!nsa_quarantine_restore_ex(qid, false, err, sizeof(err)),
                "Restore refuses to overwrite existing file");
    nsa_delete_file_safe(target_p);

    /* Test manifest crash recovery: quarantine a second file so manifest.bak exists, then delete manifest.dat */
    char second_p[NSA_MAX_PATH];
    nsa_join_path(second_p, sizeof(second_p), TEST_DIR, "q_second.sh");
    fp = fopen(second_p, "wb");
    TEST_ASSERT(fp != NULL, "Create second quarantine file");
    fprintf(fp, "#!/bin/sh\necho second\n");
    fclose(fp);
    uint64_t qid2 = 0;
    TEST_ASSERT(nsa_quarantine_file_tx(second_p, NULL, 75.0, &qid2, err, sizeof(err)),
                "Second quarantine creates manifest.bak");

    /* Simulate crash losing manifest.dat: manifest.bak still recovers qid! */
    char mpath[NSA_MAX_PATH];
    nsa_join_path(mpath, sizeof(mpath), NSA_QUARANTINE_DIR, "manifest.dat");
    nsa_delete_file_safe(mpath);

    TEST_ASSERT(nsa_quarantine_restore_ex(qid, false, err, sizeof(err)),
                "Restore succeeds via manifest.bak crash recovery");
    char restored_sha[65];
    TEST_ASSERT(nsa_sha256_file(target_p, restored_sha, NULL), "Hash restored file");
    TEST_ASSERT(strcmp(restored_sha, orig_sha) == 0, "Restored SHA-256 matches original");

    /* Clean up second test item from vault via purge */
    nsa_quarantine_purge(qid2, err, sizeof(err));

    printf("  %s[PASS]%s Quarantine transactions, TOCTOU guard, overwrite safety, & manifest recovery\n",
           CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_model_fp_fn_evaluation(void) {
    /* Evaluate baseline heuristic MLP on inert labeled feature vectors (FP/FN audit) */
    struct {
        double f[NSA_NUM_FEATURES];
        NsaThreatVerdict expected_min;
        NsaThreatVerdict expected_max;
        const char *label;
    } dataset[] = {
        {{0.45, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00}, NSA_VERDICT_CLEAN, NSA_VERDICT_CLEAN, "Benign text"},
        {{0.72, 0.00, 0.25, 0.00, 0.00, 0.00, 0.00, 0.00}, NSA_VERDICT_CLEAN, NSA_VERDICT_CLEAN, "Normal compiled ELF"},
        {{0.75, 0.65, 0.00, 0.35, 0.50, 0.00, 0.00, 0.00}, NSA_VERDICT_SUSPICIOUS, NSA_VERDICT_MALICIOUS, "Packed obfuscated script"},
        {{0.55, 0.00, 0.95, 0.55, 0.00, 0.85, 0.70, 0.00}, NSA_VERDICT_MALICIOUS, NSA_VERDICT_MALICIOUS, "Disguised ransomware dropper"},
        {{0.40, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 1.00}, NSA_VERDICT_MALICIOUS, NSA_VERDICT_MALICIOUS, "Exact signature match"}
    };

    NsaAiThresholds th = nsa_ai_default_thresholds();
    size_t total = sizeof(dataset) / sizeof(dataset[0]);
    for (size_t i = 0; i < total; i++) {
        NsaMlPrediction pred;
        TEST_ASSERT(nsa_ai_predict(dataset[i].f, &th, &pred), "MLP prediction valid");
        TEST_ASSERT(pred.ml_verdict >= dataset[i].expected_min &&
                    pred.ml_verdict <= dataset[i].expected_max,
                    dataset[i].label);
    }

    printf("  %s[PASS]%s Model FP/FN fixture evaluation (%zu/%zu cases within expected bounds)\n",
           CLR_GREEN, CLR_RESET, total, total);
    return 0;
}

int nsa_run_self_tests(void) {
    printf("\n%s=== Neural Security Agency - Secure QA & Security Test Suite ===%s\n",
           CLR_BOLD, CLR_RESET);

    qa_cleanup();

    int failures = 0;
    failures += test_sha256_comprehensive();
    failures += test_entropy_and_ai_math();
    failures += test_path_and_integer_validation();
    failures += test_detection_edge_cases();
    failures += test_quarantine_transactions_and_recovery();
    failures += test_model_fp_fn_evaluation();

    qa_cleanup();

    if (failures == 0) {
        printf("%s[ALL TESTS PASSED]%s\n", CLR_GREEN, CLR_RESET);
    } else {
        printf("%s[%d TEST(S) FAILED]%s\n", CLR_RED, failures, CLR_RESET);
    }
    return failures;
}
