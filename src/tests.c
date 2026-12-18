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

    /* Verify benign high-entropy CAB & DLL do not trigger false positives */
    char cab_p[NSA_MAX_PATH], dll_p[NSA_MAX_PATH], dup_dir[NSA_MAX_PATH], eicar_dup_p[NSA_MAX_PATH];
    nsa_join_path(cab_p, sizeof(cab_p), TEST_DIR, "sdk_installer.cab");
    nsa_join_path(dll_p, sizeof(dll_p), TEST_DIR, "bass.dll");
    nsa_join_path(dup_dir, sizeof(dup_dir), TEST_DIR, "is-copy.tmp");
    nsa_mkdir(dup_dir);
    nsa_join_path(eicar_dup_p, sizeof(eicar_dup_p), dup_dir, "eicar_copy.com");

    uint8_t *rnd_buf = (uint8_t *)malloc(16384);
    TEST_ASSERT(rnd_buf != NULL, "Allocate deterministic high-entropy buffer");
    uint32_t lcg = 0x13579BDFU;
    for (size_t i = 0; i < 16384; i++) {
        lcg = lcg * 1664525U + 1013904223U;
        rnd_buf[i] = (uint8_t)(lcg >> 24);
    }

    fp = fopen(cab_p, "wb");
    TEST_ASSERT(fp != NULL, "Create high-entropy CAB fixture");
    rnd_buf[0] = 'M'; rnd_buf[1] = 'S'; rnd_buf[2] = 'C'; rnd_buf[3] = 'F';
    fwrite(rnd_buf, 1, 16384, fp);
    fclose(fp);

    fp = fopen(dll_p, "wb");
    TEST_ASSERT(fp != NULL, "Create high-entropy benign DLL fixture");
    rnd_buf[0] = 'M'; rnd_buf[1] = 'Z';
    fwrite(rnd_buf, 1, 16384, fp);
    fclose(fp);
    free(rnd_buf);

    NsaDetectionResult r_cab, r_dll;
    TEST_ASSERT(nsa_inspect_file(cab_p, NSA_SPEED_BALANCED, false, &th, &r_cab), "Inspect high-entropy CAB");
    TEST_ASSERT(r_cab.final_verdict == NSA_VERDICT_CLEAN, "High-entropy CAB stays CLEAN");
    TEST_ASSERT(nsa_inspect_file(dll_p, NSA_SPEED_BALANCED, false, &th, &r_dll), "Inspect high-entropy benign DLL");
    TEST_ASSERT(r_dll.final_verdict == NSA_VERDICT_CLEAN, "High-entropy DLL without malicious APIs stays CLEAN");

    /* Duplicate EICAR copy in subfolder must collapse into duplicate_count instead of inflating threats_count */
    fp = fopen(eicar_dup_p, "wb");
    TEST_ASSERT(fp != NULL, "Create duplicate EICAR fixture");
    for (size_t i = 0; i < sizeof(eicar_xor); i++) fputc(eicar_xor[i] ^ 0x5A, fp);
    fclose(fp);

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
    /* Clean: empty.txt, clean.c, large_clean.bin, sdk_installer.cab, bass.dll. Unique threats: boundary_split.sh, report.pdf, invoice.pdf.exe, eicar.com (+1 duplicate copy collapsed) */
    TEST_ASSERT(rep.count == 4, "Exactly 4 unique threat fixtures flagged; CAB/DLL stay CLEAN & duplicates collapse");
    TEST_ASSERT(rep.duplicate_findings_skipped == 1, "Duplicate identical threat collapsed into single unique finding");

    /* Verify non-destructive guarantee */
    fp = fopen(eicar_p, "rb");
    TEST_ASSERT(fp != NULL, "Non-destructive scan preserved EICAR file");
    fclose(fp);

    nsa_report_free(&rep);
    printf("  %s[PASS]%s Detection edge cases (empty, 200KB fast/deep, 64KB boundary, CAB/DLL FP immunity, dedup, symlinks)\n",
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

static int test_compiled_x86_arm_and_archive_detection(void) {
    nsa_mkdir(TEST_DIR);
    NsaAiThresholds th = nsa_ai_default_thresholds();

    /* 1. Clean compiled ELF x86_64 & ELF ARM64 (AArch64) with 16-byte 0x90 alignment padding & 1 dual-use token */
    char clean_elf_x64[NSA_MAX_PATH], clean_elf_arm64[NSA_MAX_PATH];
    nsa_join_path(clean_elf_x64, sizeof(clean_elf_x64), TEST_DIR, "tool_x86_64.elf");
    nsa_join_path(clean_elf_arm64, sizeof(clean_elf_arm64), TEST_DIR, "tool_arm64.elf");

    {
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        buf[0] = 0x7F; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
        buf[4] = 2; /* ELF64 */
        buf[5] = 1; /* Little-endian */
        buf[18] = 62; buf[19] = 0; /* EM_X86_64 */
        /* 16 bytes of 0x90 compiler function alignment padding (must NOT FP!) */
        memset(buf + 80, 0x90, 16);
        /* Single dual-use token without corroboration (must NOT FP!) */
        memcpy(buf + 120, "VirtualAllocEx", 14);
        FILE *fp = fopen(clean_elf_x64, "wb");
        TEST_ASSERT(fp != NULL, "Create clean ELF x86_64 fixture");
        fwrite(buf, 1, sizeof(buf), fp);
        fclose(fp);

        NsaDetectionResult rx64;
        TEST_ASSERT(nsa_inspect_file(clean_elf_x64, NSA_SPEED_BALANCED, false, &th, &rx64), "Inspect ELF x86_64");
        TEST_ASSERT(strcmp(rx64.format.arch, "ELF x86_64") == 0, "Identify ELF x86_64 architecture");
        TEST_ASSERT(rx64.final_verdict == NSA_VERDICT_CLEAN, "Clean compiled x86_64 ELF stays CLEAN");
    }

    {
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        buf[0] = 0x7F; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
        buf[4] = 2; buf[5] = 1;
        buf[18] = 183; buf[19] = 0; /* EM_AARCH64 */
        buf[32] = 64; /* e_phoff = 64 */
        buf[54] = 56; /* e_phentsize = 56 */
        buf[56] = 1;  /* e_phnum = 1 */
        /* PT_LOAD (1) with PF_R | PF_X (5) - normal non-writable code segment */
        buf[64] = 1; buf[68] = 5;
        FILE *fp = fopen(clean_elf_arm64, "wb");
        TEST_ASSERT(fp != NULL, "Create clean ELF ARM64 fixture");
        fwrite(buf, 1, sizeof(buf), fp);
        fclose(fp);

        NsaDetectionResult rarm;
        TEST_ASSERT(nsa_inspect_file(clean_elf_arm64, NSA_SPEED_BALANCED, false, &th, &rarm), "Inspect ELF ARM64");
        TEST_ASSERT(strcmp(rarm.format.arch, "ELF ARM64 (AArch64)") == 0, "Identify ELF ARM64 architecture");
        TEST_ASSERT(!rarm.format.has_wx_section, "Normal ARM64 PT_LOAD R+X is not W^X");
        TEST_ASSERT(rarm.final_verdict == NSA_VERDICT_CLEAN, "Clean compiled ARM64 ELF stays CLEAN");
    }

    /* 2. Malicious compiled PE x86 with UTF-16LE encoded threat string + W^X section */
    char mal_pe_x86[NSA_MAX_PATH];
    nsa_join_path(mal_pe_x86, sizeof(mal_pe_x86), TEST_DIR, "dropper_x86.exe");
    {
        uint8_t pe[512];
        memset(pe, 0, sizeof(pe));
        pe[0] = 'M'; pe[1] = 'Z';
        pe[0x3C] = 0x80; /* e_lfanew = 0x80 */
        pe[0x80] = 'P'; pe[0x81] = 'E';
        pe[0x84] = 0x4C; pe[0x85] = 0x01; /* IMAGE_FILE_MACHINE_I386 (x86) */
        pe[0x86] = 1; /* NumberOfSections = 1 */
        pe[0x94] = 0xE0; /* SizeOfOptionalHeader = 224 */
        pe[0x98] = 0x0B; pe[0x99] = 0x01; /* PE32 magic */
        /* Section header at 0x80 + 24 + 224 = 0x178 */
        memcpy(pe + 0x178, "UPX0\0\0\0\0", 8);
        /* Characteristics: MEM_WRITE (0x80000000) | MEM_EXECUTE (0x20000000) */
        pe[0x178 + 39] = 0xA0;
        /* UTF-16LE "powershell -enc" inside compiled PE (XOR-decoded at test time) */
        static const uint8_t ps_xor[15] = {
            'p'^0x5A,'o'^0x5A,'w'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'h'^0x5A,'e'^0x5A,
            'l'^0x5A,'l'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,'n'^0x5A,'c'^0x5A
        };
        for (size_t i = 0; i < 15; i++) {
            pe[0x1B0 + i * 2U] = (uint8_t)(ps_xor[i] ^ 0x5A);
            pe[0x1B0 + i * 2U + 1U] = 0x00;
        }
        FILE *fp = fopen(mal_pe_x86, "wb");
        TEST_ASSERT(fp != NULL, "Create malicious compiled PE x86 fixture");
        fwrite(pe, 1, sizeof(pe), fp);
        fclose(fp);

        NsaDetectionResult rpe;
        TEST_ASSERT(nsa_inspect_file(mal_pe_x86, NSA_SPEED_BALANCED, false, &th, &rpe), "Inspect PE x86");
        TEST_ASSERT(strcmp(rpe.format.arch, "PE x86 (32-bit)") == 0, "Identify PE x86 architecture");
        TEST_ASSERT(rpe.format.has_wx_section, "Detect W^X section in PE");
        TEST_ASSERT(rpe.final_verdict == NSA_VERDICT_MALICIOUS, "Catch UTF-16LE + W^X compiled PE malware");
    }

    /* 3. Malicious compiled ARM64 ELF with W^X + ARM64 NOP sled */
    char mal_arm64[NSA_MAX_PATH];
    nsa_join_path(mal_arm64, sizeof(mal_arm64), TEST_DIR, "implant_arm64.elf");
    {
        uint8_t elf[256];
        memset(elf, 0, sizeof(elf));
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; elf[5] = 1;
        elf[18] = 183; elf[19] = 0; /* EM_AARCH64 */
        elf[32] = 64; elf[54] = 56; elf[56] = 1;
        elf[64] = 1; elf[68] = 7; /* PT_LOAD with PF_R | PF_W | PF_X */
        for (int i = 0; i < 10; i++) {
            size_t off = 128U + (size_t)i * 4U;
            elf[off] = 0x1F; elf[off + 1] = 0x20; elf[off + 2] = 0x03; elf[off + 3] = 0xD5;
        }
        FILE *fp = fopen(mal_arm64, "wb");
        TEST_ASSERT(fp != NULL, "Create malicious ARM64 ELF fixture");
        fwrite(elf, 1, sizeof(elf), fp);
        fclose(fp);

        NsaDetectionResult rmarm;
        TEST_ASSERT(nsa_inspect_file(mal_arm64, NSA_SPEED_BALANCED, false, &th, &rmarm), "Inspect malicious ARM64 ELF");
        TEST_ASSERT(rmarm.format.has_wx_section, "Detect W^X in ARM64 ELF");
        TEST_ASSERT(rmarm.final_verdict == NSA_VERDICT_MALICIOUS, "Catch ARM64 W^X + NOP sled malware");
    }

    /* 4. ZIP archives: clean DEFLATE ZIP vs DEFLATE-compressed EICAR ZIP & disguised .pdf.exe ZIP */
    char clean_zip[NSA_MAX_PATH], eicar_zip[NSA_MAX_PATH], masquerade_zip[NSA_MAX_PATH];
    nsa_join_path(clean_zip, sizeof(clean_zip), TEST_DIR, "clean_docs.zip");
    nsa_join_path(eicar_zip, sizeof(eicar_zip), TEST_DIR, "infected_deflate.zip");
    nsa_join_path(masquerade_zip, sizeof(masquerade_zip), TEST_DIR, "invoice_archive.zip");

    /* Helper raw stored-block DEFLATE writer inside ZIP Local File Header (method=8, stored deflate block) */
    {
        const char *doc = "Quarterly financial summary: 100% clean ASCII document.\n";
        size_t dlen = strlen(doc);
        /* Build valid RFC 1951 stored DEFLATE block: bfinal=1,btype=0 (0x01), len, ~len, payload */
        uint8_t defl[128];
        defl[0] = 0x01;
        defl[1] = (uint8_t)(dlen & 0xFFU); defl[2] = (uint8_t)((dlen >> 8) & 0xFFU);
        uint16_t ndlen = (uint16_t)(dlen ^ 0xFFFFU);
        defl[3] = (uint8_t)(ndlen & 0xFFU); defl[4] = (uint8_t)((ndlen >> 8) & 0xFFU);
        memcpy(defl + 5, doc, dlen);
        size_t comp_sz = 5U + dlen;

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        lfh[0] = 'P'; lfh[1] = 'K'; lfh[2] = 0x03; lfh[3] = 0x04;
        lfh[4] = 20; lfh[8] = 8; /* method 8 = DEFLATE */
        lfh[18] = (uint8_t)comp_sz;
        lfh[22] = (uint8_t)dlen;
        lfh[26] = 10; /* "readme.txt" */

        FILE *fp = fopen(clean_zip, "wb");
        TEST_ASSERT(fp != NULL, "Create clean DEFLATE ZIP");
        fwrite(lfh, 1, sizeof(lfh), fp);
        fwrite("readme.txt", 1, 10, fp);
        fwrite(defl, 1, comp_sz, fp);
        fclose(fp);

        NsaDetectionResult rcz;
        TEST_ASSERT(nsa_inspect_file(clean_zip, NSA_SPEED_BALANCED, false, &th, &rcz), "Inspect clean ZIP");
        TEST_ASSERT(rcz.format.is_archive_scanned && rcz.format.archive_entries_scanned == 1, "ZIP member scanned");
        TEST_ASSERT(rcz.final_verdict == NSA_VERDICT_CLEAN, "Clean DEFLATE ZIP stays CLEAN");
    }

    {
        static const uint8_t eicar_xor[68] = {
            'X'^0x5A,'5'^0x5A,'O'^0x5A,'!'^0x5A,'P'^0x5A,'%'^0x5A,'@'^0x5A,'A'^0x5A,'P'^0x5A,'['^0x5A,
            '4'^0x5A,'\\'^0x5A,'P'^0x5A,'Z'^0x5A,'X'^0x5A,'5'^0x5A,'4'^0x5A,'('^0x5A,'P'^0x5A,'^'^0x5A,
            ')'^0x5A,'7'^0x5A,'C'^0x5A,'C'^0x5A,')'^0x5A,'7'^0x5A,'}'^0x5A,'$'^0x5A,'E'^0x5A,'I'^0x5A,
            'C'^0x5A,'A'^0x5A,'R'^0x5A,'-'^0x5A,'S'^0x5A,'T'^0x5A,'A'^0x5A,'N'^0x5A,'D'^0x5A,'A'^0x5A,
            'R'^0x5A,'D'^0x5A,'-'^0x5A,'A'^0x5A,'N'^0x5A,'T'^0x5A,'I'^0x5A,'V'^0x5A,'I'^0x5A,'R'^0x5A,
            'U'^0x5A,'S'^0x5A,'-'^0x5A,'T'^0x5A,'E'^0x5A,'S'^0x5A,'T'^0x5A,'-'^0x5A,'F'^0x5A,'I'^0x5A,
            'L'^0x5A,'E'^0x5A,'!'^0x5A,'$'^0x5A,'H'^0x5A,'+'^0x5A,'H'^0x5A,'*'^0x5A
        };
        uint8_t defl[80];
        defl[0] = 0x01;
        defl[1] = 68; defl[2] = 0;
        defl[3] = (uint8_t)(68 ^ 0xFF); defl[4] = 0xFF;
        for (size_t i = 0; i < 68; i++) defl[5U + i] = (uint8_t)(eicar_xor[i] ^ 0x5A);
        size_t comp_sz = 73U;

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        lfh[0] = 'P'; lfh[1] = 'K'; lfh[2] = 0x03; lfh[3] = 0x04;
        lfh[4] = 20; lfh[8] = 8;
        lfh[18] = (uint8_t)comp_sz;
        lfh[22] = 68;
        lfh[26] = 11; /* "payload.com" */

        FILE *fp = fopen(eicar_zip, "wb");
        TEST_ASSERT(fp != NULL, "Create DEFLATE EICAR ZIP");
        fwrite(lfh, 1, sizeof(lfh), fp);
        fwrite("payload.com", 1, 11, fp);
        fwrite(defl, 1, comp_sz, fp);
        fclose(fp);

        NsaDetectionResult rez;
        TEST_ASSERT(nsa_inspect_file(eicar_zip, NSA_SPEED_BALANCED, false, &th, &rez), "Inspect EICAR ZIP");
        TEST_ASSERT(rez.signature.matched, "DEFLATE-compressed EICAR inside ZIP caught");
        TEST_ASSERT(rez.final_verdict == NSA_VERDICT_MALICIOUS, "DEFLATE EICAR ZIP flagged MALICIOUS");
    }

    {
        /* Disguised ELF inside ZIP stored under double-extension 'invoice.pdf.exe' */
        uint8_t elf[32];
        memset(elf, 0, sizeof(elf));
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; elf[5] = 1; elf[18] = 62; /* x86_64 */
        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        lfh[0] = 'P'; lfh[1] = 'K'; lfh[2] = 0x03; lfh[3] = 0x04;
        lfh[4] = 20; lfh[8] = 0; /* stored */
        lfh[18] = 32; lfh[22] = 32;
        lfh[26] = 15; /* "invoice.pdf.exe" */

        FILE *fp = fopen(masquerade_zip, "wb");
        TEST_ASSERT(fp != NULL, "Create masquerading ZIP");
        fwrite(lfh, 1, sizeof(lfh), fp);
        fwrite("invoice.pdf.exe", 1, 15, fp);
        fwrite(elf, 1, sizeof(elf), fp);
        fclose(fp);

        NsaDetectionResult rmz;
        TEST_ASSERT(nsa_inspect_file(masquerade_zip, NSA_SPEED_BALANCED, false, &th, &rmz), "Inspect masquerading ZIP");
        TEST_ASSERT(rmz.format.double_extension, "Double-extension member inside ZIP caught");
        TEST_ASSERT(rmz.final_verdict != NSA_VERDICT_CLEAN, "Masquerading ZIP member flagged");
    }

    TEST_ASSERT(strcmp(nsa_level_str(NSA_LEVEL_ALL_DEVICE), "All-Device Scan") == 0,
                "All-Device Scan level registered");

    /* 5. Pure media fast-path & verified deletion safety */
    char media_p[NSA_MAX_PATH], temp_del_p[NSA_MAX_PATH];
    nsa_join_path(media_p, sizeof(media_p), TEST_DIR, "high_entropy_sample.png");
    nsa_join_path(temp_del_p, sizeof(temp_del_p), TEST_DIR, "deletable_threat.txt");
    {
        uint8_t *png = (uint8_t *)malloc(131072U);
        TEST_ASSERT(png != NULL, "Allocate PNG fast-path fixture");
        uint32_t s = 0x9E3779B9U;
        for (size_t i = 0; i < 131072U; i++) {
            s = s * 1664525U + 1013904223U;
            png[i] = (uint8_t)(s >> 24);
        }
        png[0] = 0x89; png[1] = 'P'; png[2] = 'N'; png[3] = 'G';
        FILE *fp = fopen(media_p, "wb");
        TEST_ASSERT(fp != NULL, "Write PNG fast-path fixture");
        fwrite(png, 1, 131072U, fp);
        fclose(fp);
        free(png);

        NsaDetectionResult rpng;
        TEST_ASSERT(nsa_inspect_file(media_p, NSA_SPEED_BALANCED, false, &th, &rpng), "Inspect PNG fast-path");
        TEST_ASSERT(rpng.final_verdict == NSA_VERDICT_CLEAN, "Valid high-entropy PNG stays CLEAN");
        TEST_ASSERT(rpng.integrity.bytes_inspected == 65536ULL, "Balanced fast-path caps clean media at 64KB");

        fp = fopen(temp_del_p, "wb");
        TEST_ASSERT(fp != NULL, "Create deletable test file");
        fprintf(fp, "harmless cleanup test\n");
        fclose(fp);
        NsaFileIdentity did;
        bool dsym = false;
        TEST_ASSERT(nsa_stat_regular_nofollow(temp_del_p, &did, &dsym), "Stat deletable file");
        TEST_ASSERT(nsa_delete_file_verified(temp_del_p, &did, NULL), "Verified deletion succeeds cleanly");
        FILE *chk_del = fopen(temp_del_p, "rb");
        if (chk_del) fclose(chk_del);
        TEST_ASSERT(chk_del == NULL, "Deleted file no longer exists");
    }

    printf("  %s[PASS]%s Compiled x86/ARM binaries, UTF-16LE, W^X, fast-path & ZIP/DEFLATE malware detection\n",
           CLR_GREEN, CLR_RESET);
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
    failures += test_compiled_x86_arm_and_archive_detection();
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
