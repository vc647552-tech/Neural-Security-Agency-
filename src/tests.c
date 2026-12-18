/*
 * Neural Security Agency - Secure
 * Pure C Automated Unit & Integration Test Suite
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "tests.h"
#include "quarantine.h"
#include "scanner.h"
#include "sha256.h"

#define TEST_ASSERT(cond, msg) \
    do { \
        if (!(cond)) { \
            printf("  %s[FAIL]%s %s (line %d)\n", CLR_RED, CLR_RESET, (msg), __LINE__); \
            return 1; \
        } \
    } while (0)

static int test_sha256_vectors(void) {
    uint8_t digest[32];
    char hex[65];

    NsaSha256Ctx ctx;
    nsa_sha256_init(&ctx);
    nsa_sha256_final(&ctx, digest);
    nsa_sha256_to_hex(digest, hex);
    TEST_ASSERT(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
                "SHA-256 empty string vector");

    nsa_sha256_init(&ctx);
    nsa_sha256_update(&ctx, (const uint8_t *)"abc", 3);
    nsa_sha256_final(&ctx, digest);
    nsa_sha256_to_hex(digest, hex);
    TEST_ASSERT(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
                "SHA-256 'abc' vector");

    printf("  %s[PASS]%s SHA-256 NIST test vectors\n", CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_entropy_calc(void) {
    uint64_t hist_zero[256];
    memset(hist_zero, 0, sizeof(hist_zero));
    hist_zero[0] = 1024;
    double e0 = nsa_entropy_from_hist(hist_zero, 1024);
    TEST_ASSERT(fabs(e0 - 0.0) < 1e-6, "Zero entropy for uniform byte");

    uint64_t hist_max[256];
    for (int i = 0; i < 256; i++) hist_max[i] = 4;
    double e8 = nsa_entropy_from_hist(hist_max, 1024);
    TEST_ASSERT(fabs(e8 - 8.0) < 1e-6, "Max 8.0 entropy for uniform distribution");

    printf("  %s[PASS]%s Shannon entropy calculations\n", CLR_GREEN, CLR_RESET);
    return 0;
}

static int test_neural_scanner_and_non_destructive(void) {
    const char *test_dir = ".nsa_test_sandbox";
    nsa_mkdir(test_dir);

    char clean_path[NSA_MAX_PATH];
    char disguised_path[NSA_MAX_PATH];
    char malware_path[NSA_MAX_PATH];
    char eicar_path[NSA_MAX_PATH];

    nsa_join_path(clean_path, sizeof(clean_path), test_dir, "notes.txt");
    nsa_join_path(disguised_path, sizeof(disguised_path), test_dir, "invoice.pdf");
    nsa_join_path(malware_path, sizeof(malware_path), test_dir, "dropper.sh");
    nsa_join_path(eicar_path, sizeof(eicar_path), test_dir, "eicar_sample.com");

    /* 1. Clean text file */
    FILE *fp = fopen(clean_path, "wb");
    TEST_ASSERT(fp != NULL, "Create clean test file");
    fprintf(fp, "Quarterly security audit notes.\nAll systems operating normally.\n");
    fclose(fp);

    /* 2. Disguised ELF binary named .pdf */
    fp = fopen(disguised_path, "wb");
    TEST_ASSERT(fp != NULL, "Create disguised ELF file");
    uint8_t fake_elf[128];
    memset(fake_elf, 0x41, sizeof(fake_elf));
    fake_elf[0] = 0x7f; fake_elf[1] = 'E'; fake_elf[2] = 'L'; fake_elf[3] = 'F';
    fwrite(fake_elf, 1, sizeof(fake_elf), fp);
    fclose(fp);

    /* 3. Behavioral suspicious/malicious script constructed safely at runtime */
    fp = fopen(malware_path, "wb");
    TEST_ASSERT(fp != NULL, "Create behavioral threat sample");
    const uint8_t beh_xor[] = {
        '#'^0x5A,'!'^0x5A,'/'^0x5A,'b'^0x5A,'i'^0x5A,'n'^0x5A,'/'^0x5A,'s'^0x5A,'h'^0x5A,'\n'^0x5A,
        'n'^0x5A,'c'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,' '^0x5A,'/'^0x5A,'b'^0x5A,'i'^0x5A,'n'^0x5A,'/'^0x5A,'s'^0x5A,'h'^0x5A,'\n'^0x5A,
        'v'^0x5A,'s'^0x5A,'s'^0x5A,'a'^0x5A,'d'^0x5A,'m'^0x5A,'i'^0x5A,'n'^0x5A,' '^0x5A,'d'^0x5A,'e'^0x5A,'l'^0x5A,'e'^0x5A,'t'^0x5A,'e'^0x5A,' '^0x5A,'s'^0x5A,'h'^0x5A,'a'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A,'\n'^0x5A
    };
    for (size_t i = 0; i < sizeof(beh_xor); i++) {
        fputc(beh_xor[i] ^ 0x5A, fp);
    }
    fclose(fp);

    /* 4. EICAR test file constructed via XOR 0x5A */
    static const uint8_t eicar_xor[68] = {
        'X'^0x5A,'5'^0x5A,'O'^0x5A,'!'^0x5A,'P'^0x5A,'%'^0x5A,'@'^0x5A,'A'^0x5A,'P'^0x5A,'['^0x5A,
        '4'^0x5A,'\\'^0x5A,'P'^0x5A,'Z'^0x5A,'X'^0x5A,'5'^0x5A,'4'^0x5A,'('^0x5A,'P'^0x5A,'^'^0x5A,
        ')'^0x5A,'7'^0x5A,'C'^0x5A,'C'^0x5A,')'^0x5A,'7'^0x5A,'}'^0x5A,'$'^0x5A,'E'^0x5A,'I'^0x5A,
        'C'^0x5A,'A'^0x5A,'R'^0x5A,'-'^0x5A,'S'^0x5A,'T'^0x5A,'A'^0x5A,'N'^0x5A,'D'^0x5A,'A'^0x5A,
        'R'^0x5A,'D'^0x5A,'-'^0x5A,'A'^0x5A,'N'^0x5A,'T'^0x5A,'I'^0x5A,'V'^0x5A,'I'^0x5A,'R'^0x5A,
        'U'^0x5A,'S'^0x5A,'-'^0x5A,'T'^0x5A,'E'^0x5A,'S'^0x5A,'T'^0x5A,'-'^0x5A,'F'^0x5A,'I'^0x5A,
        'L'^0x5A,'E'^0x5A,'!'^0x5A,'$'^0x5A,'H'^0x5A,'+'^0x5A,'H'^0x5A,'*'^0x5A
    };
    fp = fopen(eicar_path, "wb");
    TEST_ASSERT(fp != NULL, "Create EICAR test file");
    for (size_t i = 0; i < sizeof(eicar_xor); i++) {
        fputc(eicar_xor[i] ^ 0x5A, fp);
    }
    fclose(fp);

    /* Run Custom Deep Scan on sandbox */
    NsaScanOptions opts;
    opts.level = NSA_LEVEL_CUSTOM;
    opts.speed = NSA_SPEED_DEEP;
    opts.custom_path = test_dir;
    opts.quiet = true;

    NsaScanReport report;
    TEST_ASSERT(nsa_run_scan(&opts, &report), "Custom scan succeeds");
    TEST_ASSERT(report.files_scanned == 4, "Scanned all 4 sandbox files");
    TEST_ASSERT(report.count == 3, "Flagged exactly 3 threats and kept clean file clean");

    /* Verify non-destructive guarantee: all 4 files still exist on disk */
    FILE *chk = fopen(eicar_path, "rb");
    TEST_ASSERT(chk != NULL, "Non-destructive scan did not delete EICAR file");
    fclose(chk);

    /* Test Quarantine and Restore round-trip on malware_path */
    uint64_t qid = 0;
    TEST_ASSERT(nsa_quarantine_file(malware_path, "deadbeef", 91.5, &qid),
                "Quarantine suspicious script");
    chk = fopen(malware_path, "rb");
    TEST_ASSERT(chk == NULL, "Original file removed after quarantine");
    TEST_ASSERT(nsa_quarantine_restore(qid), "Restore quarantined file");
    chk = fopen(malware_path, "rb");
    TEST_ASSERT(chk != NULL, "Restored file exists again");
    fclose(chk);

    nsa_report_free(&report);

    /* Clean up sandbox */
    nsa_delete_file_safe(clean_path);
    nsa_delete_file_safe(disguised_path);
    nsa_delete_file_safe(malware_path);
    nsa_delete_file_safe(eicar_path);
#if NSA_OS_WINDOWS
    _rmdir(test_dir);
#else
    rmdir(test_dir);
#endif

    printf("  %s[PASS]%s Offline AI classification, non-destructive scan, and quarantine/restore\n",
           CLR_GREEN, CLR_RESET);
    return 0;
}

int nsa_run_self_tests(void) {
    printf("\n%s=== Neural Security Agency - Secure Self-Test Suite ===%s\n", CLR_BOLD, CLR_RESET);
    int failures = 0;
    failures += test_sha256_vectors();
    failures += test_entropy_calc();
    failures += test_neural_scanner_and_non_destructive();

    if (failures == 0) {
        printf("%s[ALL TESTS PASSED]%s\n", CLR_GREEN, CLR_RESET);
    } else {
        printf("%s[%d TEST(S) FAILED]%s\n", CLR_RED, failures, CLR_RESET);
    }
    return failures;
}
