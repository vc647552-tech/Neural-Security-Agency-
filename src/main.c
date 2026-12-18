/*
 * Neural Security Agency - Secure (Offline Tiny-AI Security Scanner)
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License. See LICENSE file for details.
 */

#include "common.h"
#include "detector.h"
#include "neural_ai.h"
#include "quarantine.h"
#include "scanner.h"
#include "tests.h"

bool g_nsa_use_color = true;
volatile sig_atomic_t g_nsa_cancelled = 0;

static void handle_sigint(int sig) {
    (void)sig;
    g_nsa_cancelled = 1;
}

static void print_banner(void) {
    printf("\n%s%s================================================================%s\n",
           CLR_BOLD, CLR_CYAN, CLR_RESET);
    printf("%s  %s - %s v%s (%s | Offline Protection)%s\n",
           CLR_BOLD, NSA_ORG_NAME, NSA_APP_NAME, NSA_APP_VERSION, NSA_HOST_ARCH, CLR_RESET);
    printf("%s  MIT Licensed | Threat Verification | Read-Only Scanning%s\n",
           CLR_DIM, CLR_RESET);
    printf("%s%s================================================================%s\n",
           CLR_BOLD, CLR_CYAN, CLR_RESET);
}

static void print_help(const char *prog) {
    print_banner();
    printf("\nUsage:\n");
    printf("  %s                           Launch interactive menu\n", prog);
    printf("  %s --quick                   Run Level 1: Quick Scan\n", prog);
    printf("  %s --full                    Run Level 2: Full System Scan\n", prog);
    printf("  %s --custom <path>           Run Level 3: Custom File/Folder Scan\n", prog);
    printf("  %s --all-device              Run Level 4: Complete All-Device Scan\n", prog);
    printf("  %s --speed <mode>            fast | balanced | deep\n", prog);
    printf("  %s --full-hash               Compute complete SHA-256 even in fast/balanced mode\n", prog);
    printf("  %s --json                    Output structured JSON scan report\n", prog);
    printf("  %s --no-prompt               Report findings without interactive remediation prompt\n", prog);
    printf("  %s --quarantine-list         Show quarantined items\n", prog);
    printf("  %s --quarantine-verify       Verify SHA-256 integrity of all quarantined files\n", prog);
    printf("  %s --restore <id> [--overwrite] Restore a quarantined file by numeric ID\n", prog);
    printf("  %s --quarantine-delete <id>  Permanently purge a quarantined item\n", prog);
    printf("  %s --model-info              Show offline neural classifier metadata\n", prog);
    printf("  %s --self-test               Run built-in QA & security test suite\n", prog);
    printf("  %s --help                    Show this help message\n\n", prog);
    printf("Exit Codes:\n");
    printf("  0 = Clean scan / success\n");
    printf("  1 = Threats detected\n");
    printf("  2 = Scan error / incomplete operation\n");
    printf("  3 = Invalid command-line arguments\n");
    printf("  4 = Scan cancelled (SIGINT)\n\n");
}

static void print_model_info(void) {
    NsaAiThresholds th = nsa_ai_default_thresholds();
    printf("\n%s=== Offline Neural Classifier Info ===%s\n", CLR_BOLD, CLR_RESET);
    printf("  Host Processor   : %s (x86/x86_64 & ARM/ARM64 cross-target engine)\n", NSA_HOST_ARCH);
    printf("  Model Version    : %s\n", NSA_MODEL_VERSION);
    printf("  Architecture     : 8 -> 10 (ReLU) -> 3 (Softmax MLP)\n");
    printf("  Weight Provenance: Predefined heuristic baseline weights (NOT dataset-trained)\n");
    printf("  Score Semantics  : Uncalibrated relative score combined with deterministic evidence\n");
    printf("  Thresholds       : Suspicious >= %.1f | Malicious >= %.1f (multi-signal gated)\n",
           th.suspicious_threshold, th.malicious_threshold);
    printf("  Features         :\n");
    for (int i = 0; i < NSA_NUM_FEATURES; i++) {
        printf("    [%d] %s\n", i, nsa_feature_name(i));
    }
}

static void print_json_escaped(const char *s) {
    putchar('"');
    if (s) {
        for (size_t i = 0; s[i] != '\0'; i++) {
            unsigned char c = (unsigned char)s[i];
            switch (c) {
                case '"':  fputs("\\\"", stdout); break;
                case '\\': fputs("\\\\", stdout); break;
                case '\b': fputs("\\b", stdout);  break;
                case '\f': fputs("\\f", stdout);  break;
                case '\n': fputs("\\n", stdout);  break;
                case '\r': fputs("\\r", stdout);  break;
                case '\t': fputs("\\t", stdout);  break;
                default:
                    if (c < 0x20U) {
                        printf("\\u%04x", (unsigned int)c);
                    } else {
                        putchar((int)c);
                    }
                    break;
            }
        }
    }
    putchar('"');
}

static void print_scan_json(const NsaScanOptions *opts, const NsaScanReport *report) {
    printf("{\n");
    printf("  \"organization\": "); print_json_escaped(NSA_ORG_NAME); printf(",\n");
    printf("  \"application\": "); print_json_escaped(NSA_APP_NAME); printf(",\n");
    printf("  \"version\": "); print_json_escaped(NSA_APP_VERSION); printf(",\n");
    printf("  \"host_arch\": "); print_json_escaped(NSA_HOST_ARCH); printf(",\n");
    printf("  \"model_version\": "); print_json_escaped(NSA_MODEL_VERSION); printf(",\n");
    printf("  \"model_is_heuristic_baseline\": true,\n");
    printf("  \"scan_level\": "); print_json_escaped(nsa_level_str(opts->level)); printf(",\n");
    printf("  \"speed_profile\": "); print_json_escaped(nsa_speed_str(opts->speed)); printf(",\n");
    printf("  \"target_path\": ");
    if (opts->level == NSA_LEVEL_CUSTOM && opts->custom_path) {
        print_json_escaped(opts->custom_path);
    } else {
        printf("null");
    }
    printf(",\n");
    printf("  \"cancelled\": %s,\n", report->cancelled ? "true" : "false");
    printf("  \"fatal_error\": %s,\n", report->fatal_error ? "true" : "false");
    printf("  \"findings_truncated\": %s,\n", report->findings_truncated ? "true" : "false");
    printf("  \"stats\": {\n");
    printf("    \"dirs_visited\": %llu,\n", (unsigned long long)report->dirs_visited);
    printf("    \"files_scanned\": %llu,\n", (unsigned long long)report->files_scanned);
    printf("    \"files_skipped\": %llu,\n", (unsigned long long)report->files_skipped);
    printf("    \"skipped_symlinks\": %llu,\n", (unsigned long long)report->skipped_symlinks);
    printf("    \"skipped_permissions\": %llu,\n", (unsigned long long)report->skipped_permissions);
    printf("    \"skipped_truncated_paths\": %llu,\n", (unsigned long long)report->skipped_truncated_paths);
    printf("    \"duplicate_findings_skipped\": %llu,\n", (unsigned long long)report->duplicate_findings_skipped);
    printf("    \"read_errors\": %llu,\n", (unsigned long long)report->read_errors);
    printf("    \"max_depth_reached\": %d,\n", report->max_depth_reached);
    printf("    \"bytes_read\": %llu,\n", (unsigned long long)report->bytes_read);
    printf("    \"bytes_inspected\": %llu,\n", (unsigned long long)report->bytes_inspected);
    printf("    \"elapsed_sec\": %.6f\n", report->elapsed_sec);
    printf("  },\n");
    printf("  \"threats_count\": %zu,\n", report->count);
    printf("  \"findings\": [\n");
    for (size_t i = 0; i < report->count; i++) {
        const NsaThreatFinding *f = &report->items[i];
        const NsaDetectionResult *r = &f->result;
        printf("    {\n");
        printf("      \"path\": "); print_json_escaped(f->path); printf(",\n");
        printf("      \"duplicate_count\": %u,\n", f->duplicate_count);
        printf("      \"verdict\": "); print_json_escaped(nsa_verdict_str(r->final_verdict)); printf(",\n");
        printf("      \"aggregated_risk_score\": %.2f,\n", r->aggregated_risk_score);
        printf("      \"deterministic_score\": %.2f,\n", r->heuristic_risk_score);
        printf("      \"ml_uncalibrated_score\": %.2f,\n", r->ml.ml_risk_score);
        printf("      \"shannon_entropy\": %.4f,\n", r->entropy.overall_entropy);
        printf("      \"actual_file_size\": %llu,\n", (unsigned long long)r->integrity.actual_file_size);
        printf("      \"bytes_read\": %llu,\n", (unsigned long long)r->integrity.bytes_read);
        printf("      \"bytes_inspected\": %llu,\n", (unsigned long long)r->integrity.bytes_inspected);
        printf("      \"bytes_hashed\": %llu,\n", (unsigned long long)r->integrity.bytes_hashed);
        printf("      \"has_full_sha256\": %s,\n", r->integrity.has_full_sha256 ? "true" : "false");
        printf("      \"full_sha256\": ");
        if (r->integrity.has_full_sha256) print_json_escaped(r->integrity.full_sha256);
        else printf("null");
        printf(",\n");
        printf("      \"partial_sha256\": "); print_json_escaped(r->integrity.partial_sha256); printf(",\n");
        printf("      \"authenticode_trusted\": %s,\n", r->signature.authenticode_trusted ? "true" : "false");
        printf("      \"signer_name\": ");
        if (r->signature.signer_name[0] != '\0') print_json_escaped(r->signature.signer_name);
        else printf("null");
        printf(",\n");
        printf("      \"protected_location\": %s,\n", r->is_protected_location ? "true" : "false");
        printf("      \"modified_during_scan\": %s,\n", r->integrity.modified_during_scan ? "true" : "false");
        printf("      \"target_arch\": ");
        if (r->format.arch[0] != '\0') print_json_escaped(r->format.arch);
        else printf("null");
        printf(",\n");
        printf("      \"archive_entries_scanned\": %d,\n", r->format.archive_entries_scanned);
        printf("      \"reasons\": "); print_json_escaped(r->reasons); printf("\n");
        printf("    }%s\n", (i + 1 < report->count) ? "," : "");
    }
    printf("  ]\n");
    printf("}\n");
}

static void print_scan_summary(const NsaScanOptions *opts, const NsaScanReport *report) {
    printf("\n%s--- Scan Summary ---%s\n", CLR_BOLD, CLR_RESET);
    printf("  Scan Level       : %s\n", nsa_level_str(opts->level));
    printf("  Speed / Depth    : %s\n", nsa_speed_str(opts->speed));
    if (opts->level == NSA_LEVEL_CUSTOM && opts->custom_path) {
        printf("  Target Path      : %s\n", opts->custom_path);
    }
    printf("  Dirs Visited     : %llu (Max Depth: %d)\n",
           (unsigned long long)report->dirs_visited, report->max_depth_reached);
    printf("  Files Scanned    : %llu\n", (unsigned long long)report->files_scanned);
    if (report->duplicate_findings_skipped > 0) {
        printf("  Duplicates Coll. : %llu (identical file hashes grouped)\n",
               (unsigned long long)report->duplicate_findings_skipped);
    }
    printf("  Skipped/Locked   : %llu (symlinks=%llu, perm=%llu, trunc=%llu, io_err=%llu)\n",
           (unsigned long long)report->files_skipped,
           (unsigned long long)report->skipped_symlinks,
           (unsigned long long)report->skipped_permissions,
           (unsigned long long)report->skipped_truncated_paths,
           (unsigned long long)report->read_errors);
    printf("  Bytes Read/Insp  : %.2f MB read / %.2f MB inspected\n",
           (double)report->bytes_read / (1024.0 * 1024.0),
           (double)report->bytes_inspected / (1024.0 * 1024.0));
    printf("  Elapsed Time     : %.3f sec\n", report->elapsed_sec);
    if (report->cancelled) {
        printf("  Result           : %sCANCELLED (partial results shown)%s\n", CLR_YELLOW, CLR_RESET);
    } else if (report->fatal_error) {
        printf("  Result           : %sERROR (scan could not complete)%s\n", CLR_RED, CLR_RESET);
    } else if (report->count == 0) {
        printf("  Result           : %sCLEAN (0 threats found)%s\n", CLR_GREEN, CLR_RESET);
    } else {
        printf("  Result           : %s%zu UNIQUE THREAT(S) DETECTED%s%s\n",
               CLR_RED, report->count,
               report->findings_truncated ? " (findings list cap reached)" : "",
               CLR_RESET);
    }
}

static void read_input_line(char *buf, size_t sz) {
    if (!fgets(buf, (int)sz, stdin)) {
        if (sz > 0) buf[0] = '\0';
        return;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       buf[len - 1] == ' ' || buf[len - 1] == '\t')) {
        buf[--len] = '\0';
    }
}

static NsaScanSpeed prompt_speed_choice(NsaScanSpeed current) {
    printf("\n%sSelect Scan Speed & Depth:%s\n", CLR_BOLD, CLR_RESET);
    printf("  [1] Fast     - Shallow depth, 64 KB inspection limit (Fastest)\n");
    printf("  [2] Balanced - Standard depth, 4 MB inspection limit\n");
    printf("  [3] Deep     - Full recursive depth, full byte stream + complete SHA-256\n");
    printf("Current: %s | Choose (1-3, Enter to keep): ", nsa_speed_str(current));
    fflush(stdout);

    char line[32];
    read_input_line(line, sizeof(line));
    if (line[0] == '1') return NSA_SPEED_FAST;
    if (line[0] == '2') return NSA_SPEED_BALANCED;
    if (line[0] == '3') return NSA_SPEED_DEEP;
    return current;
}

static NsaExitCode execute_and_present_scan(const NsaScanOptions *opts,
                                            bool interactive_prompt,
                                            bool json_output) {
    if (!json_output) {
        printf("\n%s[START]%s Running %s (%s)...\n",
               CLR_CYAN, CLR_RESET, nsa_level_str(opts->level), nsa_speed_str(opts->speed));
        fflush(stdout);
    }

    NsaScanReport report;
    bool scan_ok = nsa_run_scan(opts, &report);

    if (json_output) {
        print_scan_json(opts, &report);
    } else {
        if (!scan_ok || report.fatal_error) {
            printf("%s[ERROR]%s Could not scan target (invalid path, symlink target, or permission error).\n",
                   CLR_RED, CLR_RESET);
        }
        print_scan_summary(opts, &report);

        if (report.count > 0) {
            if (interactive_prompt && !report.cancelled) {
                nsa_interactive_remediate(&report);
            } else {
                for (size_t i = 0; i < report.count; i++) {
                    const NsaThreatFinding *f = &report.items[i];
                    const NsaDetectionResult *r = &f->result;
                    printf("  [%zu] %s (Risk: %.1f%% | Det: %.1f%% | ML*: %.1f%%) - %s",
                           i + 1, nsa_verdict_str(r->final_verdict),
                           r->aggregated_risk_score, r->heuristic_risk_score, r->ml.ml_risk_score,
                           f->path);
                    if (f->duplicate_count > 1U) {
                        printf(" (+%u duplicate copies)", f->duplicate_count - 1U);
                    }
                    printf("\n");
                    printf("      Hash (%s): %s | Reason: %s\n",
                           r->integrity.has_full_sha256 ? "full SHA-256" : "partial prefix",
                           r->integrity.has_full_sha256 ? r->integrity.full_sha256 : r->integrity.partial_sha256,
                           r->reasons);
                }
            }
        }
    }

    NsaExitCode code = NSA_EXIT_CLEAN;
    if (report.cancelled) code = NSA_EXIT_CANCELLED;
    else if (!scan_ok || report.fatal_error) code = NSA_EXIT_ERROR;
    else if (report.count > 0) code = NSA_EXIT_THREATS;

    nsa_report_free(&report);
    return code;
}

static void run_interactive_menu(void) {
    NsaScanSpeed preferred_speed = NSA_SPEED_BALANCED;
    bool speed_overridden = false;

    for (;;) {
        if (g_nsa_cancelled) g_nsa_cancelled = 0;
        print_banner();
        printf("\n%sMain Menu:%s\n", CLR_BOLD, CLR_RESET);
        printf("  [1] Quick Scan      (High-risk user/temp/downloads locations)\n");
        printf("  [2] Deep Scan       (Primary drive & system deep inspection)\n");
        printf("  [3] Custom Scan     (Select specific file, archive, or folder)\n");
        printf("  [4] All-Device Scan (Complete device sweep: all drives & shared storage)\n");
        printf("  [5] Scan Speed / Depth Profile [Current: %s]\n",
               speed_overridden ? nsa_speed_str(preferred_speed) : "Auto by Level");
        printf("  [6] Quarantine Vault (View / Verify / Restore isolated files)\n");
        printf("  [7] Run Built-in Security Self-Tests\n");
        printf("  [8] Threat Engine Info\n");
        printf("  [0] Exit\n");
        printf("\nChoose an option (0-8): ");
        fflush(stdout);

        char choice[32];
        read_input_line(choice, sizeof(choice));

        if (choice[0] == '0' || choice[0] == 'q' || choice[0] == 'Q') {
            printf("Goodbye from %s - %s.\n", NSA_ORG_NAME, NSA_APP_NAME);
            break;
        } else if (choice[0] == '1') {
            NsaScanOptions opts = {
                .level = NSA_LEVEL_QUICK,
                .speed = speed_overridden ? preferred_speed : NSA_SPEED_BALANCED,
                .custom_path = NULL,
                .force_full_hash = false,
                .quiet = false,
                .thresholds = nsa_ai_default_thresholds()
            };
            execute_and_present_scan(&opts, true, false);
        } else if (choice[0] == '2') {
            NsaScanOptions opts = {
                .level = NSA_LEVEL_FULL,
                .speed = speed_overridden ? preferred_speed : NSA_SPEED_DEEP,
                .custom_path = NULL,
                .force_full_hash = false,
                .quiet = false,
                .thresholds = nsa_ai_default_thresholds()
            };
            execute_and_present_scan(&opts, true, false);
        } else if (choice[0] == '3') {
            char target[NSA_MAX_PATH];
            printf("\nEnter file or directory path to scan: ");
            fflush(stdout);
            read_input_line(target, sizeof(target));
            if (target[0] == '\0') {
                printf("%s[CANCELLED]%s Empty path.\n", CLR_YELLOW, CLR_RESET);
                continue;
            }
            NsaScanSpeed cspeed = prompt_speed_choice(
                speed_overridden ? preferred_speed : NSA_SPEED_BALANCED);
            NsaScanOptions opts = {
                .level = NSA_LEVEL_CUSTOM,
                .speed = cspeed,
                .custom_path = target,
                .force_full_hash = false,
                .quiet = false,
                .thresholds = nsa_ai_default_thresholds()
            };
            execute_and_present_scan(&opts, true, false);
        } else if (choice[0] == '4') {
            NsaScanOptions opts = {
                .level = NSA_LEVEL_ALL_DEVICE,
                .speed = speed_overridden ? preferred_speed : NSA_SPEED_DEEP,
                .custom_path = NULL,
                .force_full_hash = false,
                .quiet = false,
                .thresholds = nsa_ai_default_thresholds()
            };
            execute_and_present_scan(&opts, true, false);
        } else if (choice[0] == '5') {
            preferred_speed = prompt_speed_choice(preferred_speed);
            speed_overridden = true;
            printf("%s[OK]%s Speed profile set to %s.\n",
                   CLR_GREEN, CLR_RESET, nsa_speed_str(preferred_speed));
        } else if (choice[0] == '6') {
            size_t qcnt = 0;
            nsa_quarantine_list(&qcnt);
            if (qcnt > 0) {
                size_t vok = 0, vbad = 0;
                nsa_quarantine_verify_all(&vok, &vbad);
                printf("\n  Integrity Check: %zu valid, %zu corrupted/missing.\n", vok, vbad);
                printf("  Enter Quarantine ID to restore (or press Enter to go back): ");
                fflush(stdout);
                char idbuf[64];
                read_input_line(idbuf, sizeof(idbuf));
                if (idbuf[0] != '\0') {
                    uint64_t qid = 0;
                    char err[128];
                    if (!nsa_parse_u64(idbuf, false, &qid)) {
                        printf("%s[ERROR]%s Invalid numeric ID.\n", CLR_RED, CLR_RESET);
                    } else if (nsa_quarantine_restore_ex(qid, false, err, sizeof(err))) {
                        printf("%s[RESTORED]%s File restored and SHA-256 verified.\n", CLR_GREEN, CLR_RESET);
                    } else {
                        printf("%s[ERROR]%s %s\n", CLR_RED, CLR_RESET, err);
                    }
                }
            }
        } else if (choice[0] == '7') {
            nsa_run_self_tests();
        } else if (choice[0] == '8') {
            print_model_info();
        } else {
            printf("%s[!]%s Invalid selection. Please choose 0-8.\n", CLR_YELLOW, CLR_RESET);
        }

        printf("\nPress Enter to continue...");
        fflush(stdout);
        char pause[16];
        read_input_line(pause, sizeof(pause));
    }
}

int main(int argc, char **argv) {
    nsa_init_console();
    signal(SIGINT, handle_sigint);

    if (argc == 1) {
        run_interactive_menu();
        return NSA_EXIT_CLEAN;
    }

    bool has_level = false;
    NsaScanLevel level = NSA_LEVEL_QUICK;
    bool speed_set = false;
    NsaScanSpeed speed = NSA_SPEED_BALANCED;
    const char *custom_path = NULL;
    bool interactive_prompt = true;
    bool force_full_hash = false;
    bool json_output = false;
    bool overwrite_restore = false;

    bool do_qlist = false;
    bool do_qverify = false;
    bool do_restore = false;
    bool do_qdelete = false;
    uint64_t target_qid = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help(argv[0]);
            return NSA_EXIT_CLEAN;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            return (nsa_run_self_tests() == 0) ? NSA_EXIT_CLEAN : NSA_EXIT_ERROR;
        } else if (strcmp(argv[i], "--model-info") == 0) {
            print_model_info();
            return NSA_EXIT_CLEAN;
        } else if (strcmp(argv[i], "--quarantine-list") == 0) {
            do_qlist = true;
        } else if (strcmp(argv[i], "--quarantine-verify") == 0) {
            do_qverify = true;
        } else if (strcmp(argv[i], "--overwrite") == 0) {
            overwrite_restore = true;
        } else if (strcmp(argv[i], "--restore") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --restore requires a numeric Quarantine ID.\n");
                return NSA_EXIT_BAD_ARGS;
            }
            if (!nsa_parse_u64(argv[++i], false, &target_qid)) {
                fprintf(stderr, "Error: Invalid Quarantine ID '%s'.\n", argv[i]);
                return NSA_EXIT_BAD_ARGS;
            }
            do_restore = true;
        } else if (strcmp(argv[i], "--quarantine-delete") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --quarantine-delete requires a numeric Quarantine ID.\n");
                return NSA_EXIT_BAD_ARGS;
            }
            if (!nsa_parse_u64(argv[++i], false, &target_qid)) {
                fprintf(stderr, "Error: Invalid Quarantine ID '%s'.\n", argv[i]);
                return NSA_EXIT_BAD_ARGS;
            }
            do_qdelete = true;
        } else if (strcmp(argv[i], "--quick") == 0) {
            has_level = true;
            level = NSA_LEVEL_QUICK;
        } else if (strcmp(argv[i], "--full") == 0) {
            has_level = true;
            level = NSA_LEVEL_FULL;
        } else if (strcmp(argv[i], "--all-device") == 0) {
            has_level = true;
            level = NSA_LEVEL_ALL_DEVICE;
        } else if (strcmp(argv[i], "--custom") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --custom requires a file or directory path.\n");
                return NSA_EXIT_BAD_ARGS;
            }
            has_level = true;
            level = NSA_LEVEL_CUSTOM;
            custom_path = argv[++i];
        } else if (strcmp(argv[i], "--speed") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --speed requires fast, balanced, or deep.\n");
                return NSA_EXIT_BAD_ARGS;
            }
            const char *m = argv[++i];
            speed_set = true;
            if (strcmp(m, "fast") == 0) speed = NSA_SPEED_FAST;
            else if (strcmp(m, "balanced") == 0) speed = NSA_SPEED_BALANCED;
            else if (strcmp(m, "deep") == 0) speed = NSA_SPEED_DEEP;
            else {
                fprintf(stderr, "Unknown speed '%s'. Use fast, balanced, or deep.\n", m);
                return NSA_EXIT_BAD_ARGS;
            }
        } else if (strcmp(argv[i], "--full-hash") == 0) {
            force_full_hash = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_output = true;
            interactive_prompt = false;
        } else if (strcmp(argv[i], "--no-prompt") == 0) {
            interactive_prompt = false;
        } else {
            fprintf(stderr, "Unknown option: %s (use --help)\n", argv[i]);
            return NSA_EXIT_BAD_ARGS;
        }
    }

    if (do_qlist) {
        return nsa_quarantine_list(NULL) ? NSA_EXIT_CLEAN : NSA_EXIT_ERROR;
    }
    if (do_qverify) {
        size_t ok = 0, bad = 0;
        bool all_ok = nsa_quarantine_verify_all(&ok, &bad);
        printf("Quarantine Integrity: %zu valid, %zu corrupted/missing.\n", ok, bad);
        return all_ok ? NSA_EXIT_CLEAN : NSA_EXIT_ERROR;
    }
    if (do_restore) {
        char err[128];
        if (nsa_quarantine_restore_ex(target_qid, overwrite_restore, err, sizeof(err))) {
            printf("Restored Quarantine ID %llu (SHA-256 verified).\n", (unsigned long long)target_qid);
            return NSA_EXIT_CLEAN;
        } else {
            fprintf(stderr, "Failed to restore Quarantine ID %llu: %s\n",
                    (unsigned long long)target_qid, err);
            return NSA_EXIT_ERROR;
        }
    }
    if (do_qdelete) {
        char err[128];
        if (nsa_quarantine_purge(target_qid, err, sizeof(err))) {
            printf("Purged Quarantine ID %llu.\n", (unsigned long long)target_qid);
            return NSA_EXIT_CLEAN;
        } else {
            fprintf(stderr, "Failed to purge Quarantine ID %llu: %s\n",
                    (unsigned long long)target_qid, err);
            return NSA_EXIT_ERROR;
        }
    }

    if (!has_level) {
        print_help(argv[0]);
        return NSA_EXIT_BAD_ARGS;
    }

    if (!speed_set) {
        if (level == NSA_LEVEL_QUICK) speed = NSA_SPEED_BALANCED;
        else if (level == NSA_LEVEL_FULL || level == NSA_LEVEL_ALL_DEVICE) speed = NSA_SPEED_DEEP;
        else speed = NSA_SPEED_BALANCED;
    }

    if (!json_output) {
        print_banner();
    }

    NsaScanOptions opts = {
        .level = level,
        .speed = speed,
        .custom_path = custom_path,
        .force_full_hash = force_full_hash,
        .quiet = json_output,
        .thresholds = nsa_ai_default_thresholds()
    };

    return (int)execute_and_present_scan(&opts, interactive_prompt, json_output);
}
