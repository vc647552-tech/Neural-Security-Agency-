/*
 * Neural Security Agency - Secure (Offline Tiny-AI Security Scanner)
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License. See LICENSE file for details.
 */

#include "common.h"
#include "neural_ai.h"
#include "quarantine.h"
#include "scanner.h"
#include "tests.h"

bool g_nsa_use_color = true;

static void print_banner(void) {
    printf("\n%s%s================================================================%s\n",
           CLR_BOLD, CLR_CYAN, CLR_RESET);
    printf("%s  %s - %s v%s (100%% C | Offline Tiny-AI Engine)%s\n",
           CLR_BOLD, NSA_ORG_NAME, NSA_APP_NAME, NSA_APP_VERSION, CLR_RESET);
    printf("%s  MIT Licensed | Zero Network APIs | Non-Destructive by Default%s\n",
           CLR_DIM, CLR_RESET);
    printf("%s%s================================================================%s\n",
           CLR_BOLD, CLR_CYAN, CLR_RESET);
}

static void print_help(const char *prog) {
    print_banner();
    printf("\nUsage:\n");
    printf("  %s                         Launch interactive menu\n", prog);
    printf("  %s --quick                 Run Level 1: Quick Scan\n", prog);
    printf("  %s --full                  Run Level 2: Full System Scan\n", prog);
    printf("  %s --custom <path>         Run Level 3: Custom File/Folder Scan\n", prog);
    printf("  %s --speed <mode>          fast | balanced | deep\n", prog);
    printf("  %s --no-prompt             Report findings without interactive removal prompt\n", prog);
    printf("  %s --quarantine-list       Show quarantined files\n", prog);
    printf("  %s --restore <id>          Restore a file from quarantine\n", prog);
    printf("  %s --self-test             Run built-in verification tests\n", prog);
    printf("  %s --help                  Show this help message\n\n", prog);
}

static void print_scan_summary(const NsaScanOptions *opts, const NsaScanReport *report) {
    printf("\n%s--- Scan Summary ---%s\n", CLR_BOLD, CLR_RESET);
    printf("  Scan Level      : %s\n", nsa_level_str(opts->level));
    printf("  Speed / Depth   : %s\n", nsa_speed_str(opts->speed));
    if (opts->level == NSA_LEVEL_CUSTOM && opts->custom_path) {
        printf("  Target Path     : %s\n", opts->custom_path);
    }
    printf("  Dirs Visited    : %llu\n", (unsigned long long)report->dirs_visited);
    printf("  Files Scanned   : %llu\n", (unsigned long long)report->files_scanned);
    printf("  Skipped/Locked  : %llu\n", (unsigned long long)report->files_skipped);
    printf("  Data Inspected  : %.2f MB\n", (double)report->bytes_inspected / (1024.0 * 1024.0));
    printf("  Elapsed Time    : %.3f sec\n", report->elapsed_sec);
    if (report->count == 0) {
        printf("  Result          : %sCLEAN (0 threats found)%s\n", CLR_GREEN, CLR_RESET);
    } else {
        printf("  Result          : %s%zu THREAT(S) DETECTED%s\n",
               CLR_RED, report->count, CLR_RESET);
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
    printf("  [1] Fast     - Shallow depth, header + 64 KB inspection (Fastest)\n");
    printf("  [2] Balanced - Standard depth, up to 4 MB inspection\n");
    printf("  [3] Deep     - Full recursive depth, full byte stream + SHA-256 (Slowest/Deepest)\n");
    printf("Current: %s | Choose (1-3, Enter to keep): ", nsa_speed_str(current));
    fflush(stdout);

    char line[32];
    read_input_line(line, sizeof(line));
    if (line[0] == '1') return NSA_SPEED_FAST;
    if (line[0] == '2') return NSA_SPEED_BALANCED;
    if (line[0] == '3') return NSA_SPEED_DEEP;
    return current;
}

static void execute_and_present_scan(const NsaScanOptions *opts, bool interactive_prompt) {
    printf("\n%s[START]%s Running %s (%s)...\n",
           CLR_CYAN, CLR_RESET, nsa_level_str(opts->level), nsa_speed_str(opts->speed));
    fflush(stdout);

    NsaScanReport report;
    if (!nsa_run_scan(opts, &report)) {
        printf("%s[ERROR]%s Could not scan target (check path or permissions).\n",
               CLR_RED, CLR_RESET);
        return;
    }

    print_scan_summary(opts, &report);

    if (report.count > 0) {
        if (interactive_prompt) {
            nsa_interactive_remediate(&report);
        } else {
            for (size_t i = 0; i < report.count; i++) {
                const NsaThreatFinding *f = &report.items[i];
                printf("  [%zu] %s (%.1f%%) - %s | %s\n",
                       i + 1, nsa_verdict_str(f->ai.verdict), f->ai.risk_percent,
                       f->path, f->ai.reasons);
            }
        }
    }

    nsa_report_free(&report);
}

static void run_interactive_menu(void) {
    NsaScanSpeed preferred_speed = NSA_SPEED_BALANCED;
    bool speed_overridden = false;

    for (;;) {
        print_banner();
        printf("\n%sMain Menu:%s\n", CLR_BOLD, CLR_RESET);
        printf("  [1] Quick Scan   (High-risk user/temp/current locations)\n");
        printf("  [2] Full Scan    (Entire drive / system deep inspection)\n");
        printf("  [3] Custom Scan  (Select specific file or folder)\n");
        printf("  [4] Scan Speed / Depth Profile [Current: %s]\n",
               speed_overridden ? nsa_speed_str(preferred_speed) : "Auto by Level");
        printf("  [5] Quarantine Vault (View / Restore isolated files)\n");
        printf("  [6] Run Built-in AI & Security Self-Tests\n");
        printf("  [0] Exit\n");
        printf("\nChoose an option (0-6): ");
        fflush(stdout);

        char choice[32];
        read_input_line(choice, sizeof(choice));

        if (choice[0] == '0' || choice[0] == 'q' || choice[0] == 'Q') {
            printf("Goodbye from %s - %s.\n", NSA_ORG_NAME, NSA_APP_NAME);
            break;
        } else if (choice[0] == '1') {
            NsaScanOptions opts = {
                .level = NSA_LEVEL_QUICK,
                .speed = speed_overridden ? preferred_speed : NSA_SPEED_FAST,
                .custom_path = NULL,
                .quiet = false
            };
            execute_and_present_scan(&opts, true);
        } else if (choice[0] == '2') {
            NsaScanOptions opts = {
                .level = NSA_LEVEL_FULL,
                .speed = speed_overridden ? preferred_speed : NSA_SPEED_DEEP,
                .custom_path = NULL,
                .quiet = false
            };
            execute_and_present_scan(&opts, true);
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
                .quiet = false
            };
            execute_and_present_scan(&opts, true);
        } else if (choice[0] == '4') {
            preferred_speed = prompt_speed_choice(preferred_speed);
            speed_overridden = true;
            printf("%s[OK]%s Speed profile set to %s.\n",
                   CLR_GREEN, CLR_RESET, nsa_speed_str(preferred_speed));
        } else if (choice[0] == '5') {
            nsa_quarantine_list();
            printf("\nEnter Quarantine ID to restore (or press Enter to go back): ");
            fflush(stdout);
            char idbuf[64];
            read_input_line(idbuf, sizeof(idbuf));
            if (idbuf[0] != '\0') {
                uint64_t qid = (uint64_t)strtoull(idbuf, NULL, 10);
                if (nsa_quarantine_restore(qid)) {
                    printf("%s[RESTORED]%s File restored to original path.\n", CLR_GREEN, CLR_RESET);
                } else {
                    printf("%s[ERROR]%s Invalid Quarantine ID or restore failed.\n", CLR_RED, CLR_RESET);
                }
            }
        } else if (choice[0] == '6') {
            nsa_run_self_tests();
        } else {
            printf("%s[!]%s Invalid selection. Please choose 0-6.\n", CLR_YELLOW, CLR_RESET);
        }

        printf("\nPress Enter to continue...");
        fflush(stdout);
        char pause[16];
        read_input_line(pause, sizeof(pause));
    }
}

int main(int argc, char **argv) {
    nsa_init_console();

    if (argc == 1) {
        run_interactive_menu();
        return 0;
    }

    bool has_level = false;
    NsaScanLevel level = NSA_LEVEL_QUICK;
    bool speed_set = false;
    NsaScanSpeed speed = NSA_SPEED_BALANCED;
    const char *custom_path = NULL;
    bool interactive_prompt = true;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            return nsa_run_self_tests();
        } else if (strcmp(argv[i], "--quarantine-list") == 0) {
            nsa_quarantine_list();
            return 0;
        } else if (strcmp(argv[i], "--restore") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --restore requires a Quarantine ID.\n");
                return 1;
            }
            uint64_t qid = (uint64_t)strtoull(argv[++i], NULL, 10);
            if (nsa_quarantine_restore(qid)) {
                printf("Restored Quarantine ID %llu.\n", (unsigned long long)qid);
                return 0;
            } else {
                fprintf(stderr, "Failed to restore Quarantine ID %llu.\n", (unsigned long long)qid);
                return 1;
            }
        } else if (strcmp(argv[i], "--quick") == 0) {
            has_level = true;
            level = NSA_LEVEL_QUICK;
        } else if (strcmp(argv[i], "--full") == 0) {
            has_level = true;
            level = NSA_LEVEL_FULL;
        } else if (strcmp(argv[i], "--custom") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --custom requires a file or directory path.\n");
                return 1;
            }
            has_level = true;
            level = NSA_LEVEL_CUSTOM;
            custom_path = argv[++i];
        } else if (strcmp(argv[i], "--speed") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --speed requires fast, balanced, or deep.\n");
                return 1;
            }
            const char *m = argv[++i];
            speed_set = true;
            if (strcmp(m, "fast") == 0) speed = NSA_SPEED_FAST;
            else if (strcmp(m, "balanced") == 0) speed = NSA_SPEED_BALANCED;
            else if (strcmp(m, "deep") == 0) speed = NSA_SPEED_DEEP;
            else {
                fprintf(stderr, "Unknown speed '%s'. Use fast, balanced, or deep.\n", m);
                return 1;
            }
        } else if (strcmp(argv[i], "--no-prompt") == 0) {
            interactive_prompt = false;
        } else {
            fprintf(stderr, "Unknown option: %s (use --help)\n", argv[i]);
            return 1;
        }
    }

    if (!has_level) {
        print_help(argv[0]);
        return 1;
    }

    if (!speed_set) {
        if (level == NSA_LEVEL_QUICK) speed = NSA_SPEED_FAST;
        else if (level == NSA_LEVEL_FULL) speed = NSA_SPEED_DEEP;
        else speed = NSA_SPEED_BALANCED;
    }

    print_banner();
    NsaScanOptions opts = {
        .level = level,
        .speed = speed,
        .custom_path = custom_path,
        .quiet = false
    };
    execute_and_present_scan(&opts, interactive_prompt);
    return 0;
}
