/*
 * Neural Security Agency - Secure
 * Interactive Threat Remediation & Reversible Quarantine Manager
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "quarantine.h"

static void get_manifest_path(char *out, size_t out_sz) {
    nsa_join_path(out, out_sz, NSA_QUARANTINE_DIR, "manifest.dat");
}

static void ensure_quarantine_dir(void) {
    nsa_mkdir(NSA_QUARANTINE_DIR);
}

static bool xor_copy_file(const char *src_path, const char *dst_path, uint8_t key) {
    FILE *in = fopen(src_path, "rb");
    if (!in) return false;
    FILE *out = fopen(dst_path, "wb");
    if (!out) {
        fclose(in);
        return false;
    }

    uint8_t *buf = (uint8_t *)malloc(NSA_CHUNK_SIZE);
    if (!buf) {
        fclose(in);
        fclose(out);
        return false;
    }

    bool ok = true;
    size_t n = 0;
    while ((n = fread(buf, 1, NSA_CHUNK_SIZE, in)) > 0) {
        for (size_t i = 0; i < n; i++) {
            buf[i] ^= key;
        }
        if (fwrite(buf, 1, n, out) != n) {
            ok = false;
            break;
        }
    }

    free(buf);
    fclose(in);
    fclose(out);
    return ok;
}

bool nsa_delete_file_safe(const char *filepath) {
    if (!filepath || *filepath == '\0') return false;
#if NSA_OS_WINDOWS
    SetFileAttributesA(filepath, FILE_ATTRIBUTE_NORMAL);
    return (_unlink(filepath) == 0);
#else
    return (unlink(filepath) == 0);
#endif
}

bool nsa_quarantine_file(const char *filepath,
                         const char *sha256,
                         double risk_percent,
                         uint64_t *out_id) {
    if (!filepath || *filepath == '\0') return false;
    ensure_quarantine_dir();

    NsaQuarantineEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.timestamp = (long long)time(NULL);
    entry.id = (uint64_t)entry.timestamp * 1000ULL + (uint64_t)(clock() % 1000);
    nsa_strlcpy(entry.original_path, filepath, sizeof(entry.original_path));
    nsa_strlcpy(entry.sha256, sha256 ? sha256 : "", sizeof(entry.sha256));
    entry.risk_percent = risk_percent;
    snprintf(entry.vault_filename, sizeof(entry.vault_filename),
             "q_%llu.vault", (unsigned long long)entry.id);

    char vault_path[NSA_MAX_PATH];
    nsa_join_path(vault_path, sizeof(vault_path), NSA_QUARANTINE_DIR, entry.vault_filename);

    if (!xor_copy_file(filepath, vault_path, NSA_QUARANTINE_KEY)) {
        return false;
    }

#if !NSA_OS_WINDOWS
    chmod(vault_path, 0600);
#endif

    if (!nsa_delete_file_safe(filepath)) {
        /* Roll back vault copy if original cannot be removed */
        nsa_delete_file_safe(vault_path);
        return false;
    }

    char mpath[NSA_MAX_PATH];
    get_manifest_path(mpath, sizeof(mpath));
    FILE *mf = fopen(mpath, "ab");
    if (!mf) return false;
    size_t written = fwrite(&entry, sizeof(entry), 1, mf);
    fclose(mf);

    if (out_id) *out_id = entry.id;
    return (written == 1);
}

void nsa_quarantine_list(void) {
    char mpath[NSA_MAX_PATH];
    get_manifest_path(mpath, sizeof(mpath));
    FILE *mf = fopen(mpath, "rb");
    if (!mf) {
        printf("\n%s[INFO]%s Quarantine vault is empty.\n", CLR_CYAN, CLR_RESET);
        return;
    }

    NsaQuarantineEntry entry;
    size_t count = 0;
    printf("\n%s=== Neural Security Agency - Quarantine Vault ===%s\n", CLR_BOLD, CLR_RESET);
    while (fread(&entry, sizeof(entry), 1, mf) == 1) {
        count++;
        printf("  [%zu] ID: %s%llu%s | Risk: %.1f%% | Original: %s\n",
               count, CLR_YELLOW, (unsigned long long)entry.id, CLR_RESET,
               entry.risk_percent, entry.original_path);
        printf("       SHA-256: %s\n", entry.sha256);
    }
    fclose(mf);

    if (count == 0) {
        printf("  Quarantine vault has no active items.\n");
    }
}

bool nsa_quarantine_restore(uint64_t id) {
    char mpath[NSA_MAX_PATH];
    get_manifest_path(mpath, sizeof(mpath));
    FILE *mf = fopen(mpath, "rb");
    if (!mf) return false;

    char tmp_mpath[NSA_MAX_PATH];
    nsa_join_path(tmp_mpath, sizeof(tmp_mpath), NSA_QUARANTINE_DIR, "manifest.tmp");
    FILE *tf = fopen(tmp_mpath, "wb");
    if (!tf) {
        fclose(mf);
        return false;
    }

    NsaQuarantineEntry entry;
    bool restored = false;
    while (fread(&entry, sizeof(entry), 1, mf) == 1) {
        if (!restored && entry.id == id) {
            char vault_path[NSA_MAX_PATH];
            nsa_join_path(vault_path, sizeof(vault_path), NSA_QUARANTINE_DIR, entry.vault_filename);
            if (xor_copy_file(vault_path, entry.original_path, NSA_QUARANTINE_KEY)) {
                nsa_delete_file_safe(vault_path);
                restored = true;
                continue; /* Drop from manifest */
            }
        }
        fwrite(&entry, sizeof(entry), 1, tf);
    }

    fclose(mf);
    fclose(tf);

    if (restored) {
        nsa_delete_file_safe(mpath);
        rename(tmp_mpath, mpath);
    } else {
        nsa_delete_file_safe(tmp_mpath);
    }
    return restored;
}

static void read_line_trimmed(char *buf, size_t sz) {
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

void nsa_interactive_remediate(const NsaScanReport *report) {
    if (!report || report->count == 0) return;

    printf("\n%s%s[!] %zu suspicious/malicious item(s) detected.%s\n",
           CLR_BOLD, CLR_RED, report->count, CLR_RESET);
    printf("No files have been modified or deleted yet. Review findings below:\n\n");

    for (size_t i = 0; i < report->count; i++) {
        const NsaThreatFinding *f = &report->items[i];
        const char *vclr = (f->ai.verdict == NSA_VERDICT_MALICIOUS) ? CLR_RED : CLR_YELLOW;
        printf("  %s[%zu] %s%s (AI Risk: %.1f%% | Entropy: %.2f)%s\n",
               vclr, i + 1, nsa_verdict_str(f->ai.verdict), CLR_RESET,
               f->ai.risk_percent, f->ai.shannon_entropy, "");
        printf("      Path   : %s\n", f->path);
        printf("      Size   : %llu bytes\n", (unsigned long long)f->size_bytes);
        printf("      SHA256 : %s\n", f->sha256);
        printf("      Reason : %s\n\n", f->ai.reasons);
    }

    printf("%sChoose action:%s\n", CLR_BOLD, CLR_RESET);
    printf("  [1] Ask one-by-one (Delete / Quarantine / Ignore)\n");
    printf("  [2] Quarantine ALL detected items safely\n");
    printf("  [3] Delete ALL detected items permanently (requires confirmation)\n");
    printf("  [4] Keep ALL files untouched (Ignore all)\n");
    printf("Select option (1-4): ");
    fflush(stdout);

    char choice[32];
    read_line_trimmed(choice, sizeof(choice));

    if (choice[0] == '4' || choice[0] == '\0') {
        printf("%s[OK]%s All files kept untouched.\n", CLR_GREEN, CLR_RESET);
        return;
    }

    if (choice[0] == '2') {
        size_t qcount = 0;
        for (size_t i = 0; i < report->count; i++) {
            uint64_t qid = 0;
            if (nsa_quarantine_file(report->items[i].path,
                                    report->items[i].sha256,
                                    report->items[i].ai.risk_percent,
                                    &qid)) {
                printf("  %s[QUARANTINED]%s %s (ID: %llu)\n",
                       CLR_CYAN, CLR_RESET, report->items[i].path, (unsigned long long)qid);
                qcount++;
            } else {
                printf("  %s[FAILED]%s Could not quarantine %s\n",
                       CLR_RED, CLR_RESET, report->items[i].path);
            }
        }
        printf("%s[DONE]%s Quarantined %zu / %zu item(s).\n", CLR_GREEN, CLR_RESET, qcount, report->count);
        return;
    }

    if (choice[0] == '3') {
        printf("%sWARNING:%s Permanent deletion cannot be undone! Type 'YES' to confirm: ",
               CLR_RED, CLR_RESET);
        fflush(stdout);
        char confirm[32];
        read_line_trimmed(confirm, sizeof(confirm));
        if (strcmp(confirm, "YES") != 0) {
            printf("%s[CANCELLED]%s No files were deleted.\n", CLR_YELLOW, CLR_RESET);
            return;
        }
        size_t dcount = 0;
        for (size_t i = 0; i < report->count; i++) {
            if (nsa_delete_file_safe(report->items[i].path)) {
                printf("  %s[DELETED]%s %s\n", CLR_RED, CLR_RESET, report->items[i].path);
                dcount++;
            } else {
                printf("  %s[FAILED]%s Could not delete %s\n", CLR_RED, CLR_RESET, report->items[i].path);
            }
        }
        printf("%s[DONE]%s Deleted %zu / %zu item(s).\n", CLR_GREEN, CLR_RESET, dcount, report->count);
        return;
    }

    /* One-by-one review */
    for (size_t i = 0; i < report->count; i++) {
        const NsaThreatFinding *f = &report->items[i];
        printf("\nThreat [%zu/%zu]: %s (%s, %.1f%%)\n",
               i + 1, report->count, f->path,
               nsa_verdict_str(f->ai.verdict), f->ai.risk_percent);
        printf("  Reason: %s\n", f->ai.reasons);
        printf("  Action -> [D]elete | [Q]uarantine | [I]gnore | [S]kip rest: ");
        fflush(stdout);

        char act[16];
        read_line_trimmed(act, sizeof(act));
        char ch = (char)toupper((unsigned char)act[0]);

        if (ch == 'S') {
            printf("  Skipped remaining items.\n");
            break;
        } else if (ch == 'Q') {
            uint64_t qid = 0;
            if (nsa_quarantine_file(f->path, f->sha256, f->ai.risk_percent, &qid)) {
                printf("  %s[QUARANTINED]%s Safely isolated (ID: %llu).\n",
                       CLR_CYAN, CLR_RESET, (unsigned long long)qid);
            } else {
                printf("  %s[FAILED]%s Could not quarantine file.\n", CLR_RED, CLR_RESET);
            }
        } else if (ch == 'D') {
            printf("  Confirm permanent delete? (y/N): ");
            fflush(stdout);
            char conf[16];
            read_line_trimmed(conf, sizeof(conf));
            if (toupper((unsigned char)conf[0]) == 'Y') {
                if (nsa_delete_file_safe(f->path)) {
                    printf("  %s[DELETED]%s File removed.\n", CLR_RED, CLR_RESET);
                } else {
                    printf("  %s[FAILED]%s Permission denied or file missing.\n", CLR_RED, CLR_RESET);
                }
            } else {
                printf("  %s[KEPT]%s Deletion cancelled.\n", CLR_GREEN, CLR_RESET);
            }
        } else {
            printf("  %s[IGNORED]%s File kept untouched.\n", CLR_GREEN, CLR_RESET);
        }
    }
}
