/*
 * Neural Security Agency - Secure
 * Cross-Platform File & Directory Scanner
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "scanner.h"

void nsa_report_init(NsaScanReport *report) {
    if (!report) return;
    memset(report, 0, sizeof(*report));
}

void nsa_report_free(NsaScanReport *report) {
    if (!report) return;
    free(report->items);
    report->items = NULL;
    report->count = 0;
    report->capacity = 0;
}

static bool report_add_finding(NsaScanReport *report, const NsaThreatFinding *finding) {
    if (report->count >= NSA_MAX_THREATS) return false;
    if (report->count == report->capacity) {
        size_t new_cap = (report->capacity == 0) ? 16 : (report->capacity * 2);
        if (new_cap > NSA_MAX_THREATS) new_cap = NSA_MAX_THREATS;
        NsaThreatFinding *tmp = (NsaThreatFinding *)realloc(
            report->items, new_cap * sizeof(NsaThreatFinding));
        if (!tmp) return false;
        report->items = tmp;
        report->capacity = new_cap;
    }
    report->items[report->count++] = *finding;
    return true;
}

static bool is_quarantine_dir(const char *path) {
    const char *base = nsa_basename(path);
    return (strcmp(base, ".nsa_quarantine") == 0);
}

static bool should_skip_virtual_dir(const char *path) {
    if (is_quarantine_dir(path)) return true;
#if !NSA_OS_WINDOWS
    static const char *virt[] = {
        "/proc", "/sys", "/dev", "/run", "/snap"
    };
    for (size_t i = 0; i < sizeof(virt) / sizeof(virt[0]); i++) {
        size_t vlen = strlen(virt[i]);
        if (strcmp(path, virt[i]) == 0 ||
            (strncmp(path, virt[i], vlen) == 0 && path[vlen] == '/')) {
            return true;
        }
    }
#else
    if (nsa_memistr((const uint8_t *)path, strlen(path), "\\System Volume Information") != NULL ||
        nsa_memistr((const uint8_t *)path, strlen(path), "\\$Recycle.Bin") != NULL) {
        return true;
    }
#endif
    return false;
}

static bool path_exists_file(const char *path, bool *is_dir) {
    if (!path || *path == '\0') return false;
#if NSA_OS_WINDOWS
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if (is_dir) *is_dir = ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
    return true;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (is_dir) *is_dir = S_ISDIR(st.st_mode);
    return true;
#endif
}

static void scan_single_file(const char *filepath,
                             const NsaScanOptions *opts,
                             NsaScanReport *report) {
    uint64_t fsize = 0;
    char sha[65];
    NsaNeuralResult ai;

    if (!nsa_analyze_file(filepath, opts->speed, &fsize, sha, &ai)) {
        report->files_skipped++;
        return;
    }

    report->files_scanned++;
    report->bytes_inspected += fsize;

    if (!opts->quiet && (report->files_scanned % 100 == 0)) {
        printf("\r  Scanning... [%llu files | %zu threats]",
               (unsigned long long)report->files_scanned, report->count);
        fflush(stdout);
    }

    if (ai.verdict != NSA_VERDICT_CLEAN) {
        NsaThreatFinding finding;
        memset(&finding, 0, sizeof(finding));
        nsa_strlcpy(finding.path, filepath, sizeof(finding.path));
        nsa_strlcpy(finding.sha256, sha, sizeof(finding.sha256));
        finding.size_bytes = fsize;
        finding.ai = ai;
        report_add_finding(report, &finding);
    }
}

static void scan_directory_recursive(const char *dir_path,
                                     int depth,
                                     int max_depth,
                                     const NsaScanOptions *opts,
                                     NsaScanReport *report) {
    if (depth > max_depth) return;
    if (should_skip_virtual_dir(dir_path)) return;

    report->dirs_visited++;

#if NSA_OS_WINDOWS
    char search_pattern[NSA_MAX_PATH];
    snprintf(search_pattern, sizeof(search_pattern), "%s\\*", dir_path);

    WIN32_FIND_DATAA ffd;
    HANDLE hFind = FindFirstFileA(search_pattern, &ffd);
    if (hFind == INVALID_HANDLE_VALUE) {
        report->files_skipped++;
        return;
    }

    do {
        if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) {
            continue;
        }
        /* Skip reparse points / symlinks to prevent traversal loops */
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            continue;
        }

        char full_path[NSA_MAX_PATH];
        nsa_join_path(full_path, sizeof(full_path), dir_path, ffd.cFileName);

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scan_directory_recursive(full_path, depth + 1, max_depth, opts, report);
        } else {
            scan_single_file(full_path, opts, report);
        }
    } while (FindNextFileA(hFind, &ffd) != 0);

    FindClose(hFind);
#else
    DIR *dp = opendir(dir_path);
    if (!dp) {
        report->files_skipped++;
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char full_path[NSA_MAX_PATH];
        nsa_join_path(full_path, sizeof(full_path), dir_path, entry->d_name);

        struct stat st;
        if (lstat(full_path, &st) != 0) {
            report->files_skipped++;
            continue;
        }

        /* Never follow symbolic links to prevent infinite cycles or escaping targets */
        if (S_ISLNK(st.st_mode)) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            scan_directory_recursive(full_path, depth + 1, max_depth, opts, report);
        } else if (S_ISREG(st.st_mode)) {
            /* In Fast Quick-scan mode, skip massive non-executable archives > 64 MB */
            if (opts->speed == NSA_SPEED_FAST && st.st_size > (64LL * 1024LL * 1024LL)) {
                report->files_skipped++;
                continue;
            }
            scan_single_file(full_path, opts, report);
        }
    }

    closedir(dp);
#endif
}

static int resolve_max_depth(NsaScanLevel level, NsaScanSpeed speed) {
    if (level == NSA_LEVEL_QUICK) {
        if (speed == NSA_SPEED_FAST) return 3;
        if (speed == NSA_SPEED_BALANCED) return 5;
        return 8;
    } else if (level == NSA_LEVEL_CUSTOM) {
        if (speed == NSA_SPEED_FAST) return 4;
        if (speed == NSA_SPEED_BALANCED) return 16;
        return 64;
    } else { /* NSA_LEVEL_FULL */
        if (speed == NSA_SPEED_FAST) return 12;
        if (speed == NSA_SPEED_BALANCED) return 32;
        return 64;
    }
}

bool nsa_run_scan(const NsaScanOptions *opts, NsaScanReport *report) {
    if (!opts || !report) return false;
    nsa_report_init(report);

    clock_t t_start = clock();
    int max_depth = resolve_max_depth(opts->level, opts->speed);

    if (opts->level == NSA_LEVEL_CUSTOM) {
        if (!opts->custom_path || opts->custom_path[0] == '\0') {
            return false;
        }
        bool is_dir = false;
        if (!path_exists_file(opts->custom_path, &is_dir)) {
            return false;
        }
        if (is_dir) {
            scan_directory_recursive(opts->custom_path, 0, max_depth, opts, report);
        } else {
            scan_single_file(opts->custom_path, opts, report);
        }
    } else if (opts->level == NSA_LEVEL_QUICK) {
        /* Scan current directory + high-risk user/temp directories */
        char cwd[NSA_MAX_PATH];
        bool scanned_cwd = false;
#if NSA_OS_WINDOWS
        if (GetCurrentDirectoryA((DWORD)sizeof(cwd), cwd) > 0) {
            scan_directory_recursive(cwd, 0, max_depth, opts, report);
            scanned_cwd = true;
        }
        const char *env_dirs[3] = {
            getenv("TEMP"),
            getenv("TMP"),
            getenv("USERPROFILE")
        };
        for (int i = 0; i < 3; i++) {
            if (!env_dirs[i]) continue;
            bool is_dir = false;
            if (i == 2) {
                char sub[NSA_MAX_PATH];
                const char *subs[3] = {"Downloads", "Desktop", "Documents"};
                for (int s = 0; s < 3; s++) {
                    nsa_join_path(sub, sizeof(sub), env_dirs[i], subs[s]);
                    if (path_exists_file(sub, &is_dir) && is_dir) {
                        scan_directory_recursive(sub, 0, max_depth, opts, report);
                    }
                }
            } else if (path_exists_file(env_dirs[i], &is_dir) && is_dir) {
                scan_directory_recursive(env_dirs[i], 0, max_depth, opts, report);
            }
        }
#else
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            scan_directory_recursive(cwd, 0, max_depth, opts, report);
            scanned_cwd = true;
        }
        const char *home = getenv("HOME");
        if (home) {
            const char *subs[4] = {"Downloads", "Desktop", "Documents", ".config/autostart"};
            for (int s = 0; s < 4; s++) {
                char sub[NSA_MAX_PATH];
                bool is_dir = false;
                nsa_join_path(sub, sizeof(sub), home, subs[s]);
                if (path_exists_file(sub, &is_dir) && is_dir &&
                    (!scanned_cwd || strcmp(sub, cwd) != 0)) {
                    scan_directory_recursive(sub, 0, max_depth, opts, report);
                }
            }
        }
        const char *tmps[2] = {"/tmp", "/var/tmp"};
        for (int t = 0; t < 2; t++) {
            bool is_dir = false;
            if (path_exists_file(tmps[t], &is_dir) && is_dir &&
                (!scanned_cwd || strcmp(tmps[t], cwd) != 0)) {
                scan_directory_recursive(tmps[t], 0, max_depth, opts, report);
            }
        }
#endif
    } else { /* NSA_LEVEL_FULL */
#if NSA_OS_WINDOWS
        DWORD drives = GetLogicalDrives();
        bool any = false;
        for (int d = 0; d < 26; d++) {
            if (drives & (1U << d)) {
                char root[8];
                snprintf(root, sizeof(root), "%c:\\", 'A' + d);
                if (GetDriveTypeA(root) == DRIVE_FIXED) {
                    scan_directory_recursive(root, 0, max_depth, opts, report);
                    any = true;
                }
            }
        }
        if (!any) {
            scan_directory_recursive("C:\\", 0, max_depth, opts, report);
        }
#else
        scan_directory_recursive("/", 0, max_depth, opts, report);
#endif
    }

    if (!opts->quiet && report->files_scanned >= 100) {
        printf("\r                                                            \r");
        fflush(stdout);
    }

    clock_t t_end = clock();
    report->elapsed_sec = (double)(t_end - t_start) / (double)CLOCKS_PER_SEC;
    return true;
}

const char *nsa_level_str(NsaScanLevel level) {
    switch (level) {
        case NSA_LEVEL_QUICK:  return "Quick Scan";
        case NSA_LEVEL_FULL:   return "Full Scan";
        case NSA_LEVEL_CUSTOM: return "Custom Scan";
        default:               return "Unknown";
    }
}

const char *nsa_speed_str(NsaScanSpeed speed) {
    switch (speed) {
        case NSA_SPEED_FAST:     return "Fast (Shallow / Header + 64KB)";
        case NSA_SPEED_BALANCED: return "Balanced (Standard / 4MB)";
        case NSA_SPEED_DEEP:     return "Deep (Slow / Full Forensic Stream)";
        default:                 return "Unknown";
    }
}
