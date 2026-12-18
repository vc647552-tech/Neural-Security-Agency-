/*
 * Neural Security Agency - Secure
 * Cross-Platform File & Directory Scanner
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "scanner.h"
#include "sha256.h"

typedef struct {
#if NSA_OS_WINDOWS
    char *keys; /* packed NSA_MAX_PATH strings */
#else
    uint64_t *devs;
    uint64_t *inos;
#endif
    size_t count;
    size_t capacity;
} NsaVisitedSet;

static void visited_init(NsaVisitedSet *vs) {
    memset(vs, 0, sizeof(*vs));
}

static void visited_free(NsaVisitedSet *vs) {
    if (!vs) return;
#if NSA_OS_WINDOWS
    free(vs->keys);
    vs->keys = NULL;
#else
    free(vs->devs);
    free(vs->inos);
    vs->devs = NULL;
    vs->inos = NULL;
#endif
    vs->count = 0;
    vs->capacity = 0;
}

static bool visited_mark_and_check(NsaVisitedSet *vs, const char *dir_path) {
#if NSA_OS_WINDOWS
    char norm[NSA_MAX_PATH];
    DWORD n = GetFullPathNameA(dir_path, (DWORD)sizeof(norm), norm, NULL);
    if (n == 0 || n >= sizeof(norm)) {
        nsa_strlcpy(norm, dir_path, sizeof(norm));
    }
    for (size_t i = 0; norm[i] != '\0'; i++) {
        norm[i] = (char)tolower((unsigned char)norm[i]);
    }
    for (size_t i = 0; i < vs->count; i++) {
        if (strcmp(vs->keys + i * NSA_MAX_PATH, norm) == 0) {
            return false; /* already visited */
        }
    }
    if (vs->count == vs->capacity) {
        size_t new_cap = (vs->capacity == 0) ? 64 : vs->capacity * 2;
        char *tmp = (char *)realloc(vs->keys, new_cap * NSA_MAX_PATH);
        if (!tmp) return true; /* fail open on tracking if OOM */
        vs->keys = tmp;
        vs->capacity = new_cap;
    }
    nsa_strlcpy(vs->keys + vs->count * NSA_MAX_PATH, norm, NSA_MAX_PATH);
    vs->count++;
    return true;
#else
    struct stat st;
    if (lstat(dir_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }
    uint64_t dev = (uint64_t)st.st_dev;
    uint64_t ino = (uint64_t)st.st_ino;
    for (size_t i = 0; i < vs->count; i++) {
        if (vs->devs[i] == dev && vs->inos[i] == ino) {
            return false; /* already visited */
        }
    }
    if (vs->count == vs->capacity) {
        size_t new_cap = (vs->capacity == 0) ? 64 : vs->capacity * 2;
        uint64_t *td = (uint64_t *)realloc(vs->devs, new_cap * sizeof(uint64_t));
        if (!td) return true;
        vs->devs = td;
        uint64_t *ti = (uint64_t *)realloc(vs->inos, new_cap * sizeof(uint64_t));
        if (!ti) return true;
        vs->inos = ti;
        vs->capacity = new_cap;
    }
    vs->devs[vs->count] = dev;
    vs->inos[vs->count] = ino;
    vs->count++;
    return true;
#endif
}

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
    const char *fhash = finding->result.integrity.has_full_sha256
                            ? finding->result.integrity.full_sha256
                            : finding->result.integrity.partial_sha256;
    uint64_t fsize = finding->result.integrity.actual_file_size;

    for (size_t i = 0; i < report->count; i++) {
        NsaThreatFinding *existing = &report->items[i];
        if (existing->result.integrity.actual_file_size != fsize) continue;
        const char *ehash = existing->result.integrity.has_full_sha256
                                ? existing->result.integrity.full_sha256
                                : existing->result.integrity.partial_sha256;
        if (ehash[0] != '\0' && strcmp(ehash, fhash) == 0) {
            existing->duplicate_count++;
            report->duplicate_findings_skipped++;
            return true;
        }
    }

    if (report->count >= NSA_MAX_THREATS) {
        report->findings_truncated = true;
        return false;
    }
    if (report->count == report->capacity) {
        size_t new_cap = (report->capacity == 0) ? 16 : (report->capacity * 2);
        if (new_cap > NSA_MAX_THREATS) new_cap = NSA_MAX_THREATS;
        NsaThreatFinding *tmp = (NsaThreatFinding *)realloc(
            report->items, new_cap * sizeof(NsaThreatFinding));
        if (!tmp) return false;
        report->items = tmp;
        report->capacity = new_cap;
    }
    report->items[report->count] = *finding;
    if (report->items[report->count].duplicate_count == 0U) {
        report->items[report->count].duplicate_count = 1U;
    }
    report->count++;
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

static bool path_exists_nofollow(const char *path, bool *is_dir, bool *is_symlink) {
    if (is_dir) *is_dir = false;
    if (is_symlink) *is_symlink = false;
    if (!nsa_validate_path_str(path)) return false;
#if NSA_OS_WINDOWS
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (is_symlink) *is_symlink = true;
        return false;
    }
    if (is_dir) *is_dir = ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
    return true;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) {
        if (is_symlink) *is_symlink = true;
        return false;
    }
    if (is_dir) *is_dir = S_ISDIR(st.st_mode);
    return true;
#endif
}

static void scan_single_file(const char *filepath,
                             const NsaScanOptions *opts,
                             NsaScanReport *report) {
    if (g_nsa_cancelled) {
        report->cancelled = true;
        return;
    }

    NsaDetectionResult res;
    if (!nsa_inspect_file(filepath, opts->speed, opts->force_full_hash, &opts->thresholds, &res)) {
        if (res.integrity.read_error) {
            report->read_errors++;
        } else if (errno == EACCES || errno == EPERM) {
            report->skipped_permissions++;
        }
        report->files_skipped++;
        return;
    }

    report->files_scanned++;
    report->bytes_read += res.integrity.bytes_read;
    report->bytes_inspected += res.integrity.bytes_inspected;

    if (!opts->quiet && (report->files_scanned % 100 == 0)) {
        printf("\r  Scanning... [%llu files | %zu threats]",
               (unsigned long long)report->files_scanned, report->count);
        fflush(stdout);
    }

    if (res.final_verdict != NSA_VERDICT_CLEAN) {
        if (!res.integrity.has_full_sha256 &&
            res.integrity.actual_file_size <= (256ULL * 1024ULL * 1024ULL)) {
            uint64_t full_bytes = 0;
            char full_hex[65];
            if (nsa_sha256_file(filepath, full_hex, &full_bytes) &&
                full_bytes == res.integrity.actual_file_size) {
                nsa_strlcpy(res.integrity.full_sha256, full_hex, 65);
                nsa_strlcpy(res.integrity.partial_sha256, full_hex, 65);
                res.integrity.has_full_sha256 = true;
                res.integrity.bytes_hashed = full_bytes;
            }
        }
        NsaThreatFinding finding;
        memset(&finding, 0, sizeof(finding));
        nsa_strlcpy(finding.path, filepath, sizeof(finding.path));
        finding.duplicate_count = 1U;
        finding.result = res;
        report_add_finding(report, &finding);
    }
}

static void scan_directory_recursive(const char *dir_path,
                                     int depth,
                                     int max_depth,
                                     NsaVisitedSet *visited,
                                     const NsaScanOptions *opts,
                                     NsaScanReport *report) {
    if (g_nsa_cancelled) {
        report->cancelled = true;
        return;
    }
    if (depth > max_depth) return;
    if (should_skip_virtual_dir(dir_path)) return;
    if (!visited_mark_and_check(visited, dir_path)) return;

    if (depth > report->max_depth_reached) {
        report->max_depth_reached = depth;
    }
    report->dirs_visited++;

#if NSA_OS_WINDOWS
    char search_pattern[NSA_MAX_PATH];
    if (!nsa_join_path(search_pattern, sizeof(search_pattern), dir_path, "*")) {
        report->skipped_truncated_paths++;
        report->files_skipped++;
        return;
    }

    WIN32_FIND_DATAA ffd;
    HANDLE hFind = FindFirstFileA(search_pattern, &ffd);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) report->skipped_permissions++;
        else report->read_errors++;
        report->files_skipped++;
        return;
    }

    do {
        if (g_nsa_cancelled) {
            report->cancelled = true;
            break;
        }
        if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) {
            continue;
        }
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            report->skipped_symlinks++;
            report->files_skipped++;
            continue;
        }

        char full_path[NSA_MAX_PATH];
        if (!nsa_join_path(full_path, sizeof(full_path), dir_path, ffd.cFileName)) {
            report->skipped_truncated_paths++;
            report->files_skipped++;
            continue;
        }

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scan_directory_recursive(full_path, depth + 1, max_depth, visited, opts, report);
        } else {
            uint64_t fsz = (((uint64_t)ffd.nFileSizeHigh) << 32) | (uint64_t)ffd.nFileSizeLow;
            if (opts->speed == NSA_SPEED_FAST && !opts->force_full_hash &&
                fsz > (64ULL * 1024ULL * 1024ULL)) {
                report->files_skipped++;
                continue;
            }
            scan_single_file(full_path, opts, report);
        }
    } while (FindNextFileA(hFind, &ffd) != 0);

    FindClose(hFind);
#else
    DIR *dp = opendir(dir_path);
    if (!dp) {
        if (errno == EACCES || errno == EPERM) report->skipped_permissions++;
        else report->read_errors++;
        report->files_skipped++;
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dp)) != NULL) {
        if (g_nsa_cancelled) {
            report->cancelled = true;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char full_path[NSA_MAX_PATH];
        if (!nsa_join_path(full_path, sizeof(full_path), dir_path, entry->d_name)) {
            report->skipped_truncated_paths++;
            report->files_skipped++;
            continue;
        }

        struct stat st;
        if (lstat(full_path, &st) != 0) {
            if (errno == EACCES || errno == EPERM) report->skipped_permissions++;
            report->files_skipped++;
            continue;
        }

        if (S_ISLNK(st.st_mode)) {
            report->skipped_symlinks++;
            report->files_skipped++;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            scan_directory_recursive(full_path, depth + 1, max_depth, visited, opts, report);
        } else if (S_ISREG(st.st_mode)) {
            if (opts->speed == NSA_SPEED_FAST && !opts->force_full_hash &&
                st.st_size > (64LL * 1024LL * 1024LL)) {
                report->files_skipped++;
                continue;
            }
            scan_single_file(full_path, opts, report);
        } else {
            /* Skip FIFOs, sockets, and block/char devices so fopen never hangs */
            report->files_skipped++;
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
    } else if (level == NSA_LEVEL_ALL_DEVICE) {
        if (speed == NSA_SPEED_FAST) return 24;
        return 64;
    } else {
        if (speed == NSA_SPEED_FAST) return 12;
        if (speed == NSA_SPEED_BALANCED) return 32;
        return 64;
    }
}

bool nsa_run_scan(const NsaScanOptions *opts, NsaScanReport *report) {
    if (!opts || !report) return false;
    nsa_report_init(report);

    double t_start = nsa_monotonic_sec();
    int max_depth = resolve_max_depth(opts->level, opts->speed);

    NsaVisitedSet visited;
    visited_init(&visited);

    bool ok = true;

    if (opts->level == NSA_LEVEL_CUSTOM) {
        if (!nsa_validate_path_str(opts->custom_path)) {
            report->fatal_error = true;
            ok = false;
        } else {
            bool is_dir = false;
            bool is_sym = false;
            if (!path_exists_nofollow(opts->custom_path, &is_dir, &is_sym)) {
                if (is_sym) {
                    report->skipped_symlinks++;
                }
                report->fatal_error = true;
                ok = false;
            } else if (is_dir) {
                scan_directory_recursive(opts->custom_path, 0, max_depth, &visited, opts, report);
                if (report->dirs_visited == 0 && report->read_errors > 0) {
                    report->fatal_error = true;
                    ok = false;
                }
            } else {
                uint64_t prev_err = report->read_errors;
                uint64_t prev_skip = report->files_skipped;
                scan_single_file(opts->custom_path, opts, report);
                if (report->files_scanned == 0 &&
                    (report->read_errors > prev_err || report->files_skipped > prev_skip)) {
                    report->fatal_error = true;
                    ok = false;
                }
            }
        }
    } else if (opts->level == NSA_LEVEL_QUICK) {
        char cwd[NSA_MAX_PATH];
#if NSA_OS_WINDOWS
        if (GetCurrentDirectoryA((DWORD)sizeof(cwd), cwd) > 0) {
            scan_directory_recursive(cwd, 0, max_depth, &visited, opts, report);
        }
        const char *env_dirs[3] = { getenv("TEMP"), getenv("TMP"), getenv("USERPROFILE") };
        for (int i = 0; i < 3 && !g_nsa_cancelled; i++) {
            if (!env_dirs[i]) continue;
            bool is_dir = false, is_sym = false;
            if (i == 2) {
                char sub[NSA_MAX_PATH];
                const char *subs[3] = {"Downloads", "Desktop", "Documents"};
                for (int s = 0; s < 3 && !g_nsa_cancelled; s++) {
                    if (nsa_join_path(sub, sizeof(sub), env_dirs[i], subs[s]) &&
                        path_exists_nofollow(sub, &is_dir, &is_sym) && is_dir) {
                        scan_directory_recursive(sub, 0, max_depth, &visited, opts, report);
                    }
                }
            } else if (path_exists_nofollow(env_dirs[i], &is_dir, &is_sym) && is_dir) {
                scan_directory_recursive(env_dirs[i], 0, max_depth, &visited, opts, report);
            }
        }
#else
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            scan_directory_recursive(cwd, 0, max_depth, &visited, opts, report);
        }
        const char *home = getenv("HOME");
        if (home && !g_nsa_cancelled) {
            const char *subs[4] = {"Downloads", "Desktop", "Documents", ".config/autostart"};
            for (int s = 0; s < 4 && !g_nsa_cancelled; s++) {
                char sub[NSA_MAX_PATH];
                bool is_dir = false, is_sym = false;
                if (nsa_join_path(sub, sizeof(sub), home, subs[s]) &&
                    path_exists_nofollow(sub, &is_dir, &is_sym) && is_dir) {
                    scan_directory_recursive(sub, 0, max_depth, &visited, opts, report);
                }
            }
        }
        const char *tmps[2] = {"/tmp", "/var/tmp"};
        for (int t = 0; t < 2 && !g_nsa_cancelled; t++) {
            bool is_dir = false, is_sym = false;
            if (path_exists_nofollow(tmps[t], &is_dir, &is_sym) && is_dir) {
                scan_directory_recursive(tmps[t], 0, max_depth, &visited, opts, report);
            }
        }
#endif
    } else if (opts->level == NSA_LEVEL_ALL_DEVICE) {
#if NSA_OS_WINDOWS
        DWORD drives = GetLogicalDrives();
        bool any = false;
        for (int d = 0; d < 26 && !g_nsa_cancelled; d++) {
            if (drives & (1U << d)) {
                char root[8];
                snprintf(root, sizeof(root), "%c:\\", 'A' + d);
                UINT dt = GetDriveTypeA(root);
                if (dt == DRIVE_FIXED || dt == DRIVE_REMOVABLE || dt == DRIVE_RAMDISK) {
                    scan_directory_recursive(root, 0, max_depth, &visited, opts, report);
                    any = true;
                }
            }
        }
        if (!any && !g_nsa_cancelled) {
            scan_directory_recursive("C:\\", 0, max_depth, &visited, opts, report);
        }
#else
        const char *device_roots[5] = {"/storage/emulated/0", "/sdcard", "/mnt", "/media", "/"};
        for (int r = 0; r < 5 && !g_nsa_cancelled; r++) {
            bool is_dir = false, is_sym = false;
            if (path_exists_nofollow(device_roots[r], &is_dir, &is_sym) && is_dir) {
                scan_directory_recursive(device_roots[r], 0, max_depth, &visited, opts, report);
            }
        }
        const char *home = getenv("HOME");
        if (home && !g_nsa_cancelled) {
            bool is_dir = false, is_sym = false;
            if (path_exists_nofollow(home, &is_dir, &is_sym) && is_dir) {
                scan_directory_recursive(home, 0, max_depth, &visited, opts, report);
            }
        }
#endif
    } else {
#if NSA_OS_WINDOWS
        DWORD drives = GetLogicalDrives();
        bool any = false;
        for (int d = 0; d < 26 && !g_nsa_cancelled; d++) {
            if (drives & (1U << d)) {
                char root[8];
                snprintf(root, sizeof(root), "%c:\\", 'A' + d);
                if (GetDriveTypeA(root) == DRIVE_FIXED) {
                    scan_directory_recursive(root, 0, max_depth, &visited, opts, report);
                    any = true;
                }
            }
        }
        if (!any && !g_nsa_cancelled) {
            scan_directory_recursive("C:\\", 0, max_depth, &visited, opts, report);
        }
#else
        scan_directory_recursive("/", 0, max_depth, &visited, opts, report);
#endif
    }

    visited_free(&visited);

    if (g_nsa_cancelled) {
        report->cancelled = true;
    }

    if (!opts->quiet && report->files_scanned >= 100) {
        printf("\r                                                            \r");
        fflush(stdout);
    }

    report->elapsed_sec = nsa_monotonic_sec() - t_start;
    if (report->elapsed_sec < 0.0) report->elapsed_sec = 0.0;
    return ok;
}

const char *nsa_level_str(NsaScanLevel level) {
    switch (level) {
        case NSA_LEVEL_QUICK:      return "Quick Scan";
        case NSA_LEVEL_FULL:       return "Full Scan";
        case NSA_LEVEL_CUSTOM:     return "Custom Scan";
        case NSA_LEVEL_ALL_DEVICE: return "All-Device Scan";
        default:                   return "Unknown";
    }
}

const char *nsa_speed_str(NsaScanSpeed speed) {
    switch (speed) {
        case NSA_SPEED_FAST:     return "Fast (Shallow / 64 KB limit)";
        case NSA_SPEED_BALANCED: return "Balanced (Standard / 4 MB limit)";
        case NSA_SPEED_DEEP:     return "Deep (Slow / Full Forensic Stream + SHA-256)";
        default:                 return "Unknown";
    }
}
