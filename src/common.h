/*
 * Neural Security Agency - Secure (Offline Tiny-AI Security Scanner)
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License. See LICENSE file for details.
 */

#ifndef NSA_COMMON_H
#define NSA_COMMON_H

#if !defined(_WIN32) && !defined(_WIN64)
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
  #ifndef _FILE_OFFSET_BITS
    #define _FILE_OFFSET_BITS 64
  #endif
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32) || defined(_WIN64)
  #define NSA_OS_WINDOWS 1
  #define NSA_PATH_SEP '\\'
  #define NSA_PATH_SEP_STR "\\"
  #include <windows.h>
  #include <direct.h>
  #include <io.h>
  #include <sys/stat.h>
  #define nsa_mkdir(p) _mkdir(p)
#else
  #define NSA_OS_WINDOWS 0
  #define NSA_PATH_SEP '/'
  #define NSA_PATH_SEP_STR "/"
  #include <dirent.h>
  #include <sys/stat.h>
  #include <sys/types.h>
  #include <unistd.h>
  #define nsa_mkdir(p) mkdir((p), 0700)
#endif

/* Compile-time processor architecture detection (x86 & ARM families) */
#if defined(__x86_64__) || defined(_M_X64) || defined(__amd64__)
  #define NSA_HOST_ARCH "x86_64"
#elif defined(__i386__) || defined(_M_IX86) || defined(__X86__)
  #define NSA_HOST_ARCH "x86"
#elif defined(__aarch64__) || defined(_M_ARM64) || defined(__arm64__)
  #define NSA_HOST_ARCH "ARM64"
#elif defined(__arm__) || defined(_M_ARM) || defined(__thumb__)
  #define NSA_HOST_ARCH "ARM"
#else
  #define NSA_HOST_ARCH "Portable"
#endif

#define NSA_APP_NAME      "Secure"
#define NSA_ORG_NAME      "Neural Security Agency"
#define NSA_APP_VERSION   "1.3.0"

#define NSA_MAX_PATH      1024
#define NSA_MAX_REASON    768
#define NSA_CHUNK_SIZE    65536U  /* 64 KB constant streaming buffer */
#define NSA_OVERLAP_SIZE  128U    /* Cross-chunk boundary pattern overlap */
#define NSA_MAX_THREATS   4096

/* Meaningful process exit codes for CLI & automation */
typedef enum {
    NSA_EXIT_CLEAN      = 0,
    NSA_EXIT_THREATS    = 1,
    NSA_EXIT_ERROR      = 2,
    NSA_EXIT_BAD_ARGS   = 3,
    NSA_EXIT_CANCELLED  = 4
} NsaExitCode;

/* File identity snapshot for TOCTOU verification */
typedef struct {
    bool valid;
    uint64_t size_bytes;
    int64_t mtime_sec;
    uint64_t dev_id;
    uint64_t inode_id;
} NsaFileIdentity;

/* Terminal ANSI color helpers (gracefully toggleable) */
extern bool g_nsa_use_color;
extern volatile sig_atomic_t g_nsa_cancelled;

#define CLR_RESET   (g_nsa_use_color ? "\033[0m"  : "")
#define CLR_BOLD    (g_nsa_use_color ? "\033[1m"  : "")
#define CLR_DIM     (g_nsa_use_color ? "\033[2m"  : "")
#define CLR_RED     (g_nsa_use_color ? "\033[31m" : "")
#define CLR_GREEN   (g_nsa_use_color ? "\033[32m" : "")
#define CLR_YELLOW  (g_nsa_use_color ? "\033[33m" : "")
#define CLR_CYAN    (g_nsa_use_color ? "\033[36m" : "")
#define CLR_WHITE   (g_nsa_use_color ? "\033[37m" : "")

static inline void nsa_strlcpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static inline void nsa_strlcat(char *dst, const char *src, size_t dst_size) {
    if (!dst || !src || dst_size == 0) return;
    size_t dlen = strlen(dst);
    if (dlen >= dst_size) return;
    nsa_strlcpy(dst + dlen, src, dst_size - dlen);
}

static inline unsigned char nsa_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c | 0x20U) : c;
}

/* Fast locale-independent case-insensitive byte buffer search */
static inline const uint8_t *nsa_memistr(const uint8_t *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || *needle == '\0') return NULL;
    size_t nlen = strlen(needle);
    if (nlen > hay_len) return NULL;
    unsigned char first = nsa_ascii_lower((unsigned char)needle[0]);
    size_t limit = hay_len - nlen;
    for (size_t i = 0; i <= limit; i++) {
        if (nsa_ascii_lower(hay[i]) != first) continue;
        size_t j = 1;
        while (j < nlen) {
            if (nsa_ascii_lower(hay[i + j]) != nsa_ascii_lower((unsigned char)needle[j])) break;
            j++;
        }
        if (j == nlen) return hay + i;
    }
    return NULL;
}

/* Case-insensitive UTF-16LE search for compiled PE / .NET / Windows wide strings */
static inline const uint8_t *nsa_memistr_utf16le(const uint8_t *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || *needle == '\0') return NULL;
    size_t nlen = strlen(needle);
    if (nlen > (SIZE_MAX / 2U)) return NULL;
    size_t wlen = nlen * 2U;
    if (wlen > hay_len) return NULL;
    unsigned char first = nsa_ascii_lower((unsigned char)needle[0]);
    size_t limit = hay_len - wlen;
    for (size_t i = 0; i <= limit; i++) {
        if (hay[i + 1U] != 0x00U || nsa_ascii_lower(hay[i]) != first) continue;
        size_t j = 1;
        while (j < nlen) {
            if (hay[i + j * 2U + 1U] != 0x00U) break;
            if (nsa_ascii_lower(hay[i + j * 2U]) != nsa_ascii_lower((unsigned char)needle[j])) break;
            j++;
        }
        if (j == nlen) return hay + i;
    }
    return NULL;
}

static inline const uint8_t *nsa_memistr_any(const uint8_t *hay, size_t hay_len, const char *needle) {
    const uint8_t *m = nsa_memistr(hay, hay_len, needle);
    if (m) return m;
    return nsa_memistr_utf16le(hay, hay_len, needle);
}

static inline bool nsa_str_ends_with_ci(const char *str, const char *suffix) {
    if (!str || !suffix) return false;
    size_t slen = strlen(str);
    size_t xlen = strlen(suffix);
    if (xlen > slen) return false;
    const char *p = str + (slen - xlen);
    for (size_t i = 0; i < xlen; i++) {
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) {
            return false;
        }
    }
    return true;
}

static inline const char *nsa_basename(const char *path) {
    if (!path) return "";
    const char *last_fwd = strrchr(path, '/');
    const char *last_bck = strrchr(path, '\\');
    const char *p = last_fwd;
    if (last_bck && (!p || last_bck > p)) p = last_bck;
    return p ? (p + 1) : path;
}

/* Safe path join with explicit truncation detection */
static inline bool nsa_join_path(char *out, size_t out_sz, const char *dir, const char *name) {
    if (!out || out_sz == 0 || !name) return false;
    size_t nlen = strlen(name);
    if (!dir || dir[0] == '\0') {
        if (nlen >= out_sz) {
            out[0] = '\0';
            return false;
        }
        memcpy(out, name, nlen + 1);
        return true;
    }
    size_t dlen = strlen(dir);
    bool has_sep = (dir[dlen - 1] == '/' || dir[dlen - 1] == '\\');
    size_t need = dlen + (has_sep ? 0U : 1U) + nlen + 1U;
    if (need > out_sz) {
        out[0] = '\0';
        return false;
    }
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (!has_sep) {
        out[pos++] = NSA_PATH_SEP;
    }
    memcpy(out + pos, name, nlen + 1);
    return true;
}

/* Validate path string (reject empty, embedded NUL/control chars, or overlong paths) */
static inline bool nsa_validate_path_str(const char *path) {
    if (!path || path[0] == '\0') return false;
    size_t len = strlen(path);
    if (len >= NSA_MAX_PATH) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U) return false;
    }
    return true;
}

/* Strictly parse unsigned 64-bit integer (> 0 when allow_zero == false) */
static inline bool nsa_parse_u64(const char *s, bool allow_zero, uint64_t *out_val) {
    if (!s || *s == '\0' || !out_val) return false;
    if (s[0] == '-' || s[0] == '+') return false;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i])) return false;
    }
    errno = 0;
    char *endp = NULL;
    unsigned long long val = strtoull(s, &endp, 10);
    if (errno == ERANGE || !endp || *endp != '\0') return false;
    if (!allow_zero && val == 0ULL) return false;
    *out_val = (uint64_t)val;
    return true;
}

/* Monotonic wall-clock timestamp in seconds */
static inline double nsa_monotonic_sec(void) {
#if NSA_OS_WINDOWS
    LARGE_INTEGER freq, cnt;
    if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&cnt) && freq.QuadPart > 0) {
        return (double)cnt.QuadPart / (double)freq.QuadPart;
    }
    return (double)GetTickCount64() / 1000.0;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
    }
    return (double)clock() / (double)CLOCKS_PER_SEC;
#endif
}

/* Capture file identity without following symlinks on POSIX */
static inline bool nsa_stat_regular_nofollow(const char *path, NsaFileIdentity *out_id, bool *out_is_symlink) {
    if (out_is_symlink) *out_is_symlink = false;
    if (!nsa_validate_path_str(path)) return false;
#if NSA_OS_WINDOWS
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (out_is_symlink) *out_is_symlink = true;
        return false;
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return false;
    struct _stat64 st;
    if (_stat64(path, &st) != 0) return false;
    if (out_id) {
        out_id->valid = true;
        out_id->size_bytes = (st.st_size >= 0) ? (uint64_t)st.st_size : 0ULL;
        out_id->mtime_sec = (int64_t)st.st_mtime;
        out_id->dev_id = (uint64_t)st.st_dev;
        out_id->inode_id = (uint64_t)st.st_ino;
    }
    return true;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (S_ISLNK(st.st_mode)) {
        if (out_is_symlink) *out_is_symlink = true;
        return false;
    }
    if (!S_ISREG(st.st_mode)) return false;
    if (out_id) {
        out_id->valid = true;
        out_id->size_bytes = (st.st_size >= 0) ? (uint64_t)st.st_size : 0ULL;
        out_id->mtime_sec = (int64_t)st.st_mtime;
        out_id->dev_id = (uint64_t)st.st_dev;
        out_id->inode_id = (uint64_t)st.st_ino;
    }
    return true;
#endif
}

static inline bool nsa_identity_matches(const NsaFileIdentity *a, const NsaFileIdentity *b) {
    if (!a || !b || !a->valid || !b->valid) return false;
    if (a->size_bytes != b->size_bytes) return false;
    if (a->mtime_sec != b->mtime_sec) return false;
#if !NSA_OS_WINDOWS
    if (a->dev_id != b->dev_id || a->inode_id != b->inode_id) return false;
#endif
    return true;
}

static inline void nsa_init_console(void) {
#if NSA_OS_WINDOWS
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD dwMode = 0;
        if (GetConsoleMode(hOut, &dwMode)) {
            dwMode |= 0x0004; /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
            if (SetConsoleMode(hOut, dwMode)) {
                g_nsa_use_color = true;
                return;
            }
        }
    }
    g_nsa_use_color = false;
#else
    g_nsa_use_color = isatty(STDOUT_FILENO) ? true : false;
#endif
}

#endif /* NSA_COMMON_H */
