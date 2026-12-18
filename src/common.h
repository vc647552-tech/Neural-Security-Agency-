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
#endif

#include <ctype.h>
#include <errno.h>
#include <math.h>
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
  #define nsa_mkdir(p) _mkdir(p)
#else
  #define NSA_OS_WINDOWS 0
  #define NSA_PATH_SEP '/'
  #define NSA_PATH_SEP_STR "/"
  #include <dirent.h>
  #include <limits.h>
  #include <sys/stat.h>
  #include <sys/types.h>
  #include <unistd.h>
  #define nsa_mkdir(p) mkdir((p), 0700)
#endif

#define NSA_APP_NAME      "Secure"
#define NSA_ORG_NAME      "Neural Security Agency"
#define NSA_APP_VERSION   "1.0.0"

#define NSA_MAX_PATH      1024
#define NSA_MAX_REASON    512
#define NSA_CHUNK_SIZE    65536U  /* 64 KB constant streaming buffer */
#define NSA_MAX_THREATS   2048

/* Terminal ANSI color helpers (gracefully toggleable) */
extern bool g_nsa_use_color;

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

/* Case-insensitive byte buffer search (handles embedded NUL bytes safely) */
static inline const uint8_t *nsa_memistr(const uint8_t *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || *needle == '\0') return NULL;
    size_t nlen = strlen(needle);
    if (nlen > hay_len) return NULL;
    for (size_t i = 0; i <= hay_len - nlen; i++) {
        size_t j = 0;
        while (j < nlen) {
            unsigned char c1 = (unsigned char)tolower((unsigned char)hay[i + j]);
            unsigned char c2 = (unsigned char)tolower((unsigned char)needle[j]);
            if (c1 != c2) break;
            j++;
        }
        if (j == nlen) return hay + i;
    }
    return NULL;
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

static inline void nsa_join_path(char *out, size_t out_sz, const char *dir, const char *name) {
    if (!out || out_sz == 0) return;
    size_t dlen = dir ? strlen(dir) : 0;
    if (dlen == 0) {
        nsa_strlcpy(out, name ? name : "", out_sz);
        return;
    }
    char last = dir[dlen - 1];
    if (last == '/' || last == '\\') {
        snprintf(out, out_sz, "%s%s", dir, name ? name : "");
    } else {
        snprintf(out, out_sz, "%s%c%s", dir, NSA_PATH_SEP, name ? name : "");
    }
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
