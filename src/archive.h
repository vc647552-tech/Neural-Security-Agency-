/*
 * Neural Security Agency - Secure
 * Pure C17 Bounded RFC 1951 DEFLATE Decompressor & ZIP/GZIP Archive Inspector
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_ARCHIVE_H
#define NSA_ARCHIVE_H

#include "common.h"

#define NSA_ARCHIVE_MAX_ENTRIES        64
#define NSA_ARCHIVE_MAX_ENTRY_BYTES    (2U * 1024U * 1024U)
#define NSA_ARCHIVE_MAX_TOTAL_BYTES    (8U * 1024U * 1024U)
#define NSA_ARCHIVE_MAX_FILE_READ      (16U * 1024U * 1024U)

typedef enum {
    NSA_INFLATE_OK        = 0,
    NSA_INFLATE_TRUNCATED = 1,
    NSA_INFLATE_ERR       = -1
} NsaInflateStatus;

typedef void (*NsaArchiveMemberCallback)(const char *member_name,
                                         const uint8_t *data,
                                         size_t len,
                                         bool encrypted,
                                         bool truncated,
                                         void *ctx);

/* Pure C17 RFC 1951 raw DEFLATE inflate with strict bounds & zip-bomb cap */
NsaInflateStatus nsa_inflate_raw(const uint8_t *src,
                                 size_t src_len,
                                 uint8_t *dst,
                                 size_t dst_cap,
                                 size_t *out_len);

/* Inspect a ZIP archive buffer (Central Directory + Local File Headers) */
bool nsa_inspect_zip_buffer(const uint8_t *buf,
                            size_t len,
                            NsaArchiveMemberCallback cb,
                            void *ctx,
                            int *out_entries);

/* Inspect a GZIP stream buffer (RFC 1952 header + DEFLATE payload) */
bool nsa_inspect_gzip_buffer(const uint8_t *buf,
                             size_t len,
                             NsaArchiveMemberCallback cb,
                             void *ctx,
                             int *out_entries);

#endif /* NSA_ARCHIVE_H */
