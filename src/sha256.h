/*
 * Neural Security Agency - Secure
 * Pure C FIPS 180-4 SHA-256 & File Integrity Implementation
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#ifndef NSA_SHA256_H
#define NSA_SHA256_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} NsaSha256Ctx;

void nsa_sha256_init(NsaSha256Ctx *ctx);
void nsa_sha256_update(NsaSha256Ctx *ctx, const uint8_t *data, size_t len);
void nsa_sha256_final(NsaSha256Ctx *ctx, uint8_t hash[32]);
void nsa_sha256_to_hex(const uint8_t hash[32], char hex_out[65]);

/* Convenience one-shot buffer hash */
void nsa_sha256_bytes(const uint8_t *data, size_t len, char hex_out[65]);

/* Compute complete read-only SHA-256 of a file with read-error detection */
bool nsa_sha256_file(const char *filepath, char hex_out[65], uint64_t *out_bytes_hashed);

#endif /* NSA_SHA256_H */
