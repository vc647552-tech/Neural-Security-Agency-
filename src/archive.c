/*
 * Neural Security Agency - Secure
 * Pure C17 Bounded RFC 1951 DEFLATE Decompressor & ZIP/GZIP Archive Inspector
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "archive.h"

#define MAXBITS 15
#define MAXLCODES 286
#define MAXDCODES 30
#define MAXCODES (MAXLCODES + MAXDCODES)
#define FIXLCODES 288

typedef struct {
    const uint8_t *src;
    size_t src_len;
    size_t bit_pos;
    uint8_t *dst;
    size_t dst_cap;
    size_t out_len;
    bool hit_cap;
} InflateState;

typedef struct {
    int16_t count[MAXBITS + 1];
    int16_t symbol[FIXLCODES];
} HuffTable;

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static bool read_bits(InflateState *s, unsigned int need, uint32_t *out) {
    if (need > 24U) return false;
    size_t total_bits = s->src_len * 8U;
    if (s->bit_pos + (size_t)need > total_bits) return false;

    uint32_t val = 0;
    for (unsigned int i = 0; i < need; i++) {
        size_t bp = s->bit_pos + (size_t)i;
        uint32_t bit = (uint32_t)((s->src[bp >> 3] >> (bp & 7U)) & 1U);
        val |= (bit << i);
    }
    s->bit_pos += (size_t)need;
    *out = val;
    return true;
}

static int huff_construct(HuffTable *h, const int16_t *length, int n) {
    int16_t offs[MAXBITS + 1];
    for (int len = 0; len <= MAXBITS; len++) {
        h->count[len] = 0;
    }
    for (int sym = 0; sym < n; sym++) {
        if (length[sym] < 0 || length[sym] > MAXBITS) return -1;
        h->count[length[sym]]++;
    }
    if (h->count[0] == n) {
        return 0;
    }

    int left = 1;
    for (int len = 1; len <= MAXBITS; len++) {
        left <<= 1;
        left -= (int)h->count[len];
        if (left < 0) return left;
    }

    offs[1] = 0;
    for (int len = 1; len < MAXBITS; len++) {
        offs[len + 1] = (int16_t)(offs[len] + h->count[len]);
    }

    for (int sym = 0; sym < n; sym++) {
        if (length[sym] != 0) {
            int16_t pos = offs[length[sym]]++;
            if (pos < 0 || pos >= FIXLCODES) return -1;
            h->symbol[pos] = (int16_t)sym;
        }
    }
    return left;
}

static int huff_decode(InflateState *s, const HuffTable *h) {
    int code = 0;
    int first = 0;
    int index = 0;
    size_t total_bits = s->src_len * 8U;

    for (int len = 1; len <= MAXBITS; len++) {
        if (s->bit_pos >= total_bits) return -1;
        int bit = (int)((s->src[s->bit_pos >> 3] >> (s->bit_pos & 7U)) & 1U);
        s->bit_pos++;
        code |= bit;
        int count = (int)h->count[len];
        if (code - count < first) {
            int idx = index + (code - first);
            if (idx < 0 || idx >= FIXLCODES) return -1;
            return (int)h->symbol[idx];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static int decode_codes(InflateState *s, const HuffTable *lencode, const HuffTable *distcode) {
    static const uint16_t lens[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t lext[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dists[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t dext[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    for (;;) {
        int sym = huff_decode(s, lencode);
        if (sym < 0) return -1;
        if (sym < 256) {
            if (s->out_len >= s->dst_cap) {
                s->hit_cap = true;
                return 1;
            }
            s->dst[s->out_len++] = (uint8_t)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29) return -1;
            uint32_t extra = 0;
            if (lext[lidx] > 0 && !read_bits(s, lext[lidx], &extra)) return -1;
            size_t len = (size_t)lens[lidx] + (size_t)extra;

            int dsym = huff_decode(s, distcode);
            if (dsym < 0 || dsym >= 30) return -1;
            uint32_t dex = 0;
            if (dext[dsym] > 0 && !read_bits(s, dext[dsym], &dex)) return -1;
            size_t dist = (size_t)dists[dsym] + (size_t)dex;
            if (dist == 0 || dist > s->out_len) return -1;

            for (size_t i = 0; i < len; i++) {
                if (s->out_len >= s->dst_cap) {
                    s->hit_cap = true;
                    return 1;
                }
                uint8_t b = s->dst[s->out_len - dist];
                s->dst[s->out_len++] = b;
            }
        }
    }
}

static int inflate_stored(InflateState *s) {
    s->bit_pos = (s->bit_pos + 7U) & ~((size_t)7U);
    size_t byte_pos = s->bit_pos >> 3;
    if (byte_pos + 4U > s->src_len) return -1;

    uint16_t len = rd_le16(s->src + byte_pos);
    uint16_t nlen = rd_le16(s->src + byte_pos + 2U);
    if (((uint32_t)len + (uint32_t)nlen) != 0xFFFFU) return -1;
    byte_pos += 4U;

    if (byte_pos + (size_t)len > s->src_len) return -1;
    size_t copy_n = (size_t)len;
    if (s->out_len + copy_n > s->dst_cap) {
        copy_n = s->dst_cap - s->out_len;
        s->hit_cap = true;
    }
    if (copy_n > 0) {
        memcpy(s->dst + s->out_len, s->src + byte_pos, copy_n);
        s->out_len += copy_n;
    }
    s->bit_pos = (byte_pos + (size_t)len) * 8U;
    return s->hit_cap ? 1 : 0;
}

static int inflate_fixed(InflateState *s) {
    HuffTable lencode, distcode;
    int16_t lengths[FIXLCODES];
    int sym = 0;
    for (; sym < 144; sym++) lengths[sym] = 8;
    for (; sym < 256; sym++) lengths[sym] = 9;
    for (; sym < 280; sym++) lengths[sym] = 7;
    for (; sym < FIXLCODES; sym++) lengths[sym] = 8;
    if (huff_construct(&lencode, lengths, FIXLCODES) < 0) return -1;

    for (sym = 0; sym < MAXDCODES; sym++) lengths[sym] = 5;
    if (huff_construct(&distcode, lengths, MAXDCODES) < 0) return -1;

    return decode_codes(s, &lencode, &distcode);
}

static int inflate_dynamic(InflateState *s) {
    static const uint8_t order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    uint32_t v1 = 0, v2 = 0, v3 = 0;
    if (!read_bits(s, 5, &v1) || !read_bits(s, 5, &v2) || !read_bits(s, 4, &v3)) return -1;
    int nlen = (int)v1 + 257;
    int ndist = (int)v2 + 1;
    int ncode = (int)v3 + 4;
    if (nlen > MAXLCODES || ndist > MAXDCODES || ncode > 19) return -1;

    int16_t lengths[MAXCODES];
    for (int i = 0; i < MAXCODES; i++) lengths[i] = 0;

    for (int i = 0; i < ncode; i++) {
        uint32_t cl = 0;
        if (!read_bits(s, 3, &cl)) return -1;
        lengths[order[i]] = (int16_t)cl;
    }

    HuffTable codelen_tbl;
    if (huff_construct(&codelen_tbl, lengths, 19) != 0) return -1;

    int index = 0;
    while (index < nlen + ndist) {
        int sym = huff_decode(s, &codelen_tbl);
        if (sym < 0) return -1;
        if (sym < 16) {
            lengths[index++] = (int16_t)sym;
        } else {
            int16_t val = 0;
            uint32_t rep = 0;
            if (sym == 16) {
                if (index == 0) return -1;
                val = lengths[index - 1];
                if (!read_bits(s, 2, &rep)) return -1;
                rep += 3U;
            } else if (sym == 17) {
                if (!read_bits(s, 3, &rep)) return -1;
                rep += 3U;
            } else if (sym == 18) {
                if (!read_bits(s, 7, &rep)) return -1;
                rep += 11U;
            } else {
                return -1;
            }
            if (index + (int)rep > nlen + ndist) return -1;
            for (uint32_t r = 0; r < rep; r++) {
                lengths[index++] = val;
            }
        }
    }

    if (lengths[256] == 0) return -1;

    HuffTable lencode, distcode;
    if (huff_construct(&lencode, lengths, nlen) < 0) return -1;
    if (huff_construct(&distcode, lengths + nlen, ndist) < 0) return -1;

    return decode_codes(s, &lencode, &distcode);
}

NsaInflateStatus nsa_inflate_raw(const uint8_t *src,
                                 size_t src_len,
                                 uint8_t *dst,
                                 size_t dst_cap,
                                 size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!src || !dst || dst_cap == 0) return NSA_INFLATE_ERR;

    InflateState s;
    memset(&s, 0, sizeof(s));
    s.src = src;
    s.src_len = src_len;
    s.dst = dst;
    s.dst_cap = dst_cap;

    for (;;) {
        uint32_t bfinal = 0, btype = 0;
        if (!read_bits(&s, 1, &bfinal) || !read_bits(&s, 2, &btype)) {
            if (out_len) *out_len = s.out_len;
            return (s.out_len > 0 && s.hit_cap) ? NSA_INFLATE_TRUNCATED : NSA_INFLATE_ERR;
        }
        int rc = -1;
        if (btype == 0U) rc = inflate_stored(&s);
        else if (btype == 1U) rc = inflate_fixed(&s);
        else if (btype == 2U) rc = inflate_dynamic(&s);
        else rc = -1;

        if (rc < 0) {
            if (out_len) *out_len = s.out_len;
            return NSA_INFLATE_ERR;
        }
        if (rc > 0 || s.hit_cap) {
            if (out_len) *out_len = s.out_len;
            return NSA_INFLATE_TRUNCATED;
        }
        if (bfinal != 0U) break;
    }

    if (out_len) *out_len = s.out_len;
    return NSA_INFLATE_OK;
}

static void inspect_zip_entry_payload(const char *name,
                                      uint16_t flags,
                                      uint16_t method,
                                      const uint8_t *comp_ptr,
                                      size_t comp_len,
                                      uint32_t uncomp_hint,
                                      size_t *total_budget,
                                      NsaArchiveMemberCallback cb,
                                      void *ctx) {
    bool encrypted = ((flags & 0x0001U) != 0U);
    if (encrypted) {
        cb(name, NULL, 0, true, false, ctx);
        return;
    }

    if (method == 0U) {
        size_t take = comp_len;
        bool trunc = false;
        if (take > NSA_ARCHIVE_MAX_ENTRY_BYTES) {
            take = NSA_ARCHIVE_MAX_ENTRY_BYTES;
            trunc = true;
        }
        if (take > *total_budget) {
            take = *total_budget;
            trunc = true;
        }
        *total_budget -= take;
        cb(name, comp_ptr, take, false, trunc, ctx);
    } else if (method == 8U) {
        size_t cap = NSA_ARCHIVE_MAX_ENTRY_BYTES;
        if (uncomp_hint > 0U && (size_t)uncomp_hint < cap) {
            cap = (size_t)uncomp_hint;
        }
        if (cap < 65536U && uncomp_hint == 0U) {
            cap = NSA_ARCHIVE_MAX_ENTRY_BYTES;
        }
        if (cap > *total_budget) {
            cap = *total_budget;
        }
        if (cap == 0U) return;

        uint8_t *dec = (uint8_t *)malloc(cap);
        if (!dec) return;

        size_t out_n = 0;
        NsaInflateStatus st = nsa_inflate_raw(comp_ptr, comp_len, dec, cap, &out_n);
        if (st != NSA_INFLATE_ERR || out_n > 0U) {
            if (out_n <= *total_budget) *total_budget -= out_n;
            else *total_budget = 0;
            cb(name, dec, out_n, false, (st == NSA_INFLATE_TRUNCATED), ctx);
        }
        free(dec);
    }
}

bool nsa_inspect_zip_buffer(const uint8_t *buf,
                            size_t len,
                            NsaArchiveMemberCallback cb,
                            void *ctx,
                            int *out_entries) {
    if (out_entries) *out_entries = 0;
    if (!buf || !cb || len < 22U) return false;

    size_t total_budget = NSA_ARCHIVE_MAX_TOTAL_BYTES;
    int entries = 0;

    /* Locate End of Central Directory (PK\x05\x06) */
    size_t eocd_off = SIZE_MAX;
    size_t min_off = (len > 65557U) ? (len - 65557U) : 0U;
    for (size_t pos = len - 22U;; pos--) {
        if (buf[pos] == 'P' && buf[pos + 1U] == 'K' &&
            buf[pos + 2U] == 0x05U && buf[pos + 3U] == 0x06U) {
            eocd_off = pos;
            break;
        }
        if (pos == min_off) break;
    }

    if (eocd_off != SIZE_MAX) {
        uint16_t cd_count = rd_le16(buf + eocd_off + 10U);
        uint32_t cd_size = rd_le32(buf + eocd_off + 12U);
        uint32_t cd_off = rd_le32(buf + eocd_off + 16U);

        if ((uint64_t)cd_off + (uint64_t)cd_size <= (uint64_t)len && cd_count > 0U) {
            size_t p = (size_t)cd_off;
            size_t cd_end = p + (size_t)cd_size;
            for (uint16_t i = 0; i < cd_count && p + 46U <= cd_end && entries < NSA_ARCHIVE_MAX_ENTRIES; i++) {
                if (buf[p] != 'P' || buf[p + 1U] != 'K' ||
                    buf[p + 2U] != 0x01U || buf[p + 3U] != 0x02U) {
                    break;
                }
                uint16_t flags = rd_le16(buf + p + 8U);
                uint16_t method = rd_le16(buf + p + 10U);
                uint32_t comp_sz = rd_le32(buf + p + 20U);
                uint32_t uncomp_sz = rd_le32(buf + p + 24U);
                uint16_t fn_len = rd_le16(buf + p + 28U);
                uint16_t ex_len = rd_le16(buf + p + 30U);
                uint16_t cm_len = rd_le16(buf + p + 32U);
                uint32_t lfh_off = rd_le32(buf + p + 42U);

                size_t next_cd = p + 46U + (size_t)fn_len + (size_t)ex_len + (size_t)cm_len;
                if (next_cd > cd_end) break;

                if (fn_len > 0U && (size_t)lfh_off + 30U <= len &&
                    buf[lfh_off] == 'P' && buf[lfh_off + 1U] == 'K' &&
                    buf[lfh_off + 2U] == 0x03U && buf[lfh_off + 3U] == 0x04U) {
                    char name[256];
                    size_t ncopy = (fn_len < sizeof(name) - 1U) ? (size_t)fn_len : (sizeof(name) - 1U);
                    memcpy(name, buf + p + 46U, ncopy);
                    name[ncopy] = '\0';

                    if (name[ncopy - 1U] != '/') {
                        uint16_t lfh_fn = rd_le16(buf + lfh_off + 26U);
                        uint16_t lfh_ex = rd_le16(buf + lfh_off + 28U);
                        uint64_t data_off = (uint64_t)lfh_off + 30ULL + (uint64_t)lfh_fn + (uint64_t)lfh_ex;
                        if (data_off + (uint64_t)comp_sz <= (uint64_t)len && total_budget > 0U) {
                            entries++;
                            inspect_zip_entry_payload(
                                name, flags, method,
                                buf + (size_t)data_off, (size_t)comp_sz,
                                uncomp_sz, &total_budget, cb, ctx);
                        }
                    }
                }
                p = next_cd;
            }
            if (out_entries) *out_entries = entries;
            return entries > 0;
        }
    }

    /* Fallback: sequentially walk Local File Headers (PK\x03\x04) */
    size_t p = 0;
    while (p + 30U <= len && entries < NSA_ARCHIVE_MAX_ENTRIES) {
        if (buf[p] != 'P' || buf[p + 1U] != 'K' ||
            buf[p + 2U] != 0x03U || buf[p + 3U] != 0x04U) {
            break;
        }
        uint16_t flags = rd_le16(buf + p + 6U);
        uint16_t method = rd_le16(buf + p + 8U);
        uint32_t comp_sz = rd_le32(buf + p + 18U);
        uint32_t uncomp_sz = rd_le32(buf + p + 22U);
        uint16_t fn_len = rd_le16(buf + p + 26U);
        uint16_t ex_len = rd_le16(buf + p + 28U);

        uint64_t data_off = (uint64_t)p + 30ULL + (uint64_t)fn_len + (uint64_t)ex_len;
        if (data_off + (uint64_t)comp_sz > (uint64_t)len) break;
        if ((flags & 0x0008U) != 0U && comp_sz == 0U) break;

        if (fn_len > 0U) {
            char name[256];
            size_t ncopy = (fn_len < sizeof(name) - 1U) ? (size_t)fn_len : (sizeof(name) - 1U);
            memcpy(name, buf + p + 30U, ncopy);
            name[ncopy] = '\0';
            if (name[ncopy - 1U] != '/' && total_budget > 0U) {
                entries++;
                inspect_zip_entry_payload(
                    name, flags, method,
                    buf + (size_t)data_off, (size_t)comp_sz,
                    uncomp_sz, &total_budget, cb, ctx);
            }
        }
        p = (size_t)(data_off + (uint64_t)comp_sz);
    }

    if (out_entries) *out_entries = entries;
    return entries > 0;
}

bool nsa_inspect_gzip_buffer(const uint8_t *buf,
                             size_t len,
                             NsaArchiveMemberCallback cb,
                             void *ctx,
                             int *out_entries) {
    if (out_entries) *out_entries = 0;
    if (!buf || !cb || len < 18U) return false;
    if (buf[0] != 0x1FU || buf[1] != 0x8BU || buf[2] != 0x08U) return false;

    uint8_t flg = buf[3];
    size_t pos = 10U;

    if (flg & 0x04U) { /* FEXTRA */
        if (pos + 2U > len) return false;
        uint16_t xlen = rd_le16(buf + pos);
        pos += 2U + (size_t)xlen;
    }

    char name[256];
    nsa_strlcpy(name, "gzip_payload", sizeof(name));
    if (flg & 0x08U) { /* FNAME */
        size_t start = pos;
        while (pos < len && buf[pos] != 0U) pos++;
        if (pos >= len) return false;
        size_t nlen = pos - start;
        if (nlen > 0U) {
            size_t ncopy = (nlen < sizeof(name) - 1U) ? nlen : (sizeof(name) - 1U);
            memcpy(name, buf + start, ncopy);
            name[ncopy] = '\0';
        }
        pos++;
    }
    if (flg & 0x10U) { /* FCOMMENT */
        while (pos < len && buf[pos] != 0U) pos++;
        if (pos >= len) return false;
        pos++;
    }
    if (flg & 0x02U) { /* FHCRC */
        pos += 2U;
    }
    if (pos + 8U > len) return false;

    size_t comp_len = len - pos - 8U;
    uint8_t *dec = (uint8_t *)malloc(NSA_ARCHIVE_MAX_ENTRY_BYTES);
    if (!dec) return false;

    size_t out_n = 0;
    NsaInflateStatus st = nsa_inflate_raw(buf + pos, comp_len, dec, NSA_ARCHIVE_MAX_ENTRY_BYTES, &out_n);
    bool ok = false;
    if (st != NSA_INFLATE_ERR || out_n > 0U) {
        cb(name, dec, out_n, false, (st == NSA_INFLATE_TRUNCATED), ctx);
        if (out_entries) *out_entries = 1;
        ok = true;
    }
    free(dec);
    return ok;
}
