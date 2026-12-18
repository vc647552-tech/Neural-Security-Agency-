/*
 * Neural Security Agency - Secure
 * Transaction-Safe Quarantine & Audit Manager
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "quarantine.h"
#include "sha256.h"

#if NSA_OS_WINDOWS
  #include <sys/stat.h>
  #define NSA_S_IREAD  _S_IREAD
  #define NSA_S_IWRITE _S_IWRITE
#endif

typedef struct {
    char magic[8];           /* NSAQ1\0\0\0 */
    uint64_t original_size;
    uint8_t sha256_raw[32];
    uint8_t mask_byte;
    uint8_t reserved[15];
} NsaVaultHeader;

static uint64_t fnv1a_entry(const NsaQuarantineEntry *e) {
    /* Compute FNV-1a over all fields excluding checksum itself */
    const uint8_t *bytes = (const uint8_t *)e;
    size_t len = offsetof(NsaQuarantineEntry, checksum);
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)bytes[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void get_qpath(char *out, size_t sz, const char *name) {
    nsa_join_path(out, sz, NSA_QUARANTINE_DIR, name);
}

static bool ensure_quarantine_dir(void) {
#if NSA_OS_WINDOWS
    DWORD attrs = GetFileAttributesA(NSA_QUARANTINE_DIR);
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    return (_mkdir(NSA_QUARANTINE_DIR) == 0);
#else
    struct stat st;
    if (lstat(NSA_QUARANTINE_DIR, &st) == 0) {
        if (!S_ISDIR(st.st_mode)) return false;
        chmod(NSA_QUARANTINE_DIR, 0700);
        return true;
    }
    if (mkdir(NSA_QUARANTINE_DIR, 0700) != 0) return false;
    chmod(NSA_QUARANTINE_DIR, 0700);
    return true;
#endif
}

static void audit_log(const char *action, uint64_t id, const char *status,
                      const char *sha256, const char *path, const char *detail) {
    if (!ensure_quarantine_dir()) return;
    char apath[NSA_MAX_PATH];
    get_qpath(apath, sizeof(apath), "audit.log");
    FILE *af = fopen(apath, "a");
    if (!af) return;

    time_t now = time(NULL);
    struct tm tmbuf;
    char tstr[32];
#if NSA_OS_WINDOWS
    if (localtime_s(&tmbuf, &now) == 0) {
        strftime(tstr, sizeof(tstr), "%Y-%m-%dT%H:%M:%S", &tmbuf);
    } else {
        nsa_strlcpy(tstr, "unknown", sizeof(tstr));
    }
#else
    if (localtime_r(&now, &tmbuf) != NULL) {
        strftime(tstr, sizeof(tstr), "%Y-%m-%dT%H:%M:%S", &tmbuf);
    } else {
        nsa_strlcpy(tstr, "unknown", sizeof(tstr));
    }
#endif
    fprintf(af, "%s | %s | id=%llu | %s | sha256=%s | path=%s | %s\n",
            tstr,
            action ? action : "UNKNOWN",
            (unsigned long long)id,
            status ? status : "UNKNOWN",
            (sha256 && sha256[0]) ? sha256 : "-",
            (path && path[0]) ? path : "-",
            (detail && detail[0]) ? detail : "-");
    fclose(af);
#if !NSA_OS_WINDOWS
    chmod(apath, 0600);
#endif
}

static bool fsync_stream(FILE *fp) {
    if (!fp) return false;
    if (fflush(fp) != 0) return false;
#if NSA_OS_WINDOWS
    int fd = _fileno(fp);
    if (fd >= 0) _commit(fd);
    return true;
#else
    int fd = fileno(fp);
    if (fd >= 0) {
        if (fsync(fd) != 0 && errno != EINVAL) {
            return false;
        }
    }
    return true;
#endif
}

/* Open a new file exclusively (fails if file already exists) */
static FILE *fopen_exclusive_rw(const char *path, const char *mode) {
#if NSA_OS_WINDOWS
    int fd = _open(path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, NSA_S_IREAD | NSA_S_IWRITE);
    if (fd < 0) return NULL;
    FILE *fp = _fdopen(fd, mode);
    if (!fp) {
        _close(fd);
        return NULL;
    }
    return fp;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NULL;
    FILE *fp = fdopen(fd, mode);
    if (!fp) {
        close(fd);
        return NULL;
    }
    return fp;
#endif
}

static bool atomic_replace_file(const char *tmp_path, const char *dst_path) {
#if NSA_OS_WINDOWS
    return (MoveFileExA(tmp_path, dst_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0);
#else
    return (rename(tmp_path, dst_path) == 0);
#endif
}

static bool is_valid_vault_filename(const char *name) {
    if (!name || name[0] == '\0') return false;
    if (strstr(name, "..") != NULL) return false;
    if (strchr(name, '/') != NULL || strchr(name, '\\') != NULL) return false;
    return true;
}

static bool is_valid_entry(const NsaQuarantineEntry *e) {
    if (!e) return false;
    if (e->magic != NSA_MANIFEST_ENTRY_MAGIC) return false;
    if (e->id == 0) return false;
    if (!nsa_validate_path_str(e->original_path)) return false;
    if (!is_valid_vault_filename(e->vault_filename)) return false;
    if (strlen(e->sha256) != 64) return false;
    if (fnv1a_entry(e) != e->checksum) return false;
    return true;
}

static bool hex_to_bytes32(const char hex[65], uint8_t out[32]) {
    if (!hex || strlen(hex) != 64) return false;
    for (int i = 0; i < 32; i++) {
        unsigned int byte_val = 0;
        char pair[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        if (!isxdigit((unsigned char)pair[0]) || !isxdigit((unsigned char)pair[1])) {
            return false;
        }
        sscanf(pair, "%02x", &byte_val);
        out[i] = (uint8_t)byte_val;
    }
    return true;
}

/* Load all valid entries from manifest.dat (with crash fallback to manifest.bak) */
static bool manifest_load_file(const char *path, NsaQuarantineEntry **out_entries, size_t *out_count) {
    *out_entries = NULL;
    *out_count = 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) return false;

    NsaManifestHeader hdr;
    if (fread(&hdr, sizeof(hdr), 1, fp) != 1 ||
        hdr.magic != NSA_MANIFEST_MAGIC ||
        hdr.version != NSA_MANIFEST_VERSION ||
        hdr.entry_count > 100000ULL) {
        fclose(fp);
        return false;
    }

    if (hdr.entry_count == 0) {
        fclose(fp);
        return true;
    }

    NsaQuarantineEntry *arr = (NsaQuarantineEntry *)calloc((size_t)hdr.entry_count, sizeof(NsaQuarantineEntry));
    if (!arr) {
        fclose(fp);
        return false;
    }

    size_t n = fread(arr, sizeof(NsaQuarantineEntry), (size_t)hdr.entry_count, fp);
    bool err = ferror(fp) != 0;
    fclose(fp);

    if (err || n != (size_t)hdr.entry_count) {
        free(arr);
        return false;
    }

    for (size_t i = 0; i < n; i++) {
        if (!is_valid_entry(&arr[i])) {
            free(arr);
            return false;
        }
    }

    *out_entries = arr;
    *out_count = n;
    return true;
}

static bool manifest_load(NsaQuarantineEntry **out_entries, size_t *out_count, bool *out_missing) {
    *out_entries = NULL;
    *out_count = 0;
    if (out_missing) *out_missing = false;

    char mpath[NSA_MAX_PATH], bpath[NSA_MAX_PATH];
    get_qpath(mpath, sizeof(mpath), "manifest.dat");
    get_qpath(bpath, sizeof(bpath), "manifest.bak");

    bool m_exists = false, b_exists = false;
    {
        FILE *t = fopen(mpath, "rb");
        if (t) { m_exists = true; fclose(t); }
        t = fopen(bpath, "rb");
        if (t) { b_exists = true; fclose(t); }
    }

    if (!m_exists && !b_exists) {
        if (out_missing) *out_missing = true;
        return true;
    }

    if (m_exists && manifest_load_file(mpath, out_entries, out_count)) {
        return true;
    }

    /* Crash recovery from manifest.bak */
    if (b_exists && manifest_load_file(bpath, out_entries, out_count)) {
        return true;
    }
    return false;
}

static bool manifest_save_atomic(const NsaQuarantineEntry *entries, size_t count) {
    if (!ensure_quarantine_dir()) return false;

    char mpath[NSA_MAX_PATH], bpath[NSA_MAX_PATH], tpath[NSA_MAX_PATH];
    get_qpath(mpath, sizeof(mpath), "manifest.dat");
    get_qpath(bpath, sizeof(bpath), "manifest.bak");
    get_qpath(tpath, sizeof(tpath), "manifest.tmp");

    nsa_delete_file_safe(tpath);

    FILE *tf = fopen_exclusive_rw(tpath, "wb");
    if (!tf) return false;

    NsaManifestHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = NSA_MANIFEST_MAGIC;
    hdr.version = NSA_MANIFEST_VERSION;
    hdr.entry_count = (uint64_t)count;

    bool ok = (fwrite(&hdr, sizeof(hdr), 1, tf) == 1);
    if (ok && count > 0) {
        ok = (fwrite(entries, sizeof(NsaQuarantineEntry), count, tf) == count);
    }
    if (ok) {
        ok = fsync_stream(tf);
    }
    if (fclose(tf) != 0) ok = false;

    if (!ok) {
        nsa_delete_file_safe(tpath);
        return false;
    }

    /* Backup current manifest.dat if valid before atomic swap */
    NsaQuarantineEntry *cur = NULL;
    size_t cur_cnt = 0;
    if (manifest_load_file(mpath, &cur, &cur_cnt)) {
        char btmp[NSA_MAX_PATH];
        get_qpath(btmp, sizeof(btmp), "manifest.bak.tmp");
        nsa_delete_file_safe(btmp);
        FILE *bf = fopen_exclusive_rw(btmp, "wb");
        if (bf) {
            NsaManifestHeader bhdr = { NSA_MANIFEST_MAGIC, NSA_MANIFEST_VERSION, (uint64_t)cur_cnt };
            bool bok = (fwrite(&bhdr, sizeof(bhdr), 1, bf) == 1);
            if (bok && cur_cnt > 0) bok = (fwrite(cur, sizeof(NsaQuarantineEntry), cur_cnt, bf) == cur_cnt);
            if (bok) bok = fsync_stream(bf);
            if (fclose(bf) == 0 && bok) {
                atomic_replace_file(btmp, bpath);
            } else {
                nsa_delete_file_safe(btmp);
            }
        }
        free(cur);
    }

    if (!atomic_replace_file(tpath, mpath)) {
        nsa_delete_file_safe(tpath);
        return false;
    }
#if !NSA_OS_WINDOWS
    chmod(mpath, 0600);
#endif
    return true;
}

bool nsa_delete_file_safe(const char *filepath) {
    if (!nsa_validate_path_str(filepath)) return false;
#if NSA_OS_WINDOWS
    SetFileAttributesA(filepath, FILE_ATTRIBUTE_NORMAL);
    return (_unlink(filepath) == 0);
#else
    return (unlink(filepath) == 0);
#endif
}

bool nsa_delete_file_verified(const char *filepath,
                              const NsaFileIdentity *expected_id,
                              const char *expected_full_sha256) {
    if (!nsa_validate_path_str(filepath)) return false;

    NsaFileIdentity cur;
    bool is_sym = false;
    if (!nsa_stat_regular_nofollow(filepath, &cur, &is_sym) || is_sym) {
        return false;
    }
    if (expected_id && expected_id->valid && !nsa_identity_matches(expected_id, &cur)) {
        audit_log("DELETE", 0, "TOCTOU_ABORT", expected_full_sha256, filepath,
                  "File identity changed since scan");
        return false;
    }
    if (expected_full_sha256 && strlen(expected_full_sha256) == 64) {
        char actual_sha[65];
        if (!nsa_sha256_file(filepath, actual_sha, NULL) ||
            strcmp(actual_sha, expected_full_sha256) != 0) {
            audit_log("DELETE", 0, "HASH_MISMATCH_ABORT", expected_full_sha256, filepath,
                      "File hash changed since scan");
            return false;
        }
    }

    bool removed = nsa_delete_file_safe(filepath);
    audit_log("DELETE", 0, removed ? "OK" : "FAILED", expected_full_sha256, filepath,
              removed ? "User-confirmed permanent deletion" : "Unlink failed");
    return removed;
}

/* Write source file into exclusive NSAQ container & return true only on complete flushed write */
static bool write_vault_container(const char *src_path,
                                  const char *vault_path,
                                  uint64_t orig_size,
                                  const char sha_hex[65]) {
    uint8_t sha_raw[32];
    if (!hex_to_bytes32(sha_hex, sha_raw)) return false;

    FILE *in = fopen(src_path, "rb");
    if (!in) return false;

    FILE *out = fopen_exclusive_rw(vault_path, "wb");
    if (!out) {
        fclose(in);
        return false;
    }

    NsaVaultHeader vhdr;
    memset(&vhdr, 0, sizeof(vhdr));
    memcpy(vhdr.magic, NSA_VAULT_MAGIC, 8);
    vhdr.original_size = orig_size;
    memcpy(vhdr.sha256_raw, sha_raw, 32);
    vhdr.mask_byte = (uint8_t)NSA_QUARANTINE_NEUT_MASK;

    bool ok = (fwrite(&vhdr, sizeof(vhdr), 1, out) == 1);
    uint8_t *buf = (uint8_t *)malloc(NSA_CHUNK_SIZE);
    if (!buf) ok = false;

    uint64_t total_copied = 0;
    while (ok) {
        size_t n = fread(buf, 1, NSA_CHUNK_SIZE, in);
        if (n > 0) {
            for (size_t i = 0; i < n; i++) {
                buf[i] ^= vhdr.mask_byte;
            }
            if (fwrite(buf, 1, n, out) != n) {
                ok = false;
                break;
            }
            total_copied += (uint64_t)n;
        }
        if (n < NSA_CHUNK_SIZE) {
            if (ferror(in)) ok = false;
            break;
        }
    }

    if (ok && total_copied != orig_size) {
        ok = false;
    }
    if (ok && !fsync_stream(out)) {
        ok = false;
    }

    free(buf);
    fclose(in);
    if (fclose(out) != 0) ok = false;

    if (!ok) {
        nsa_delete_file_safe(vault_path);
    }
    return ok;
}

/* Verify NSAQ container header, size, and SHA-256 of unmasked payload */
static bool verify_vault_container(const char *vault_path, const char expected_sha[65], uint64_t *out_size) {
    FILE *vf = fopen(vault_path, "rb");
    if (!vf) return false;

    NsaVaultHeader vhdr;
    if (fread(&vhdr, sizeof(vhdr), 1, vf) != 1 || memcmp(vhdr.magic, NSA_VAULT_MAGIC, 8) != 0) {
        fclose(vf);
        return false;
    }

    uint8_t *buf = (uint8_t *)malloc(NSA_CHUNK_SIZE);
    if (!buf) {
        fclose(vf);
        return false;
    }

    NsaSha256Ctx ctx;
    nsa_sha256_init(&ctx);
    uint64_t payload_bytes = 0;
    bool io_err = false;

    for (;;) {
        size_t n = fread(buf, 1, NSA_CHUNK_SIZE, vf);
        if (n > 0) {
            for (size_t i = 0; i < n; i++) {
                buf[i] ^= vhdr.mask_byte;
            }
            nsa_sha256_update(&ctx, buf, n);
            payload_bytes += (uint64_t)n;
        }
        if (n < NSA_CHUNK_SIZE) {
            if (ferror(vf)) io_err = true;
            break;
        }
    }

    free(buf);
    fclose(vf);

    if (io_err || payload_bytes != vhdr.original_size) return false;

    uint8_t digest[32];
    char hex[65];
    nsa_sha256_final(&ctx, digest);
    nsa_sha256_to_hex(digest, hex);

    uint8_t hdr_raw[32];
    memcpy(hdr_raw, vhdr.sha256_raw, 32);
    char hdr_hex[65];
    nsa_sha256_to_hex(hdr_raw, hdr_hex);

    if (strcmp(hex, hdr_hex) != 0) return false;
    if (expected_sha && strlen(expected_sha) == 64 && strcmp(hex, expected_sha) != 0) return false;

    if (out_size) *out_size = payload_bytes;
    return true;
}

static uint64_t generate_unique_id(const NsaQuarantineEntry *entries, size_t count) {
    uint64_t base = (uint64_t)time(NULL) * 1000000ULL + ((uint64_t)clock() % 1000000ULL);
    if (base == 0) base = 1;
    for (;;) {
        bool clash = false;
        for (size_t i = 0; i < count; i++) {
            if (entries[i].id == base) {
                clash = true;
                break;
            }
        }
        if (!clash) return base;
        base++;
    }
}

bool nsa_quarantine_file_tx(const char *filepath,
                            const NsaFileIdentity *expected_id,
                            double risk_percent,
                            uint64_t *out_id,
                            char *err_buf,
                            size_t err_sz) {
    if (err_buf && err_sz > 0) err_buf[0] = '\0';
    if (!nsa_validate_path_str(filepath)) {
        nsa_strlcpy(err_buf, "Invalid file path", err_sz);
        return false;
    }

    NsaFileIdentity cur_id;
    bool is_sym = false;
    if (!nsa_stat_regular_nofollow(filepath, &cur_id, &is_sym) || is_sym) {
        nsa_strlcpy(err_buf, is_sym ? "Refusing to quarantine symlink" : "Target file missing or not regular", err_sz);
        return false;
    }

    if (expected_id && expected_id->valid && !nsa_identity_matches(expected_id, &cur_id)) {
        nsa_strlcpy(err_buf, "TOCTOU check failed: file modified since scan", err_sz);
        audit_log("QUARANTINE", 0, "TOCTOU_ABORT", NULL, filepath, err_buf);
        return false;
    }

    char full_sha[65];
    uint64_t hashed_bytes = 0;
    if (!nsa_sha256_file(filepath, full_sha, &hashed_bytes) || hashed_bytes != cur_id.size_bytes) {
        nsa_strlcpy(err_buf, "Failed to compute complete source SHA-256", err_sz);
        return false;
    }

    if (!ensure_quarantine_dir()) {
        nsa_strlcpy(err_buf, "Cannot create or access quarantine directory", err_sz);
        return false;
    }

    NsaQuarantineEntry *entries = NULL;
    size_t count = 0;
    bool missing_manifest = false;
    if (!manifest_load(&entries, &count, &missing_manifest)) {
        nsa_strlcpy(err_buf, "Manifest corrupted; refusing to overwrite", err_sz);
        return false;
    }

    uint64_t new_id = generate_unique_id(entries, count);

    NsaQuarantineEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.magic = NSA_MANIFEST_ENTRY_MAGIC;
    entry.id = new_id;
    nsa_strlcpy(entry.original_path, filepath, sizeof(entry.original_path));
    snprintf(entry.vault_filename, sizeof(entry.vault_filename),
             "q_%llu.vault", (unsigned long long)new_id);
    nsa_strlcpy(entry.sha256, full_sha, sizeof(entry.sha256));
    entry.original_size = cur_id.size_bytes;
    entry.risk_percent = risk_percent;
    entry.timestamp = (long long)time(NULL);
    entry.checksum = fnv1a_entry(&entry);

    char vault_path[NSA_MAX_PATH];
    get_qpath(vault_path, sizeof(vault_path), entry.vault_filename);

    if (!write_vault_container(filepath, vault_path, cur_id.size_bytes, full_sha)) {
        free(entries);
        nsa_strlcpy(err_buf, "Failed writing quarantine vault container", err_sz);
        audit_log("QUARANTINE", new_id, "WRITE_FAIL", full_sha, filepath, err_buf);
        return false;
    }

    uint64_t verified_sz = 0;
    if (!verify_vault_container(vault_path, full_sha, &verified_sz) || verified_sz != cur_id.size_bytes) {
        nsa_delete_file_safe(vault_path);
        free(entries);
        nsa_strlcpy(err_buf, "Post-write vault verification failed; original kept", err_sz);
        audit_log("QUARANTINE", new_id, "VERIFY_FAIL", full_sha, filepath, err_buf);
        return false;
    }

    NsaQuarantineEntry *new_arr = (NsaQuarantineEntry *)realloc(
        entries, (count + 1) * sizeof(NsaQuarantineEntry));
    if (!new_arr) {
        nsa_delete_file_safe(vault_path);
        free(entries);
        nsa_strlcpy(err_buf, "Memory allocation failure updating manifest", err_sz);
        return false;
    }
    entries = new_arr;
    entries[count] = entry;

    if (!manifest_save_atomic(entries, count + 1)) {
        nsa_delete_file_safe(vault_path);
        free(entries);
        nsa_strlcpy(err_buf, "Atomic manifest save failed; original kept", err_sz);
        audit_log("QUARANTINE", new_id, "MANIFEST_FAIL", full_sha, filepath, err_buf);
        return false;
    }

    /* Final TOCTOU check before unlinking original */
    NsaFileIdentity post_id;
    if (!nsa_stat_regular_nofollow(filepath, &post_id, &is_sym) ||
        !nsa_identity_matches(&cur_id, &post_id) ||
        !nsa_delete_file_safe(filepath)) {
        /* Roll back manifest and vault so original is never orphaned */
        manifest_save_atomic(entries, count);
        nsa_delete_file_safe(vault_path);
        free(entries);
        nsa_strlcpy(err_buf, "Could not remove original file; rolled back quarantine", err_sz);
        audit_log("QUARANTINE", new_id, "UNLINK_ROLLBACK", full_sha, filepath, err_buf);
        return false;
    }

    free(entries);
    if (out_id) *out_id = new_id;
    audit_log("QUARANTINE", new_id, "OK", full_sha, filepath, "Isolated in NSAQ vault (non-encrypted)");
    return true;
}

bool nsa_quarantine_file(const char *filepath,
                         const char *expected_sha256,
                         double risk_percent,
                         uint64_t *out_id) {
    (void)expected_sha256;
    char err[128];
    return nsa_quarantine_file_tx(filepath, NULL, risk_percent, out_id, err, sizeof(err));
}

bool nsa_quarantine_list(size_t *out_count) {
    NsaQuarantineEntry *entries = NULL;
    size_t count = 0;
    bool missing = false;
    if (!manifest_load(&entries, &count, &missing)) {
        printf("%s[ERROR]%s Quarantine manifest is corrupted.\n", CLR_RED, CLR_RESET);
        if (out_count) *out_count = 0;
        return false;
    }

    if (out_count) *out_count = count;
    if (missing || count == 0) {
        free(entries);
        printf("\n%s[INFO]%s Quarantine vault is empty.\n", CLR_CYAN, CLR_RESET);
        return true;
    }

    printf("\n%s=== Neural Security Agency - Quarantine Vault (%zu item(s)) ===%s\n",
           CLR_BOLD, count, CLR_RESET);
    printf("  (Note: Files are isolated with restricted permissions & execution-neutralization, not encrypted.)\n\n");
    for (size_t i = 0; i < count; i++) {
        printf("  [%zu] ID: %s%llu%s | Size: %llu B | Risk: %.1f%% | Original: %s\n",
               i + 1, CLR_YELLOW, (unsigned long long)entries[i].id, CLR_RESET,
               (unsigned long long)entries[i].original_size,
               entries[i].risk_percent, entries[i].original_path);
        printf("       SHA-256: %s\n", entries[i].sha256);
    }
    free(entries);
    return true;
}

bool nsa_quarantine_verify_all(size_t *out_ok, size_t *out_bad) {
    if (out_ok) *out_ok = 0;
    if (out_bad) *out_bad = 0;

    NsaQuarantineEntry *entries = NULL;
    size_t count = 0;
    bool missing = false;
    if (!manifest_load(&entries, &count, &missing)) {
        return false;
    }

    size_t ok_cnt = 0, bad_cnt = 0;
    for (size_t i = 0; i < count; i++) {
        char vault_path[NSA_MAX_PATH];
        get_qpath(vault_path, sizeof(vault_path), entries[i].vault_filename);
        uint64_t vsz = 0;
        if (verify_vault_container(vault_path, entries[i].sha256, &vsz) &&
            vsz == entries[i].original_size) {
            ok_cnt++;
        } else {
            bad_cnt++;
        }
    }

    free(entries);
    if (out_ok) *out_ok = ok_cnt;
    if (out_bad) *out_bad = bad_cnt;
    return (bad_cnt == 0);
}

bool nsa_quarantine_restore_ex(uint64_t id,
                               bool overwrite,
                               char *err_buf,
                               size_t err_sz) {
    if (err_buf && err_sz > 0) err_buf[0] = '\0';
    if (id == 0) {
        nsa_strlcpy(err_buf, "Invalid quarantine ID (0)", err_sz);
        return false;
    }

    NsaQuarantineEntry *entries = NULL;
    size_t count = 0;
    bool missing = false;
    if (!manifest_load(&entries, &count, &missing) || missing || count == 0) {
        free(entries);
        nsa_strlcpy(err_buf, "Quarantine manifest not found or empty", err_sz);
        return false;
    }

    size_t idx = count;
    for (size_t i = 0; i < count; i++) {
        if (entries[i].id == id) {
            idx = i;
            break;
        }
    }
    if (idx == count) {
        free(entries);
        nsa_strlcpy(err_buf, "Quarantine ID not found", err_sz);
        return false;
    }

    NsaQuarantineEntry target = entries[idx];
    char vault_path[NSA_MAX_PATH];
    get_qpath(vault_path, sizeof(vault_path), target.vault_filename);

    /* Verify vault integrity before restoring */
    uint64_t vsz = 0;
    if (!verify_vault_container(vault_path, target.sha256, &vsz) || vsz != target.original_size) {
        free(entries);
        nsa_strlcpy(err_buf, "Vault integrity verification failed (SHA-256 mismatch)", err_sz);
        audit_log("RESTORE", id, "INTEGRITY_FAIL", target.sha256, target.original_path, err_buf);
        return false;
    }

    /* Check destination existence unless overwrite explicitly permitted */
    if (!overwrite) {
        FILE *chk = fopen(target.original_path, "rb");
        if (chk) {
            fclose(chk);
            free(entries);
            nsa_strlcpy(err_buf, "Destination file already exists (refusing overwrite)", err_sz);
            audit_log("RESTORE", id, "DEST_EXISTS", target.sha256, target.original_path, err_buf);
            return false;
        }
    }

    char tmp_dst[NSA_MAX_PATH];
    int n = snprintf(tmp_dst, sizeof(tmp_dst), "%s.nsa_restore_%llu",
                     target.original_path, (unsigned long long)id);
    if (n < 0 || (size_t)n >= sizeof(tmp_dst)) {
        free(entries);
        nsa_strlcpy(err_buf, "Restored temporary path exceeds NSA_MAX_PATH", err_sz);
        return false;
    }
    nsa_delete_file_safe(tmp_dst);

    FILE *vf = fopen(vault_path, "rb");
    if (!vf) {
        free(entries);
        nsa_strlcpy(err_buf, "Cannot open vault file", err_sz);
        return false;
    }
    NsaVaultHeader vhdr;
    if (fread(&vhdr, sizeof(vhdr), 1, vf) != 1) {
        fclose(vf);
        free(entries);
        nsa_strlcpy(err_buf, "Failed reading vault header", err_sz);
        return false;
    }

    FILE *df = fopen_exclusive_rw(tmp_dst, "wb");
    if (!df) {
        fclose(vf);
        free(entries);
        nsa_strlcpy(err_buf, "Cannot create temporary destination file", err_sz);
        return false;
    }

    uint8_t *buf = (uint8_t *)malloc(NSA_CHUNK_SIZE);
    bool io_ok = (buf != NULL);
    uint64_t restored_bytes = 0;

    while (io_ok) {
        size_t nr = fread(buf, 1, NSA_CHUNK_SIZE, vf);
        if (nr > 0) {
            for (size_t i = 0; i < nr; i++) {
                buf[i] ^= vhdr.mask_byte;
            }
            if (fwrite(buf, 1, nr, df) != nr) {
                io_ok = false;
                break;
            }
            restored_bytes += (uint64_t)nr;
        }
        if (nr < NSA_CHUNK_SIZE) {
            if (ferror(vf)) io_ok = false;
            break;
        }
    }
    if (io_ok && restored_bytes != target.original_size) io_ok = false;
    if (io_ok && !fsync_stream(df)) io_ok = false;

    free(buf);
    fclose(vf);
    if (fclose(df) != 0) io_ok = false;

    if (!io_ok) {
        nsa_delete_file_safe(tmp_dst);
        free(entries);
        nsa_strlcpy(err_buf, "I/O error writing restored file", err_sz);
        return false;
    }

    /* Independently verify SHA-256 of restored temp file before placing at destination */
    char restored_sha[65];
    uint64_t rbytes = 0;
    if (!nsa_sha256_file(tmp_dst, restored_sha, &rbytes) ||
        rbytes != target.original_size ||
        strcmp(restored_sha, target.sha256) != 0) {
        nsa_delete_file_safe(tmp_dst);
        free(entries);
        nsa_strlcpy(err_buf, "Post-restore SHA-256 verification failed", err_sz);
        audit_log("RESTORE", id, "POST_VERIFY_FAIL", target.sha256, target.original_path, err_buf);
        return false;
    }

    if (!atomic_replace_file(tmp_dst, target.original_path)) {
        nsa_delete_file_safe(tmp_dst);
        free(entries);
        nsa_strlcpy(err_buf, "Failed placing restored file at destination", err_sz);
        return false;
    }

    /* Remove entry from manifest */
    for (size_t i = idx; i + 1 < count; i++) {
        entries[i] = entries[i + 1];
    }
    if (!manifest_save_atomic(entries, count - 1)) {
        free(entries);
        nsa_strlcpy(err_buf, "File restored, but manifest update failed", err_sz);
        audit_log("RESTORE", id, "MANIFEST_WARN", target.sha256, target.original_path, err_buf);
        return false;
    }

    nsa_delete_file_safe(vault_path);
    free(entries);
    audit_log("RESTORE", id, "OK", target.sha256, target.original_path, "Restored and SHA-256 verified");
    return true;
}

bool nsa_quarantine_restore(uint64_t id) {
    char err[128];
    return nsa_quarantine_restore_ex(id, false, err, sizeof(err));
}

bool nsa_quarantine_purge(uint64_t id, char *err_buf, size_t err_sz) {
    if (err_buf && err_sz > 0) err_buf[0] = '\0';
    if (id == 0) {
        nsa_strlcpy(err_buf, "Invalid quarantine ID (0)", err_sz);
        return false;
    }

    NsaQuarantineEntry *entries = NULL;
    size_t count = 0;
    bool missing = false;
    if (!manifest_load(&entries, &count, &missing) || missing || count == 0) {
        free(entries);
        nsa_strlcpy(err_buf, "Quarantine manifest empty or unreadable", err_sz);
        return false;
    }

    size_t idx = count;
    for (size_t i = 0; i < count; i++) {
        if (entries[i].id == id) {
            idx = i;
            break;
        }
    }
    if (idx == count) {
        free(entries);
        nsa_strlcpy(err_buf, "Quarantine ID not found", err_sz);
        return false;
    }

    NsaQuarantineEntry target = entries[idx];
    char vault_path[NSA_MAX_PATH];
    get_qpath(vault_path, sizeof(vault_path), target.vault_filename);

    for (size_t i = idx; i + 1 < count; i++) {
        entries[i] = entries[i + 1];
    }
    if (!manifest_save_atomic(entries, count - 1)) {
        free(entries);
        nsa_strlcpy(err_buf, "Failed updating manifest during purge", err_sz);
        return false;
    }
    nsa_delete_file_safe(vault_path);
    free(entries);
    audit_log("PURGE", id, "OK", target.sha256, target.original_path, "Permanently removed from quarantine");
    return true;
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
        const NsaDetectionResult *r = &f->result;
        const char *vclr = (r->final_verdict == NSA_VERDICT_MALICIOUS) ? CLR_RED : CLR_YELLOW;
        printf("  %s[%zu] %s%s (Risk: %.1f%% [Det: %.1f%% | ML*: %.1f%%] | Entropy: %.2f)\n",
               vclr, i + 1, nsa_verdict_str(r->final_verdict), CLR_RESET,
               r->aggregated_risk_score, r->heuristic_risk_score, r->ml.ml_risk_score,
               r->entropy.overall_entropy);
        printf("      Path   : %s\n", f->path);
        printf("      Size   : %llu bytes (inspected %llu bytes)\n",
               (unsigned long long)r->integrity.actual_file_size,
               (unsigned long long)r->integrity.bytes_inspected);
        if (r->integrity.has_full_sha256) {
            printf("      SHA256 : %s (complete file)\n", r->integrity.full_sha256);
        } else {
            printf("      Hash   : %s (partial: first %llu bytes)\n",
                   r->integrity.partial_sha256,
                   (unsigned long long)r->integrity.bytes_hashed);
        }
        printf("      Reason : %s\n\n", r->reasons);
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
            const NsaThreatFinding *f = &report->items[i];
            uint64_t qid = 0;
            char err[128];
            if (nsa_quarantine_file_tx(f->path, &f->result.integrity.identity_before,
                                       f->result.aggregated_risk_score, &qid, err, sizeof(err))) {
                printf("  %s[QUARANTINED]%s %s (ID: %llu)\n",
                       CLR_CYAN, CLR_RESET, f->path, (unsigned long long)qid);
                qcount++;
            } else {
                printf("  %s[FAILED]%s %s (%s)\n", CLR_RED, CLR_RESET, f->path, err);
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
            const NsaThreatFinding *f = &report->items[i];
            const char *full_sha = f->result.integrity.has_full_sha256 ? f->result.integrity.full_sha256 : NULL;
            if (nsa_delete_file_verified(f->path, &f->result.integrity.identity_before, full_sha)) {
                printf("  %s[DELETED]%s %s\n", CLR_RED, CLR_RESET, f->path);
                dcount++;
            } else {
                printf("  %s[FAILED]%s Could not safely delete %s (modified or permission denied)\n",
                       CLR_RED, CLR_RESET, f->path);
            }
        }
        printf("%s[DONE]%s Deleted %zu / %zu item(s).\n", CLR_GREEN, CLR_RESET, dcount, report->count);
        return;
    }

    for (size_t i = 0; i < report->count; i++) {
        const NsaThreatFinding *f = &report->items[i];
        printf("\nThreat [%zu/%zu]: %s (%s, %.1f%%)\n",
               i + 1, report->count, f->path,
               nsa_verdict_str(f->result.final_verdict), f->result.aggregated_risk_score);
        printf("  Reason: %s\n", f->result.reasons);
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
            char err[128];
            if (nsa_quarantine_file_tx(f->path, &f->result.integrity.identity_before,
                                       f->result.aggregated_risk_score, &qid, err, sizeof(err))) {
                printf("  %s[QUARANTINED]%s Safely isolated (ID: %llu).\n",
                       CLR_CYAN, CLR_RESET, (unsigned long long)qid);
            } else {
                printf("  %s[FAILED]%s %s\n", CLR_RED, CLR_RESET, err);
            }
        } else if (ch == 'D') {
            printf("  Confirm permanent delete? (y/N): ");
            fflush(stdout);
            char conf[16];
            read_line_trimmed(conf, sizeof(conf));
            if (toupper((unsigned char)conf[0]) == 'Y') {
                const char *full_sha = f->result.integrity.has_full_sha256 ? f->result.integrity.full_sha256 : NULL;
                if (nsa_delete_file_verified(f->path, &f->result.integrity.identity_before, full_sha)) {
                    printf("  %s[DELETED]%s File removed.\n", CLR_RED, CLR_RESET);
                } else {
                    printf("  %s[FAILED]%s TOCTOU mismatch, permission denied, or file missing.\n",
                           CLR_RED, CLR_RESET);
                }
            } else {
                printf("  %s[KEPT]%s Deletion cancelled.\n", CLR_GREEN, CLR_RESET);
            }
        } else {
            printf("  %s[IGNORED]%s File kept untouched.\n", CLR_GREEN, CLR_RESET);
        }
    }
}
