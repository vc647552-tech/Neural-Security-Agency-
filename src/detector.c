/*
 * Neural Security Agency - Secure
 * Modular Defensive Detection Engine & Central Risk Aggregator
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "detector.h"
#include "archive.h"
#include "sha256.h"

#if NSA_OS_WINDOWS
  #include <wintrust.h>
  #include <softpub.h>
  #include <wincrypt.h>
#endif

static void append_reason(char *buf, size_t sz, const char *msg) {
    if (!buf || !msg || sz == 0) return;
    if (buf[0] != '\0') {
        if (strlen(buf) + 3 + strlen(msg) < sz) {
            nsa_strlcat(buf, "; ", sz);
            nsa_strlcat(buf, msg, sz);
        }
    } else {
        nsa_strlcpy(buf, msg, sz);
    }
}

double nsa_entropy_from_hist(const uint64_t hist[256], uint64_t total_bytes) {
    if (!hist || total_bytes == 0) return 0.0;
    double entropy = 0.0;
    double total = (double)total_bytes;
    for (int i = 0; i < 256; i++) {
        if (hist[i] == 0) continue;
        double p = (double)hist[i] / total;
        entropy -= p * log2(p);
    }
    if (entropy < 0.0) entropy = 0.0;
    if (entropy > 8.0) entropy = 8.0;
    return entropy;
}

static void decode_xor5a(const uint8_t *enc, size_t len, char *out, size_t out_sz) {
    size_t n = (len < out_sz - 1U) ? len : (out_sz - 1U);
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)(enc[i] ^ 0x5A);
    }
    out[n] = '\0';
}

/* Module 1: Hash & Known Signature Detection */
static bool detect_eicar_bytes(const uint8_t *buf, size_t len) {
    static const uint8_t p1[18] = {
        'X'^0x5A,'5'^0x5A,'O'^0x5A,'!'^0x5A,'P'^0x5A,'%'^0x5A,'@'^0x5A,'A'^0x5A,'P'^0x5A,
        '['^0x5A,'4'^0x5A,'\\'^0x5A,'P'^0x5A,'Z'^0x5A,'X'^0x5A,'5'^0x5A,'4'^0x5A,'('^0x5A
    };
    static const uint8_t p2[34] = {
        'E'^0x5A,'I'^0x5A,'C'^0x5A,'A'^0x5A,'R'^0x5A,'-'^0x5A,'S'^0x5A,'T'^0x5A,'A'^0x5A,'N'^0x5A,
        'D'^0x5A,'A'^0x5A,'R'^0x5A,'D'^0x5A,'-'^0x5A,'A'^0x5A,'N'^0x5A,'T'^0x5A,'I'^0x5A,'V'^0x5A,
        'I'^0x5A,'R'^0x5A,'U'^0x5A,'S'^0x5A,'-'^0x5A,'T'^0x5A,'E'^0x5A,'S'^0x5A,'T'^0x5A,'-'^0x5A,
        'F'^0x5A,'I'^0x5A,'L'^0x5A,'E'^0x5A
    };
    char s1[32], s2[48];
    decode_xor5a(p1, sizeof(p1), s1, sizeof(s1));
    decode_xor5a(p2, sizeof(p2), s2, sizeof(s2));
    return (nsa_memistr(buf, len, s1) != NULL && nsa_memistr(buf, len, s2) != NULL);
}

static bool is_known_bad_sha256(const char hex[65]) {
    static const char *bad_hashes[] = {
        /* Standard 68-byte EICAR test signature SHA-256 */
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    };
    for (size_t i = 0; i < sizeof(bad_hashes) / sizeof(bad_hashes[0]); i++) {
        if (strcmp(hex, bad_hashes[i]) == 0) return true;
    }
    return false;
}

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4U) << 32);
}

static uint64_t read_be64(const uint8_t *p) {
    return ((uint64_t)read_be32(p) << 32) | (uint64_t)read_be32(p + 4U);
}

static bool is_packer_section_name(const char *name) {
    if (!name || name[0] == '\0') return false;
    static const char *packers[] = {
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".nsp0", ".nsp1", ".vmp0", ".vmp1", ".themida", ".packed"
    };
    for (size_t i = 0; i < sizeof(packers) / sizeof(packers[0]); i++) {
        if (nsa_memistr((const uint8_t *)name, strlen(name), packers[i]) != NULL) {
            return true;
        }
    }
    return false;
}

static void inspect_elf_header(const uint8_t *buf, size_t len, NsaFormatEvidence *fmt) {
    fmt->is_elf = true;
    if (len < 20U) {
        nsa_strlcpy(fmt->arch, "ELF", sizeof(fmt->arch));
        return;
    }
    uint8_t ei_class = buf[4];
    uint8_t ei_data = buf[5];
    bool be = (ei_data == 2U);
    uint16_t machine = be ? read_be16(buf + 18U) : read_le16(buf + 18U);

    switch (machine) {
        case 3U:   nsa_strlcpy(fmt->arch, "ELF x86 (32-bit)", sizeof(fmt->arch)); break;
        case 62U:  nsa_strlcpy(fmt->arch, "ELF x86_64", sizeof(fmt->arch)); break;
        case 40U:  nsa_strlcpy(fmt->arch, "ELF ARM (32-bit)", sizeof(fmt->arch)); break;
        case 183U: nsa_strlcpy(fmt->arch, "ELF ARM64 (AArch64)", sizeof(fmt->arch)); break;
        case 243U: nsa_strlcpy(fmt->arch, "ELF RISC-V", sizeof(fmt->arch)); break;
        default:   snprintf(fmt->arch, sizeof(fmt->arch), "ELF (machine %u)", (unsigned int)machine); break;
    }

    if (ei_class == 1U && len >= 52U) {
        uint32_t phoff = be ? read_be32(buf + 28U) : read_le32(buf + 28U);
        uint16_t phentsz = be ? read_be16(buf + 42U) : read_le16(buf + 42U);
        uint16_t phnum = be ? read_be16(buf + 44U) : read_le16(buf + 44U);
        if (phentsz >= 32U && phnum <= 32U &&
            (uint64_t)phoff + (uint64_t)phentsz * (uint64_t)phnum <= (uint64_t)len) {
            for (uint16_t i = 0; i < phnum; i++) {
                const uint8_t *ph = buf + phoff + (size_t)i * (size_t)phentsz;
                uint32_t ptype = be ? read_be32(ph) : read_le32(ph);
                uint32_t pflags = be ? read_be32(ph + 24U) : read_le32(ph + 24U);
                if (ptype == 1U && (pflags & 0x3U) == 0x3U) { /* PT_LOAD with PF_W | PF_X */
                    fmt->has_wx_section = true;
                }
            }
        }
    } else if (ei_class == 2U && len >= 64U) {
        uint64_t phoff = be ? read_be64(buf + 32U) : read_le64(buf + 32U);
        uint16_t phentsz = be ? read_be16(buf + 54U) : read_le16(buf + 54U);
        uint16_t phnum = be ? read_be16(buf + 56U) : read_le16(buf + 56U);
        if (phentsz >= 56U && phnum <= 32U &&
            phoff <= (uint64_t)len &&
            (uint64_t)phentsz * (uint64_t)phnum <= (uint64_t)len - phoff) {
            for (uint16_t i = 0; i < phnum; i++) {
                const uint8_t *ph = buf + (size_t)phoff + (size_t)i * (size_t)phentsz;
                uint32_t ptype = be ? read_be32(ph) : read_le32(ph);
                uint32_t pflags = be ? read_be32(ph + 4U) : read_le32(ph + 4U);
                if (ptype == 1U && (pflags & 0x3U) == 0x3U) { /* PT_LOAD with PF_W | PF_X */
                    fmt->has_wx_section = true;
                }
            }
        }
    }

    if (nsa_memistr(buf, len < 8192U ? len : 8192U, "UPX!") != NULL) {
        fmt->has_packer_section = true;
    }
}

/* Portable check for PE architecture, sections (W^X / packer), and Authenticode directory */
static void inspect_pe_header(const uint8_t *buf, size_t len, NsaFormatEvidence *fmt, NsaSignatureEvidence *sig) {
    fmt->is_pe = true;
    nsa_strlcpy(fmt->arch, "PE/DOS", sizeof(fmt->arch));
    if (!buf || len < 64U) return;

    uint32_t lfanew = read_le32(buf + 0x3C);
    if (lfanew < 64U || lfanew > 4096U || (uint64_t)lfanew + 24U > (uint64_t)len) return;
    if (buf[lfanew] != 'P' || buf[lfanew + 1U] != 'E' ||
        buf[lfanew + 2U] != 0 || buf[lfanew + 3U] != 0) {
        return;
    }

    uint16_t machine = read_le16(buf + lfanew + 4U);
    uint16_t num_sections = read_le16(buf + lfanew + 6U);
    uint16_t opt_size = read_le16(buf + lfanew + 20U);

    switch (machine) {
        case 0x014CU: nsa_strlcpy(fmt->arch, "PE x86 (32-bit)", sizeof(fmt->arch)); break;
        case 0x8664U: nsa_strlcpy(fmt->arch, "PE x64 (x86_64)", sizeof(fmt->arch)); break;
        case 0x01C0U:
        case 0x01C2U:
        case 0x01C4U: nsa_strlcpy(fmt->arch, "PE ARM (32-bit)", sizeof(fmt->arch)); break;
        case 0xAA64U: nsa_strlcpy(fmt->arch, "PE ARM64", sizeof(fmt->arch)); break;
        default:      snprintf(fmt->arch, sizeof(fmt->arch), "PE (0x%04X)", (unsigned int)machine); break;
    }

    const uint8_t *opt = buf + lfanew + 24U;
    size_t rem = len - ((size_t)lfanew + 24U);
    if (rem >= 2U) {
        uint16_t magic = read_le16(opt);
        size_t dd_off = 0;
        if (magic == 0x010BU) dd_off = 96U;       /* PE32 */
        else if (magic == 0x020BU) dd_off = 112U; /* PE32+ */
        if (dd_off > 0U && dd_off + 40U <= rem && sig) {
            uint32_t cert_va = read_le32(opt + dd_off + 32U);
            uint32_t cert_sz = read_le32(opt + dd_off + 36U);
            sig->pe_has_cert_table = (cert_va > 0U && cert_sz >= 8U);
        }
    }

    /* Inspect PE section headers for W^X (MEM_WRITE | MEM_EXECUTE) and packers */
    uint64_t sec_off = (uint64_t)lfanew + 24ULL + (uint64_t)opt_size;
    if (num_sections > 0U && num_sections <= 64U &&
        sec_off + (uint64_t)num_sections * 40ULL <= (uint64_t)len) {
        for (uint16_t s = 0; s < num_sections; s++) {
            const uint8_t *sh = buf + (size_t)sec_off + (size_t)s * 40U;
            char sname[9];
            memcpy(sname, sh, 8U);
            sname[8] = '\0';
            uint32_t chars = read_le32(sh + 36U);
            if ((chars & 0x80000000U) != 0U && (chars & 0x20000000U) != 0U) {
                fmt->has_wx_section = true;
            }
            if (is_packer_section_name(sname)) {
                fmt->has_packer_section = true;
            }
        }
    }
}

static void inspect_macho_header(const uint8_t *buf, size_t len, NsaFormatEvidence *fmt) {
    if (len < 12U) return;
    uint32_t magic_be = read_be32(buf);
    if (magic_be == 0xCAFEBABEU) {
        /* Distinguish Mach-O Universal/Fat binary from Java .class (which has major/minor version >= 45) */
        uint32_t nfat = read_be32(buf + 4U);
        if (nfat >= 1U && nfat <= 16U && (uint64_t)8ULL + (uint64_t)nfat * 20ULL <= (uint64_t)len) {
            fmt->is_macho = true;
            bool has_x64 = false, has_arm64 = false;
            for (uint32_t i = 0; i < nfat; i++) {
                uint32_t cpu = read_be32(buf + 8U + (size_t)i * 20U);
                if (cpu == 0x01000007U) has_x64 = true;
                if (cpu == 0x0100000CU) has_arm64 = true;
            }
            if (has_x64 && has_arm64) {
                nsa_strlcpy(fmt->arch, "Mach-O Universal (x86_64 + ARM64)", sizeof(fmt->arch));
            } else {
                nsa_strlcpy(fmt->arch, "Mach-O Universal", sizeof(fmt->arch));
            }
        }
        return;
    }

    uint32_t magic_le = read_le32(buf);
    bool is_le = (magic_le == 0xFEEDFACEU || magic_le == 0xFEEDFACFU);
    bool is_be = (magic_be == 0xFEEDFACEU || magic_be == 0xFEEDFACFU);
    if (!is_le && !is_be) return;

    fmt->is_macho = true;
    uint32_t cpu = is_be ? read_be32(buf + 4U) : read_le32(buf + 4U);
    switch (cpu) {
        case 7U:          nsa_strlcpy(fmt->arch, "Mach-O x86", sizeof(fmt->arch)); break;
        case 0x01000007U: nsa_strlcpy(fmt->arch, "Mach-O x86_64", sizeof(fmt->arch)); break;
        case 12U:         nsa_strlcpy(fmt->arch, "Mach-O ARM", sizeof(fmt->arch)); break;
        case 0x0100000CU: nsa_strlcpy(fmt->arch, "Mach-O ARM64", sizeof(fmt->arch)); break;
        default:          nsa_strlcpy(fmt->arch, "Mach-O", sizeof(fmt->arch)); break;
    }
}

#if NSA_OS_WINDOWS
static bool should_check_authenticode(const char *path, const NsaDetectionResult *res) {
    if (res->format.is_pe || res->signature.pe_has_cert_table) return true;
    return nsa_str_ends_with_ci(path, ".cab") ||
           nsa_str_ends_with_ci(path, ".msi") ||
           nsa_str_ends_with_ci(path, ".msix") ||
           nsa_str_ends_with_ci(path, ".sys") ||
           nsa_str_ends_with_ci(path, ".dll") ||
           nsa_str_ends_with_ci(path, ".exe");
}

static void check_windows_authenticode_offline(const char *filepath, NsaSignatureEvidence *sig) {
    typedef LONG (WINAPI *WinVerifyTrustFn)(HWND, GUID *, LPVOID);
    typedef BOOL (WINAPI *CryptQueryObjectFn)(
        DWORD, const void *, DWORD, DWORD, DWORD,
        DWORD *, DWORD *, DWORD *, HCERTSTORE *, HCRYPTMSG *, const void **);
    typedef BOOL (WINAPI *CryptMsgGetParamFn)(HCRYPTMSG, DWORD, DWORD, void *, DWORD *);
    typedef PCCERT_CONTEXT (WINAPI *CertFindCertificateInStoreFn)(
        HCERTSTORE, DWORD, DWORD, DWORD, const void *, PCCERT_CONTEXT);
    typedef DWORD (WINAPI *CertGetNameStringAFn)(
        PCCERT_CONTEXT, DWORD, DWORD, void *, LPSTR, DWORD);
    typedef BOOL (WINAPI *CertFreeCertificateContextFn)(PCCERT_CONTEXT);
    typedef BOOL (WINAPI *CertCloseStoreFn)(HCERTSTORE, DWORD);
    typedef BOOL (WINAPI *CryptMsgCloseFn)(HCRYPTMSG);

    static bool libs_init = false;
    static WinVerifyTrustFn pWinVerifyTrust = NULL;
    static CryptQueryObjectFn pCryptQueryObject = NULL;
    static CryptMsgGetParamFn pCryptMsgGetParam = NULL;
    static CertFindCertificateInStoreFn pCertFindCert = NULL;
    static CertGetNameStringAFn pCertGetNameA = NULL;
    static CertFreeCertificateContextFn pCertFreeCtx = NULL;
    static CertCloseStoreFn pCertCloseStore = NULL;
    static CryptMsgCloseFn pCryptMsgClose = NULL;

    if (!libs_init) {
        libs_init = true;
        HMODULE hWintrust = LoadLibraryA("wintrust.dll");
        HMODULE hCrypt32 = LoadLibraryA("crypt32.dll");
        if (hWintrust) {
            FARPROC p = GetProcAddress(hWintrust, "WinVerifyTrust");
            if (p) memcpy(&pWinVerifyTrust, &p, sizeof(pWinVerifyTrust));
        }
        if (hCrypt32) {
            FARPROC p;
            p = GetProcAddress(hCrypt32, "CryptQueryObject");
            if (p) memcpy(&pCryptQueryObject, &p, sizeof(pCryptQueryObject));
            p = GetProcAddress(hCrypt32, "CryptMsgGetParam");
            if (p) memcpy(&pCryptMsgGetParam, &p, sizeof(pCryptMsgGetParam));
            p = GetProcAddress(hCrypt32, "CertFindCertificateInStore");
            if (p) memcpy(&pCertFindCert, &p, sizeof(pCertFindCert));
            p = GetProcAddress(hCrypt32, "CertGetNameStringA");
            if (p) memcpy(&pCertGetNameA, &p, sizeof(pCertGetNameA));
            p = GetProcAddress(hCrypt32, "CertFreeCertificateContext");
            if (p) memcpy(&pCertFreeCtx, &p, sizeof(pCertFreeCtx));
            p = GetProcAddress(hCrypt32, "CertCloseStore");
            if (p) memcpy(&pCertCloseStore, &p, sizeof(pCertCloseStore));
            p = GetProcAddress(hCrypt32, "CryptMsgClose");
            if (p) memcpy(&pCryptMsgClose, &p, sizeof(pCryptMsgClose));
        }
    }

    if (!pWinVerifyTrust) return;

    WCHAR wpath[NSA_MAX_PATH];
    int wlen = MultiByteToWideChar(CP_ACP, 0, filepath, -1, wpath, NSA_MAX_PATH);
    if (wlen <= 0) return;

    sig->authenticode_checked = true;

    WINTRUST_FILE_INFO file_info;
    memset(&file_info, 0, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = wpath;

    WINTRUST_DATA wtd;
    memset(&wtd, 0, sizeof(wtd));
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &file_info;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = pWinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action_guid, &wtd);

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)pWinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action_guid, &wtd);

    if (status == ERROR_SUCCESS) {
        sig->authenticode_trusted = true;
        if (pCryptQueryObject && pCryptMsgGetParam && pCertFindCert &&
            pCertGetNameA && pCertFreeCtx && pCertCloseStore && pCryptMsgClose) {
            DWORD enc = 0, ctype = 0, fmt = 0;
            HCERTSTORE hStore = NULL;
            HCRYPTMSG hMsg = NULL;
            if (pCryptQueryObject(CERT_QUERY_OBJECT_FILE, wpath,
                                  CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                  CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                                  &enc, &ctype, &fmt, &hStore, &hMsg, NULL)) {
                DWORD sinfo_sz = 0;
                if (hMsg && pCryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &sinfo_sz) && sinfo_sz > 0) {
                    PCMSG_SIGNER_INFO pSInfo = (PCMSG_SIGNER_INFO)malloc((size_t)sinfo_sz);
                    if (pSInfo) {
                        if (pCryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, pSInfo, &sinfo_sz)) {
                            CERT_INFO ci;
                            memset(&ci, 0, sizeof(ci));
                            ci.Issuer = pSInfo->Issuer;
                            ci.SerialNumber = pSInfo->SerialNumber;
                            PCCERT_CONTEXT pCert = pCertFindCert(
                                hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                0, CERT_FIND_SUBJECT_CERT, &ci, NULL);
                            if (pCert) {
                                pCertGetNameA(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                              0, NULL, sig->signer_name, (DWORD)sizeof(sig->signer_name));
                                pCertFreeCtx(pCert);
                            }
                        }
                        free(pSInfo);
                    }
                }
                if (hStore) pCertCloseStore(hStore, 0);
                if (hMsg) pCryptMsgClose(hMsg);
            }
        }
        if (sig->signer_name[0] == '\0') {
            nsa_strlcpy(sig->signer_name, "OS-Verified Publisher", sizeof(sig->signer_name));
        }
    }
}
#endif

/* Module 2: File-Format & Extension Helpers */
static bool has_document_or_media_ext(const char *path) {
    static const char *exts[] = {
        ".txt", ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".avif", ".heic",
        ".mp3", ".mp4", ".wav", ".flac", ".ogg", ".aac", ".mkv", ".webm",
        ".doc", ".docx", ".xls", ".xlsx", ".csv", ".woff", ".woff2", ".ttf", ".svg", ".json", ".xml"
    };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (nsa_str_ends_with_ci(path, exts[i])) return true;
    }
    return false;
}

static bool has_pure_media_or_font_ext(const char *path) {
    static const char *exts[] = {
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".avif", ".heic",
        ".mp3", ".mp4", ".wav", ".flac", ".ogg", ".aac", ".mkv", ".webm",
        ".woff", ".woff2", ".ttf"
    };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (nsa_str_ends_with_ci(path, exts[i])) return true;
    }
    return false;
}

static bool has_compressed_or_package_ext(const char *path) {
    static const char *exts[] = {
        ".cab", ".msi", ".msix", ".nupkg", ".zip", ".7z", ".rar",
        ".gz", ".tgz", ".xz", ".bz2", ".zst", ".tar", ".apk", ".jar",
        ".whl", ".pak", ".asar", ".vdf", ".appimage", ".iso", ".img", ".pdb"
    };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (nsa_str_ends_with_ci(path, exts[i])) return true;
    }
    return false;
}

static bool has_executable_ext(const char *path) {
    static const char *exts[] = {
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".com", ".pif", ".sh", ".elf", ".hta"
    };
    for (size_t i = 0; i < sizeof(exts) / sizeof(exts[0]); i++) {
        if (nsa_str_ends_with_ci(path, exts[i])) return true;
    }
    return false;
}

static bool has_double_extension(const char *filename) {
    const char *base = nsa_basename(filename);
    if (!has_executable_ext(base)) return false;
    static const char *bait[] = {".pdf.", ".doc.", ".docx.", ".jpg.", ".png.", ".txt.", ".xls."};
    for (size_t i = 0; i < sizeof(bait) / sizeof(bait[0]); i++) {
        if (nsa_memistr((const uint8_t *)base, strlen(base), bait[i]) != NULL) {
            return true;
        }
    }
    return false;
}

static bool is_protected_system_or_installer_path(const char *path, const NsaDetectionResult *res) {
    if (res->signature.authenticode_trusted) return true;
    static const char *markers[] = {
        "\\Windows\\", "\\Program Files\\", "\\Program Files (x86)\\",
        "\\ProgramData\\Package Cache\\", "\\Windows Kits\\",
        "\\Microsoft Visual Studio\\", "\\Temp\\is-",
        "/usr/bin/", "/usr/lib/", "/usr/sbin/", "/lib/", "/lib64/",
        "/bin/", "/sbin/", "/System/Library/",
        "/system/", "/vendor/", "/apex/", "/product/", "/system_ext/", "/odm/"
    };
    size_t plen = strlen(path);
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (nsa_memistr((const uint8_t *)path, plen, markers[i]) != NULL) {
            return true;
        }
    }
    return false;
}

#define NSA_RULE_COUNT 22

/* Module 4: Static Heuristic Scanner (ASCII + NUL-guarded UTF-16LE + x86/ARM shellcode NOP sleds) */
static void scan_window_heuristics(const uint8_t *buf, size_t len,
                                   NsaHeuristicEvidence *hev,
                                   bool seen[32],
                                   char *reasons, size_t reasons_sz,
                                   const char *prefix) {
    struct {
        uint8_t xor_tok[36];
        size_t tok_len;
        int cat; /* 0 = behavioral, 1 = obfuscation, 2 = persistence/ransom */
        double w;
        bool high_conf;
        const char *desc;
    } rules[NSA_RULE_COUNT] = {
        {{'/'^0x5A,'d'^0x5A,'e'^0x5A,'v'^0x5A,'/'^0x5A,'t'^0x5A,'c'^0x5A,'p'^0x5A,'/'^0x5A}, 9, 0, 0.55, true, "Reverse shell socket path"},
        {{'C'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'t'^0x5A,'e'^0x5A,'R'^0x5A,'e'^0x5A,'m'^0x5A,'o'^0x5A,'t'^0x5A,'e'^0x5A,'T'^0x5A,'h'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'d'^0x5A}, 18, 0, 0.50, false, "Remote process memory injection API"},
        {{'V'^0x5A,'i'^0x5A,'r'^0x5A,'t'^0x5A,'u'^0x5A,'a'^0x5A,'l'^0x5A,'A'^0x5A,'l'^0x5A,'l'^0x5A,'o'^0x5A,'c'^0x5A,'E'^0x5A,'x'^0x5A}, 14, 0, 0.45, false, "Cross-process allocation API"},
        {{'S'^0x5A,'e'^0x5A,'t'^0x5A,'W'^0x5A,'i'^0x5A,'n'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A,'H'^0x5A,'o'^0x5A,'o'^0x5A,'k'^0x5A,'E'^0x5A,'x'^0x5A}, 16, 0, 0.45, false, "Input/keylogger hook API"},
        {{'p'^0x5A,'o'^0x5A,'w'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'h'^0x5A,'e'^0x5A,'l'^0x5A,'l'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,'n'^0x5A,'c'^0x5A}, 15, 1, 0.55, true, "Encoded shell execution command"},
        {{'b'^0x5A,'a'^0x5A,'s'^0x5A,'e'^0x5A,'6'^0x5A,'4'^0x5A,' '^0x5A,'-'^0x5A,'d'^0x5A}, 9, 1, 0.35, false, "Base64 payload decoding"},
        {{'e'^0x5A,'v'^0x5A,'a'^0x5A,'l'^0x5A,'('^0x5A,'$'^0x5A,'('^0x5A}, 7, 1, 0.50, true, "Dynamic eval command execution"},
        {{'v'^0x5A,'s'^0x5A,'s'^0x5A,'a'^0x5A,'d'^0x5A,'m'^0x5A,'i'^0x5A,'n'^0x5A,' '^0x5A,'d'^0x5A,'e'^0x5A,'l'^0x5A,'e'^0x5A,'t'^0x5A,'e'^0x5A,' '^0x5A,'s'^0x5A,'h'^0x5A,'a'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A,'s'^0x5A}, 23, 2, 0.70, true, "Shadow copy deletion indicator"},
        {{'/'^0x5A,'e'^0x5A,'t'^0x5A,'c'^0x5A,'/'^0x5A,'l'^0x5A,'d'^0x5A,'.'^0x5A,'s'^0x5A,'o'^0x5A,'.'^0x5A,'p'^0x5A,'r'^0x5A,'e'^0x5A,'l'^0x5A,'o'^0x5A,'a'^0x5A,'d'^0x5A}, 18, 2, 0.65, true, "System preload hijack path"},
        {{'C'^0x5A,'u'^0x5A,'r'^0x5A,'r'^0x5A,'e'^0x5A,'n'^0x5A,'t'^0x5A,'V'^0x5A,'e'^0x5A,'r'^0x5A,'s'^0x5A,'i'^0x5A,'o'^0x5A,'n'^0x5A,'\\'^0x5A,'R'^0x5A,'u'^0x5A,'n'^0x5A}, 18, 2, 0.55, false, "Startup persistence registry key"},
        {{'Y'^0x5A,'O'^0x5A,'U'^0x5A,'R'^0x5A,' '^0x5A,'F'^0x5A,'I'^0x5A,'L'^0x5A,'E'^0x5A,'S'^0x5A,' '^0x5A,'A'^0x5A,'R'^0x5A,'E'^0x5A,' '^0x5A,'E'^0x5A,'N'^0x5A,'C'^0x5A,'R'^0x5A,'Y'^0x5A,'P'^0x5A,'T'^0x5A,'E'^0x5A,'D'^0x5A}, 24, 2, 0.75, true, "Ransom note text marker"},
        {{'n'^0x5A,'c'^0x5A,' '^0x5A,'-'^0x5A,'e'^0x5A,' '^0x5A,'/'^0x5A,'b'^0x5A,'i'^0x5A,'n'^0x5A,'/'^0x5A}, 11, 0, 0.65, true, "Netcat reverse shell command"},
        {{'|'^0x5A,' '^0x5A,'b'^0x5A,'a'^0x5A,'s'^0x5A,'h'^0x5A}, 6, 0, 0.35, false, "Piped shell execution pattern"},
        {{'n'^0x5A,'o'^0x5A,'-'^0x5A,'p'^0x5A,'r'^0x5A,'e'^0x5A,'s'^0x5A,'e'^0x5A,'r'^0x5A,'v'^0x5A,'e'^0x5A,'-'^0x5A,'r'^0x5A,'o'^0x5A,'o'^0x5A,'t'^0x5A}, 16, 2, 0.75, true, "Destructive root wipe flag"},
        {{'W'^0x5A,'r'^0x5A,'i'^0x5A,'t'^0x5A,'e'^0x5A,'P'^0x5A,'r'^0x5A,'o'^0x5A,'c'^0x5A,'e'^0x5A,'s'^0x5A,'s'^0x5A,'M'^0x5A,'e'^0x5A,'m'^0x5A,'o'^0x5A,'r'^0x5A,'y'^0x5A}, 18, 0, 0.45, false, "Remote process memory write API"},
        {{'N'^0x5A,'t'^0x5A,'U'^0x5A,'n'^0x5A,'m'^0x5A,'a'^0x5A,'p'^0x5A,'V'^0x5A,'i'^0x5A,'e'^0x5A,'w'^0x5A,'O'^0x5A,'f'^0x5A,'S'^0x5A,'e'^0x5A,'c'^0x5A,'t'^0x5A,'i'^0x5A,'o'^0x5A,'n'^0x5A}, 20, 0, 0.55, true, "Process hollowing section unmap API"},
        {{'U'^0x5A,'R'^0x5A,'L'^0x5A,'D'^0x5A,'o'^0x5A,'w'^0x5A,'n'^0x5A,'l'^0x5A,'o'^0x5A,'a'^0x5A,'d'^0x5A,'T'^0x5A,'o'^0x5A,'F'^0x5A,'i'^0x5A,'l'^0x5A,'e'^0x5A}, 17, 0, 0.45, false, "Remote payload download API"},
        {{'m'^0x5A,'e'^0x5A,'m'^0x5A,'f'^0x5A,'d'^0x5A,'_'^0x5A,'c'^0x5A,'r'^0x5A,'e'^0x5A,'a'^0x5A,'t'^0x5A,'e'^0x5A}, 12, 0, 0.45, false, "Fileless memory-backed execution API"},
        {{'e'^0x5A,'x'^0x5A,'e'^0x5A,'c'^0x5A,'v'^0x5A,'e'^0x5A,'a'^0x5A,'t'^0x5A}, 8, 0, 0.40, false, "Memory descriptor execution syscall"},
        {{'b'^0x5A,'c'^0x5A,'d'^0x5A,'e'^0x5A,'d'^0x5A,'i'^0x5A,'t'^0x5A,' '^0x5A,'/'^0x5A,'s'^0x5A,'e'^0x5A,'t'^0x5A}, 12, 2, 0.60, true, "Boot recovery disable command"},
        {{'/'^0x5A,'e'^0x5A,'t'^0x5A,'c'^0x5A,'/'^0x5A,'s'^0x5A,'h'^0x5A,'a'^0x5A,'d'^0x5A,'o'^0x5A,'w'^0x5A}, 11, 2, 0.50, false, "System shadow credential file reference"},
        {{'l'^0x5A,'s'^0x5A,'a'^0x5A,'s'^0x5A,'s'^0x5A,'.'^0x5A,'e'^0x5A,'x'^0x5A,'e'^0x5A}, 9, 0, 0.55, false, "Credential process target reference"}
    };

    /* Skip expensive UTF-16LE wide scan unless NUL bytes are present in chunk */
    bool has_nul = (len > 0U && memchr(buf, 0, len) != NULL);

    for (size_t i = 0; i < NSA_RULE_COUNT; i++) {
        if (seen[i]) continue;
        char pat[48];
        decode_xor5a(rules[i].xor_tok, rules[i].tok_len, pat, sizeof(pat));
        const uint8_t *hit = nsa_memistr(buf, len, pat);
        if (!hit && has_nul) {
            hit = nsa_memistr_utf16le(buf, len, pat);
        }
        if (hit != NULL) {
            seen[i] = true;
            hev->indicator_count++;
            if (rules[i].high_conf) hev->high_conf_count++;
            if (rules[i].cat == 0) hev->behavioral_score += rules[i].w;
            else if (rules[i].cat == 1) hev->obfuscation_score += rules[i].w;
            else hev->persistence_score += rules[i].w;
            if (prefix && prefix[0] != '\0') {
                char msg[256];
                snprintf(msg, sizeof(msg), "%s: %s", prefix, rules[i].desc);
                append_reason(reasons, reasons_sz, msg);
            } else {
                append_reason(reasons, reasons_sz, rules[i].desc);
            }
        }
    }

    /* x86 / x86_64 NOP sled (>= 32 consecutive 0x90 avoids 16-byte compiler alignment padding FPs) */
    if (!seen[NSA_RULE_COUNT] && len >= 32U) {
        size_t run = 0;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] == 0x90U) {
                run++;
                if (run >= 32U) {
                    seen[NSA_RULE_COUNT] = true;
                    hev->indicator_count++;
                    hev->high_conf_count++;
                    hev->obfuscation_score += 0.50;
                    append_reason(reasons, reasons_sz, "x86 NOP sled shellcode sequence");
                    break;
                }
            } else {
                run = 0;
            }
        }
    }

    /* ARM64 (AArch64) & ARM32 NOP sled (>= 8 consecutive 4-byte NOP instructions = 32 bytes) */
    if (!seen[NSA_RULE_COUNT + 1U] && len >= 32U) {
        size_t arm64_run = 0;
        size_t arm32_run = 0;
        for (size_t i = 0; i + 4U <= len; i += 4U) {
            bool is_a64_nop = (buf[i] == 0x1FU && buf[i + 1U] == 0x20U &&
                               buf[i + 2U] == 0x03U && buf[i + 3U] == 0xD5U);
            bool is_a32_nop = ((buf[i] == 0x00U && buf[i + 1U] == 0xF0U &&
                                buf[i + 2U] == 0x20U && buf[i + 3U] == 0xE3U) ||
                               (buf[i] == 0x00U && buf[i + 1U] == 0x00U &&
                                buf[i + 2U] == 0xA0U && buf[i + 3U] == 0xE1U));
            if (is_a64_nop) {
                arm64_run++;
                if (arm64_run >= 8U) {
                    seen[NSA_RULE_COUNT + 1U] = true;
                    hev->indicator_count++;
                    hev->high_conf_count++;
                    hev->obfuscation_score += 0.50;
                    append_reason(reasons, reasons_sz, "ARM64 NOP sled shellcode sequence");
                    break;
                }
            } else {
                arm64_run = 0;
            }
            if (is_a32_nop) {
                arm32_run++;
                if (arm32_run >= 8U) {
                    seen[NSA_RULE_COUNT + 1U] = true;
                    hev->indicator_count++;
                    hev->high_conf_count++;
                    hev->obfuscation_score += 0.50;
                    append_reason(reasons, reasons_sz, "ARM32 NOP sled shellcode sequence");
                    break;
                }
            } else {
                arm32_run = 0;
            }
        }
    }
}

typedef struct {
    NsaDetectionResult *res;
    bool seen_rules[32];
    double member_format_risk;
    double member_stealth;
} NsaArchiveScanCtx;

static void on_archive_member(const char *member_name,
                              const uint8_t *data,
                              size_t len,
                              bool encrypted,
                              bool truncated,
                              void *vctx) {
    (void)truncated;
    NsaArchiveScanCtx *actx = (NsaArchiveScanCtx *)vctx;
    NsaDetectionResult *res = actx->res;
    res->format.archive_entries_scanned++;

    const char *base = nsa_basename(member_name);
    char tag[160];
    snprintf(tag, sizeof(tag), "Archive member '%s'", base);

    if (has_double_extension(base)) {
        res->format.double_extension = true;
        if (0.85 > actx->member_stealth) actx->member_stealth = 0.85;
        char msg[256];
        snprintf(msg, sizeof(msg), "%s: Double-extension masquerading filename", tag);
        append_reason(res->reasons, sizeof(res->reasons), msg);
    }

    if (encrypted || !data || len == 0U) {
        return;
    }

    NsaFormatEvidence mfmt;
    memset(&mfmt, 0, sizeof(mfmt));
    if (len >= 4U && data[0] == 0x7FU && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        inspect_elf_header(data, len, &mfmt);
    } else if (len >= 2U && data[0] == 'M' && data[1] == 'Z') {
        inspect_pe_header(data, len, &mfmt, NULL);
    } else if (len >= 4U) {
        inspect_macho_header(data, len, &mfmt);
    }
    if (!mfmt.is_elf && !mfmt.is_pe && !mfmt.is_macho && len >= 2U && data[0] == '#' && data[1] == '!') {
        mfmt.is_shebang = true;
    }

    bool m_bin = (mfmt.is_elf || mfmt.is_pe || mfmt.is_macho);
    if (m_bin && has_document_or_media_ext(base)) {
        res->format.extension_mismatch = true;
        if (0.95 > actx->member_format_risk) actx->member_format_risk = 0.95;
        char msg[256];
        snprintf(msg, sizeof(msg), "%s: Disguised executable inside archive", tag);
        append_reason(res->reasons, sizeof(res->reasons), msg);
    } else if (mfmt.is_shebang && has_document_or_media_ext(base)) {
        res->format.extension_mismatch = true;
        if (0.80 > actx->member_format_risk) actx->member_format_risk = 0.80;
        char msg[256];
        snprintf(msg, sizeof(msg), "%s: Disguised script inside archive", tag);
        append_reason(res->reasons, sizeof(res->reasons), msg);
    }

    if (mfmt.has_wx_section) {
        res->format.has_wx_section = true;
    }
    if (mfmt.has_packer_section) {
        res->format.has_packer_section = true;
    }
    if (res->format.arch[0] == '\0' && mfmt.arch[0] != '\0') {
        snprintf(res->format.arch, sizeof(res->format.arch), "Archive (%.36s)", mfmt.arch);
    }

    if (!res->signature.eicar_test_sig && detect_eicar_bytes(data, len)) {
        res->signature.matched = true;
        res->signature.eicar_test_sig = true;
        nsa_strlcpy(res->signature.detail,
                    "EICAR standard antivirus test signature (in archive)",
                    sizeof(res->signature.detail));
        char msg[256];
        snprintf(msg, sizeof(msg), "%s: EICAR test signature", tag);
        append_reason(res->reasons, sizeof(res->reasons), msg);
    }

    scan_window_heuristics(data, len,
                           &res->heuristic,
                           actx->seen_rules,
                           res->reasons, sizeof(res->reasons),
                           tag);
}

static void inspect_archive_file_if_applicable(const char *filepath,
                                               NsaDetectionResult *res,
                                               bool seen_rules[32],
                                               double *out_member_fmt,
                                               double *out_member_stealth) {
    if (!res->format.is_zip_or_archive && !res->format.is_gzip) return;
    if (res->integrity.actual_file_size == 0ULL ||
        res->integrity.actual_file_size > (uint64_t)NSA_ARCHIVE_MAX_FILE_READ) {
        return;
    }

    size_t flen = (size_t)res->integrity.actual_file_size;
    FILE *af = fopen(filepath, "rb");
    if (!af) return;

    uint8_t *abuf = (uint8_t *)malloc(flen);
    if (!abuf) {
        fclose(af);
        return;
    }
    size_t got = fread(abuf, 1, flen, af);
    fclose(af);

    if (got == flen) {
        NsaArchiveScanCtx actx;
        memset(&actx, 0, sizeof(actx));
        actx.res = res;
        memcpy(actx.seen_rules, seen_rules, sizeof(actx.seen_rules));

        int entries = 0;
        bool parsed = false;
        if (res->format.is_zip_or_archive) {
            parsed = nsa_inspect_zip_buffer(abuf, flen, on_archive_member, &actx, &entries);
        } else if (res->format.is_gzip) {
            parsed = nsa_inspect_gzip_buffer(abuf, flen, on_archive_member, &actx, &entries);
        }
        if (parsed) {
            res->format.is_archive_scanned = true;
            *out_member_fmt = actx.member_format_risk;
            *out_member_stealth = actx.member_stealth;
            memcpy(seen_rules, actx.seen_rules, sizeof(actx.seen_rules));
        }
    }
    free(abuf);
}

bool nsa_inspect_file(const char *filepath,
                      NsaScanSpeed speed,
                      bool force_full_hash,
                      const NsaAiThresholds *thresholds,
                      NsaDetectionResult *out_result) {
    if (!filepath || !out_result) return false;
    memset(out_result, 0, sizeof(*out_result));

    bool is_sym = false;
    if (!nsa_stat_regular_nofollow(filepath, &out_result->integrity.identity_before, &is_sym) || is_sym) {
        return false;
    }
    out_result->integrity.actual_file_size = out_result->integrity.identity_before.size_bytes;

    FILE *fp = fopen(filepath, "rb");
    if (!fp) return false;

    uint8_t *win_buf = (uint8_t *)malloc(NSA_OVERLAP_SIZE + NSA_CHUNK_SIZE);
    if (!win_buf) {
        fclose(fp);
        return false;
    }
    memset(win_buf, 0, NSA_OVERLAP_SIZE);

    uint64_t analysis_limit = UINT64_MAX;
    if (speed == NSA_SPEED_FAST) {
        analysis_limit = 65536ULL;
    } else if (speed == NSA_SPEED_BALANCED) {
        analysis_limit = 4ULL * 1024ULL * 1024ULL;
    }
    bool need_full_hash = (speed == NSA_SPEED_DEEP) || force_full_hash;

    NsaSha256Ctx sha_full;
    NsaSha256Ctx sha_partial;
    nsa_sha256_init(&sha_full);
    nsa_sha256_init(&sha_partial);

    uint64_t total_hist[256];
    memset(total_hist, 0, sizeof(total_hist));

    uint64_t bytes_read = 0;
    uint64_t bytes_inspected = 0;
    uint64_t bytes_hashed_full = 0;
    uint64_t bytes_hashed_partial = 0;
    double max_chunk_ent = 0.0;
    double min_chunk_ent = 8.0;
    size_t overlap_len = 0;
    size_t chunk_idx = 0;

    bool seen_rules[32];
    memset(seen_rules, 0, sizeof(seen_rules));

    for (;;) {
        if (g_nsa_cancelled) {
            break;
        }
        uint8_t *chunk = win_buf + NSA_OVERLAP_SIZE;
        size_t nread = fread(chunk, 1, NSA_CHUNK_SIZE, fp);
        if (nread == 0) {
            if (ferror(fp)) {
                out_result->integrity.read_error = true;
            }
            break;
        }

        bytes_read += (uint64_t)nread;

        if (chunk_idx == 0) {
            if (nread >= 4 && chunk[0] == 0x7f && chunk[1] == 'E' && chunk[2] == 'L' && chunk[3] == 'F') {
                inspect_elf_header(chunk, nread, &out_result->format);
            } else if (nread >= 2 && chunk[0] == 'M' && chunk[1] == 'Z') {
                inspect_pe_header(chunk, nread, &out_result->format, &out_result->signature);
            } else if (nread >= 4 &&
                       ((chunk[0] == 0xfe && chunk[1] == 0xed && chunk[2] == 0xfa && (chunk[3] == 0xce || chunk[3] == 0xcf)) ||
                        (chunk[0] == 0xce && chunk[1] == 0xfa && chunk[2] == 0xed && chunk[3] == 0xfe) ||
                        (chunk[0] == 0xcf && chunk[1] == 0xfa && chunk[2] == 0xed && chunk[3] == 0xfe) ||
                        (chunk[0] == 0xca && chunk[1] == 0xfe && chunk[2] == 0xba && chunk[3] == 0xbe))) {
                inspect_macho_header(chunk, nread, &out_result->format);
            } else if (nread >= 2 && chunk[0] == '#' && chunk[1] == '!') {
                out_result->format.is_shebang = true;
                nsa_strlcpy(out_result->format.arch, "Script", sizeof(out_result->format.arch));
            } else if (nread >= 4 && chunk[0] == 'P' && chunk[1] == 'K' &&
                       ((chunk[2] == 0x03 && chunk[3] == 0x04) || (chunk[2] == 0x05 && chunk[3] == 0x06))) {
                out_result->format.is_zip_or_archive = true;
                out_result->format.is_compressed_package = true;
                nsa_strlcpy(out_result->format.arch, "ZIP Archive", sizeof(out_result->format.arch));
            } else if (nread >= 3 && chunk[0] == 0x1FU && chunk[1] == 0x8BU && chunk[2] == 0x08U) {
                out_result->format.is_gzip = true;
                out_result->format.is_compressed_package = true;
                nsa_strlcpy(out_result->format.arch, "GZIP Stream", sizeof(out_result->format.arch));
            } else if (nread >= 4 &&
                       ((chunk[0] == 'M' && chunk[1] == 'S' && chunk[2] == 'C' && chunk[3] == 'F') ||
                        (chunk[0] == 'h' && chunk[1] == 's' && chunk[2] == 'q' && chunk[3] == 's') ||
                        (chunk[0] == 'R' && chunk[1] == 'a' && chunk[2] == 'r' && chunk[3] == '!') ||
                        (chunk[0] == 0x28U && chunk[1] == 0xB5U && chunk[2] == 0x2FU && chunk[3] == 0xFDU) ||
                        (nread >= 6 && chunk[0] == '7' && chunk[1] == 'z' && chunk[2] == 0xBCU && chunk[3] == 0xAFU) ||
                        (nread >= 6 && chunk[0] == 0xFDU && chunk[1] == '7' && chunk[2] == 'z' && chunk[3] == 'X') ||
                        (nread >= 8 && chunk[0] == 0xD0U && chunk[1] == 0xCFU && chunk[2] == 0x11U && chunk[3] == 0xE0U))) {
                out_result->format.is_compressed_package = true;
                nsa_strlcpy(out_result->format.arch, "Compressed Package", sizeof(out_result->format.arch));
            } else if (nread >= 4 && chunk[0] == '%' && chunk[1] == 'P' && chunk[2] == 'D' && chunk[3] == 'F') {
                out_result->format.is_pdf = true;
            }

            /* Fast-path for legitimate non-executable media/font files in Fast/Balanced scans */
            if (speed != NSA_SPEED_DEEP && analysis_limit > 65536ULL &&
                !out_result->format.is_elf && !out_result->format.is_pe &&
                !out_result->format.is_macho && !out_result->format.is_shebang &&
                !out_result->format.is_zip_or_archive && !out_result->format.is_gzip &&
                has_pure_media_or_font_ext(filepath)) {
                analysis_limit = 65536ULL;
            }
        }

        if (need_full_hash) {
            nsa_sha256_update(&sha_full, chunk, nread);
            bytes_hashed_full += (uint64_t)nread;
        }

        if (bytes_inspected < analysis_limit) {
            uint64_t rem = analysis_limit - bytes_inspected;
            size_t inspect_n = (nread <= rem) ? nread : (size_t)rem;

            nsa_sha256_update(&sha_partial, chunk, inspect_n);
            bytes_hashed_partial += (uint64_t)inspect_n;

            uint64_t chist[256];
            memset(chist, 0, sizeof(chist));
            for (size_t i = 0; i < inspect_n; i++) {
                total_hist[chunk[i]]++;
                chist[chunk[i]]++;
            }
            bytes_inspected += (uint64_t)inspect_n;

            if (inspect_n >= 256) {
                double cent = nsa_entropy_from_hist(chist, (uint64_t)inspect_n);
                if (cent > max_chunk_ent) max_chunk_ent = cent;
                if (cent < min_chunk_ent) min_chunk_ent = cent;
            }

            const uint8_t *win_ptr = chunk - overlap_len;
            size_t win_len = overlap_len + inspect_n;

            if (!out_result->signature.eicar_test_sig && detect_eicar_bytes(win_ptr, win_len)) {
                out_result->signature.matched = true;
                out_result->signature.eicar_test_sig = true;
                nsa_strlcpy(out_result->signature.detail,
                            "EICAR standard antivirus test signature",
                            sizeof(out_result->signature.detail));
                append_reason(out_result->reasons, sizeof(out_result->reasons),
                              out_result->signature.detail);
            }

            scan_window_heuristics(win_ptr, win_len,
                                   &out_result->heuristic,
                                   seen_rules,
                                   out_result->reasons, sizeof(out_result->reasons),
                                   NULL);

            size_t next_ov = (inspect_n < NSA_OVERLAP_SIZE) ? inspect_n : NSA_OVERLAP_SIZE;
            memmove(win_buf + (NSA_OVERLAP_SIZE - next_ov), chunk + (inspect_n - next_ov), next_ov);
            overlap_len = next_ov;
        }

        chunk_idx++;

        if (!need_full_hash && bytes_inspected >= analysis_limit) {
            break;
        }
        if (nread < NSA_CHUNK_SIZE) {
            if (ferror(fp)) {
                out_result->integrity.read_error = true;
            }
            break;
        }
    }

    fclose(fp);
    free(win_buf);

    /* Inspect ZIP/GZIP members (DEFLATE decompression + member filename/payload checks) */
    double member_fmt = 0.0;
    double member_stealth = 0.0;
    if (!out_result->integrity.read_error && !g_nsa_cancelled) {
        inspect_archive_file_if_applicable(filepath, out_result, seen_rules, &member_fmt, &member_stealth);
    }

    if (!nsa_stat_regular_nofollow(filepath, &out_result->integrity.identity_after, &is_sym) ||
        !nsa_identity_matches(&out_result->integrity.identity_before, &out_result->integrity.identity_after)) {
        out_result->integrity.modified_during_scan = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "File modified or replaced during inspection");
    }

    out_result->integrity.bytes_read = bytes_read;
    out_result->integrity.bytes_inspected = bytes_inspected;

    uint8_t digest[32];
    if (need_full_hash && !out_result->integrity.read_error && !g_nsa_cancelled &&
        bytes_read == out_result->integrity.actual_file_size) {
        nsa_sha256_final(&sha_full, digest);
        nsa_sha256_to_hex(digest, out_result->integrity.full_sha256);
        nsa_strlcpy(out_result->integrity.partial_sha256, out_result->integrity.full_sha256, 65);
        out_result->integrity.has_full_sha256 = true;
        out_result->integrity.bytes_hashed = bytes_hashed_full;

        if (is_known_bad_sha256(out_result->integrity.full_sha256)) {
            out_result->signature.matched = true;
            out_result->signature.known_hash_match = true;
            nsa_strlcpy(out_result->signature.detail,
                        "Known threat SHA-256 fingerprint match",
                        sizeof(out_result->signature.detail));
            append_reason(out_result->reasons, sizeof(out_result->reasons),
                          out_result->signature.detail);
        }
    } else {
        nsa_sha256_final(&sha_partial, digest);
        nsa_sha256_to_hex(digest, out_result->integrity.partial_sha256);
        out_result->integrity.full_sha256[0] = '\0';
        out_result->integrity.has_full_sha256 = false;
        out_result->integrity.bytes_hashed = bytes_hashed_partial;
    }

    if (out_result->integrity.read_error) {
        return false;
    }

    bool is_bin = (out_result->format.is_elf || out_result->format.is_pe || out_result->format.is_macho);
    bool is_known_compressed =
        has_document_or_media_ext(filepath) ||
        has_compressed_or_package_ext(filepath) ||
        out_result->format.is_zip_or_archive ||
        out_result->format.is_gzip ||
        out_result->format.is_compressed_package;

    /* Module 3: Entropy evidence */
    double overall_ent = nsa_entropy_from_hist(total_hist, bytes_inspected);
    if (max_chunk_ent == 0.0) max_chunk_ent = overall_ent;
    if (min_chunk_ent > max_chunk_ent) min_chunk_ent = overall_ent;

    out_result->entropy.overall_entropy = overall_ent;
    out_result->entropy.max_chunk_entropy = max_chunk_ent;
    out_result->entropy.min_chunk_entropy = min_chunk_ent;

    double spike = 0.0;
    if (max_chunk_ent >= 7.35 && bytes_inspected >= 1024) {
        spike += (max_chunk_ent - 7.0) * 0.85;
    }
    if ((max_chunk_ent - min_chunk_ent) > 2.5 && max_chunk_ent >= 7.1) {
        spike += 0.35;
    }
    if (is_known_compressed && !is_bin) {
        spike = 0.0;
    } else if (out_result->signature.pe_has_cert_table) {
        spike *= 0.35;
    }
    if (spike > 1.0) spike = 1.0;
    out_result->entropy.spike_score = spike;

    /* Module 2: Format & stealth evaluation */
    double fmt = member_fmt;
    if (is_bin) {
        if (0.25 > fmt) fmt = 0.25;
        if (has_document_or_media_ext(filepath)) {
            fmt = 0.95;
            out_result->format.extension_mismatch = true;
            append_reason(out_result->reasons, sizeof(out_result->reasons),
                          "Executable binary disguised with document/media extension");
        }
    } else if (out_result->format.is_shebang && has_document_or_media_ext(filepath)) {
        if (0.80 > fmt) fmt = 0.80;
        out_result->format.extension_mismatch = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Executable script disguised with document/media extension");
    }
    if (out_result->format.has_wx_section && spike >= 0.45) {
        if (0.65 > fmt) fmt = 0.65;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Executable contains writable+executable (W^X violation) packed section");
    } else if (out_result->format.has_wx_section && out_result->heuristic.indicator_count >= 1) {
        if (out_result->heuristic.high_conf_count >= 1) {
            if (0.75 > fmt) fmt = 0.75;
        } else if (0.55 > fmt) {
            fmt = 0.55;
        }
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Executable contains writable+executable (W^X violation) section");
    }
    if (out_result->format.has_packer_section && (out_result->format.has_wx_section || out_result->heuristic.indicator_count >= 1)) {
        if (0.75 > fmt) fmt = 0.75;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Packed binary section markers detected");
    }
    out_result->format.format_risk = fmt;

    double stealth = member_stealth;
    const char *base = nsa_basename(filepath);
    if (has_double_extension(base)) {
        stealth += 0.85;
        out_result->format.double_extension = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Double-extension masquerading filename");
    }
    if (base[0] == '.' && (is_bin || out_result->format.is_shebang)) {
        stealth += 0.45;
        out_result->format.hidden_executable = true;
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Hidden dotfile executable");
    }
    if (stealth > 1.0) stealth = 1.0;

    if (out_result->heuristic.behavioral_score > 1.0) out_result->heuristic.behavioral_score = 1.0;
    if (out_result->heuristic.obfuscation_score > 1.0) out_result->heuristic.obfuscation_score = 1.0;
    if (out_result->heuristic.persistence_score > 1.0) out_result->heuristic.persistence_score = 1.0;

    /* Count corroborated signals while guarding compiled binaries against single dual-use API FPs */
    int corroborated_signals = 0;
    if (out_result->signature.matched) corroborated_signals += 2;
    if (out_result->format.extension_mismatch || out_result->format.double_extension) corroborated_signals++;
    if (out_result->format.hidden_executable) corroborated_signals++;
    if (out_result->format.has_wx_section && (spike >= 0.45 || out_result->heuristic.indicator_count >= 1)) {
        corroborated_signals++;
    }
    if (out_result->heuristic.high_conf_count >= 1) {
        corroborated_signals += out_result->heuristic.high_conf_count;
    }
    if (out_result->heuristic.indicator_count >= 2) {
        corroborated_signals++;
        if (out_result->heuristic.indicator_count >= 3) corroborated_signals++;
    } else if (out_result->heuristic.indicator_count == 1 && out_result->heuristic.high_conf_count == 0) {
        /* Single dual-use token alone (e.g., VirtualAllocEx in a tool or '| bash' in docs)
           only contributes if corroborated by W^X, mismatch, or hidden executable */
        if (out_result->format.has_wx_section || out_result->format.extension_mismatch ||
            out_result->format.double_extension) {
            corroborated_signals++;
        }
    }

#if NSA_OS_WINDOWS
    if (!out_result->signature.matched &&
        (should_check_authenticode(filepath, out_result) || corroborated_signals > 0)) {
        check_windows_authenticode_offline(filepath, &out_result->signature);
    }
#endif

    out_result->is_protected_location = is_protected_system_or_installer_path(filepath, out_result);

    if (spike >= 0.55 && corroborated_signals >= 1) {
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "High-entropy packed/encrypted section");
    }

    /* Module 5: ML feature vector & inference */
    double features[NSA_NUM_FEATURES];
    features[0] = overall_ent / 8.0;
    features[1] = (corroborated_signals >= 1) ? spike : (spike * 0.20);
    features[2] = fmt;
    features[3] = (corroborated_signals >= 1) ? out_result->heuristic.behavioral_score : (out_result->heuristic.behavioral_score * 0.25);
    features[4] = (corroborated_signals >= 1) ? out_result->heuristic.obfuscation_score : (out_result->heuristic.obfuscation_score * 0.25);
    features[5] = stealth;
    features[6] = (corroborated_signals >= 1) ? out_result->heuristic.persistence_score : (out_result->heuristic.persistence_score * 0.25);
    features[7] = out_result->signature.matched ? 1.0 : 0.0;

    if (!nsa_ai_predict(features, thresholds, &out_result->ml)) {
        return false;
    }

    /* Module 6: Central Risk Aggregation Layer */
    double det_score = 0.0;
    if (out_result->signature.matched) det_score += 98.0;
    if (out_result->format.extension_mismatch) det_score += 55.0;
    if (out_result->format.double_extension) det_score += 48.0;
    if (out_result->format.hidden_executable) det_score += 25.0;
    if (out_result->format.has_wx_section && (spike >= 0.45 || out_result->heuristic.indicator_count >= 1)) {
        det_score += (out_result->heuristic.high_conf_count >= 1) ? 58.0 : 32.0;
    }
    if (out_result->format.has_packer_section && (out_result->format.has_wx_section || out_result->heuristic.indicator_count >= 1)) {
        det_score += 20.0;
    }
    det_score += out_result->heuristic.behavioral_score * 45.0;
    det_score += out_result->heuristic.obfuscation_score * 40.0;
    det_score += out_result->heuristic.persistence_score * 50.0;
    det_score += (corroborated_signals >= 1) ? (spike * 35.0) : (spike * 10.0);
    if (det_score > 100.0) det_score = 100.0;
    out_result->heuristic_risk_score = det_score;

    double combined = (0.55 * det_score) + (0.45 * out_result->ml.ml_risk_score);
    if (out_result->signature.matched && combined < 98.0) {
        combined = 98.5;
    }
    if (out_result->signature.authenticode_trusted &&
        !out_result->signature.matched &&
        !out_result->format.extension_mismatch &&
        !out_result->format.double_extension) {
        combined *= 0.25;
        if (combined > 15.0) combined = 15.0;
    } else if (corroborated_signals == 0 && combined > 26.0) {
        /* Never flag benign compressed archives or legitimate compiled binaries without corroboration */
        combined = 26.0;
    }
    if (combined > 100.0) combined = 100.0;
    out_result->aggregated_risk_score = combined;

    NsaAiThresholds th = thresholds ? *thresholds : nsa_ai_default_thresholds();
    if (!nsa_ai_validate_thresholds(&th)) th = nsa_ai_default_thresholds();

    int independent_signals = corroborated_signals;
    if (spike >= 0.55 && corroborated_signals >= 1) {
        independent_signals++;
    }

    if (out_result->signature.matched) {
        out_result->final_verdict = NSA_VERDICT_MALICIOUS;
    } else if (out_result->signature.authenticode_trusted &&
               !out_result->format.extension_mismatch &&
               !out_result->format.double_extension) {
        out_result->final_verdict = NSA_VERDICT_CLEAN;
    } else if (corroborated_signals == 0) {
        out_result->final_verdict = NSA_VERDICT_CLEAN;
    } else if (out_result->is_protected_location && corroborated_signals <= 1 &&
               !out_result->format.extension_mismatch && !out_result->format.double_extension) {
        out_result->final_verdict = NSA_VERDICT_CLEAN;
    } else if (combined >= th.malicious_threshold && independent_signals >= 2 &&
               !out_result->is_protected_location) {
        out_result->final_verdict = NSA_VERDICT_MALICIOUS;
    } else if (combined >= th.suspicious_threshold) {
        out_result->final_verdict = NSA_VERDICT_SUSPICIOUS;
    } else {
        out_result->final_verdict = NSA_VERDICT_CLEAN;
    }

    if (out_result->final_verdict != NSA_VERDICT_CLEAN && out_result->reasons[0] == '\0') {
        append_reason(out_result->reasons, sizeof(out_result->reasons),
                      "Multi-feature heuristic & neural risk threshold exceeded");
    }
    return true;
}
