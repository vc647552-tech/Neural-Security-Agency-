/*
 * Neural Security Agency - Secure v1.3.0
 * Android Native JNI Bridge
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include "common.h"

#include <jni.h>
#include <stdio.h>
#include <string.h>

#include "detector.h"
#include "neural_ai.h"
#include "quarantine.h"
#include "scanner.h"
#include "tests.h"

bool g_nsa_use_color = false;
volatile sig_atomic_t g_nsa_cancelled = 0;

static void append_json_escaped(char *dst, size_t dst_sz, const char *src) {
    size_t pos = strlen(dst);
    if (pos + 2 >= dst_sz) return;
    dst[pos++] = '"';
    for (size_t i = 0; src && src[i] != '\0' && pos + 8 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else if (c >= 0x20U) {
            dst[pos++] = (char)c;
        }
    }
    if (pos + 1 < dst_sz) {
        dst[pos++] = '"';
    }
    dst[pos] = '\0';
}

static bool is_protected_android_path(const char *path) {
    if (!path) return true;
    static const char *markers[] = {
        "/system/", "/vendor/", "/apex/", "/product/", "/system_ext/", "/odm/"
    };
    size_t plen = strlen(path);
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (strncmp(path, markers[i], strlen(markers[i])) == 0 ||
            nsa_memistr((const uint8_t *)path, plen, markers[i]) != NULL) {
            return true;
        }
    }
    return false;
}

JNIEXPORT jstring JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeEngineVersion(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
#if defined(__aarch64__)
    const char *abi = "ARM64";
#elif defined(__arm__)
    const char *abi = "ARM";
#elif defined(__x86_64__)
    const char *abi = "x86_64";
#elif defined(__i386__)
    const char *abi = "x86";
#else
    const char *abi = NSA_HOST_ARCH;
#endif
    char info[192];
    snprintf(info, sizeof(info), "%s - %s v%s [%s]",
             NSA_ORG_NAME, NSA_APP_NAME, NSA_APP_VERSION, abi);
    return (*env)->NewStringUTF(env, info);
}

JNIEXPORT jint JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeSelfTest(
    JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return (jint)(nsa_run_self_tests() == 0 ? 1 : 0);
}

JNIEXPORT jstring JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeInspectFile(
    JNIEnv *env, jclass clazz, jstring jpath, jint speedMode) {
    (void)clazz;
    if (!jpath) {
        return (*env)->NewStringUTF(env, "{\"error\":\"Null file path\"}");
    }

    const char *cpath = (*env)->GetStringUTFChars(env, jpath, NULL);
    if (!cpath) {
        return (*env)->NewStringUTF(env, "{\"error\":\"Out of memory reading path\"}");
    }

    NsaScanSpeed speed = NSA_SPEED_BALANCED;
    if (speedMode == 0) speed = NSA_SPEED_FAST;
    else if (speedMode == 2) speed = NSA_SPEED_DEEP;

    NsaDetectionResult res;
    NsaAiThresholds th = nsa_ai_default_thresholds();
    bool ok = nsa_inspect_file(cpath, speed, (speed == NSA_SPEED_DEEP), &th, &res);

    (*env)->ReleaseStringUTFChars(env, jpath, cpath);

    if (!ok) {
        return (*env)->NewStringUTF(env, "{\"error\":\"Unable to inspect target file\"}");
    }

    const char *hash = res.integrity.has_full_sha256
                           ? res.integrity.full_sha256
                           : res.integrity.partial_sha256;

    char json_out[2048];
    snprintf(json_out, sizeof(json_out),
             "{\"verdict\":\"%s\",\"aggregatedRisk\":%.2f,\"deterministicScore\":%.2f,"
             "\"mlScore\":%.2f,\"entropy\":%.4f,\"hasFullSha256\":%s,\"sha256\":\"%s\","
             "\"arch\":\"%s\",\"archiveEntriesScanned\":%d}",
             nsa_verdict_str(res.final_verdict),
             res.aggregated_risk_score,
             res.heuristic_risk_score,
             res.ml.ml_risk_score,
             res.entropy.overall_entropy,
             res.integrity.has_full_sha256 ? "true" : "false",
             hash,
             res.format.arch[0] ? res.format.arch : "Standard",
             res.format.archive_entries_scanned);

    return (*env)->NewStringUTF(env, json_out);
}

JNIEXPORT jstring JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeScanDirectory(
    JNIEnv *env, jclass clazz, jstring jrootPath, jint levelMode, jint speedMode) {
    (void)clazz;
    (void)levelMode;
    if (!jrootPath) {
        return (*env)->NewStringUTF(env, "{\"error\":\"Null directory path\"}");
    }

    const char *cpath = (*env)->GetStringUTFChars(env, jrootPath, NULL);
    if (!cpath) {
        return (*env)->NewStringUTF(env, "{\"error\":\"Out of memory reading path\"}");
    }

    NsaScanOptions opt;
    memset(&opt, 0, sizeof(opt));
    opt.level = NSA_LEVEL_CUSTOM;
    opt.speed = (speedMode == 0) ? NSA_SPEED_FAST
              : (speedMode == 2) ? NSA_SPEED_DEEP
                                 : NSA_SPEED_BALANCED;
    opt.custom_path = cpath;
    opt.force_full_hash = false;
    opt.quiet = true;
    opt.thresholds = nsa_ai_default_thresholds();

    NsaScanReport *rep = (NsaScanReport *)calloc(1, sizeof(NsaScanReport));
    if (!rep) {
        (*env)->ReleaseStringUTFChars(env, jrootPath, cpath);
        return (*env)->NewStringUTF(env, "{\"error\":\"Out of memory allocating scan report\"}");
    }

    bool ok = nsa_run_scan(&opt, rep);
    (*env)->ReleaseStringUTFChars(env, jrootPath, cpath);

    if (!ok) {
        nsa_report_free(rep);
        free(rep);
        return (*env)->NewStringUTF(env, "{\"error\":\"Directory scan unavailable\"}");
    }

    unsigned long long scanned = (unsigned long long)rep->files_scanned;
    unsigned long long threats = (unsigned long long)rep->count;
    unsigned long long clean = (scanned > threats) ? (scanned - threats) : 0ULL;

    char json_out[16384];
    snprintf(json_out, sizeof(json_out),
             "{\"filesScanned\":%llu,\"cleanFiles\":%llu,\"threatsFound\":%llu,"
             "\"durationSec\":%.3f,\"threatPaths\":[",
             scanned, clean, threats, rep->elapsed_sec);

    size_t max_emit = (rep->count < 24U) ? rep->count : 24U;
    for (size_t i = 0; i < max_emit; i++) {
        if (i > 0) nsa_strlcat(json_out, ",", sizeof(json_out));
        append_json_escaped(json_out, sizeof(json_out), rep->items[i].path);
    }
    nsa_strlcat(json_out, "]}", sizeof(json_out));

    nsa_report_free(rep);
    free(rep);
    return (*env)->NewStringUTF(env, json_out);
}

JNIEXPORT jint JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeDeleteThreat(
    JNIEnv *env, jclass clazz, jstring jpath) {
    (void)clazz;
    if (!jpath) return 0;
    const char *cpath = (*env)->GetStringUTFChars(env, jpath, NULL);
    if (!cpath) return 0;

    bool ok = false;
    if (!is_protected_android_path(cpath)) {
        ok = nsa_delete_file_verified(cpath, NULL, NULL);
    }

    (*env)->ReleaseStringUTFChars(env, jpath, cpath);
    return ok ? 1 : 0;
}

JNIEXPORT jint JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeBlockThreat(
    JNIEnv *env, jclass clazz, jstring jpath, jstring jvaultDir) {
    (void)clazz;
    if (!jpath) return 0;
    const char *cpath = (*env)->GetStringUTFChars(env, jpath, NULL);
    if (!cpath) return 0;

    if (jvaultDir) {
        const char *cvault = (*env)->GetStringUTFChars(env, jvaultDir, NULL);
        if (cvault) {
            nsa_quarantine_set_dir(cvault);
            (*env)->ReleaseStringUTFChars(env, jvaultDir, cvault);
        }
    }

    bool ok = false;
    if (!is_protected_android_path(cpath)) {
        uint64_t qid = 0;
        char err[128];
        ok = nsa_quarantine_file_tx(cpath, NULL, 85.0, &qid, err, sizeof(err));
    }

    (*env)->ReleaseStringUTFChars(env, jpath, cpath);
    return ok ? 1 : 0;
}
