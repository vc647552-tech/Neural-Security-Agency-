/*
 * Neural Security Agency - Secure
 * Android JNI Bridge (wraps pure C17 core modules under ../../src/)
 * Copyright (c) 2026 Neural Security Agency
 * Licensed under the MIT License.
 */

#include <jni.h>
#include <stdio.h>
#include <string.h>

#include "common.h"
#include "detector.h"
#include "neural_ai.h"
#include "tests.h"

bool g_nsa_use_color = false;
volatile sig_atomic_t g_nsa_cancelled = 0;

JNIEXPORT jstring JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeEngineVersion(
    JNIEnv *env, jclass clazz) {
    (void)clazz;
    char info[256];
    snprintf(info, sizeof(info), "%s - %s v%s (%s)",
             NSA_ORG_NAME, NSA_APP_NAME, NSA_APP_VERSION, NSA_MODEL_VERSION);
    return (*env)->NewStringUTF(env, info);
}

JNIEXPORT jint JNICALL
Java_org_neuralsecurityagency_secure_NativeScanner_nativeSelfTest(
    JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return (jint)nsa_run_self_tests();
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
             "\"mlScore\":%.2f,\"entropy\":%.4f,\"hasFullSha256\":%s,\"sha256\":\"%s\"}",
             nsa_verdict_str(res.final_verdict),
             res.aggregated_risk_score,
             res.heuristic_risk_score,
             res.ml.ml_risk_score,
             res.entropy.overall_entropy,
             res.integrity.has_full_sha256 ? "true" : "false",
             hash);

    return (*env)->NewStringUTF(env, json_out);
}
