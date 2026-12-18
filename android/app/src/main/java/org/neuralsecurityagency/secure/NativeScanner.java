package org.neuralsecurityagency.secure;

/**
 * Native bridge for Neural Security Agency — Secure v1.3.0.
 * Supports arm64-v8a, armeabi-v7a, x86, and x86_64 Android architectures.
 */
public final class NativeScanner {
    static {
        System.loadLibrary("secure_jni");
    }

    private NativeScanner() {}

    public static final int SPEED_FAST = 0;
    public static final int SPEED_BALANCED = 1;
    public static final int SPEED_DEEP = 2;

    public static final int LEVEL_QUICK = 1;
    public static final int LEVEL_DEEP = 2;
    public static final int LEVEL_CUSTOM = 3;
    public static final int LEVEL_ALL_DEVICE = 4;

    public static native String nativeEngineVersion();

    public static native int nativeSelfTest();

    public static native String nativeInspectFile(String path, int speedMode);

    public static native String nativeScanDirectory(String rootPath, int levelMode, int speedMode);

    public static native int nativeDeleteThreat(String path);

    public static native int nativeBlockThreat(String path, String vaultDir);
}
