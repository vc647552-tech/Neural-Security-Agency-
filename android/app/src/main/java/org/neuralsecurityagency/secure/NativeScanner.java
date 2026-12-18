package org.neuralsecurityagency.secure;

/**
 * JNI Bridge to Neural Security Agency - Secure (100% C17 Core).
 * Compile native library via android/jni/CMakeLists.txt (libsecure_jni.so).
 */
public final class NativeScanner {
    static {
        System.loadLibrary("secure_jni");
    }

    private NativeScanner() {}

    public static final int SPEED_FAST = 0;
    public static final int SPEED_BALANCED = 1;
    public static final int SPEED_DEEP = 2;

    public static native String nativeEngineVersion();

    public static native int nativeSelfTest();

    public static native String nativeInspectFile(String path, int speedMode);
}
