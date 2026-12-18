# Android NDK & JNI Integration (Neural Security Agency — Secure)

## Supported Target ABIs
- `arm64-v8a` (Android 64-bit ARM devices)
- `armeabi-v7a` (Android 32-bit ARM devices)
- `x86` (32-bit x86 emulators / devices)
- `x86_64` (64-bit x86_64 emulators / ChromeOS / Android)

## Deliverables Built by NDK
1. Standalone native CLI executables (`secure` compiled with `-fPIE -pie`) for each ABI.
2. Shared JNI engine (`libsecure_jni.so`) exposing `NativeScanner.nativeInspectFile`, `nativeSelfTest`, and `nativeEngineVersion` to an Android Java/Kotlin APK (`android/app/src/main/java/org/neuralsecurityagency/secure/NativeScanner.java`).

## Build Requirements
- Android NDK r27+ (`$ANDROID_NDK_HOME/build/cmake/android.cmake`)
- CMake 3.18+ & Ninja
- For full signed `.apk` packaging: Android SDK Build-Tools + Gradle + JDK 17.

## Example NDK Build Command (per ABI)
```bash
cmake -S android/jni -B build-android-arm64-v8a \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-24 \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-android-arm64-v8a
```

## Important Distinction
Android binaries target Bionic libc (`android-24+`) and must **never** be confused with GNU/Linux glibc binaries. Automated cross-builds for all four Android ABIs run in `.github/workflows/release.yml`.
