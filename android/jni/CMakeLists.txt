cmake_minimum_required(VERSION 3.18)
project(secure_android C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(NSA_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(NSA_CORE_SRCS
    "${NSA_ROOT}/src/sha256.c"
    "${NSA_ROOT}/src/archive.c"
    "${NSA_ROOT}/src/neural_ai.c"
    "${NSA_ROOT}/src/detector.c"
    "${NSA_ROOT}/src/scanner.c"
    "${NSA_ROOT}/src/quarantine.c"
    "${NSA_ROOT}/src/tests.c"
)

# JNI Shared Library for Android APK integration (libsecure_jni.so)
add_library(secure_jni SHARED
    "${CMAKE_CURRENT_LIST_DIR}/nsa_jni.c"
    ${NSA_CORE_SRCS}
)
target_include_directories(secure_jni PRIVATE "${NSA_ROOT}/src")
target_compile_options(secure_jni PRIVATE -O3 -Wall -Wextra -Werror)
target_link_libraries(secure_jni m log)

# Standalone Android NDK Native CLI Binary (per ABI: arm64-v8a, armeabi-v7a, x86, x86_64)
add_executable(secure_android_cli
    "${NSA_ROOT}/src/main.c"
    ${NSA_CORE_SRCS}
)
set_target_properties(secure_android_cli PROPERTIES OUTPUT_NAME "secure")
target_include_directories(secure_android_cli PRIVATE "${NSA_ROOT}/src")
target_compile_options(secure_android_cli PRIVATE -O3 -Wall -Wextra -Werror -fPIE)
target_link_options(secure_android_cli PRIVATE -fPIE -pie)
target_link_libraries(secure_android_cli m)
