cmake_minimum_required(VERSION 3.16)
project(NeuralSecurityAgencySecure VERSION 1.3.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_executable(secure
    src/main.c
    src/sha256.c
    src/archive.c
    src/neural_ai.c
    src/detector.c
    src/scanner.c
    src/quarantine.c
    src/tests.c
)

if(MSVC)
    target_compile_options(secure PRIVATE /O2 /W4 /WX)
else()
    target_compile_options(secure PRIVATE -O3 -Wall -Wextra -Werror -Wshadow -Wformat=2)
    target_link_libraries(secure PRIVATE m)
endif()

enable_testing()
add_test(NAME SelfTestSuite COMMAND secure --self-test)
add_test(NAME HelpOutput COMMAND secure --help)
add_test(NAME ModelInfo COMMAND secure --model-info)
