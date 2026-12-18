# Contributing to Secure (Neural Security Agency)

Thank you for helping improve **Secure**. All contributions must maintain strict C17 portability, data safety, and zero external runtime dependencies.

## Engineering Standards
1. **Language:** Standard C17 only for core engine code (`src/*.c`, `src/*.h`).
2. **Compiler Warnings:** Code must compile cleanly with:
   `gcc -std=c17 -O2 -Wall -Wextra -Werror -Wshadow -Wconversion -Wformat=2 -pedantic`
3. **Memory & I/O Safety:**
   - Check every `malloc`, `calloc`, `realloc`, `fopen`, `fread`, `fwrite`, and `snprintf` return value.
   - Never use `system()`, `popen()`, `gets()`, `strcpy()`, or `sprintf()`.
   - Preserve read-only scanning (`"rb"`) across all inspection modules.
4. **Testing:**
   - Run `make test` and `make sanitize` before submitting changes.
   - Never add real malware samples to the repository; use inert fixtures (e.g., runtime-constructed EICAR or synthetic byte buffers) inside isolated temporary directories.
5. **License:** All contributions are licensed under the MIT License (`LICENSE`).
