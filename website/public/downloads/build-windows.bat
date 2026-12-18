@echo off
REM Neural Security Agency - Secure v1.1.0 Portable Windows Build Script
REM Requires MinGW-w64 GCC (e.g., via MSYS2 or WinLibs) in PATH
echo Compiling Neural Security Agency - Secure (100%% C17)...
gcc -std=c17 -O2 -Wall -Wextra -Werror src\main.c src\sha256.c src\neural_ai.c src\detector.c src\scanner.c src\quarantine.c src\tests.c -lm -o secure-windows-x64.exe
if %ERRORLEVEL% NEQ 0 (
    echo Build failed. Ensure MinGW-w64 gcc is installed and on PATH.
    exit /b %ERRORLEVEL%
)
echo Build succeeded: secure-windows-x64.exe
secure-windows-x64.exe --self-test
