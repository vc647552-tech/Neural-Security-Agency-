CC      ?= gcc
CFLAGS  := -std=c17 -O3 -Wall -Wextra -Werror -Wshadow -Wconversion -Wformat=2 -pedantic
LDFLAGS := -lm

SRCS    := src/main.c src/sha256.c src/archive.c src/neural_ai.c src/detector.c src/scanner.c src/quarantine.c src/tests.c
TARGET  := secure

.PHONY: all clean test sanitize linux-x86_64 linux-x86 linux-arm64 linux-armhf windows-x64 windows-x86 windows-arm64

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o $(TARGET)

sanitize: $(SRCS)
	$(CC) -std=c17 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer $(SRCS) $(LDFLAGS) -o $(TARGET)-san
	./$(TARGET)-san --self-test
	rm -f $(TARGET)-san

test: $(TARGET)
	./$(TARGET) --self-test

# Cross-architecture targets (x86, x86_64, ARM32, ARM64)
linux-x86_64: $(SRCS)
	gcc $(CFLAGS) -static-pie $(SRCS) $(LDFLAGS) -o secure-linux-x86_64

linux-x86: $(SRCS)
	gcc $(CFLAGS) -m32 $(SRCS) $(LDFLAGS) -o secure-linux-x86

linux-arm64: $(SRCS)
	aarch64-linux-gnu-gcc $(CFLAGS) -static $(SRCS) $(LDFLAGS) -o secure-linux-arm64

linux-armhf: $(SRCS)
	arm-linux-gnueabihf-gcc $(CFLAGS) -static $(SRCS) $(LDFLAGS) -o secure-linux-armhf

windows-x64: $(SRCS)
	x86_64-w64-mingw32-gcc $(CFLAGS) $(SRCS) $(LDFLAGS) -o secure-windows-x64.exe

windows-x86: $(SRCS)
	i686-w64-mingw32-gcc $(CFLAGS) $(SRCS) $(LDFLAGS) -o secure-windows-x86.exe

windows-arm64: $(SRCS)
	aarch64-w64-mingw32-gcc $(CFLAGS) $(SRCS) $(LDFLAGS) -o secure-windows-arm64.exe

clean:
	rm -f $(TARGET) $(TARGET).exe $(TARGET)-san secure-linux-* secure-windows-*
	rm -rf .nsa_qa_sandbox
