CC      ?= gcc
CFLAGS  := -std=c17 -O2 -Wall -Wextra -Werror -Wshadow -Wconversion -Wformat=2 -pedantic
LDFLAGS := -lm

SRCS    := src/main.c src/sha256.c src/neural_ai.c src/detector.c src/scanner.c src/quarantine.c src/tests.c
TARGET  := secure

.PHONY: all clean test sanitize

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o $(TARGET)

sanitize: $(SRCS)
	$(CC) -std=c17 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer $(SRCS) $(LDFLAGS) -o $(TARGET)-san
	./$(TARGET)-san --self-test
	rm -f $(TARGET)-san

test: $(TARGET)
	./$(TARGET) --self-test

clean:
	rm -f $(TARGET) $(TARGET).exe $(TARGET)-san
	rm -rf .nsa_qa_sandbox
