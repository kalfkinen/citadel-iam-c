CC ?= cc
CFLAGS ?= -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wpedantic -Werror -O2 -g
LDFLAGS ?=

BIN := citadel-iamd
SRC := \
	src/main.c \
	src/http.c \
	src/router.c \
	src/store.c \
	src/auth.c \
	src/policy.c \
	src/audit.c \
	src/json.c \
	src/sha256.c \
	src/util.c

OBJ := $(SRC:.c=.o)

.PHONY: all clean test run

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -Iinclude -o $@ $(OBJ) $(LDFLAGS)

%.o: %.c include/citadel.h
	$(CC) $(CFLAGS) -Iinclude -c $< -o $@

run: $(BIN)
	./$(BIN) 127.0.0.1 8088

test: $(BIN)
	tests/smoke.sh ./$(BIN)

clean:
	rm -f $(BIN) $(OBJ)
