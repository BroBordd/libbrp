CC      ?= cc
CFLAGS  ?= -O2
OUT     := libbrp.so
SRC     := src/brp.c

.PHONY: all bench android clean

all: $(OUT)

$(OUT): $(SRC)
	$(CC) $(CFLAGS) -fPIC -shared -pthread $< -o $@

bench: $(SRC)
	$(CC) -O3 -DBRP_MAIN -pthread $< -o brp_bench

android: $(SRC)
	clang $(CFLAGS) -fPIC -shared -pthread -Wl,-z,max-page-size=16384 $< -o $(OUT)

clean:
	rm -f $(OUT) brp_bench
