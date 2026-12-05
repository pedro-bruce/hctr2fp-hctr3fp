CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=gnu11
LDLIBS  = -lcrypto

all: test_aes test_base_r test_polyval test_fpxctr test_hctr2fp test_hctr3fp

test_aes: test_aes.c aes.c aes.h
	$(CC) $(CFLAGS) -o $@ test_aes.c aes.c $(LDLIBS)

test_base_r: test_base_r.c base_r.c base_r.h
	$(CC) $(CFLAGS) -o $@ test_base_r.c base_r.c

test_polyval: test_polyval.c polyval.c polyval.h base_r.c base_r.h
	$(CC) $(CFLAGS) -o $@ test_polyval.c polyval.c base_r.c

test_fpxctr: test_fpxctr.c fpxctr.c fpxctr.h aes.c aes.h base_r.c base_r.h
	$(CC) $(CFLAGS) -o $@ test_fpxctr.c fpxctr.c aes.c base_r.c $(LDLIBS)

test_hctr2fp: test_hctr2fp.c hctr2fp.c hctr2fp.h fpxctr.c fpxctr.h aes.c aes.h polyval.c polyval.h base_r.c base_r.h
	$(CC) $(CFLAGS) -o $@ test_hctr2fp.c hctr2fp.c fpxctr.c aes.c polyval.c base_r.c $(LDLIBS)

test_hctr3fp: test_hctr3fp.c hctr3fp.c hctr3fp.h hctr2fp.c hctr2fp.h fpelk.c fpelk.h fpxctr.c fpxctr.h aes.c aes.h polyval.c polyval.h base_r.c base_r.h
	$(CC) $(CFLAGS) -o $@ test_hctr3fp.c hctr3fp.c hctr2fp.c fpelk.c fpxctr.c aes.c polyval.c base_r.c $(LDLIBS)


check: all
	./test_aes
	./test_base_r
	./test_polyval
	./test_fpxctr
	./test_hctr2fp
	./test_hctr3fp

# ----------------------------------------------------------------------------------------------
# FF1 (clang-fpe) comparison. Clone https://github.com/mysto/clang-fpe in third_party/clang-fpe.
# ----------------------------------------------------------------------------------------------
FPE_DIR ?= third_party/clang-fpe
FPE_SRC  = $(FPE_DIR)/src
FPE_PIN  = 9f75007d89981b51ce07a6192c4a3a4571a156fc
HCTR_SRCS = hctr2fp.c hctr3fp.c fpxctr.c fpelk.c aes.c polyval.c base_r.c
 
$(FPE_SRC)/ff1.c $(FPE_SRC)/fpe_locl.c $(FPE_SRC)/fpe.h $(FPE_SRC)/fpe_locl.h:
	@echo "The clang-fpe repository was not found in $(FPE_DIR)."; \
	 echo "Clone https://github.com/mysto/clang-fpe in $(FPE_DIR)"; \
	 exit 1
 
build/ff1.o: $(FPE_SRC)/ff1.c $(FPE_SRC)/fpe.h $(FPE_SRC)/fpe_locl.h
	@mkdir -p build
	$(CC) -O2 -w -I$(FPE_SRC) -c -o $@ $(FPE_SRC)/ff1.c
 
build/fpe_locl.o: $(FPE_SRC)/fpe_locl.c $(FPE_SRC)/fpe.h $(FPE_SRC)/fpe_locl.h
	@mkdir -p build
	$(CC) -O2 -w -I$(FPE_SRC) -c -o $@ $(FPE_SRC)/fpe_locl.c
 
bench_compare: bench_compare.c bench_util.h ff1_ext.h $(HCTR_SRCS) build/ff1.o build/fpe_locl.o
	$(CC) $(CFLAGS) -Wno-deprecated-declarations -I$(FPE_SRC) -o $@ bench_compare.c $(HCTR_SRCS) build/ff1.o build/fpe_locl.o $(LDLIBS) -lm
 
compare: bench_compare
	@if [ -d $(FPE_DIR)/.git ]; then \
	   h=$$(git -C $(FPE_DIR) rev-parse HEAD 2>/dev/null); \
	   [ "$$h" = "$(FPE_PIN)" ] || echo "WARNING: clang-fpe is in $$h; validation was done in $(FPE_PIN)."; \
	 fi
	./bench_compare
 
build/ff1_cli: ff1_check/ff1_cli.c ff1_ext.h build/ff1.o build/fpe_locl.o
	$(CC) $(CFLAGS) -Wno-deprecated-declarations -I$(FPE_SRC) -I. -o $@ ff1_check/ff1_cli.c build/ff1.o build/fpe_locl.o $(LDLIBS) -lm
 

clean:
	rm -rf build bench_compare; rm -f test_aes test_base_r test_polyval test_fpxctr test_hctr2fp test_hctr3fp