#
# unit_test/Makefile
# ==================
# Builds the unit tests directly against ../src/ToxProxy.c (the real code).
# Every test file includes ToxProxy.c, so the tests always run against the
# current source. See toxproxy_test.h for how that works.
#
# The tests never use the network: Tox is created without bootstrap nodes, and
# libcurl is replaced by the fake in fake_curl/curl/curl.h
#
# Build errors stop immediately. Test failures do NOT stop other tests.
#
# Usage:
#   make test_all      - build and run all tests
#   make test_hex      - build and run one test (any name from TESTS below)
#   make asan_all      - all tests with AddressSanitizer
#   make ubsan_all     - all tests with UBSanitizer
#   make tsan_all      - all tests with ThreadSanitizer
#   make clean         - remove generated files
#
# needs: a C compiler, make, java (JDK, for the csorma generator), libsodium
#
# Another compiler or libsodium can be given like this (used for Fil-C):
#   make CC=/opt/filc/build/bin/clang SODIUM_CFLAGS=-I/opt/filc_deps/include \
#        SODIUM_LIBS="-L/opt/filc_deps/lib -lsodium" test_all
#

SHELL     := /bin/bash
SRC_DIR   := ../src
GEN_DIR   := $(SRC_DIR)/sql_tables/gen
BUILD_DIR := ./_build
BIN_DIR   := ./_bin

CC ?= gcc

SODIUM_CFLAGS ?= $(shell pkg-config --cflags libsodium)
SODIUM_LIBS   ?= $(shell pkg-config --libs libsodium)

# max seconds for one test binary
TEST_MAX_TIME ?= 300

# All test programs. To add a test: write test_xyz.c and add test_xyz here.
TESTS := test_hex \
         test_files \
         test_log \
         test_db \
         test_master \
         test_messages \
         test_groups \
         test_sync \
         test_push \
         test_startup

ALL_BINS := $(addprefix $(BIN_DIR)/,$(TESTS))

# Flags for the test code and ToxProxy.c
# -I./fake_curl comes first, so that <curl/curl.h> is the fake one.
CFLAGS := -std=c99 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter \
          -Wno-unused-variable -g -O0 -pthread -I./fake_curl -I$(SRC_DIR) -I.

# Flags for the libraries (toxcore, sqlite, csorma). They are not the code under
# test, so warnings are off and they are optimized a bit to make the tests faster.
LIB_CFLAGS := -g -O1 -w -pthread -fPIC

# the generated database code for the tables of ToxProxy
CSORMA_OBJS := $(BUILD_DIR)/csorma.o \
               $(BUILD_DIR)/logger.o \
               $(BUILD_DIR)/Friend.o \
               $(BUILD_DIR)/Group.o \
               $(BUILD_DIR)/Group_message.o \
               $(BUILD_DIR)/Lov.o \
               $(BUILD_DIR)/Message.o \
               $(BUILD_DIR)/Self.o

LIB_OBJS := $(BUILD_DIR)/toxcore.o $(BUILD_DIR)/sqlite3.o $(CSORMA_OBJS)

# keep the object files of the libraries, they take long to compile
.SECONDARY:

.PHONY: all test_all build_all asan_all ubsan_all tsan_all clean $(TESTS)

all: test_all

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

# ============================================================
#  Generate the database code with the csorma generator
#
#  The java classes are written into $(BUILD_DIR), so that the
#  .class files in git stay untouched.
# ============================================================
$(BUILD_DIR)/generated.stamp: $(wildcard $(SRC_DIR)/sql_tables/*.java) | $(BUILD_DIR)
	@echo "=== Generating the database code ==="
	mkdir -p $(BUILD_DIR)/generator
	javac -d $(BUILD_DIR)/generator $(SRC_DIR)/csorma/csorma_generator.java
	cd $(SRC_DIR)/csorma/ && java -cp $(abspath $(BUILD_DIR)/generator) csorma_generator ../sql_tables/ > /dev/null
	touch $@

# ============================================================
#  Compile the libraries (done once, reused by all tests)
# ============================================================
$(BUILD_DIR)/toxcore.o: $(SRC_DIR)/toxcore_amalgamation_no_toxav.c | $(BUILD_DIR)
	@echo "=== Compiling toxcore (this takes a while) ==="
	$(CC) -c $(LIB_CFLAGS) $(CFLAGS_EXTRA) -DTOX_CAPABILITIES_ACTIVE $(SODIUM_CFLAGS) -I$(SRC_DIR) $< -o $@

$(BUILD_DIR)/sqlite3.o: $(SRC_DIR)/csorma/sqlite/sqlite3.c | $(BUILD_DIR)
	@echo "=== Compiling SQLite3 ==="
	$(CC) -c $(LIB_CFLAGS) $(CFLAGS_EXTRA) -DSQLITE_THREADSAFE=1 $< -o $@

$(BUILD_DIR)/%.o: $(BUILD_DIR)/generated.stamp
	@echo "=== Compiling $*.c ==="
	$(CC) -c $(LIB_CFLAGS) $(CFLAGS_EXTRA) -std=c99 -I$(GEN_DIR) -I$(GEN_DIR)/sqlite $(GEN_DIR)/$*.c -o $@

# ============================================================
#  Build the test programs
#
#  Each test includes ../src/ToxProxy.c and is linked with the
#  libraries from above. CFLAGS_EXTRA is set by the sanitizer
#  builds (asan_all, ...) and by run_coverage.sh
# ============================================================
$(BIN_DIR)/%: %.c toxproxy_test.h test_framework.h fake_curl/curl/curl.h $(SRC_DIR)/ToxProxy.c $(LIB_OBJS) | $(BIN_DIR)
	@echo "=== Building $* ==="
	$(CC) $(CFLAGS) $(CFLAGS_EXTRA) $(SODIUM_CFLAGS) $< $(LIB_OBJS) -o $@ $(SODIUM_LIBS) -lm -pthread

build_all: $(ALL_BINS)
	@echo ""
	@echo "=== All test binaries built successfully ==="

# ============================================================
#  Run one test:  make test_hex
# ============================================================
$(TESTS): %: $(BIN_DIR)/%
	@echo ""
	@echo "============================================================"
	@echo "  Running: $@"
	@echo "============================================================"
	timeout -k 5 $(TEST_MAX_TIME) ./$(BIN_DIR)/$@

# ============================================================
#  Run ALL tests
#
#  PHASE 1 (build_all): a build error stops make immediately.
#  PHASE 2: every test program is run. A failed test does NOT
#           stop the other tests.
#  PHASE 3: the results of all test programs are added up to a
#           GRAND TOTAL.
# ============================================================
test_all: build_all
	@echo ""
	@echo "============================================================"
	@echo "  RUNNING ALL TEST SUITES"
	@echo "============================================================"
	@OUTFILE=$$(mktemp); \
	TOTAL_TESTS=0; \
	TOTAL_PASSED=0; \
	TOTAL_FAILED=0; \
	SUITES_RUN=0; \
	SUITES_FAILED=0; \
	for BIN in $(ALL_BINS); \
	do \
		timeout -k 5 $(TEST_MAX_TIME) ./$$BIN > $$OUTFILE 2>&1; \
		RC=$$?; \
		cat $$OUTFILE; \
		SUITES_RUN=$$((SUITES_RUN+1)); \
		if [ $$RC -ne 0 ]; then \
			SUITES_FAILED=$$((SUITES_FAILED+1)); \
			echo "    >>> $$BIN: exit code $$RC <<<"; \
		fi; \
		CLEAN=$$(sed "s/$$'\033'\\[[0-9;]*[a-zA-Z]//g" $$OUTFILE); \
		T=$$(echo "$$CLEAN" | grep -a 'Total:' | tail -n1 | awk '{print $$NF}'); \
		P=$$(echo "$$CLEAN" | grep -a 'Passed:' | tail -n1 | awk '{print $$NF}'); \
		F=$$(echo "$$CLEAN" | grep -a 'Failed:' | tail -n1 | awk '{print $$NF}'); \
		T=$${T:-0}; P=$${P:-0}; F=$${F:-0}; \
		TOTAL_TESTS=$$((TOTAL_TESTS + T)); \
		TOTAL_PASSED=$$((TOTAL_PASSED + P)); \
		TOTAL_FAILED=$$((TOTAL_FAILED + F)); \
	done; \
	rm -f $$OUTFILE; \
	echo ""; \
	echo "============================================================"; \
	echo "  GRAND TOTAL (all individual tests across all suites)"; \
	echo "============================================================"; \
	echo "    Total:   $$TOTAL_TESTS"; \
	echo "    Passed:  $$TOTAL_PASSED"; \
	echo "    Failed:  $$TOTAL_FAILED"; \
	echo "    Suites:  $$SUITES_RUN run, $$SUITES_FAILED with failures"; \
	echo "============================================================"; \
	if [ $$TOTAL_FAILED -eq 0 ] && [ $$SUITES_FAILED -eq 0 ]; then \
		echo "    >>> ALL $$TOTAL_TESTS TESTS PASSED <<<"; \
	else \
		echo "    >>> $$TOTAL_FAILED TEST(S) FAILED <<<"; \
	fi; \
	echo "============================================================"; \
	echo ""; \
	if [ $$SUITES_FAILED -ne 0 ]; then \
		echo "    >>> $$SUITES_FAILED SUITE(S) FAILED OR CRASHED <<<"; \
		exit 1; \
	fi

# ============================================================
#  Sanitized builds
#
#  These clean first, then rebuild everything with sanitizer
#  flags, so that the libraries are instrumented too.
#
#  ASAN:  catches heap-buffer-overflow, use-after-free, leaks
#  UBSAN: catches signed overflow, null deref, misalignment
#  TSAN:  catches data races (main thread <-> notification thread)
# ============================================================
asan_all: clean
	@echo "=== ASAN BUILD ==="
	$(MAKE) CFLAGS_EXTRA="-fsanitize=address -fno-omit-frame-pointer" test_all

ubsan_all: clean
	@echo "=== UBSAN BUILD ==="
	$(MAKE) CFLAGS_EXTRA="-fsanitize=undefined,float-divide-by-zero -fno-sanitize-recover=all" test_all

tsan_all: clean
	@echo "=== TSAN BUILD ==="
	$(MAKE) CFLAGS_EXTRA="-fsanitize=thread -fno-omit-frame-pointer" test_all

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	@echo "Cleaned."
