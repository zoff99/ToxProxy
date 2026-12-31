#!/bin/bash
# run_sanitized.sh — Run all unit tests with ASAN, UBSAN and TSAN
#
# usage: ./run_sanitized.sh
#
# HINT: every sanitizer needs a full rebuild of toxcore, so this takes a while

cd "$(dirname "$0")" || exit 1

echo "================================================================"
echo "  TOXPROXY UNIT TESTS — SANITIZED BUILDS"
echo "================================================================"

FAILURES=0

# usage: run_sanitizer <make target> <name> <what it finds>
run_sanitizer() {
    echo ""
    echo ">>> $2 ($3)"
    echo "----------------------------------------------------------------"
    if make "$1" 2>&1; then
        echo "  $2: PASS"
    else
        echo "  $2: FAIL"
        FAILURES=$((FAILURES+1))
    fi
}

run_sanitizer asan_all  "ADDRESS SANITIZER"            "memory errors, leaks, out of bounds"
run_sanitizer ubsan_all "UNDEFINED BEHAVIOR SANITIZER" "overflows, bad shifts, bad pointers"
run_sanitizer tsan_all  "THREAD SANITIZER"             "data races"

# HINT: leave no sanitized objects behind for the next normal build
make clean >/dev/null 2>&1

echo ""
echo "================================================================"
if [ $FAILURES -eq 0 ]; then
    echo "  ALL SANITIZED BUILDS PASSED"
else
    echo "  $FAILURES SANITIZED BUILD(S) FAILED"
fi
echo "================================================================"
exit $FAILURES
