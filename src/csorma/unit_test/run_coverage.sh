#! /bin/bash

# Run all tests, and show how much of the csorma code they use (the coverage).
#
# usage: ./run_coverage.sh
#
# needs: gcc, make, java (JDK) and gcovr
#
# All work is done in a temporary directory, which is deleted at the end. The
# output of the tests is only shown when something fails.

unit_test_dir_=$(cd "$(dirname "$0")" || exit 1;pwd)
source_dir_=$(cd "$unit_test_dir_"/.. || exit 1;pwd)
work_dir_=$(mktemp -d) || exit 1
trap 'rm -rf "$work_dir_"' EXIT

log_="$work_dir_"/output.log
max_time_=$((20*60)) # 20 minutes for each step
# HINT: some tests use threads, "atomic" keeps the counters correct then
coverage_flags_="--coverage -fprofile-update=atomic"

# run a command, and stop the script with its output when it fails
run_step() {
    timeout -k 5 "$max_time_" "$@" > "$log_" 2>&1
    local rc_=$?
    if [ $rc_ -ne 0 ]; then
        echo "ERR: exit code $rc_ from: $*"
        tail -50 "$log_"
        echo "--- failed tests:"
        grep -a -E "but expected|FAIL" "$log_"
        exit 1
    fi
}

cd "$source_dir_" || exit 1
cp -r template sqlite sqlcipher project unit_test cfil_unit_test \
    csorma_generator.java invalid_UTF-8-test.dat UTF-8-demo.html "$work_dir_"/ || exit 1

# --- tests in unit_test/ ---
cd "$work_dir_"/unit_test/ || exit 1
run_step make clean
run_step make test_all CFLAGS_EXTRA="$coverage_flags_"
grep -a "TESTS PASSED" "$log_" | sed 's/^ *//'

# --- generate the table code ---
cd "$work_dir_" || exit 1
run_step javac csorma_generator.java
run_step java csorma_generator ./project/

# --- tests for the generated table code ---
cd "$work_dir_"/project/gen/ || exit 1
test_dir_="$work_dir_"/cfil_unit_test
# HINT: use template/csorma.c and not its copy in this directory, so that the
#       results are added to the ones from above
source_files_="../../template/csorma.c ../../template/logger.c Xx1.c Message.c Friendlist.c"
for test_ in test_table test_columns
do
    mkdir "$test_"_obj
    for file_ in "$test_dir_"/"$test_".c $source_files_
    do
        run_step gcc -c -std=c99 -D_GNU_SOURCE -pthread $coverage_flags_ \
            -I. -I../../sqlite -I../../unit_test -include "$test_dir_"/fail_alloc.h \
            "$file_" -o "$test_"_obj/"$(basename "$file_" .c)".o
    done
    run_step gcc $coverage_flags_ "$test_"_obj/*.o "$test_dir_"/fail_alloc.c \
        ../../unit_test/_build/sqlite3.o -lm -pthread -o "$test_"
    run_step ./"$test_"
    echo "$test_: $(grep -a 'Passed:' "$log_" | grep -o '[0-9]*$') tests passed"
done

# --- show the result ---
cd "$work_dir_" || exit 1
# HINT: sqlite itself is not measured
rm -f unit_test/_build/sqlite3.gc*
gcovr --root . --txt --print-summary \
    --filter 'template/(csorma|logger)\.c' \
    --filter 'project/gen/(Xx1|Message|Friendlist)\.c' 2> "$log_"
rc_=$?
if [ $rc_ -ne 0 ]; then
    cat "$log_"
fi
exit $rc_
