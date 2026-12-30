#! /bin/bash

# Started by run_docker_filc.sh inside the docker container. Do not run it
# directly.
#
#   /csorma      the source code (read only)
#   /workspace   a copy of the source code, everything is compiled here
#   /artefacts   log files

numcpus_=$(nproc)
result_=0
test_max_time_=$((30*60)) # 30 minutes for each step

export CC="$FILC_CC"
filc_flags_="-g -O2 -pthread -std=c99 -D_GNU_SOURCE"

# print a headline
headline() {
    echo ""
    echo "#########################"
    echo "  $1"
    echo "#########################"
}

# run a command and write its output to a log file
# usage: run_step <name> <command> [arguments]
run_step() {
    local name_="$1"
    shift
    echo "RUN:--------------- $name_ ---------------"
    timeout -k 5 "$test_max_time_" "$@" > /artefacts/"$name_".log 2>&1
    local rc_=$?
    if [ $rc_ -ne 0 ]; then
        echo "ERR:--------------- $name_ --------------- exit code $rc_"
        tail -40 /artefacts/"$name_".log
        result_=1
    else
        echo "OK :*************** $name_ ***************"
    fi
}

# run the canary with a bug on purpose. Fil-C must stop it, or the whole run fails
# HINT: the log file is not named *.log, so this error is not counted at the end
# usage: canary_must_be_caught <name of the bug>
canary_must_be_caught() {
    local bug_="$1"
    local log_=/artefacts/canary_"$bug_".txt
    timeout -k 5 60 ./canary "$bug_" > "$log_" 2>&1
    local rc_=$?
    if [ $rc_ -eq 0 ] || ! grep -a -q "filc safety error" "$log_"; then
        echo "ERR: Fil-C did not catch the canary bug: $bug_ (exit code $rc_)"
        cat "$log_"
        finish 1
    fi
    echo "OK : Fil-C caught the canary bug: $bug_"
}

# let the user of the host delete the files, and exit
finish() {
    chmod a+rwX -R /workspace/ /artefacts/
    exit "$1"
}

headline "Fil-C version"
"$CC" --version

rm -f /artefacts/*.log /artefacts/canary_*.txt
echo "make a local copy ..."
rsync -a --delete --exclude=".git" --exclude="cfil_unit_test/artefacts" \
    --exclude="cfil_unit_test/workspace" --exclude="_build" --exclude="_bin" \
    /csorma/ /workspace/ || finish 1

headline "canary: does Fil-C catch bugs?"
cd /workspace/cfil_unit_test/ || finish 1
run_step canary_build "$CC" $filc_flags_ canary.c -o canary
# HINT: without a bug the canary must work, or a broken compiler would look like a caught bug
run_step canary_no_bug ./canary none
if [ $result_ -ne 0 ]; then
    echo "ERR: the canary does not work"
    finish 1
fi
canary_must_be_caught overflow
canary_must_be_caught use_after_free

headline "tests in unit_test/"
cd /workspace/unit_test/ || finish 1
run_step unit_test make -j"$numcpus_" CC="$CC" test_all
grep -a -A7 "GRAND TOTAL" /artefacts/unit_test.log

headline "generate and compile the table code"
cd /workspace/ || finish 1
run_step generator_compile javac csorma_generator.java
run_step generator_run java csorma_generator ./project/
cd /workspace/project/gen/ || finish 1
run_step example_build make -j"$numcpus_" CC="$CC" tests csorma_stub

headline "example programs"
run_step csorma_example ./csorma_example
run_step csorma_test ./csorma_test
run_step csorma_stub ./csorma_stub

headline "tests in cfil_unit_test/"
test_dir_=/workspace/cfil_unit_test
# HINT: fail_alloc.h replaces calloc() and realloc(), so that they can fail on purpose
run_step table_build "$CC" $filc_flags_ \
    -I. -Isqlite -I/workspace/unit_test -include "$test_dir_"/fail_alloc.h \
    "$test_dir_"/test_table.c "$test_dir_"/fail_alloc.c \
    csorma.c logger.c Xx1.c sqlite3.o -lm -lpthread -o test_table
run_step table ./test_table
grep -a -E "\[PASS\]|\[FAIL\]|FAIL:|Total:|Passed:|Failed:" /artefacts/table.log

# HINT: -O0 for the test itself, because Fil-C needs many minutes to optimize it
run_step columns_compile "$CC" $filc_flags_ -O0 -c \
    -I. -Isqlite -I/workspace/unit_test -include "$test_dir_"/fail_alloc.h \
    "$test_dir_"/test_columns.c -o test_columns.o
run_step columns_build "$CC" $filc_flags_ \
    -I. -Isqlite -include "$test_dir_"/fail_alloc.h \
    test_columns.o "$test_dir_"/fail_alloc.c \
    csorma.c logger.c Xx1.c Message.c Friendlist.c sqlite3.o -lm -lpthread -o test_columns
run_step columns ./test_columns
grep -a -E "\[PASS\]|\[FAIL\]|FAIL:|Total:|Passed:|Failed:|but expected" /artefacts/columns.log

headline "Fil-C result"
# HINT: a Fil-C panic about memory safety always prints this line. some tests
#       crash on purpose in a child process, so every panic is looked at here.
panics_=$(cat /artefacts/*.log | grep -a -c "filc safety error")
echo "memory safety errors : $panics_"
if [ "$panics_" != "0" ]; then
    grep -a -A12 "filc safety error" /artefacts/*.log | head -200
    result_=1
fi

echo ""
if [ $result_ -ne 0 ]; then
    echo "ERR: there were errors, logs are in cfil_unit_test/artefacts/"
else
    echo "OK : all tests passed with Fil-C"
fi
finish $result_
