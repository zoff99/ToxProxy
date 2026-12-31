#! /bin/bash

# Started by run_docker_filc.sh inside the docker container.
#
#   /toxproxy    the source code (read only)
#   /workspace   a copy of the source code, everything is compiled here
#   /artefacts   log files
#
# To run it without docker, give the 3 directories and the compiler yourself:
#   SOURCE_DIR=.. WORK_DIR=/tmp/w LOG_DIR=/tmp/l FILC_CC=/opt/filc/build/bin/clang \
#       FILC_DEPS=/opt/filc_deps ./run_tests_in_docker.sh

source_dir_="${SOURCE_DIR:-/toxproxy}"
work_dir_="${WORK_DIR:-/workspace}"
log_dir_="${LOG_DIR:-/artefacts}"

numcpus_=$(nproc)
result_=0
test_max_time_=$((60*60)) # 60 minutes for each step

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
    timeout -k 5 "$test_max_time_" "$@" > "$log_dir_"/"$name_".log 2>&1
    local rc_=$?
    if [ $rc_ -ne 0 ]; then
        echo "ERR:--------------- $name_ --------------- exit code $rc_"
        tail -40 "$log_dir_"/"$name_".log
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
    local log_="$log_dir_"/canary_"$bug_".txt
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
    chmod a+rwX -R "$work_dir_"/ "$log_dir_"/
    exit "$1"
}

headline "Fil-C version"
"$CC" --version || finish 1

mkdir -p "$work_dir_" "$log_dir_"
rm -f "$log_dir_"/*.log "$log_dir_"/canary_*.txt
echo "make a local copy ..."
rsync -a --delete --exclude=".git" --exclude="cfil_unit_test/artefacts" \
    --exclude="cfil_unit_test/workspace" --exclude="_build" --exclude="_bin" \
    --exclude="src/sql_tables/gen" --exclude="*.o" --exclude="*.a" \
    "$source_dir_"/ "$work_dir_"/ || finish 1

headline "canary: does Fil-C catch bugs?"
cd "$work_dir_"/cfil_unit_test/ || finish 1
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
cd "$work_dir_"/unit_test/ || finish 1
# HINT: some tests run a part of ToxProxy in a child process. its output goes
#       into this file, so that a Fil-C panic in a child is seen too
export T_CHILD_OUTPUT="$log_dir_"/child_processes.log
: > "$T_CHILD_OUTPUT"
run_step unit_test_build make -j"$numcpus_" CC="$CC" \
    SODIUM_CFLAGS="-I$FILC_DEPS/include" SODIUM_LIBS="-L$FILC_DEPS/lib -lsodium" build_all
run_step unit_test make CC="$CC" \
    SODIUM_CFLAGS="-I$FILC_DEPS/include" SODIUM_LIBS="-L$FILC_DEPS/lib -lsodium" test_all
grep -a -A7 "GRAND TOTAL" "$log_dir_"/unit_test.log

headline "Fil-C result"
# HINT: a Fil-C panic about memory safety always prints this line
panics_=$(cat "$log_dir_"/*.log | grep -a -c "filc safety error")
echo "memory safety errors : $panics_"
if [ "$panics_" != "0" ]; then
    grep -a -A12 "filc safety error" "$log_dir_"/*.log | head -200
    result_=1
fi

echo ""
if [ $result_ -ne 0 ]; then
    echo "ERR: there were errors, logs are in cfil_unit_test/artefacts/"
else
    echo "OK : all tests passed with Fil-C"
fi
finish $result_
