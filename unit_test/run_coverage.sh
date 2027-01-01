#! /bin/bash

# Run all unit tests, and show how much of the ToxProxy code they use (the coverage).
#
# usage: ./run_coverage.sh
#
# needs: gcc, make, java (JDK), libsodium and gcovr
#
# All work is done in a temporary directory, which is deleted at the end. The
# output of the tests is only shown when something fails.

unit_test_dir_=$(cd "$(dirname "$0")" || exit 1;pwd)
repo_dir_=$(cd "$unit_test_dir_"/.. || exit 1;pwd)
work_dir_=$(mktemp -d) || exit 1
trap 'rm -rf "$work_dir_"' EXIT

log_="$work_dir_"/output.log
max_time_=$((30*60)) # 30 minutes for each step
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
        grep -a -E "FAIL|exit code" "$log_"
        exit 1
    fi
}

cd "$repo_dir_" || exit 1
mkdir -p "$work_dir_"/src "$work_dir_"/unit_test || exit 1
# HINT: only the files from git, and not what an earlier build has left behind
git ls-files -z src unit_test | xargs -0 cp --parents -t "$work_dir_"/ || exit 1

# --- run the tests ---
cd "$work_dir_"/unit_test/ || exit 1
run_step make -j"$(nproc)" build_all CFLAGS_EXTRA="$coverage_flags_"
run_step make test_all CFLAGS_EXTRA="$coverage_flags_"
grep -a -A7 "GRAND TOTAL" "$log_" | grep -a -E "Total:|Passed:|Failed:|TESTS PASSED" | sed 's/^ *//'
echo ""

# --- show the result ---
cd "$work_dir_" || exit 1
# HINT: only ToxProxy.c is measured. toxcore, sqlite and csorma have their own tests
echo "coverage of src/ToxProxy.c"
# HINT: the report must go into a real file, gcovr 7.0 wants to delete /dev/null before it writes to it
gcovr --root . --filter 'src/ToxProxy\.c' --print-summary --txt "$work_dir_"/coverage.txt 2> "$log_" \
    | grep -E "^(lines|functions|branches):"
rc_=${PIPESTATUS[0]}
if [ "$rc_" -ne 0 ]; then
    cat "$log_"
    exit "$rc_"
fi

# --- functions that no test has called ---
echo ""
echo "functions that are not tested:"
gcovr --root . --filter 'src/ToxProxy\.c' --json "$work_dir_"/coverage.json > /dev/null 2>&1
python3 - "$work_dir_"/coverage.json <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1]))
names = set()
for f in data.get("files", []):
    for fn in f.get("functions", []):
        if fn.get("execution_count", 0) == 0:
            names.add(fn.get("demangled_name") or fn.get("name"))
if names:
    for name in sorted(names):
        print("  " + name)
else:
    print("  (none)")
PYEOF
exit 0
