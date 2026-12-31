#! /bin/bash

# Compile ToxProxy, toxcore, csorma and sqlite with Fil-C (https://fil-c.org),
# a memory safe C compiler, and run the unit tests from ../unit_test/ with it.
# Any out of bounds access or use after free stops the test with a
# "filc panic" and a stack trace.
#
# usage:
#   ./run_docker_filc.sh build     build the docker image (only needed once)
#   ./run_docker_filc.sh           compile everything and run all tests
#
# logs are left in cfil_unit_test/artefacts/

_HOME2_=$(dirname "$0")
export _HOME2_
_HOME_=$(cd "$_HOME2_" || exit 1;pwd)
export _HOME_

echo "$_HOME_"
cd "$_HOME_" || exit 1

system_to_build_for="toxproxy_001_filc_ub22"

if [ "$1""x" == "buildx" ]; then
    docker build -f Dockerfile_filc_ub22 -t "$system_to_build_for" .
    exit $?
fi

mkdir -p "$_HOME_"/artefacts
mkdir -p "$_HOME_"/workspace

# no terminal when started from CI
tty_flags_=""
if [ -t 0 ]; then
    tty_flags_="-ti"
fi

# HINT: the source code is mounted read only. all work is done in /workspace
docker run $tty_flags_ --rm \
  -v "$_HOME_"/artefacts:/artefacts \
  -v "$_HOME_"/../:/toxproxy:ro \
  -v "$_HOME_"/workspace:/workspace \
  "$system_to_build_for" \
  /bin/bash /toxproxy/cfil_unit_test/run_tests_in_docker.sh
