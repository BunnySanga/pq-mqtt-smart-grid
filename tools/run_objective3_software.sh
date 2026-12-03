#!/bin/sh
# Run in the repository's test image. Each stage must pass before the next begins.
set -eu

source_commit=${1:?usage: sh tools/run_objective3_software.sh SOURCE_COMMIT}
if [ -e /tmp/software-evaluation ]; then
    printf '%s\n' '/tmp/software-evaluation already exists' >&2
    exit 2
fi

run_layer() {
    experiment=$1
    stage=$2
    shift 2
    printf 'Starting %s\n' "$stage"
    python -u tools/bench_recovery_layers.py "$experiment" \
        --output "/tmp/software-evaluation/$stage" --environment docker --source-commit "$source_commit" "$@"
    printf 'Finished %s\n' "$stage"
}

printf '%s\n' 'Starting regression'
python -m pytest -o addopts= -ra
printf '%s\n' 'Finished regression'
run_layer tls tls --attempts 100 --blocks 5 --warmups 3
run_layer e2e e2e --attempts 100 --blocks 5 --warmups 3
run_layer resources tls-resources --component tls --attempts 30 --blocks 3 --warmups 0
run_layer fleet fleet --attempts 3 --blocks 3 --warmups 0 --attempt-timeout-s 150
run_layer failures credential-loss --attempts 10 --blocks 2 --warmups 0
run_layer resources combined-resources --attempts 30 --blocks 3 --warmups 0
run_layer combined profiling --profile --attempts 10 --blocks 2 --warmups 0
run_layer combined observer-standard --attempts 10 --blocks 2 --warmups 0
run_layer combined observer-minimal --observer minimal --attempts 10 --blocks 2 --warmups 0
run_layer combined primary --attempts 1000 --blocks 10 --warmups 3 --campaign-budget-s 21600
