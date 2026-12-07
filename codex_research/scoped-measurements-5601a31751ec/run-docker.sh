#!/bin/bash
set -euo pipefail
commit=5601a31751ecec9b22132b253a8614b939e56087
image=sha256:6f18acfbff373e206ec54cd18c2606660091e9540a235e879b603fd0f9fabdf0
archive=e7773e1a5f127938cc6e9f6a25b81915e6d8f80955338b8522e072de2781c2b9
directory=$(cd "$(dirname "$0")" && pwd -P)
test "$(git rev-parse HEAD)" = "$commit"
test "$(git branch --show-current)" = codex/f02-f09-f10
git diff --quiet HEAD
mkdir -p "$directory/runs"
stage=$1
label=$2
shift 2
test ! -e "$directory/runs/$label"
test ! -e "$directory/runs/$label.log"
host_arch=$(uname -sm)
git archive --format=tar "$commit" |
  docker run --rm --pull=never --network none -i \
   --mount "type=bind,source=$directory/instrumentation,target=/instrument,readonly" \
   --mount "type=bind,source=$directory/runs,target=/results" \
   -e "SCOPED_ARCHIVE=$archive" -e "SCOPED_HOST=$host_arch" -e PYTHONDONTWRITEBYTECODE=1 \
   -e PYTHONPATH=/candidate:/candidate/tools:/candidate/tests:/candidate/tests/integration:/instrument \
   "$image" sh -ec '
     cat > /tmp/candidate.tar
     printf "%s  /tmp/candidate.tar\n" "$SCOPED_ARCHIVE" | sha256sum -c -
     mkdir /candidate
     tar -xf /tmp/candidate.tar -C /candidate
     cd /candidate
     sha256sum /instrument/observe.py /instrument/sample.py /instrument/run.py /instrument/phases.py
     case "$1" in
       phase) exec python -u /instrument/phases.py "$@" ;;
       *) exec python -u /instrument/run.py "$@" ;;
     esac
   ' sh "$stage" "/results/$label" "$@" 2>&1 | tee "$directory/runs/$label.log"
