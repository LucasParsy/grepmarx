#!/bin/bash
# Run harness.py on one copy of the application, in a throwaway working directory.
#
#   [SRC=<copy>] run.sh <name> <python> [DATABASE_URL]
#
# <copy> is a directory under $GPX_CMP_DIR holding a copy of the repository (default: app).
# It is copied again to $GPX_CMP_DIR/run-<name>/app, with an empty data/ folder, and the
# harness runs there. Results: run-<name>/out/ (one file per response), run-<name>/stdout.txt
# (status line per request, "DONE <n> x 5xx, <n> exceptions" at the end), run-<name>/out-raw/
# (unnormalized responses), run-<name>/out-log.json (request summary). PYTHONHASHSEED is
# fixed so that set ordering in logs is stable.
# The database defaults to a new SQLite file; PRE_CMD runs in the copy before the harness.
set -u
S=${GPX_CMP_DIR:-/tmp/grepmarx-compare}
H=$(dirname "$(readlink -f "$0")")
N=$1; PY=$2; DB=${3:-sqlite:///$S/run-$N/test.db}
rm -rf "$S/run-$N" && mkdir -p "$S/run-$N/app" \
    && cp -a "$S/${SRC:-app}/." "$S/run-$N/app/" \
    && rm -rf "$S/run-$N/app/data" \
    && mkdir -p "$S/run-$N/app/data/projects" "$S/run-$N/app/data/rules"
cd "$S/run-$N/app" && eval "${PRE_CMD:-true}" \
    && PYTHONHASHSEED=0 DEBUG=True DATABASE_URL="$DB" "$PY" "$H/harness.py" "$S/run-$N/out" > "$S/run-$N/stdout.txt" 2>&1
