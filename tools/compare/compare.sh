#!/bin/bash
# Compare the application's output between a git revision and the working tree.
#
#   tools/compare/compare.sh [--pg] [REV]          (from the repository root)
#
# Runs harness.py on a copy of REV (default HEAD) and on a copy of the working tree, then
# diffs every saved response. Use it for changes that should not alter what users see
# (dependency upgrades, refactors): the test suite checks expected values, this shows any
# difference at all.
#
#   --pg       PostgreSQL + real celery worker + git clone test (run_pg.sh) instead of
#              SQLite with eager tasks
#   OLD_PY     python running REV          (default: /opt/venv/bin/python)
#   NEW_PY     python running the working tree (default: OLD_PY). Set both to the same
#              code (REV=HEAD, clean tree) with different venvs to compare dependency sets.
#   GPX_CMP_DIR  work directory (default /tmp/grepmarx-compare), emptied first and kept
#              afterwards for inspection.
#
# Dates, CSRF tokens and zip timestamps are normalized, so identical code gives no difference.
# Exit status: 0 if both runs have no 5xx/exception and all outputs are identical.
set -u
MODE=sqlite
[ "${1:-}" = "--pg" ] && { MODE=pg; shift; }
REV=${1:-HEAD}
OLD_PY=${OLD_PY:-/opt/venv/bin/python}
NEW_PY=${NEW_PY:-$OLD_PY}
export GPX_CMP_DIR=${GPX_CMP_DIR:-/tmp/grepmarx-compare}
H=$(dirname "$(readlink -f "$0")")
ROOT=$(git rev-parse --show-toplevel) || exit 1

rm -rf "$GPX_CMP_DIR" && mkdir -p "$GPX_CMP_DIR/old" "$GPX_CMP_DIR/new"
git -C "$ROOT" archive "$REV" | tar -x -C "$GPX_CMP_DIR/old" || exit 1
tar -C "$ROOT" --exclude=./data --exclude=./.git --exclude=./.claude --exclude='*/__pycache__' --exclude=./tools/ui-check/node_modules --exclude=./node_modules --exclude=./app/base/static/dist \
    -cf - . | tar -x -C "$GPX_CMP_DIR/new"
. "$ROOT/tools/frontend-build.sh"
build_frontend "$GPX_CMP_DIR/old" "$ROOT" && build_frontend "$GPX_CMP_DIR/new" "$ROOT" || exit 1

if [ $MODE = pg ]; then
    SRC=old "$H/run_pg.sh" old "$OLD_PY" "grepmarx_cmp_old_$$"
    SRC=new "$H/run_pg.sh" new "$NEW_PY" "grepmarx_cmp_new_$$"
    redis-cli -n 14 flushdb > /dev/null 2>&1
else
    SRC=old "$H/run.sh" old "$OLD_PY"
    SRC=new "$H/run.sh" new "$NEW_PY"
fi

status=0
for side in old new; do
    summary=$(grep '^DONE' "$GPX_CMP_DIR/run-$side/stdout.txt" || echo "DONE line missing (harness crashed?)")
    echo "$side ($REV / working tree): $summary"
    [ "$summary" = "DONE 0 x 5xx, 0 exceptions" ] || status=1
done
differing=0
for f in "$GPX_CMP_DIR"/run-old/out/*; do
    other="$GPX_CMP_DIR/run-new/out/$(basename "$f")"
    if ! cmp -s "$f" "$other"; then
        differing=$((differing + 1)); status=1
        echo "### $(basename "$f")"
        case "$f" in *.txt) diff "$f" "$other" | head -20 ;; *) echo "(binary file differs)" ;; esac
    fi
done
echo "$differing differing response(s); outputs in $GPX_CMP_DIR/run-{old,new}/"
exit $status
