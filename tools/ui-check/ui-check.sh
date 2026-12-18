#!/bin/bash
# Compare what a browser sees between a git revision and the working tree.
#
#   tools/ui-check/ui-check.sh [REV]          (from the repository root)
#
# For frontend changes (JS/CSS library upgrades, template or script edits), which neither
# the test suite nor tools/compare see: they check the HTML, not what runs in a browser.
#
# For REV (default HEAD) and for the working tree, in a throwaway copy each:
#   1. tools/compare/run.sh fills a new SQLite database (first run, rules, a scanned
#      project, users, teams, LDAP config) with KEEP_DATA=1, so the project stays;
#   2. a Flask development server serves that copy (ports UI_PORT and UI_PORT + 1,
#      default 5055/5056);
#   3. check.mjs loads every page in headless chromium: JS errors, failed requests,
#      library versions, DataTables rows, chart canvases, fonts, screenshots.
# compare.mjs then prints the differences and writes side-by-side screenshots.
#
#   PY           python running both copies (default: /opt/venv/bin/python)
#   CHROMIUM     chromium binary (default: /usr/bin/chromium-browser, in the devcontainer)
#   UI_PAGES     extra pages to load, comma-separated (e.g. a page added by the change)
#   GPX_UI_DIR   work directory (default /tmp/grepmarx-ui-check), emptied first and kept:
#                run-{old,new}/ui/report.json, run-{old,new}/ui/shots/, side-by-side/*.png,
#                run-{old,new}/flask.log
#
# Exit status: 0 if both runs behave the same (library versions aside), 1 otherwise.
# Some problems exist in both runs (see ROADMAP quick fixes): they are counted, not reported
# as differences.
set -u
REV=${1:-HEAD}
PY=${PY:-/opt/venv/bin/python}
PORT=${UI_PORT:-5055}
export GPX_CMP_DIR=${GPX_UI_DIR:-/tmp/grepmarx-ui-check}
H=$(dirname "$(readlink -f "$0")")
ROOT=$(git rev-parse --show-toplevel) || exit 1

if [ ! -d "$H/node_modules/puppeteer-core" ]; then
    npm ci --prefix "$H" --no-audit --no-fund --loglevel=error || exit 1
fi

rm -rf "$GPX_CMP_DIR" && mkdir -p "$GPX_CMP_DIR/old" "$GPX_CMP_DIR/new"
git -C "$ROOT" archive "$REV" | tar -x -C "$GPX_CMP_DIR/old" || exit 1
tar -C "$ROOT" --exclude=./data --exclude=./.git --exclude=./.claude --exclude='*/__pycache__' \
    --exclude=./tools/ui-check/node_modules --exclude=./node_modules --exclude=./app/base/static/dist -cf - . | tar -x -C "$GPX_CMP_DIR/new"
. "$ROOT/tools/frontend-build.sh"
build_frontend "$GPX_CMP_DIR/old" "$ROOT" && build_frontend "$GPX_CMP_DIR/new" "$ROOT" || exit 1

pids=()
cleanup() { [ ${#pids[@]} -gt 0 ] && kill "${pids[@]}" 2>/dev/null; }
trap cleanup EXIT

port=$PORT
for side in old new; do
    run="$GPX_CMP_DIR/run-$side"
    if curl -s -o /dev/null "http://localhost:$port/"; then
        echo "port $port is already in use (an old server?): stop it or set UI_PORT"; exit 1
    fi
    KEEP_DATA=1 SRC=$side "$ROOT/tools/compare/run.sh" "$side" "$PY"
    summary=$(grep '^DONE' "$run/stdout.txt" || echo "DONE line missing (harness crashed?)")
    echo "$side: harness $summary"
    (cd "$run/app" && PYTHONHASHSEED=0 DEBUG=True DATABASE_URL="sqlite:///$run/test.db" \
        CELERY_BROKER_URL=redis://localhost:6379/13 \
        exec "$PY" -m flask --app run.py run --port "$port" > "$run/flask.log" 2>&1) &
    pids+=($!)
    if ! curl -s --retry-connrefused --retry 30 --retry-delay 1 -o /dev/null "http://localhost:$port/login"; then
        echo "$side: Flask didn't start on port $port, see $run/flask.log"; exit 1
    fi
    kill -0 "${pids[-1]}" 2>/dev/null || { echo "$side: Flask exited, see $run/flask.log"; exit 1; }
    node "$H/check.mjs" "http://localhost:$port" "$run/ui" || { echo "$side: check.mjs failed"; exit 1; }
    port=$((port + 1))
done

node "$H/compare.mjs" "$GPX_CMP_DIR/run-old/ui" "$GPX_CMP_DIR/run-new/ui" "$GPX_CMP_DIR/side-by-side"
status=$?
echo "reports in $GPX_CMP_DIR/run-{old,new}/ui/, side-by-side screenshots in $GPX_CMP_DIR/side-by-side/"
exit $status
