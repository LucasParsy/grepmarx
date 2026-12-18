#!/bin/bash
# Check that a database and data/ folder made by a git revision upgrade to the working tree.
#
#   tools/compare/upgrade-check.sh [--pg] [REV]      (from the repository root)
#
# 1. Runs harness.py on a copy of REV (default HEAD) and keeps its data: users, teams, LDAP
#    settings, rules, rule packs, a scanned project with findings, AppInspector results,
#    exports and logs, all made by the old code itself.
# 2. Crawls every page reachable from "/" with the old code (crawl.py).
# 3. Upgrades with the working tree: "flask db upgrade" from a copy of it, holding the old
#    data/ folder, as the Docker entrypoint does.
# 4. Checks that the upgraded schema matches the working tree's models.
# 5. Crawls the same data with the new code, then compares both crawls: pages lost or
#    failing, new pages, and differences in each page (normalized like compare.sh).
#
# Use it for changes that come with a migration, especially a data conversion. Differences
# are expected where the change alters pages (review them, like with compare.sh); a page
# that fails, or a page of the old version that the new one doesn't reach, needs a look.
# REV must already build its schema with the migrations (revision 0001_baseline or later).
#
#   --pg         PostgreSQL instead of SQLite (database created and dropped on the server
#                of GPX_PG_HOST, default: the devcontainer socket directory)
#   PY           python running both versions (default: /opt/venv/bin/python)
#   GPX_UPG_DIR  work directory (default /tmp/grepmarx-upgrade-check), emptied first and
#                kept afterwards: crawl-old/, crawl-new/, *.log
#
# Exit status: 0 if the upgrade and the schema check pass, both crawls have no 5xx and
# every page is identical; 1 otherwise.
set -u
MODE=sqlite
[ "${1:-}" = "--pg" ] && { MODE=pg; shift; }
REV=${1:-HEAD}
PY=${PY:-/opt/venv/bin/python}
D=${GPX_UPG_DIR:-/tmp/grepmarx-upgrade-check}
H=$(dirname "$(readlink -f "$0")")
ROOT=$(git rev-parse --show-toplevel) || exit 1

rm -rf "$D" && mkdir -p "$D/old" "$D/new"
git -C "$ROOT" archive "$REV" | tar -x -C "$D/old" || exit 1
tar -C "$ROOT" --exclude=./data --exclude=./.git --exclude=./.claude --exclude='*/__pycache__' \
    --exclude=./tools/ui-check/node_modules --exclude=./node_modules --exclude=./app/base/static/dist --exclude=./scratchpadTest -cf - . | tar -x -C "$D/new"
. "$ROOT/tools/frontend-build.sh"
build_frontend "$D/old" "$ROOT" && build_frontend "$D/new" "$ROOT" || exit 1
mkdir -p "$D/old/data/projects" "$D/old/data/rules"

if [ $MODE = pg ]; then
    PGHOST_DIR=${GPX_PG_HOST:-${GREPMARX_STATE_DIR:-/var/lib/grepmarx}/run}
    DBN="grepmarx_upgrade_check_$$"
    createdb -h "$PGHOST_DIR" "$DBN" || exit 1
    trap 'dropdb -h "$PGHOST_DIR" "$DBN"' EXIT
    export DATABASE_URL="postgresql+psycopg2:///$DBN?host=$PGHOST_DIR"
else
    export DATABASE_URL="sqlite:///$D/db.sqlite"
fi
export PYTHONHASHSEED=0 DEBUG=True FLASK_APP=run.py

fail() { echo "FAILED: $1"; exit 1; }

echo "1. data made by $REV (harness.py)"
(cd "$D/old" && KEEP_DATA=1 "$PY" "$H/harness.py" "$D/harness-out" > "$D/harness.log" 2>&1)
summary=$(grep '^DONE' "$D/harness.log" || echo "DONE line missing (harness crashed?)")
echo "   $summary"
[ "$summary" = "DONE 0 x 5xx, 0 exceptions" ] || fail "see $D/harness.log"

echo "2. crawl with $REV"
(cd "$D/old" && "$PY" "$H/crawl.py" "$D/crawl-old" > "$D/crawl-old.log" 2>&1)
echo "   $(grep "^CRAWLED" "$D/crawl-old.log" || echo "CRAWLED line missing (crawl crashed?)")"

echo "3. flask db upgrade with the working tree"
mv "$D/old/data" "$D/new/data"
(cd "$D/new" && "$PY" -m flask db upgrade > "$D/upgrade.log" 2>&1) || fail "see $D/upgrade.log"
grep -E "Running upgrade|WARNING" "$D/upgrade.log" | sed 's/^/   /'

echo "4. schema of the upgraded database vs models"
(cd "$D/new" && "$PY" - > "$D/schema.log" 2>&1 <<'EOF'
import os, sys
sys.path.insert(0, os.getcwd())
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from run import app
from app import db
with app.app_context(), db.engine.connect() as connection:
    context = MigrationContext.configure(connection, opts={"compare_type": True})
    differences = compare_metadata(context, db.metadata)
for difference in differences:
    print("SCHEMA DIFFERENCE:", difference)
print(f"SCHEMA {len(differences)} difference(s)")
EOF
)
grep "^SCHEMA" "$D/schema.log" | sed 's/^/   /'
grep -q "^SCHEMA 0 difference(s)" "$D/schema.log" || fail "see $D/schema.log"

echo "5. crawl with the working tree"
(cd "$D/new" && "$PY" "$H/crawl.py" "$D/crawl-new" > "$D/crawl-new.log" 2>&1)
echo "   $(grep "^CRAWLED" "$D/crawl-new.log" || echo "CRAWLED line missing (crawl crashed?)")"

"$PY" - "$D/crawl-old" "$D/crawl-new" <<'EOF'
import filecmp, json, os, subprocess, sys
old_dir, new_dir = sys.argv[1:3]
old = json.load(open(os.path.join(old_dir, "index.json")))
new = json.load(open(os.path.join(new_dir, "index.json")))
problems = differing = 0
for url, entry in sorted(new.items()):
    if entry["status"] >= 500:
        problems += 1
        print(f"### {url}: {entry['status']} with the working tree")
for url, entry in sorted(old.items()):
    if url not in new:
        problems += 1
        print(f"### {url}: not reached with the working tree ({entry['status']} with REV)")
        continue
    if entry["status"] != new[url]["status"]:
        problems += 1
        print(f"### {url}: status {entry['status']} -> {new[url]['status']}")
    old_file = os.path.join(old_dir, entry["file"])
    new_file = os.path.join(new_dir, new[url]["file"])
    if not filecmp.cmp(old_file, new_file, shallow=False):
        differing += 1
        print(f"### {url}: content differs")
        if old_file.endswith(".txt"):
            diff = subprocess.run(["diff", old_file, new_file], capture_output=True, text=True).stdout
            print("\n".join(diff.splitlines()[:20]))
added = sorted(set(new) - set(old))
if added:
    print(f"New pages with the working tree ({len(added)}):", *added[:20], sep="\n   ")
print(f"{problems} problem(s), {differing} differing page(s), {len(added)} new page(s) "
      f"out of {len(old)} pages")
sys.exit(1 if problems or differing else 0)
EOF
status=$?
echo "Outputs in $D/: crawl-old/, crawl-new/, harness.log, upgrade.log, schema.log"
exit $status
