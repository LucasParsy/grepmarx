#!/bin/bash
# Like run.sh, on PostgreSQL (psycopg2) with a real celery worker (-Q scans) and the git test.
#
#   [SRC=<copy>] run_pg.sh <name> <python> <throwaway database name>
#
# The database is created on the server reached by GPX_PG_HOST (default: the devcontainer
# socket directory) and dropped afterwards. The worker uses Redis database 14
# (GPX_BROKER_URL), its log is run-<name>/worker.log.
set -u
S=${GPX_CMP_DIR:-/tmp/grepmarx-compare}
H=$(dirname "$(readlink -f "$0")")
N=$1; PY=$2; DBN=$3
PGHOST_DIR=${GPX_PG_HOST:-${GREPMARX_STATE_DIR:-/var/lib/grepmarx}/run}
dropdb --if-exists -h "$PGHOST_DIR" "$DBN"; createdb -h "$PGHOST_DIR" "$DBN" || exit 1
DB="postgresql+psycopg2:///$DBN?host=$PGHOST_DIR"
export CELERY_BROKER_URL=${GPX_BROKER_URL:-redis://localhost:6379/14}
export RESULT_BACKEND=$CELERY_BROKER_URL
export EAGER=0 GIT_TEST=1
PRE_CMD="(PYTHONHASHSEED=0 DEBUG=True DATABASE_URL='$DB' '$PY' -m celery -A app.celery_worker.celery worker -Q scans \
--concurrency=1 --pool=prefork -l info --pidfile=../worker.pid > ../worker.log 2>&1 &); sleep 6" \
    "$H/run.sh" "$N" "$PY" "$DB"
status=$?
[ -f "$S/run-$N/worker.pid" ] && kill "$(cat "$S/run-$N/worker.pid")" 2>/dev/null
sleep 1
dropdb -h "$PGHOST_DIR" "$DBN"
exit $status
