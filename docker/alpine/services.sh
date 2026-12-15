#!/bin/bash
# Start grepmarx's local services in a single container.
#
#   grepmarx-services services   start redis + postgresql in the background, then return (devcontainer)
#   grepmarx-services all        also run migrations and start gunicorn + celery, stay in foreground (app image)
#   grepmarx-services stop       stop everything
#
# State (postgres cluster, logs, sockets, generated secret) lives in $GREPMARX_STATE_DIR.
set -euo pipefail

MODE="${1:-services}"
STATE="${GREPMARX_STATE_DIR:-/var/lib/grepmarx}"
CONF=/etc/grepmarx/supervisord.conf
export GREPMARX_STATE_DIR="$STATE"

# App image: the entrypoint runs as root. supervisord stays root (so it can open the
# container's stdout) and runs every program as the unprivileged grepmarx user; setup
# commands below also run as that user.
if [ "$(id -u)" = "0" ]; then
    RUN_USER=grepmarx
    as_user() { su-exec "$RUN_USER" "$@"; }
else
    RUN_USER="$(id -un)"
    as_user() { "$@"; }
fi
export GREPMARX_RUN_USER="$RUN_USER"

ctl() { /usr/bin/supervisorctl -c "$CONF" "$@"; }

if [ "$MODE" = "stop" ]; then
    ctl shutdown || true
    exit 0
fi

mkdir -p "$STATE/run" "$STATE/log" "$STATE/data"
[ "$(id -u)" = "0" ] && chown -R "$RUN_USER:$RUN_USER" "$STATE"

# Database: cluster owned by $RUN_USER, reached through the unix socket
export DATABASE_URL="${DATABASE_URL:-postgresql+psycopg2:///grepmarx?host=$STATE/run}"
if [ ! -s "$STATE/pgdata/PG_VERSION" ]; then
    echo "[grepmarx] Initializing PostgreSQL cluster in $STATE/pgdata"
    as_user initdb -D "$STATE/pgdata" -U "$RUN_USER" --auth-local=peer --auth-host=reject -E UTF8 >"$STATE/log/initdb.log"
fi

# Secret key (app image): generate once, keep it in the volume
if [ "$MODE" = "all" ] && [ -z "${SECRET_KEY:-}" ]; then
    if [ ! -s "$STATE/secret_key" ]; then
        (umask 077; python -c 'import secrets; print(secrets.token_hex(32))' >"$STATE/secret_key")
        [ "$(id -u)" = "0" ] && chown "$RUN_USER:$RUN_USER" "$STATE/secret_key"
    fi
    SECRET_KEY="$(cat "$STATE/secret_key")"
    export SECRET_KEY
fi

# Lock files left by an unclean stop (container restart). PostgreSQL refuses to start when
# the PID they hold belongs to a running process, which is common here: services start in
# the same order at each boot, so the old postgres PID goes to another program.
if ! pgrep -x postgres > /dev/null; then
    rm -f "$STATE/pgdata/postmaster.pid" "$STATE/run/.s.PGSQL."*.lock
fi

# supervisord: start it unless it already runs
SUPERVISORD_PID=""
if ! ctl pid >/dev/null 2>&1; then
    rm -f "$STATE/run/supervisor.sock"
    if [ "$MODE" = "all" ]; then
        /usr/bin/supervisord -n -c "$CONF" &
        SUPERVISORD_PID=$!
    else
        /usr/bin/supervisord -c "$CONF"
    fi
fi

echo -n "[grepmarx] Waiting for PostgreSQL"
for _ in $(seq 1 60); do
    pg_isready -q -h "$STATE/run" && break
    echo -n "."; sleep 1
done
echo
as_user psql -h "$STATE/run" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='grepmarx'" | grep -q 1 \
    || as_user createdb -h "$STATE/run" grepmarx

if [ "$MODE" = "services" ]; then
    echo "[grepmarx] redis on 127.0.0.1:6379, PostgreSQL socket in $STATE/run"
    echo "[grepmarx] DATABASE_URL=$DATABASE_URL"
    exit 0
fi

# Mode "all": migrations then app processes
cd /opt/grepmarx
as_user flask db upgrade   # creates the schema on an empty database
ctl start app:*
wait "$SUPERVISORD_PID"
