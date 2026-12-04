#!/bin/sh
# Render web service entrypoint: one container runs the API, the job thread and the
# WebSocket server. The evidence store lives on the container's ephemeral disk.
set -e
export EVIDENCE_ROOT="${EVIDENCE_ROOT:-/tmp/dfir/evidence}" INCOMING_ROOT="${INCOMING_ROOT:-/tmp/dfir/incoming}" \
       DERIVED_ROOT="${DERIVED_ROOT:-/tmp/dfir/derived}" SCRATCH_ROOT="${SCRATCH_ROOT:-/tmp/dfir/scratch}" \
       IMPORT_ROOT="${IMPORT_ROOT:-/tmp/dfir/import}"
mkdir -p "$EVIDENCE_ROOT" "$INCOMING_ROOT/tmp" "$DERIVED_ROOT" "$SCRATCH_ROOT" "$IMPORT_ROOT"

python manage.py migrate --noinput
python manage.py bootstrap
# Demo load/restore (render_boot) runs inside the server process once it starts: it queues
# analysis jobs, which run on that process's task thread.

# One process: the in-memory channel layer and the task thread must share it.
exec uvicorn config.asgi:application --host 0.0.0.0 --port "${PORT:-10000}" \
     --proxy-headers --forwarded-allow-ips "*" --workers 1
