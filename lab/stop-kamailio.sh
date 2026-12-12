#!/usr/bin/env bash
# Stops the Kamailio started by lab/start-kamailio.sh.
set -euo pipefail
PID_FILE="/tmp/sip-rtp-kamailio.pid"

if [ ! -f "$PID_FILE" ]; then
    echo "No Kamailio pid file at $PID_FILE; nothing to stop."
    exit 0
fi
PID="$(cat "$PID_FILE")"
if kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    for _ in $(seq 1 10); do
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.5
    done
    echo "Kamailio (pid $PID) stopped."
else
    echo "Kamailio (pid $PID) is not running."
fi
rm -f "$PID_FILE"
