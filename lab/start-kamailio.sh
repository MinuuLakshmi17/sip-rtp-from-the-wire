#!/usr/bin/env bash
# Starts Kamailio with this repo's minimal registrar config (lab/kamailio.cfg)
# against the db_text subscriber table in lab/dbtext.
# Listens on TCP and UDP 127.0.0.1:5060. Runs as a daemon; stop it with
# lab/stop-kamailio.sh.
#
# Kamailio runs in daemon mode (not -D): in no-fork mode Kamailio does not
# start its TCP listener processes, so TCP on 127.0.0.1:5060 never comes
# up. Daemon mode starts all 9 processes including the TCP listener.
#
# Requires Kamailio 5.7 (apt: sudo apt install kamailio).
# This script is for the local apt install, not for Docker Compose.
set -euo pipefail
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PID_FILE="/tmp/sip-rtp-kamailio.pid"
LOG_FILE="/tmp/sip-rtp-kamailio.log"

if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    echo "Kamailio is already running (pid $(cat "$PID_FILE"))."
    exit 0
fi

kamailio -f "$REPO_DIR/lab/kamailio.cfg" -E \
    -A "DB_URL=\"text://$REPO_DIR/lab/dbtext\"" \
    -P "$PID_FILE" > "$LOG_FILE" 2>&1
echo "Kamailio started (pid $(cat "$PID_FILE"), log $LOG_FILE)."

for _ in $(seq 1 20); do
    if (echo > /dev/tcp/127.0.0.1/5060) 2>/dev/null; then
        echo "Kamailio is listening on TCP 127.0.0.1:5060."
        exit 0
    fi
    sleep 0.5
done
echo "Kamailio did not start listening within 10 s. See $LOG_FILE."
tail -20 "$LOG_FILE"
exit 1
