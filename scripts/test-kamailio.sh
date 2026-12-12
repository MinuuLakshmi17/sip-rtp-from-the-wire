#!/usr/bin/env bash
# End-to-end lab test: registers two users with Kamailio, then places a
# call from alice to bob through it and hangs up.
#
# Usage:
#   ./scripts/test-kamailio.sh local    # apt-installed Kamailio (verified)
#   ./scripts/test-kamailio.sh docker   # Docker Compose stack (not verified here)
#
# The client speaks SIP over TCP: this sandbox drops loopback UDP
# datagrams, so UDP to 127.0.0.1 does not arrive.
set -euo pipefail
export PATH="$HOME/.dotnet:$PATH"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-local}"
CLI=(dotnet run --project "$REPO_DIR/src" --no-build -c Release --)

if [ "$MODE" = "docker" ]; then
    docker compose -f "$REPO_DIR/lab/docker-compose.yml" up -d
    trap 'docker compose -f "$REPO_DIR/lab/docker-compose.yml" down' EXIT
    sleep 3
else
    "$REPO_DIR/lab/start-kamailio.sh"
    trap '"$REPO_DIR/lab/stop-kamailio.sh"' EXIT
fi

dotnet build "$REPO_DIR/src" -c Release --nologo -v q

echo "--- bob listens (registers as bob, answers calls) ---"
"${CLI[@]}" listen --server 127.0.0.1:5060 --user bob --password secret \
    --transport tcp --local-port 5062 > /tmp/sip-rtp-bob.log 2>&1 &
BOB_PID=$!
sleep 2

echo "--- alice calls bob ---"
# The call may fail; capture the exit code instead of letting set -e
# abort the script before the logs and the verdict are printed.
set +e
"${CLI[@]}" call --server 127.0.0.1:5060 --user alice --password secret \
    --transport tcp --local-port 5061 --to sip:bob@127.0.0.1 --duration 3 \
    > /tmp/sip-rtp-alice.log 2>&1
ALICE_STATUS=$?
set -e
echo "alice call exit code: $ALICE_STATUS"

kill "$BOB_PID" 2>/dev/null || true
wait "$BOB_PID" 2>/dev/null || true

echo "--- bob log ---"
cat /tmp/sip-rtp-bob.log
echo "--- alice log ---"
cat /tmp/sip-rtp-alice.log

if [ "$ALICE_STATUS" -eq 0 ] && grep -q "Call answered" /tmp/sip-rtp-alice.log \
    && grep -q "BYE: 200 OK" /tmp/sip-rtp-alice.log \
    && grep -q "Incoming call answered" /tmp/sip-rtp-bob.log; then
    echo "LAB TEST PASSED: REGISTER + INVITE + ACK + BYE through Kamailio over TCP."
else
    echo "LAB TEST FAILED."
    exit 1
fi
