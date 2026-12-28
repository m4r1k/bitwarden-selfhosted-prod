#!/bin/sh
# Periodic CrowdSec hub update for BunkerWeb all-in-one (run via cron/systemd).
# Runs cscli as `nginx` so /etc/crowdsec/hub ownership stays intact, and only
# restarts the supervised `crowdsec` process when items actually change (nginx
# stays up with zero downtime).
set -eu

CONTAINER="${BUNKERWEB_CONTAINER:-bunkerweb}"

printf '[%s] starting CrowdSec hub update\n' "$(date -Iseconds)"

if ! docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -qx true; then
  printf '[%s] container %s not running, skipping\n' "$(date -Iseconds)" "$CONTAINER"
  exit 0
fi

docker exec -u nginx "$CONTAINER" cscli hub update
BEFORE="$(docker exec -u nginx "$CONTAINER" cscli hub list -o raw)"
docker exec -u nginx "$CONTAINER" cscli hub upgrade
AFTER="$(docker exec -u nginx "$CONTAINER" cscli hub list -o raw)"

if [ "$BEFORE" != "$AFTER" ]; then
  printf '[%s] hub upgraded, restarting crowdsec\n' "$(date -Iseconds)"
  docker exec "$CONTAINER" supervisorctl restart crowdsec
else
  printf '[%s] hub already up to date, no reload needed\n' "$(date -Iseconds)"
fi
