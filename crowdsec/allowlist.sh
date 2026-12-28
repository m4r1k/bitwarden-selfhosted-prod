#!/bin/sh
# Configure a native CrowdSec allowlist inside the BunkerWeb container so
# trusted networks and Cloudflare edge IPs are never alerted on or banned.
#
# Stored in CrowdSec's database under /data/crowdsec (persists across container
# recreates; idempotent). Never replace this with a bind-mounted parser file
# under /etc/crowdsec/parsers/ -- Docker creates the parent directory as root
# and breaks BunkerWeb's non-root CrowdSec hub installation.
#
# Usage:
#   CROWDSEC_TRUSTED_IPS="192.168.1.0/24 203.0.113.10" ./crowdsec/allowlist.sh
#   # Or set CROWDSEC_TRUSTED_IPS in .env, or pass extra CIDRs as arguments.
#
# Removing an entry later must be done explicitly in CrowdSec:
#   docker exec bunkerweb cscli allowlists remove trusted-sources <ip-or-cidr>
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENV_FILE="${ENV_FILE:-$SCRIPT_DIR/../.env}"

read_env_var() {
  key="$1"
  [ -f "$ENV_FILE" ] || return 0
  awk -v k="$key" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      sub(/\r$/, "")
      pos = index($0, "=")
      if (pos == 0) next
      name = substr($0, 1, pos - 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
      if (name != k) next
      val = substr($0, pos + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      if (length(val) >= 2 &&
          ((substr(val, 1, 1) == "\"" && substr(val, length(val), 1) == "\"") ||
           (substr(val, 1, 1) == "\047" && substr(val, length(val), 1) == "\047"))) {
        val = substr(val, 2, length(val) - 2)
      }
      print val
      exit
    }
  ' "$ENV_FILE"
}

CONTAINER="${BUNKERWEB_CONTAINER:-$(read_env_var BUNKERWEB_CONTAINER)}"
CONTAINER="${CONTAINER:-bunkerweb}"
LIST="${CROWDSEC_ALLOWLIST_NAME:-$(read_env_var CROWDSEC_ALLOWLIST_NAME)}"
LIST="${LIST:-trusted-sources}"
if [ "${CROWDSEC_TRUSTED_IPS+x}" != "x" ]; then
  TRUSTED_IPS="$(read_env_var CROWDSEC_TRUSTED_IPS)"
else
  TRUSTED_IPS="$CROWDSEC_TRUSTED_IPS"
fi

docker exec "$CONTAINER" cscli allowlists inspect "$LIST" >/dev/null 2>&1 ||
  docker exec "$CONTAINER" cscli allowlists create "$LIST" -d "Trusted networks and Cloudflare edge"

# Add user-configured trusted IPs/CIDRs (env var and/or positional arguments).
set -f
# shellcheck disable=SC2086
set -- $TRUSTED_IPS "$@"
set +f
if [ "$#" -gt 0 ]; then
  docker exec "$CONTAINER" cscli allowlists add "$LIST" -d "trusted LAN, VPN, or admin IPs" "$@"
fi

# Cloudflare published IPv4 and IPv6 edge ranges (https://www.cloudflare.com/ips/).
# BunkerWeb restores CF-Connecting-IP, but a Cloudflare edge IP must never end
# up banned or every visitor routed through that POP would be blocked.
docker exec "$CONTAINER" cscli allowlists add "$LIST" -d "Cloudflare edge" \
  173.245.48.0/20 \
  103.21.244.0/22 \
  103.22.200.0/22 \
  103.31.4.0/22 \
  141.101.64.0/18 \
  108.162.192.0/18 \
  190.93.240.0/20 \
  188.114.96.0/20 \
  197.234.240.0/22 \
  198.41.128.0/17 \
  162.158.0.0/15 \
  104.16.0.0/13 \
  104.24.0.0/14 \
  172.64.0.0/13 \
  131.0.72.0/22 \
  2400:cb00::/32 \
  2606:4700::/32 \
  2803:f800::/32 \
  2405:b500::/32 \
  2405:8100::/32 \
  2a06:98c0::/29 \
  2c0f:f248::/32
