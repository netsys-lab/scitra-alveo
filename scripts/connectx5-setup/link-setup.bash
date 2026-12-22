#!/usr/bin/env bash

set -euo pipefail

MST_DEV="/dev/mst/mt4119_pciconf1"
IFACE="eno1np0"
FEC_MODE="rs"        # match whatever RS-FEC sub-mode is enabled on the CMAC
LINK_TIMEOUT=30      # seconds to wait for carrier before giving up
POLL_INTERVAL=1      # seconds between carrier checks

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root (sudo)." >&2
    exit 1
fi

# Poll /sys/class/net/<iface>/carrier until it reads 1 (link up) or the timeout elapses.
wait_for_carrier() {
    local iface="$1" timeout="$2" elapsed=0
    local carrier_file="/sys/class/net/${iface}/carrier"

    echo -n "==> Waiting for carrier on $iface "
    while (( elapsed < timeout )); do
        if [[ -r "$carrier_file" ]] && [[ "$(cat "$carrier_file" 2>/dev/null)" == "1" ]]; then
            echo " up (after ${elapsed}s)"
            return 0
        fi
        sleep "$POLL_INTERVAL"
        elapsed=$(( elapsed + POLL_INTERVAL ))
        echo -n "."
    done
    echo " timed out after ${timeout}s"
    return 1
}

fail_no_link() {
    echo >&2
    echo "Link on $IFACE did not come up within ${LINK_TIMEOUT}s." >&2
    echo "Current mlxlink status for diagnosis:" >&2
    mlxlink -d "$MST_DEV" >&2 || true
    echo >&2
    echo "Common causes: DAC not seated, CMAC not running the same FEC mode" >&2
    echo "as FEC_MODE=$FEC_MODE, or cable too long for a forced (non-LT) link." >&2
    exit 1
}

echo "==> Ensuring MST driver is running"
mst start || true

if [[ ! -e "$MST_DEV" ]]; then
    echo "MST device $MST_DEV not found." >&2
    echo "Run 'mst status -v' to find the correct device for this card." >&2
    exit 1
fi

echo
echo "==> Forcing 100G, full duplex, autoneg off on $IFACE"
ethtool -s "$IFACE" speed 100000
# The driver bounces the port after this change. Give the old carrier state
# a moment to drop so wait_for_carrier does not return on a stale "1".
sleep 2

echo
echo "==> Bringing up interface $IFACE"
ip link set dev "$IFACE" up

wait_for_carrier "$IFACE" "$LINK_TIMEOUT" || fail_no_link

echo
echo "==> Configuring FEC ($FEC_MODE) on $IFACE"
ethtool --set-fec "$IFACE" encoding "$FEC_MODE"
sleep 2

# A FEC change can bounce the link again.
wait_for_carrier "$IFACE" "$LINK_TIMEOUT" || fail_no_link

echo
echo "==> Final link status"
link_status="$(mlxlink -d "$MST_DEV")"
echo "$link_status"
ethtool --show-fec "$IFACE" || true

echo
echo "==> Interface status"
ip link show dev "$IFACE"

# Verify that the port is really in forced mode and not just parallel-detected.
an_line="$(grep -i 'Auto Negotiation' <<<"$link_status" || true)"
if [[ "$an_line" != *FORCE* ]]; then
    echo >&2
    echo "WARNING: mlxlink does not report forced mode ($an_line)." >&2
    echo "The link may be up via auto-negotiation/parallel detect instead of" >&2
    echo "the forced 100G setting this script is meant to apply." >&2
    exit 1
fi
