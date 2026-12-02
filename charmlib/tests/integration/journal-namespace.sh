#!/bin/bash
# Copyright 2026 Canonical Ltd.
# SPDX-License-Identifier: LGPL-3.0-only
# Usage: journal-namespace.sh LOCAL_NOBLE_IMAGE CHARMLIBS_WHEEL
# The test writes about 3.4 GB in a disposable, network-free LXD guest.
set -euo pipefail
image=${1:?supply a local Ubuntu 24.04 image fingerprint}
wheel=${2:?supply the built charmlibs-seceng wheel}
test -f "$wheel"
guest="journal-test-$(cat /proc/sys/kernel/random/uuid)"
lxc launch "local:$image" "local:$guest" --ephemeral --no-profiles \
    --storage "${LXD_STORAGE_POOL:-default}" -c limits.memory=768MiB -c limits.cpu=2
trap 'lxc stop "local:$guest" --force' EXIT
lxc file push "$wheel" "local:$guest/root/journal-test.whl"
lxc exec "local:$guest" -- bash -se <<'GUEST'
set -euo pipefail
systemctl is-active --quiet systemd-journald.socket
mkdir /root/journal-test
cd /root/journal-test
/usr/bin/python3 -m zipfile -e /root/journal-test.whl .
api=sample-api
sync=sample-sync
units=/etc/systemd/system
write_service() {
    local namespace=$1 message=$2
    {
        echo '[Service]'
        echo 'Type=oneshot'
        if [[ -n "$namespace" ]]; then echo "LogNamespace=$namespace"; fi
        echo "ExecStart=/bin/echo $message"
    } > "$units/$api.service"
    systemctl daemon-reload
    systemctl start "$api.service"
}
record() {
    local namespace=$1 service=$2 message=$3
    local flags=()
    if [[ -n "$namespace" ]]; then flags+=("--namespace=$namespace"); fi
    journalctl "${flags[@]}" "_SYSTEMD_UNIT=$service" "MESSAGE=$message" -n 1 -o cat | grep -Fxq "$message"
}
await_record() {
    for ((i=0; i<100; i++)); do
        if record "$@"; then return; fi
        sleep .2
    done
    echo "Missing record in $1 for $2: $3" >&2
    return 1
}
usage() {
    du -B1 -c /var/log/journal/"$(cat /etc/machine-id).$1"/*.journal | tail -1 | cut -f1
}
write_service '' before-upgrade
await_record '' "$api.service" before-upgrade
/usr/bin/python3 - "$api" "$sync" <<'PYTHON'
from pathlib import Path
import sys
from charmlibs.seceng.journal import ensure_limits
for application in sys.argv[1:]:
    ensure_limits(application, Path("/etc/systemd"))
PYTHON
# Remove ingestion throttling for the synthetic flood. Retention uses the wheel's policy.
printf '[Journal]\nRateLimitIntervalSec=0\nRateLimitBurst=0\n' > "/etc/systemd/journald@$api.conf.d/90-test-rate.conf"
write_service "$api" after-upgrade
await_record "$api" "$api.service" after-upgrade
record "+$api" "$api.service" before-upgrade
record "+$api" "$api.service" after-upgrade
if record '' "$api.service" after-upgrade; then exit 1; fi
printf '[Service]\nType=oneshot\nLogNamespace=%s\nExecStart=/bin/echo timer-%%i\n' "$sync" > "$units/$sync@.service"
printf '[Timer]\nOnActiveSec=1s\nAccuracySec=1s\n' > "$units/$sync@import.timer"
systemctl daemon-reload
systemctl start "$sync@import.timer"
await_record "$sync" "$sync@import.service" timer-import
if record "$api" "$sync@import.service" timer-import; then exit 1; fi
# Reapply a changed policy while both namespace services are active. A writer
# with an open stdout stream must continue logging through the scoped restart.
systemd-run --unit=journal-test-stream --property="LogNamespace=$api" /bin/sh -c \
    'echo stream-ready; while [ ! -e /run/release-journal-test ]; do sleep .1; done; echo stream-resumed'
await_record "$api" journal-test-stream.service stream-ready
journal_pid() { systemctl show "systemd-journald@$1.service" --property=MainPID --value; }
api_pid=$(journal_pid "$api")
sync_pid=$(journal_pid "$sync")
sed -i 's/Use=2G/Use=1G/g' "/etc/systemd/journald@$api.conf.d/60-seceng-retention.conf"
/usr/bin/python3 - "$api" <<'PYTHON'
from pathlib import Path
import sys
from charmlibs.seceng.journal import ensure_limits
ensure_limits(sys.argv[1], Path("/etc/systemd"))
PYTHON
[[ $(journal_pid "$api") != "$api_pid" && $(journal_pid "$sync") == "$sync_pid" ]]
touch /run/release-journal-test
await_record "$api" journal-test-stream.service stream-resumed
other_bytes=$(usage "$sync")
cat > /root/journal-test/load.py <<'PYTHON'
import base64
import os
with os.fdopen(1, "wb", buffering=1024*1024) as output:
    for _ in range(140000):
        output.write(base64.b64encode(os.urandom(18 * 1024)) + b"\n")
    output.write(b"end-of-flood\n")
PYTHON
systemd-run --wait --unit=journal-test-load --property="LogNamespace=$api" /usr/bin/python3 /root/journal-test/load.py
await_record "$api" journal-test-load.service end-of-flood
journalctl "--namespace=$api" --sync
api_bytes=$(usage "$api")
echo "Retained bytes after 3440780000 input bytes: $api=$api_bytes $sync=$(usage "$sync")"
(( api_bytes > 1600*1024*1024 && api_bytes <= 2*1024*1024*1024 ))
if record "$api" "$api.service" after-upgrade; then exit 1; fi
record '' "$api.service" before-upgrade
record "$sync" "$sync@import.service" timer-import
[[ $(usage "$sync") == "$other_bytes" ]]
write_service '' after-rollback
await_record '' "$api.service" after-rollback
if record "$api" "$api.service" after-rollback; then exit 1; fi
echo 'Namespace, automatic retention, timer, co-location and rollback checks passed.'
GUEST
