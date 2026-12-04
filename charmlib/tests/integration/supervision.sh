#!/bin/bash
# Exercise the packaged supervisor and real systemd only in a disposable local guest.
# Usage: supervision.sh LOCAL_NOBLE_IMAGE PACKED_CHARM WORKER_BUNDLE
set -euo pipefail
image=${1:?local Ubuntu 24.04 image required}
charm=${2:?packed charm required}
bundle=${3:?packed worker bundle required}
test -f "$charm"
test -f "$bundle"
guest="supervision-test-$(cat /proc/sys/kernel/random/uuid)"
lxc launch "local:$image" "local:$guest" --ephemeral --no-profiles --storage "${LXD_STORAGE_POOL:-default}"
trap 'lxc stop "local:$guest" --force' EXIT
lxc file push "$charm" "local:$guest/root/fixture.charm"
lxc file push "$bundle" "local:$guest/root/fixture.tar.gz"
lxc exec "local:$guest" -- bash -se <<'GUEST'
set -euo pipefail
test "$(cat /run/systemd/container)" = lxc
mkdir -m 700 /opt/supervision-test
cd /opt/supervision-test
/usr/bin/python3 -m zipfile -e /root/fixture.charm packed
tar --no-same-owner -xf /root/fixture.tar.gz --wildcards 'seceng_telemetry-*.whl'
/usr/bin/python3 - <<'PY'
import json
import pathlib
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile

root = pathlib.Path.cwd()
systemd_module, = (root / "packed").glob("venv/**/charmlibs/seceng/systemd.py")
sys.path.insert(0, str(systemd_module.parents[2]))
from charmlibs.seceng.supervision import SupervisorMetrics
from charmlibs.seceng.systemd import SystemDService

wheel, = root.glob("seceng_telemetry-*.whl")
with zipfile.ZipFile(wheel) as archive:
    prefix, = (n for n in archive.namelist() if n.endswith(".data/data/share/seceng-supervision/catalog.json"))
    directory = root / "current/share/seceng-supervision"
    directory.mkdir(parents=True)
    (directory / "catalog.json").write_bytes(archive.read(prefix))

unit = "fixture-worker"
(root / "worker.py").write_text(
    "from pathlib import Path\nimport time\np = Path('/run/fixture-attempt')\n"
    "n = int(p.read_text()) if p.exists() else 0\np.write_text(str(n+1))\n"
    "if n < 4: raise SystemExit(1)\ntime.sleep(300)\n"
)
pathlib.Path(f"/etc/systemd/system/{unit}.service").write_text(
    f"[Unit]\nStartLimitIntervalSec=0\n[Service]\nExecStart=/usr/bin/python3 {root}/worker.py\n"
    "Restart=on-failure\nRestartSec=100ms\n"
)
subprocess.run(["systemctl", "daemon-reload"], check=True)
subprocess.run(["systemctl", "start", unit], check=True)
service = SystemDService(unit)
for _ in range(100):
    if service.restart_count() == 4 and service.is_active():
        break
    time.sleep(0.1)
assert service.restart_count() == 4

# The production relay/control tests cover how the bounded reply is produced.
# This fixture exercises a compatible and then an unavailable local peer.
peer = root / "control.sock"
listener = socket.socket(socket.AF_UNIX)
listener.bind(str(peer))
listener.listen()
def reply():
    connection, _ = listener.accept()
    with connection, connection.makefile("rb") as stream:
        assert json.loads(stream.readline(1024)) == {"op": "metrics"}
        connection.sendall(b'{"ok":true,"calls":{"success":2,"refused":1,"upstream_error":0,"transport_error":0},"unclaimed":3}\n')
thread = threading.Thread(target=reply)
thread.start()

target = object.__new__(SupervisorMetrics)
target._root, target._service, target._basename = root, unit, unit + "-supervision"
target._worker, target._enabled, target._relay_socket = "fixture-worker", True, peer
target._enable(target._namespace())
job, = target.scrape_jobs()
address, = job["static_configs"][0]["targets"]
def scrape():
    with urllib.request.urlopen("http://" + address + "/metrics", timeout=5) as response:
        return response.read().decode("ascii")
metrics = scrape()
assert 'vmp_worker_restarts_total{worker="fixture-worker"} 4' in metrics
assert 'vmp_relay_calls_total{worker="fixture-worker",status="success"} 2' in metrics
assert 'vmp_relay_unclaimed_spools{worker="fixture-worker"} 3' in metrics
thread.join(5)
listener.close()
assert 'vmp_relay_up{worker="fixture-worker"} 0' in scrape()
target._relay_socket = None
target._enable(target._namespace())
assert target.scrape_jobs() == [job] and "vmp_relay_" not in scrape()
subprocess.run(["systemctl", "stop", unit], check=True)
assert "vmp_worker_restarts_total" in scrape()
target._disable()
assert target.scrape_jobs() == []
print("Packaged loopback scrape, automatic restarts, relay outage, disable and teardown passed")
PY
GUEST
