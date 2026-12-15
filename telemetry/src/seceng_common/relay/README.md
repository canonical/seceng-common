# Recording relay

The host relay forwards each sandbox's requests to OpenRouter with the host's
key, whatever their method or path, and records every request it forwards to a
spool the worker merges into the step's transcript: a chat or responses call
whole, any other request (or a model call whose content cannot be captured) as
a short record of its method, path, status, timing, sizes and reported cost,
without content. `service.py` is the process, `control.py` the local control
socket workers register sandboxes on, and `http.py` the per-sandbox listener.
The charm library's `charmlibs.seceng.relay.RecordingService` installs and
restarts it.

## Relay restart policy

A relay restart cuts every sandbox registered with it: their listeners close
and their model calls fail. A worker restart that cancels its activities cuts
them too. So neither restarts while a sandbox runs: the worker drains first,
then the worker and the relay restart together.

- **What restarts this way.** Any change to the relay's unit or environment
  (a new worker release, new limits, an OpenRouter key rotation) and any
  change to the worker's own unit, environment or release.
- **The drain.** The charm asks systemd to restart the worker and returns
  (`systemctl restart --no-block`), so no hook waits for the drain. systemd
  sends the worker SIGTERM, and the worker drains: it takes no new task and
  lets every running activity finish, sandboxes included
  (`seceng_common.temporal_drain`, with the worker's
  `graceful_shutdown_timeout` set to its longest activity's start-to-close
  timeout). Its unit's `KillMode=mixed` keeps SIGTERM away from the
  activities' own processes, and its `TimeoutStopSec` outlasts the drain
  (`charmlibs.seceng.drain.stop_timeout_seconds`), so systemd never kills it
  midway. An activity still running when the drain runs out is cancelled, as
  its start-to-close timeout would have ended it anyway, so the restart always
  happens.
- **The relay restarts with the worker.** The charm writes the relay's new
  unit and environment at once; systemd reads them only when it starts the
  relay, so the running relay keeps its old unit and key, and the restart is
  held. Once the old worker has exited, the worker unit's `ExecStartPre`
  (`charmlibs.seceng.relay.prestart_command`) restarts the relay, but only if
  nothing is registered with it, and waits until it answers. Only then does
  the new worker start, so it never registers a sandbox with a relay about to
  restart. A charm never restarts a running relay itself while its worker
  drains.
- **What the unit shows.** Maintenance while the restart is pending: `key
  change pending: draining, N sandboxes still running` (or `restart
  pending: ...`, then `... starting the worker`). A held relay restart with no
  worker restart pending shows `relay restart held: N sandboxes still running`
  (or `... running sandboxes cannot be counted`). Blocked still wins.
- **Key rotation.** Do not revoke the old key until the unit no longer shows
  the pending key change: the draining worker and the running relay still use
  it.
- **The update-status pickup is the safety net.** A held relay restart the
  `ExecStartPre` could not apply (something still registered, or the relay
  did not answer), or one held with no worker restart pending, runs at the
  next update-status hook that finds nothing registered. A charm that does
  not drain its worker (no `worker_service`) relies on it alone, as before.
  It never acts while a worker drain is pending: the drain applies it.
- **What is not held.** A crash restart (`Restart=on-failure`) of either
  service is not drained: the process is gone either way. Turning recording
  off stops the relay at once. A relay that is not running starts at once.
- **Removal.** Removing the charm stops the worker without waiting: it
  drains in the background. The relay stops only once the worker has
  exited, from the worker unit's `ExecStopPost`
  (`charmlibs.seceng.relay.poststop_command`), so the sandboxes the drain
  waits for keep their model route. A worker that is not running has its
  relay removed at once.
- **What a drain costs.** A draining worker takes no new task, for as long
  as its longest running activity takes. An application with a single unit
  therefore polls nothing until the drain ends, and its queued work waits.
  Run two units where that matters, so one keeps polling while a host
  reboot or a unit's removal drains the other. A change to the
  application's configuration reaches every unit at once, and so drains
  them all together.
- **Host shutdown.** systemd also gives the worker its full `TimeoutStopSec`
  when the host shuts down, so a reboot waits for the drain too.
