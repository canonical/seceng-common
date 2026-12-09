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
and their model calls fail. So the charm holds a restart while any sandbox is
registered.

- **What is held.** Any change to the relay's unit or to its environment:
  a new worker release, new limits, and an OpenRouter key rotation alike. The
  charm asks the relay how many sandboxes are registered (the control socket's
  `registrations` op) and restarts it only at zero. A held restart runs at
  the next update-status hook, or the next configuration change, that finds
  none registered.
- **What the unit shows.** While a restart is held the unit is in maintenance
  with `relay restart held: N sandboxes still running` (or `... running
  sandboxes cannot be counted`). The relay keeps running with its old unit and
  its old key until then.
- **Key rotation.** Do not revoke the old key until the unit no longer shows
  the held restart: the running relay still uses it.
- **If the count cannot be read.** When the relay is running but does not
  answer the count (a hung or older relay), the charm cannot tell whether a
  restart would cut a sandbox, so it holds the restart, logs that, and the
  unit shows that the sandboxes cannot be counted. Restart the relay by hand
  (`systemctl restart seceng-relay`) only once no step is running on the unit.
- **What is not held.** A crash restart (`Restart=on-failure`) still cuts every
  sandbox: the relay is gone either way. Turning recording off, or removing
  the charm, stops the relay at once. A relay that is not running restarts
  at once.
