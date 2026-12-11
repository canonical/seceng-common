"""Drain a Temporal worker on a stop signal instead of cancelling its activities.

A systemd stop sends the worker SIGTERM. Cancelling on it cuts every running
activity, and with it the sandboxes an activity runs. Draining stops polling,
so the worker takes no new task, and lets the running activities finish within
the worker's ``graceful_shutdown_timeout``; only those still running then are
cancelled. The unit's ``TimeoutStopSec`` must outlast that timeout, and its
``KillMode=mixed`` must keep SIGTERM away from the activities' own processes.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
from collections.abc import Iterable, Iterator
from datetime import timedelta
from typing import Any

logger = logging.getLogger(__name__)

#: The signals a drain answers: a systemd stop or restart.
DRAIN_SIGNALS = (signal.SIGTERM,)


@contextlib.contextmanager
def drain_requested(signals: Iterable[signal.Signals] = DRAIN_SIGNALS) -> Iterator[asyncio.Event]:
    """Yield an event set by a stop signal, for the running event loop, then restore it."""
    loop = asyncio.get_running_loop()
    requested = asyncio.Event()
    installed = []
    try:
        for number in signals:
            loop.add_signal_handler(number, requested.set)
            installed.append(number)
        yield requested
    finally:
        for number in installed:
            loop.remove_signal_handler(number)


async def run_until_drained(worker: Any, requested: asyncio.Event) -> bool:
    """Run a Temporal worker until it stops, or drain it once ``requested`` is set.

    Returns True after a drain: the worker took no new task once it was asked
    and every activity it was running finished, or was cancelled when its
    ``graceful_shutdown_timeout`` ran out. Returns False if the worker stopped
    on its own, and raises what its run raised.
    """
    graceful = worker.config().get("graceful_shutdown_timeout") or timedelta()
    if graceful <= timedelta():
        logger.warning("Worker has no graceful shutdown timeout; a drain cancels its activities")
    run = asyncio.ensure_future(worker.run())
    wait = asyncio.ensure_future(requested.wait())
    try:
        done, _ = await asyncio.wait({run, wait}, return_when=asyncio.FIRST_COMPLETED)
    except asyncio.CancelledError:
        # Cancelled from outside (a second interrupt): stop as the SDK does on a cancel.
        wait.cancel()
        run.cancel()
        await asyncio.gather(run, return_exceptions=True)
        raise
    if run in done:
        wait.cancel()
        run.result()
        return False
    logger.info("Worker draining: it takes no new task and lets running activities finish")
    await worker.shutdown()
    await run
    logger.info("Worker drained")
    return True
