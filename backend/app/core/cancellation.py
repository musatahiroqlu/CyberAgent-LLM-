"""Cooperative cancellation for long-running tool executions.

A scan worker binds a ``threading.Event`` for the duration of a tool run. Code deep
inside tool wrappers (subprocess polling, HTTP polling loops) checks the bound event
without every wrapper having to accept a new parameter.
"""
from __future__ import annotations

import contextvars
import threading
import time
from contextlib import contextmanager
from typing import Iterator, Optional

_current: contextvars.ContextVar[Optional[threading.Event]] = contextvars.ContextVar(
    "cyberagent_cancel_event", default=None
)


class OperationCancelled(RuntimeError):
    """Raised inside a tool run when the user stopped the scan."""


@contextmanager
def cancellation_scope(event: threading.Event) -> Iterator[threading.Event]:
    """Bind ``event`` as the current cancel signal for code running in this context."""
    token = _current.set(event)
    try:
        yield event
    finally:
        _current.reset(token)


def current_cancel_event() -> Optional[threading.Event]:
    return _current.get()


def is_cancelled() -> bool:
    event = _current.get()
    return bool(event and event.is_set())


def raise_if_cancelled() -> None:
    if is_cancelled():
        raise OperationCancelled("Stopped by user request.")


def cancellable_sleep(seconds: float) -> None:
    """Sleep that wakes up early (and raises) when the scan is stopped."""
    event = _current.get()
    if event is None:
        time.sleep(seconds)
        return
    if event.wait(seconds):
        raise OperationCancelled("Stopped by user request.")
