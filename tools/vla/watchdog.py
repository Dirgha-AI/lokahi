# -*- coding: utf-8 -*-
"""External watchdog for the VLA gate (G-41).

The gate's built-in watchdog only fires when the next ``evaluate_step`` arrives
after a gap. If the policy stops calling it entirely, this monitor runs on its
own thread, watches for silence since the last ``touch()`` and latches the gate
into E_STOP when the gap exceeds ``timeout_ms``. The caller's control loop must
call ``watchdog.touch()`` after every successfully evaluated step (the gate
does not call it for you).
"""
from __future__ import annotations

import math
import threading
import time
from typing import Any, Callable, Optional

__all__ = ["ExternalWatchdog"]


class ExternalWatchdog:
    """Poll for silence and latch the gate into E_STOP on timeout."""

    def __init__(
        self,
        gate: Any,
        timeout_ms: float,
        *,
        clock_ns: Optional[Callable[[], int]] = None,
        poll_interval_s: Optional[float] = None,
        now_ns: Optional[Callable[[], int]] = None,
    ) -> None:
        if (not isinstance(timeout_ms, (int, float)) or isinstance(timeout_ms, bool)
                or not math.isfinite(float(timeout_ms)) or timeout_ms <= 0):
            raise ValueError("timeout_ms must be a positive finite number")
        if not callable(getattr(gate, "trip_watchdog", None)):
            raise ValueError("gate must provide trip_watchdog(reason, now_ts_ns=None)")
        self.gate = gate
        self.timeout_ms = float(timeout_ms)
        self._clock_ns = clock_ns or time.monotonic_ns
        self._now_ns = now_ns or time.time_ns
        if poll_interval_s is not None and (
            not isinstance(poll_interval_s, (int, float))
            or isinstance(poll_interval_s, bool)
            or not math.isfinite(float(poll_interval_s))
            or poll_interval_s <= 0
        ):
            raise ValueError("poll_interval_s must be a positive finite number")
        self._poll_interval_s = float(poll_interval_s) if poll_interval_s else max(
            0.005, min(1.0, self.timeout_ms / 4000.0)
        )
        self._last_touch_ns = self._clock_ns()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._tripped = False
        self._trips = 0
        self._last_trip_reason: Optional[str] = None

    def touch(self) -> None:
        with self._lock:
            self._last_touch_ns = self._clock_ns()
            if self._tripped and getattr(self.gate, "state", None) != "E_STOP":
                self._tripped = False

    @property
    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def check_once(self) -> bool:
        """Trip the gate if silence exceeds ``timeout_ms``; return True on trip.

        The timeout check and the trip happen under the lock so a concurrent
        ``touch()`` cannot be overwritten by a stale trip decision.
        """
        with self._lock:
            now_clock = self._clock_ns()
            if self._tripped and getattr(self.gate, "state", None) != "E_STOP":
                # The gate was re-armed (an authorised human reset); re-arm
                # the watchdog too with a fresh baseline so the pre-reset gap
                # cannot immediately re-trip a live pipeline.
                self._tripped = False
                self._last_touch_ns = now_clock
            gap_ms = (now_clock - self._last_touch_ns) / 1e6
            if self._tripped or gap_ms <= self.timeout_ms:
                return False
            reason = f"watchdog:external_silence:{gap_ms:.1f}ms"
            try:
                self.gate.trip_watchdog(reason, self._now_ns())
            except Exception:  # noqa: BLE001 - a failed trip must be retried next poll
                return False
            self._tripped = True
            self._trips += 1
            self._last_trip_reason = reason
            return True

    def _run(self) -> None:
        while not self._stop.is_set():
            self.check_once()
            self._stop.wait(self._poll_interval_s)

    def start(self) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
            return True

    def stop(self, timeout: Optional[float] = None) -> bool:
        self._stop.set()
        with self._lock:
            thread = self._thread
        stopped = True
        if thread is not None:
            thread.join(timeout=timeout if timeout is not None else 2.0)
            stopped = not thread.is_alive()
        with self._lock:
            if stopped and self._thread is thread:
                self._thread = None
        return stopped

    def status(self) -> dict:
        with self._lock:
            return {
                "timeout_ms": self.timeout_ms,
                "tripped": self._tripped,
                "trips": self._trips,
                "last_trip_reason": self._last_trip_reason,
                "running": self.running,
            }
