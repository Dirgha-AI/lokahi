# -*- coding: utf-8 -*-
"""Management / discovery client -- poll a control plane for signed bundles.

Gap 2 from `competitive/opa/GAPS.md` (OPA parity): OPA's discovery plugin
polls a control plane, verifies what it receives, swaps the active bundle
only on success, and reports status on a management surface. This module is
the Lokahi equivalent, built on the signed-bundle format from gap 1
(``lokahi_bundle``) and the existing HTTP transport (``lokahi_http`` wires
it into ``GET /management/status``).

Semantics (fail-safe, never fail-open):

* A check fetches the bundle at the configured URL, verifies it with
  ``lokahi_bundle.verify_bundle`` against the configured trusted keys, and
  only then loads it (``load_bundle`` re-verifies as it parses). Unverified
  bytes are never handed to a caller and never become the active bundle.
* On any failure -- fetch error, malformed bundle, bad signature, untrusted
  key, or a rejected ``apply_bundle`` -- the last good bundle stays active
  and the error is recorded in the status surface. Silence never replaces
  policy.
* Checks are single-flight: overlapping ``check_once`` calls do not stack
  up fetches. A call that arrives while a check is running returns
  ``False`` immediately and is counted as skipped.
* Identical bundles (same manifest digest) are a successful check but not
  a swap: the active object and any ``apply_bundle`` binding are left
  untouched.

The fetcher is injectable (``fetcher(url) -> bytes | str | Path``) so tests
never touch a network. The default fetcher supports ``file://`` (a local
``.tar.gz`` or bundle directory) and ``http(s)://`` (stdlib ``urllib``,
read with a hard byte cap of ``lokahi_bundle.MAX_BUNDLE_BYTES`` so a hostile
or broken control plane cannot turn a poll into a memory event). Other
schemes are refused.

``apply_bundle`` (optional) is called with the verified candidate *before*
the client commits it as active; raising aborts the swap and keeps the old
bundle. ``lokahi_http`` uses it to bind the candidate onto the gateway
(and rebuild a bundle-derived DAK evaluator) as one step. Keep the callback
validate-first-then-mutate so a refusal leaves no partial binding behind.

Status is available as ``DiscoveryClient.status()`` (JSON-serialisable
dict) and as the module function ``management_status(client)`` used by the
HTTP route. It carries: last check / last success / last error (ISO-8601
UTC or ``null``), active bundle digest (SHA-256 of the canonical manifest)
and version (the manifest ``version`` when present, else its ``format``),
counters, and whether the poll thread is running.

This module is standard-library only; no new dependencies.
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Union

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

import lokahi_bundle  # noqa: E402
from lokahi import canonical_jcs  # noqa: E402
from lokahi_url import open_http  # noqa: E402

__all__ = [
    "MANAGEMENT_STATUS_PATH",
    "MAX_FETCH_BYTES",
    "DiscoveryClient",
    "DiscoveryError",
    "DiscoveryConfigError",
    "DiscoveryFetchError",
    "bundle_digest",
    "bundle_version",
    "default_fetch",
    "management_status",
]

MANAGEMENT_STATUS_PATH = "/management/status"

# A fetched (compressed) bundle larger than the loader's uncompressed bound
# is refused before it is written anywhere; generous for a policy bundle,
# bounded against a hostile endpoint.
MAX_FETCH_BYTES = lokahi_bundle.MAX_BUNDLE_BYTES

Fetcher = Callable[[str], Union[bytes, bytearray, str, os.PathLike]]


class DiscoveryError(Exception):
    """Base class for discovery configuration and fetch refusals."""


class DiscoveryConfigError(DiscoveryError, ValueError):
    """The discovery client was configured in a way that cannot be served safely."""


class DiscoveryFetchError(DiscoveryError):
    """The configured URL could not be fetched as a bounded bundle payload."""


def bundle_digest(manifest: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical (JCS) manifest -- the active-bundle digest.

    Transport-independent (tar metadata, compression level, and ``file://``
    vs ``http(s)://`` do not affect it), so the same bundle reports the same
    digest however it was fetched.
    """
    return hashlib.sha256(canonical_jcs(dict(manifest))).hexdigest()


def bundle_version(manifest: Mapping[str, Any]) -> Optional[str]:
    """Bundle version for status: manifest ``version`` if present, else ``format``."""
    version = manifest.get("version")
    if isinstance(version, str) and version:
        return version
    fmt = manifest.get("format")
    return fmt if isinstance(fmt, str) and fmt else None


def default_fetch(
    url: str,
    *,
    timeout: float = 10.0,
    max_bytes: int = MAX_FETCH_BYTES,
) -> Union[bytes, Path]:
    """Fetch `url` with the stdlib only: ``file://`` path or bounded http(s) read.

    ``file://`` returns the local ``Path`` (a ``.tar.gz`` or a bundle
    directory; ``lokahi_bundle`` refuses anything else, including symlinks).
    ``http(s)://`` returns the body bytes, refusing past `max_bytes`.
    Every other scheme is refused, as are ``file://`` URLs naming a remote
    host other than ``localhost``.
    """
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme == "file":
        if parsed.netloc not in ("", "localhost"):
            raise DiscoveryFetchError(
                f"file:// URL names a non-local host {parsed.netloc!r}; refusing"
            )
        return Path(urllib.request.url2pathname(parsed.path))
    if scheme in ("http", "https"):
        if not parsed.netloc:
            raise DiscoveryFetchError(f"{scheme}:// URL has no host: {url!r}")
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/gzip, application/octet-stream"},
        )
        chunks: list[bytes] = []
        total = 0
        with open_http(request, timeout=timeout) as response:
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise DiscoveryFetchError(
                        f"fetched bundle exceeds {max_bytes} bytes; refusing"
                    )
                chunks.append(chunk)
        return b"".join(chunks)
    raise DiscoveryFetchError(
        f"unsupported discovery URL scheme {scheme!r}; use file://, http://, or https://"
    )


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def _validate_trusted_keys(trusted_keys: Any) -> Any:
    """Normalise trusted keys to the shapes `lokahi_bundle.verify_bundle` accepts."""
    if trusted_keys is None:
        raise DiscoveryConfigError(
            "trusted_keys is required; refusing to poll for unverified bundles"
        )
    if isinstance(trusted_keys, Mapping):
        if not trusted_keys:
            raise DiscoveryConfigError("trusted_keys mapping is empty")
        return dict(trusted_keys)
    if isinstance(trusted_keys, (str, bytes, bytearray)) or hasattr(trusted_keys, "verify"):
        if isinstance(trusted_keys, (str, bytes, bytearray)) and not trusted_keys:
            raise DiscoveryConfigError("trusted_keys is empty")
        return [trusted_keys]
    try:
        entries = list(trusted_keys)
    except TypeError as exc:
        raise DiscoveryConfigError(
            f"trusted_keys must be a key, a list of keys, or a {{kid: key}} mapping; "
            f"got {type(trusted_keys).__name__}"
        ) from exc
    if not entries:
        raise DiscoveryConfigError("trusted_keys is empty")
    return entries


def _positive_seconds(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise DiscoveryConfigError(f"{name} must be a positive number of seconds")
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise DiscoveryConfigError(f"{name} must be a positive number of seconds") from exc
    if not seconds > 0 or seconds == float("inf"):  # also rejects NaN
        raise DiscoveryConfigError(f"{name} must be a positive number of seconds")
    return seconds


class DiscoveryClient:
    """Poll `url` for a signed bundle; swap the active bundle only on verified success.

    Parameters mirror ``lokahi_bundle.verify_bundle``'s trusted-key shapes
    (single key, list of keys, or ``{kid: key}`` mapping) -- discovery with
    no trust root is refused at construction, because a poller that accepts
    any bundle would be a policy-injection channel.

    `initial_bundle` (a verified ``lokahi_bundle.LoadedBundle``, e.g. one
    loaded from a local ``bundle_path`` at startup) seeds the active slot so
    status reports it before the first poll and failures keep it.
    `apply_bundle` is the pre-commit hook described in the module docstring.
    `clock` is injectable for deterministic status timestamps in tests.
    """

    def __init__(
        self,
        url: str,
        trusted_keys: Any,
        *,
        poll_interval: float = 60.0,
        fetcher: Optional[Fetcher] = None,
        timeout: float = 10.0,
        clock: Callable[[], float] = time.time,
        initial_bundle: Optional[Any] = None,
        apply_bundle: Optional[Callable[[Any], None]] = None,
    ) -> None:
        if not isinstance(url, str) or not url.strip():
            raise DiscoveryConfigError("discovery url must be a non-empty string")
        self._url = url.strip()
        self._trusted_keys = _validate_trusted_keys(trusted_keys)
        self._poll_interval = _positive_seconds(poll_interval, "poll_interval")
        self._timeout = _positive_seconds(timeout, "timeout")
        if fetcher is not None and not callable(fetcher):
            raise DiscoveryConfigError("fetcher must be callable")
        if apply_bundle is not None and not callable(apply_bundle):
            raise DiscoveryConfigError("apply_bundle must be callable")
        if not callable(clock):
            raise DiscoveryConfigError("clock must be callable")
        self._fetcher: Fetcher = fetcher if fetcher is not None else (
            lambda u: default_fetch(u, timeout=self._timeout)
        )
        self._clock = clock
        self._apply_bundle = apply_bundle

        self._state_lock = threading.RLock()
        self._check_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._active: Optional[Any] = None
        self._active_digest: Optional[str] = None
        self._active_version: Optional[str] = None
        if initial_bundle is not None:
            manifest = getattr(initial_bundle, "manifest", None)
            if not isinstance(manifest, Mapping):
                raise DiscoveryConfigError(
                    "initial_bundle must be a verified lokahi_bundle.LoadedBundle"
                )
            self._active = initial_bundle
            self._active_digest = bundle_digest(manifest)
            self._active_version = bundle_version(manifest)

        self._last_check_at: Optional[float] = None
        self._last_success_at: Optional[float] = None
        self._last_error: Optional[str] = None
        self._last_error_at: Optional[float] = None
        self._checks = 0
        self._successes = 0
        self._failures = 0
        self._skipped = 0

    # -- configuration accessors -----------------------------------------
    @property
    def url(self) -> str:
        return self._url

    @property
    def poll_interval_s(self) -> float:
        return self._poll_interval

    @property
    def active_bundle(self) -> Optional[Any]:
        """The last verified bundle (``LoadedBundle``), or None before any success."""
        with self._state_lock:
            return self._active

    @property
    def running(self) -> bool:
        with self._state_lock:
            thread = self._thread
        return thread is not None and thread.is_alive()

    # -- one check ---------------------------------------------------------
    def _verify_and_load(self, path: Union[str, os.PathLike]) -> Any:
        # Verify first (the literal gap-1 primitive), then load -- which
        # re-verifies as it parses, so bytes handed onward are always the
        # verified bytes even if a local file changed between the two reads.
        lokahi_bundle.verify_bundle(path, self._trusted_keys)
        return lokahi_bundle.load_bundle(path, self._trusted_keys)

    def _load_candidate(self, fetched: Any) -> Any:
        if isinstance(fetched, (bytes, bytearray)):
            data = bytes(fetched)
            if len(data) > MAX_FETCH_BYTES:
                raise DiscoveryFetchError(
                    f"fetched bundle exceeds {MAX_FETCH_BYTES} bytes; refusing"
                )
            fd, tmp_name = tempfile.mkstemp(
                prefix="lokahi-discovery-", suffix=".lokahi-bundle.tar.gz"
            )
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                return self._verify_and_load(tmp_name)
            finally:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        if isinstance(fetched, (str, os.PathLike)):
            return self._verify_and_load(fetched)
        raise DiscoveryFetchError(
            f"fetcher returned unsupported type {type(fetched).__name__}; "
            "expected bytes, str, or a path"
        )

    def _record_failure(self, exc: Exception) -> None:
        now = self._clock()
        with self._state_lock:
            self._checks += 1
            self._failures += 1
            self._last_check_at = now
            self._last_error = f"{type(exc).__name__}: {exc}"
            self._last_error_at = now

    def check_once(self) -> bool:
        """Fetch + verify + maybe swap, once. Single-flight; never raises for fetch/verify errors.

        Returns True on a verified success (including "same bundle as
        active"), False on any recorded failure or when another check is
        already running (counted as skipped; the running check owns the
        outcome).
        """
        if not self._check_lock.acquire(blocking=False):
            with self._state_lock:
                self._skipped += 1
            return False
        try:
            try:
                fetched = self._fetcher(self._url)
                candidate = self._load_candidate(fetched)
            except Exception as exc:  # noqa: BLE001 - recorded, old bundle kept
                self._record_failure(exc)
                return False

            digest = bundle_digest(candidate.manifest)
            version = bundle_version(candidate.manifest)
            with self._state_lock:
                unchanged = self._active is not None and self._active_digest == digest
            if not unchanged and self._apply_bundle is not None:
                try:
                    self._apply_bundle(candidate)
                except Exception as exc:  # noqa: BLE001 - aborted swap, old bundle kept
                    self._record_failure(exc)
                    return False

            now = self._clock()
            with self._state_lock:
                self._checks += 1
                self._successes += 1
                self._last_check_at = now
                self._last_success_at = now
                self._last_error = None
                self._last_error_at = None
                if not unchanged:
                    self._active = candidate
                    self._active_digest = digest
                    self._active_version = version
            return True
        finally:
            self._check_lock.release()

    # -- background polling -------------------------------------------------
    def _run(self) -> None:
        try:
            while not self._stop_event.is_set():
                self.check_once()
                if self._stop_event.wait(self._poll_interval):
                    break
        finally:
            with self._state_lock:
                if self._thread is threading.current_thread():
                    self._thread = None

    def start(self) -> bool:
        """Start the poll thread (checks immediately, then every poll interval).

        Returns False if already running.
        """
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._run, name="lokahi-discovery", daemon=True
            )
            self._thread = thread
        thread.start()
        return True

    def stop(self, timeout: Optional[float] = None) -> bool:
        """Signal the poll thread to stop and join it. Idempotent.

        The join is bounded (`timeout`, or twice the fetch timeout plus
        slack by default) so shutdown cannot hang forever on a stuck
        custom fetcher; the thread is a daemon as a backstop. Returns True
        when no poll thread is alive afterwards.
        """
        self._stop_event.set()
        with self._state_lock:
            thread = self._thread
        if thread is None or thread is threading.current_thread():
            return thread is None
        join_timeout = (self._timeout * 2 + 5.0) if timeout is None else timeout
        thread.join(join_timeout)
        if thread.is_alive():
            return False
        with self._state_lock:
            if self._thread is thread:
                self._thread = None
        return True

    def close(self) -> bool:
        """Alias for :meth:`stop` (context-manager / server-shutdown spelling)."""
        return self.stop()

    def __enter__(self) -> "DiscoveryClient":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # -- status surface -----------------------------------------------------
    def status(self) -> dict:
        """JSON-serialisable discovery state (see the module docstring)."""
        with self._state_lock:
            thread = self._thread
            active = (
                {"digest": self._active_digest, "version": self._active_version}
                if self._active is not None
                else None
            )
            return {
                "enabled": True,
                "url": self._url,
                "poll_interval_s": self._poll_interval,
                "running": thread is not None and thread.is_alive(),
                "last_check_at": _iso(self._last_check_at),
                "last_success_at": _iso(self._last_success_at),
                "last_error": self._last_error,
                "last_error_at": _iso(self._last_error_at),
                "active_bundle": active,
                "active_bundle_digest": self._active_digest if active else None,
                "active_bundle_version": self._active_version if active else None,
                "check_count": self._checks,
                "success_count": self._successes,
                "failure_count": self._failures,
                "skipped_count": self._skipped,
            }


def management_status(client: DiscoveryClient) -> dict:
    """The management status payload for `client` (what the HTTP route serves)."""
    return client.status()
