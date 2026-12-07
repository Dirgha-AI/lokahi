# -*- coding: utf-8 -*-
"""Policy repository -- one Store interface over pluggable policy sources.

Gap 2 from ``competitive/cerbos/GAPS.md`` (Cerbos parity): policies live in a
repository behind a single interface (``get`` / ``list`` / ``add`` /
``update`` / ``delete`` / ``revision``), indexed by policy id, with change
detection that rebuilds the active snapshot while keeping the last valid
state on any failure. This module is the Lokahi analogue of Cerbos'
``internal/storage`` Store/SourceStore drivers (disk first; DB/blob drivers
only if a pilot needs them -- see the gap table).

Drivers:

* ``MemoryDriver`` -- dict-backed, for tests and embedding. No persistence.
* ``FileDriver`` -- a directory tree of ``.json`` policy files.
  ``reload()`` re-reads only added/changed files (detected by mtime + size,
  confirmed by SHA-256, so a touch without a content change is a no-op) and
  reports ``added`` / ``updated`` / ``removed`` ids. A malformed file
  (invalid JSON, non-object top level, symlink) refuses the whole reload
  with a typed ``MalformedPolicyError`` and the last good revision stays
  active -- the scan cache is only committed on a fully clean read.
  ``add`` / ``update`` / ``delete`` write through to the tree atomically.
* ``VerifiedBundleDriver`` -- backed by ``lokahi_bundle.load_bundle``, so
  the repository can be fed from a signed bundle. Verification failure
  (bad signature, untrusted key, tampered payload) refuses construction
  and refuses reload, keeping the last verified snapshot. The driver is
  read-only: ``add`` / ``update`` / ``delete`` raise
  ``RepositoryReadOnlyError`` -- a signed bundle is immutable by design.

Documents are JSON objects (dicts) keyed by policy id. For the file and
bundle drivers the id is the relative POSIX path (``pack.json``,
``policy/pack.json``); ids are validated the same way bundle paths are:
non-empty, relative, ``/`` separators, no empty / ``.`` / ``..`` parts.

Revision semantics: ``revision`` starts at 0 and increments by one for
every successful change to the active snapshot -- an initial non-empty
load, a successful ``reload()`` that changed content, or a successful
``add`` / ``update`` / ``delete``. A reload with no effective change and
any failed reload leave the revision untouched.

Live reload: ``PolicyLiveReloadWatcher`` polls a scanner (by default the
driver's ``source_fingerprint()`` -- mtime/size for file and bundle
sources, a snapshot digest for memory) on an interval; no OS-specific
file watching. When the fingerprint changes it calls ``reload()`` and
the repository swaps its active snapshot only on a clean reload.
Single-flight, start/stop thread lifecycle mirroring
``lokahi_discovery.DiscoveryClient``, injectable clock and scanner so
tests never sleep on real time or touch a network. ``lokahi_http`` wires
it in optionally (off by default) and surfaces the repository revision
on ``GET /management/status`` when discovery is configured.

This module is standard-library only; no new dependencies.
"""
from __future__ import annotations

import abc
import copy
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Union

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

import lokahi_bundle  # noqa: E402
from lokahi import canonical_jcs  # noqa: E402

__all__ = [
    "BundleVerificationError",
    "FileDriver",
    "InvalidPolicyIdError",
    "InvalidPolicyError",
    "LiveReloadConfigError",
    "MalformedPolicyError",
    "MemoryDriver",
    "PolicyExistsError",
    "PolicyLiveReloadWatcher",
    "PolicyNotFoundError",
    "PolicyRepository",
    "PolicySourceError",
    "ReloadReport",
    "RepositoryConfigError",
    "RepositoryError",
    "RepositoryReadOnlyError",
    "VerifiedBundleDriver",
]


# ---------------------------------------------------------------------------
# Typed errors
# ---------------------------------------------------------------------------

class RepositoryError(Exception):
    """Base class for every policy-repository refusal. Callers fail closed."""


class RepositoryConfigError(RepositoryError, ValueError):
    """A driver or watcher was configured in a way that cannot be served."""


class LiveReloadConfigError(RepositoryConfigError):
    """The live-reload watcher was configured unsafely."""


class InvalidPolicyIdError(RepositoryError, ValueError):
    """A policy id is not a safe relative POSIX path."""


class InvalidPolicyError(RepositoryError, ValueError):
    """A policy document is not a JSON object."""


class PolicyNotFoundError(RepositoryError, LookupError):
    """No policy with this id exists in the active snapshot."""


class PolicyExistsError(RepositoryError):
    """A policy with this id already exists."""


class RepositoryReadOnlyError(RepositoryError):
    """This driver is read-only (verified bundles are immutable)."""


class MalformedPolicyError(RepositoryError):
    """A policy source file is malformed; the last good revision is kept."""

    def __init__(self, policy_id: str, reason: str) -> None:
        self.policy_id = policy_id
        self.reason = reason
        super().__init__(f"{policy_id}: {reason}")


class PolicySourceError(RepositoryError):
    """The backing source (directory / bundle file) could not be read."""


class BundleVerificationError(RepositoryError):
    """A signed bundle failed verification; see ``__cause__`` (BundleError)."""


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _validate_policy_id(policy_id: Any) -> str:
    if not isinstance(policy_id, str) or not policy_id:
        raise InvalidPolicyIdError(f"policy id must be a non-empty string, got {policy_id!r}")
    if "\\" in policy_id or "\x00" in policy_id:
        raise InvalidPolicyIdError(f"policy id {policy_id!r} must use '/' separators")
    if policy_id.startswith("/") or (len(policy_id) > 1 and policy_id[1] == ":"):
        raise InvalidPolicyIdError(f"policy id {policy_id!r} must be relative")
    parts = policy_id.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise InvalidPolicyIdError(
            f"policy id {policy_id!r} contains an empty, '.' or '..' component"
        )
    return policy_id


def _validate_document(document: Any, *, policy_id: str = "<document>") -> dict:
    """Return a deep copy of `document`, refusing non-objects / non-JSON."""
    if not isinstance(document, Mapping):
        raise InvalidPolicyError(
            f"policy {policy_id!r} must be a JSON object, got {type(document).__name__}"
        )
    try:
        copied = copy.deepcopy(dict(document))
        json.dumps(copied, sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise InvalidPolicyError(f"policy {policy_id!r} is not JSON-serialisable: {exc}") from exc
    return copied


def _validate_policies(policies: Mapping[str, Any]) -> dict:
    out: dict[str, Any] = {}
    for policy_id in sorted(policies):
        _validate_policy_id(policy_id)
        out[policy_id] = _validate_document(policies[policy_id], policy_id=policy_id)
    return out


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def _positive_seconds(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise LiveReloadConfigError(f"{name} must be a positive number of seconds")
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise LiveReloadConfigError(f"{name} must be a positive number of seconds") from exc
    if not seconds > 0 or seconds == float("inf"):  # also rejects NaN
        raise LiveReloadConfigError(f"{name} must be a positive number of seconds")
    return seconds


# ---------------------------------------------------------------------------
# Reload report
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReloadReport:
    """Outcome of a successful ``reload()``: the revision after the reload
    and the id-level diff against the previously active snapshot."""

    revision: int
    added: tuple = ()
    updated: tuple = ()
    removed: tuple = ()

    @property
    def changed(self) -> bool:
        return bool(self.added or self.updated or self.removed)


# ---------------------------------------------------------------------------
# Repository base
# ---------------------------------------------------------------------------

class PolicyRepository(abc.ABC):
    """The Store interface: ``get`` / ``list`` / ``add`` / ``update`` /
    ``delete`` / ``revision`` over an atomically-swapped active snapshot.

    Subclasses implement ``_read_source()`` (a full, validated candidate
    snapshot) and the ``_persist_*`` write hooks. The base class owns the
    snapshot, the revision counter, and the swap discipline: a failed
    read never touches the active snapshot.
    """

    _driver_name = "repository"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._policies: dict[str, Any] = {}
        self._revision = 0
        self._last_reload_error: Optional[str] = None

    # -- driver hooks ------------------------------------------------------
    @abc.abstractmethod
    def _read_source(self) -> dict:
        """Return a full candidate snapshot (owned copies), or raise a
        typed RepositoryError. Must not mutate the active snapshot."""

    def _persist_put(self, policy_id: str, document: dict, *, create: bool) -> None:
        """Write-through hook for add/update. Default: in-memory only."""

    def _persist_delete(self, policy_id: str) -> None:
        """Write-through hook for delete. Default: in-memory only."""

    def _validate_write_id(self, policy_id: str) -> str:
        return _validate_policy_id(policy_id)

    def _after_reload(self, report: ReloadReport) -> None:
        """Post-success hook (bundle driver records the loaded bundle)."""

    def source_fingerprint(self) -> Any:
        """A hashable token that changes when the backing source may have
        changed. Default: digest of the active snapshot (memory driver);
        file/bundle drivers override with cheap stat-based tokens -- but
        note the file driver's real change detection is mtime+hash inside
        ``reload()``; the fingerprint is only the poll trigger."""
        with self._lock:
            payload = json.dumps(
                self._policies, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        return ("snapshot", hashlib.sha256(payload).hexdigest())

    # -- initial load --------------------------------------------------------
    def _load_initial(self) -> None:
        with self._lock:
            candidate = self._read_source()
            self._apply_candidate(candidate)

    def _apply_candidate(self, candidate: Mapping[str, Any]) -> ReloadReport:
        added = tuple(sorted(set(candidate) - set(self._policies)))
        removed = tuple(sorted(set(self._policies) - set(candidate)))
        updated = tuple(
            sorted(
                policy_id
                for policy_id in set(candidate) & set(self._policies)
                if candidate[policy_id] != self._policies[policy_id]
            )
        )
        if added or removed or updated:
            self._policies = copy.deepcopy(dict(candidate))
            self._revision += 1
        report = ReloadReport(
            revision=self._revision, added=added, updated=updated, removed=removed
        )
        self._after_reload(report)
        return report

    # -- reads ---------------------------------------------------------------
    @property
    def driver_name(self) -> str:
        return self._driver_name

    def revision(self) -> int:
        """The active snapshot revision (0 = empty, never loaded)."""
        with self._lock:
            return self._revision

    def get(self, policy_id: str) -> dict:
        """A deep copy of the policy, or ``PolicyNotFoundError``."""
        _validate_policy_id(policy_id)
        with self._lock:
            try:
                return copy.deepcopy(self._policies[policy_id])
            except KeyError as exc:
                raise PolicyNotFoundError(f"no policy {policy_id!r}") from exc

    def list(self) -> list:
        """Sorted policy ids in the active snapshot."""
        with self._lock:
            return sorted(self._policies)

    # Conventional alias that reads better at some call sites.
    def list_ids(self) -> list:
        return self.list()

    def snapshot(self) -> dict:
        """A deep copy of the whole active snapshot."""
        with self._lock:
            return copy.deepcopy(self._policies)

    def __contains__(self, policy_id: object) -> bool:
        with self._lock:
            return isinstance(policy_id, str) and policy_id in self._policies

    def __len__(self) -> int:
        with self._lock:
            return len(self._policies)

    # -- writes ---------------------------------------------------------------
    def add(self, policy_id: str, document: Any) -> int:
        """Add a new policy; returns the new revision."""
        policy_id = self._validate_write_id(policy_id)
        doc = _validate_document(document, policy_id=policy_id)
        with self._lock:
            if policy_id in self._policies:
                raise PolicyExistsError(f"policy {policy_id!r} already exists")
            self._persist_put(policy_id, doc, create=True)
            self._policies[policy_id] = doc
            self._revision += 1
            return self._revision

    def update(self, policy_id: str, document: Any) -> int:
        """Replace an existing policy; returns the new revision."""
        policy_id = self._validate_write_id(policy_id)
        doc = _validate_document(document, policy_id=policy_id)
        with self._lock:
            if policy_id not in self._policies:
                raise PolicyNotFoundError(f"no policy {policy_id!r}")
            self._persist_put(policy_id, doc, create=False)
            self._policies[policy_id] = doc
            self._revision += 1
            return self._revision

    def delete(self, policy_id: str) -> int:
        """Remove a policy; returns the new revision."""
        _validate_policy_id(policy_id)
        with self._lock:
            if policy_id not in self._policies:
                raise PolicyNotFoundError(f"no policy {policy_id!r}")
            self._persist_delete(policy_id)
            del self._policies[policy_id]
            self._revision += 1
            return self._revision

    # -- reload ----------------------------------------------------------------
    def reload(self) -> ReloadReport:
        """Re-read the backing source and swap the active snapshot iff the
        candidate differs. On any failure the previous revision stays
        active, the error is recorded (``last_reload_error`` / ``status()``)
        and re-raised as a typed ``RepositoryError``."""
        with self._lock:
            try:
                candidate = self._read_source()
            except RepositoryError as exc:
                self._last_reload_error = f"{type(exc).__name__}: {exc}"
                raise
            except Exception as exc:  # noqa: BLE001 - normalised to a typed refusal
                self._last_reload_error = f"PolicySourceError: {exc}"
                raise PolicySourceError(f"source read failed: {exc}") from exc
            self._last_reload_error = None
            return self._apply_candidate(candidate)

    def read_candidate(self) -> dict:
        """Return a full candidate snapshot from the backing source without
        swapping it in: the active snapshot and revision do not change.

        This is the validate-first half of ``reload()`` -- a caller (the
        admin API) can parse/evaluate the candidate and only then call
        ``reload()`` to swap, so a semantically invalid candidate is refused
        while the last good revision stays active. Raises the same typed
        ``RepositoryError`` subclasses as ``reload()`` on a malformed or
        unverifiable source. Note the file driver commits its stat/hash scan
        cache on a clean read (the cache is derived from disk truth, never
        from the active snapshot), so a later ``reload()`` reuses it.
        """
        with self._lock:
            try:
                return self._read_source()
            except RepositoryError:
                raise
            except Exception as exc:  # noqa: BLE001 - normalised like reload()
                raise PolicySourceError(f"source read failed: {exc}") from exc

    @property
    def last_reload_error(self) -> Optional[str]:
        with self._lock:
            return self._last_reload_error

    def status(self) -> dict:
        """JSON-serialisable repository state (revision, driver, count)."""
        with self._lock:
            return {
                "driver": self._driver_name,
                "revision": self._revision,
                "policy_count": len(self._policies),
                "last_reload_error": self._last_reload_error,
            }


# ---------------------------------------------------------------------------
# Memory driver
# ---------------------------------------------------------------------------

class MemoryDriver(PolicyRepository):
    """Dict-backed driver for tests and embedding. ``reload()`` is a no-op
    (the active snapshot is the source); change flows through CRUD."""

    _driver_name = "memory"

    def __init__(self, initial: Optional[Mapping[str, Any]] = None) -> None:
        super().__init__()
        if initial:
            self._policies = _validate_policies(initial)
            self._revision = 1

    def _read_source(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._policies)


# ---------------------------------------------------------------------------
# File driver
# ---------------------------------------------------------------------------

class FileDriver(PolicyRepository):
    """A directory tree of JSON policy files under ``root``.

    Policy ids are paths relative to ``root`` with ``/`` separators and a
    recognised suffix (``.json`` by default); other files are ignored.
    Symlinked directories/files are refused. ``reload()`` stats every
    policy file, re-reads only added or mtime/size-changed files, and
    confirms a change by SHA-256 -- a file touched without a content
    change does not bump the revision. The stat/hash cache is committed
    only when the whole candidate parses cleanly.
    """

    _driver_name = "file"

    def __init__(
        self,
        root: Union[str, os.PathLike],
        *,
        suffixes: Iterable[str] = (".json",),
    ) -> None:
        super().__init__()
        root_path = Path(root)
        if not root_path.is_dir():
            raise RepositoryConfigError(f"policy directory does not exist: {root}")
        normalised = tuple(s.lower() if s.startswith(".") else f".{s.lower()}" for s in suffixes)
        if not normalised or any(not s.strip(".") for s in normalised):
            raise RepositoryConfigError("suffixes must name at least one file suffix")
        self._root = root_path
        self._suffixes = normalised
        # id -> (mtime_ns, size, sha256, document)
        self._cache: dict[str, tuple] = {}
        self._load_initial()

    # -- scanning ------------------------------------------------------------
    def _scan_paths(self) -> dict:
        """Map policy id -> Path for every policy file under the root."""
        if not self._root.is_dir():
            raise PolicySourceError(f"policy directory is gone: {self._root}")
        found: dict[str, Path] = {}
        for dirpath, dirnames, filenames in os.walk(self._root):
            dirnames.sort()
            for dirname in list(dirnames):
                if (Path(dirpath) / dirname).is_symlink():
                    raise PolicySourceError(
                        f"policy directory contains a symlinked directory: {dirname!r}"
                    )
            for filename in sorted(filenames):
                if not filename.lower().endswith(self._suffixes):
                    continue
                full = Path(dirpath) / filename
                rel = full.relative_to(self._root).as_posix()
                if full.is_symlink():
                    raise MalformedPolicyError(rel, "policy file is a symlink; refusing")
                if not full.is_file():
                    raise PolicySourceError(f"policy path is not a regular file: {rel}")
                found[rel] = full
        return found

    def _stat_map(self, paths: Mapping[str, Path]) -> dict:
        out: dict[str, tuple] = {}
        for policy_id, full in paths.items():
            try:
                info = full.stat()
            except OSError as exc:
                raise PolicySourceError(f"cannot stat {policy_id}: {exc}") from exc
            out[policy_id] = (info.st_mtime_ns, info.st_size)
        return out

    def source_fingerprint(self) -> Any:
        return ("file", tuple(sorted((pid, *st) for pid, st in self._stat_map(self._scan_paths()).items())))

    # -- source read -----------------------------------------------------------
    def _read_source(self) -> dict:
        paths = self._scan_paths()
        stats = self._stat_map(paths)
        candidate: dict[str, Any] = {}
        new_cache: dict[str, tuple] = {}
        for policy_id in sorted(paths):
            mtime_ns, size = stats[policy_id]
            cached = self._cache.get(policy_id)
            if cached is not None and cached[0] == mtime_ns and cached[1] == size:
                new_cache[policy_id] = cached
                candidate[policy_id] = cached[3]
                continue
            try:
                raw = paths[policy_id].read_bytes()
            except OSError as exc:
                raise PolicySourceError(f"cannot read {policy_id}: {exc}") from exc
            digest = hashlib.sha256(raw).hexdigest()
            if cached is not None and cached[2] == digest:
                # Touched but unchanged: refresh stat, keep the document.
                new_cache[policy_id] = (mtime_ns, size, digest, cached[3])
                candidate[policy_id] = cached[3]
                continue
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise MalformedPolicyError(policy_id, f"not valid UTF-8 JSON: {exc}") from exc
            if not isinstance(parsed, dict):
                raise MalformedPolicyError(
                    policy_id,
                    f"top level must be a JSON object, got {type(parsed).__name__}",
                )
            new_cache[policy_id] = (mtime_ns, size, digest, parsed)
            candidate[policy_id] = parsed
        # Commit the cache only on a fully clean read (atomicity above):
        # any raise before this line leaves the last good cache in place.
        self._cache = new_cache
        return candidate

    # -- write-through ---------------------------------------------------------
    def _validate_write_id(self, policy_id: str) -> str:
        policy_id = _validate_policy_id(policy_id)
        if not policy_id.lower().endswith(self._suffixes):
            raise InvalidPolicyIdError(
                f"policy id {policy_id!r} must end with one of {', '.join(self._suffixes)}"
            )
        return policy_id

    def _path_for(self, policy_id: str) -> Path:
        return self._root.joinpath(*policy_id.split("/"))

    def _persist_put(self, policy_id: str, document: dict, *, create: bool) -> None:
        target = self._path_for(policy_id)
        if create and target.exists():
            raise PolicyExistsError(f"policy {policy_id!r} already exists on disk")
        if not create and not target.is_file():
            raise PolicySourceError(f"policy file for {policy_id!r} is missing on disk")
        data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
        )
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_name, target)
        except OSError:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        info = target.stat()
        self._cache[policy_id] = (
            info.st_mtime_ns,
            info.st_size,
            hashlib.sha256(data).hexdigest(),
            copy.deepcopy(document),
        )

    def _persist_delete(self, policy_id: str) -> None:
        target = self._path_for(policy_id)
        try:
            target.unlink()
        except FileNotFoundError as exc:
            raise PolicySourceError(f"policy file for {policy_id!r} is missing on disk") from exc
        except OSError as exc:
            raise PolicySourceError(f"cannot delete {policy_id}: {exc}") from exc
        self._cache.pop(policy_id, None)


# ---------------------------------------------------------------------------
# Verified bundle driver
# ---------------------------------------------------------------------------

def _validate_trusted_keys(trusted_keys: Any) -> Any:
    """Early refusal for the shapes ``load_bundle`` would reject anyway."""
    if trusted_keys is None:
        raise RepositoryConfigError(
            "trusted_keys is required; refusing to load an unverified bundle"
        )
    if isinstance(trusted_keys, Mapping):
        if not trusted_keys:
            raise RepositoryConfigError("trusted_keys mapping is empty")
        return dict(trusted_keys)
    if isinstance(trusted_keys, (str, bytes, bytearray)) or hasattr(trusted_keys, "verify"):
        if isinstance(trusted_keys, (str, bytes, bytearray)) and not trusted_keys:
            raise RepositoryConfigError("trusted_keys is empty")
        return trusted_keys
    entries = list(trusted_keys)
    if not entries:
        raise RepositoryConfigError("trusted_keys is empty")
    return entries


class VerifiedBundleDriver(PolicyRepository):
    """Repository fed from a signed bundle via ``lokahi_bundle.load_bundle``.

    Construction verifies the bundle (any ``BundleError`` becomes a typed
    ``BundleVerificationError`` and no repository exists). ``reload()``
    re-verifies the bundle path and swaps only on success. Read-only:
    mutations raise ``RepositoryReadOnlyError``.
    """

    _driver_name = "verified-bundle"

    def __init__(self, bundle_path: Any, trusted_keys: Any) -> None:
        super().__init__()
        self._bundle_path: Optional[Path] = Path(bundle_path)
        self._trusted_keys = _validate_trusted_keys(trusted_keys)
        self._loaded: Optional[Any] = None
        self._pending_loaded: Optional[Any] = None
        self._load_initial()

    @classmethod
    def from_loaded_bundle(cls, loaded: Any) -> "VerifiedBundleDriver":
        """A read-only driver over an already-verified ``LoadedBundle``.
        ``reload()`` then refuses (there is no path to re-verify)."""
        policies = getattr(loaded, "policies", None)
        manifest = getattr(loaded, "manifest", None)
        if not isinstance(policies, Mapping) or not isinstance(manifest, Mapping):
            raise RepositoryConfigError(
                "from_loaded_bundle requires a verified lokahi_bundle.LoadedBundle"
            )
        obj = cls.__new__(cls)
        PolicyRepository.__init__(obj)
        obj._bundle_path = None
        obj._trusted_keys = None
        obj._loaded = loaded
        obj._pending_loaded = None
        obj._policies = _validate_policies(policies)
        obj._revision = 1 if obj._policies else 0
        return obj

    # -- bundle state ----------------------------------------------------------
    @property
    def loaded_bundle(self) -> Optional[Any]:
        with self._lock:
            return self._loaded

    @property
    def bundle_digest(self) -> Optional[str]:
        """SHA-256 of the canonical manifest of the active bundle."""
        with self._lock:
            if self._loaded is None:
                return None
            return hashlib.sha256(canonical_jcs(dict(self._loaded.manifest))).hexdigest()

    # -- source read -------------------------------------------------------------
    def _read_source(self) -> dict:
        if self._bundle_path is None:
            raise RepositoryConfigError(
                "this VerifiedBundleDriver was built from an already-loaded bundle "
                "and has no bundle path to reload"
            )
        try:
            loaded = lokahi_bundle.load_bundle(self._bundle_path, self._trusted_keys)
        except lokahi_bundle.BundleError as exc:
            raise BundleVerificationError(f"bundle refused: {exc}") from exc
        for policy_id in sorted(loaded.policies):
            _validate_policy_id(policy_id)
            if not isinstance(loaded.policies[policy_id], Mapping):
                raise MalformedPolicyError(
                    policy_id,
                    "bundle policy must be a JSON object, got "
                    f"{type(loaded.policies[policy_id]).__name__}",
                )
        self._pending_loaded = loaded
        return copy.deepcopy(dict(loaded.policies))

    def _after_reload(self, report: ReloadReport) -> None:
        if self._pending_loaded is not None:
            self._loaded = self._pending_loaded
            self._pending_loaded = None

    def source_fingerprint(self) -> Any:
        if self._bundle_path is None:
            return super().source_fingerprint()
        try:
            info = self._bundle_path.stat()
        except OSError as exc:
            raise PolicySourceError(f"cannot stat bundle {self._bundle_path}: {exc}") from exc
        if self._bundle_path.is_dir():
            # A directory bundle's contents are the fingerprint input; use
            # the snapshot digest (cheap enough at config scale) so any
            # payload change triggers a re-verifying reload.
            return super().source_fingerprint()
        return ("bundle", str(self._bundle_path), info.st_mtime_ns, info.st_size)

    # -- read-only -----------------------------------------------------------------
    def _persist_put(self, policy_id: str, document: dict, *, create: bool) -> None:
        raise RepositoryReadOnlyError(
            "VerifiedBundleDriver is read-only; replace the signed bundle and reload"
        )

    def _persist_delete(self, policy_id: str) -> None:
        raise RepositoryReadOnlyError(
            "VerifiedBundleDriver is read-only; replace the signed bundle and reload"
        )


# ---------------------------------------------------------------------------
# Live reload watcher
# ---------------------------------------------------------------------------

class PolicyLiveReloadWatcher:
    """Interval-polling live reload over a ``PolicyRepository``.

    Each ``check_once()`` asks the scanner for a fingerprint of the
    backing source (default: ``repository.source_fingerprint()`` -- cheap
    mtime/size stats for file/bundle sources; no OS-specific watching).
    Unchanged fingerprint: a successful no-op check. Changed fingerprint:
    ``repository.reload()`` -- the repository swaps its active snapshot
    (and revision) only on a clean reload, so a malformed file or a
    failed bundle verification keeps the last good revision active here
    too, and the error is recorded in ``status()``. The fingerprint token
    advances only on full success (including the optional ``on_reload``
    callback), so a failed check retries on the next poll.

    Checks are single-flight: a concurrent ``check_once()`` returns
    ``False`` immediately and is counted as skipped (mirrors
    ``lokahi_discovery.DiscoveryClient``). ``clock`` (epoch-seconds
    callable) and ``scanner`` (repository -> hashable token) are
    injectable for deterministic tests with no real sleeping.
    """

    def __init__(
        self,
        repository: PolicyRepository,
        *,
        poll_interval: float = 1.0,
        scanner: Optional[Callable[[PolicyRepository], Any]] = None,
        clock: Optional[Callable[[], float]] = None,
        on_reload: Optional[Callable[[ReloadReport], None]] = None,
    ) -> None:
        if not isinstance(repository, PolicyRepository):
            raise LiveReloadConfigError(
                "repository must be a lokahi_policy_repository.PolicyRepository"
            )
        self._repository = repository
        self._poll_interval = _positive_seconds(poll_interval, "poll_interval")
        if scanner is not None and not callable(scanner):
            raise LiveReloadConfigError("scanner must be callable")
        if on_reload is not None and not callable(on_reload):
            raise LiveReloadConfigError("on_reload must be callable")
        if clock is not None and not callable(clock):
            raise LiveReloadConfigError("clock must be callable")
        self._scanner: Callable[[PolicyRepository], Any] = (
            scanner if scanner is not None else (lambda repo: repo.source_fingerprint())
        )
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._on_reload = on_reload

        self._state_lock = threading.RLock()
        self._check_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._token: Any = None
        self._has_token = False
        self._last_check_at: Optional[float] = None
        self._last_success_at: Optional[float] = None
        self._last_error: Optional[str] = None
        self._last_error_at: Optional[float] = None
        self._checks = 0
        self._successes = 0
        self._failures = 0
        self._skipped = 0
        self._reloads = 0

    # -- configuration accessors -----------------------------------------
    @property
    def repository(self) -> PolicyRepository:
        return self._repository

    @property
    def poll_interval_s(self) -> float:
        return self._poll_interval

    @property
    def running(self) -> bool:
        with self._state_lock:
            thread = self._thread
        return thread is not None and thread.is_alive()

    # -- one check ---------------------------------------------------------
    def _record_failure(self, exc: Exception) -> None:
        now = self._clock()
        with self._state_lock:
            self._checks += 1
            self._failures += 1
            self._last_check_at = now
            self._last_error = f"{type(exc).__name__}: {exc}"
            self._last_error_at = now

    def _record_success(self, *, reloaded: bool) -> None:
        now = self._clock()
        with self._state_lock:
            self._checks += 1
            self._successes += 1
            if reloaded:
                self._reloads += 1
            self._last_check_at = now
            self._last_success_at = now
            self._last_error = None
            self._last_error_at = None

    def check_once(self) -> bool:
        """Scan once; reload iff the source fingerprint changed.

        Returns True when the repository is clean at its current revision
        (unchanged source, or a successful reload), False on a recorded
        failure or when another check is already running (skipped)."""
        if not self._check_lock.acquire(blocking=False):
            with self._state_lock:
                self._skipped += 1
            return False
        try:
            try:
                token = self._scanner(self._repository)
            except Exception as exc:  # noqa: BLE001 - recorded, old revision kept
                self._record_failure(exc)
                return False

            with self._state_lock:
                unchanged = self._has_token and token == self._token
            if unchanged:
                self._record_success(reloaded=False)
                return True

            try:
                report = self._repository.reload()
            except Exception as exc:  # noqa: BLE001 - recorded, old revision kept
                self._record_failure(exc)
                return False

            if report.changed and self._on_reload is not None:
                try:
                    self._on_reload(report)
                except Exception as exc:  # noqa: BLE001 - token kept, retried next poll
                    self._record_failure(exc)
                    return False

            # Advance the token only on full success. Recompute it so a
            # source that changed *during* the reload is re-polled; fall
            # back to the pre-reload token if the rescan itself fails.
            try:
                new_token = self._scanner(self._repository)
            except Exception:  # noqa: BLE001 - the next poll will surface it
                new_token = token
            with self._state_lock:
                self._token = new_token
                self._has_token = True
            self._record_success(reloaded=report.changed)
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
        """Start the poll thread (checks immediately, then every interval).
        Returns False if already running."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._run, name="lokahi-policy-live-reload", daemon=True
            )
            self._thread = thread
        thread.start()
        return True

    def stop(self, timeout: Optional[float] = None) -> bool:
        """Signal the poll thread to stop and join it. Idempotent; the join
        is bounded (`timeout`, or twice the poll interval plus slack) so
        shutdown cannot hang on a stuck custom scanner."""
        self._stop_event.set()
        with self._state_lock:
            thread = self._thread
        if thread is None or thread is threading.current_thread():
            return thread is None
        join_timeout = (self._poll_interval * 2 + 5.0) if timeout is None else timeout
        thread.join(join_timeout)
        if thread.is_alive():
            return False
        with self._state_lock:
            if self._thread is thread:
                self._thread = None
        return True

    def close(self) -> bool:
        """Alias for :meth:`stop`."""
        return self.stop()

    def __enter__(self) -> "PolicyLiveReloadWatcher":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # -- status surface -----------------------------------------------------
    def status(self) -> dict:
        """JSON-serialisable watcher state (see the module docstring)."""
        with self._state_lock:
            thread = self._thread
            return {
                "enabled": True,
                "driver": self._repository.driver_name,
                "revision": self._repository.revision(),
                "poll_interval_s": self._poll_interval,
                "running": thread is not None and thread.is_alive(),
                "last_check_at": _iso(self._last_check_at),
                "last_success_at": _iso(self._last_success_at),
                "last_error": self._last_error,
                "last_error_at": _iso(self._last_error_at),
                "check_count": self._checks,
                "success_count": self._successes,
                "failure_count": self._failures,
                "skipped_count": self._skipped,
                "reload_count": self._reloads,
            }
