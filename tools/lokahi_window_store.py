"""Durable SQLite temporal window and reservation store (WP-A3).

WAL-mode SQLite store sharing sliding windows, failure bursts, and in-flight
reservations across restarts (SIGKILL) and multi-worker gateways:
- Explicit path required; :memory:/memory URIs refused unless test_only_memory=True.
- Lock/busy/IO/corruption errors raise WindowStoreError -> callers fail closed (REFUSED).
- admit_and_reserve() runs orphan expiry, burst check, per-principal + manifest
  windows, max_concurrent check, and hold insert in ONE BEGIN IMMEDIATE txn,
  holding max(executed_amount, reserve_amount).
- Pre-forward refusals/escalations release holds (release=True); forwarded aborts
  and SIGKILL orphans stay held until expires_at then charge window_events
  (status=expired_charged, never reset to zero).
- Every mutation stamps ledger_head_hash; open_or_rebuild() rebuilds a missing or
  corrupt DB from a verified ledger and refuses startup if neither is readable.
"""
from __future__ import annotations

import math, os, sqlite3, threading, time, uuid
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from typing import Any, Iterable, Mapping

DEFAULT_WINDOW_DB_ENV = "LOKAHI_WINDOW_DB"
SCHEMA_VERSION = "1"

# Exact Decimal TEXT avoids IEEE-754 drift. window_events tracks compliant spend
# and genuine denials (excluding burst_block so cooldowns cannot self-extend).
# reservations transitions: active -> settled | released | abandoned | expired_charged.
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS store_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS window_events (id INTEGER PRIMARY KEY AUTOINCREMENT, node TEXT NOT NULL, tool TEXT NOT NULL, principal TEXT, verdict TEXT NOT NULL, executed_amount TEXT NOT NULL DEFAULT '0', ts REAL NOT NULL, ledger_seq INTEGER, ledger_head_hash TEXT NOT NULL DEFAULT '', reservation_id TEXT);
CREATE INDEX IF NOT EXISTS idx_we_node_ts ON window_events (node, ts);
CREATE INDEX IF NOT EXISTS idx_we_node_p_ts ON window_events (node, principal, ts);
CREATE TABLE IF NOT EXISTS reservations (reservation_id TEXT PRIMARY KEY, node TEXT NOT NULL, tool TEXT NOT NULL, principal TEXT, amount TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, status TEXT NOT NULL, actual_amount TEXT, settled_at REAL, ledger_head_hash TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_res_status_exp ON reservations (status, expires_at);
CREATE INDEX IF NOT EXISTS idx_res_node_status ON reservations (node, status, principal);
"""


class WindowStoreError(ValueError):
    """Raised when the durable window store cannot be opened, read, or written."""


def _is_memory_path(path: str) -> bool:
    low = path.strip().lower()
    return low == ":memory:" or low.startswith("file::memory:") or "mode=memory" in low


def _parse_decimal(raw: Any) -> Decimal:
    val = raw if isinstance(raw, Decimal) else None
    if val is None:
        try:
            val = Decimal(str(raw))
        except (InvalidOperation, ValueError, TypeError) as exc:
            raise WindowStoreError(f"corrupt decimal in window store: {raw!r}") from exc
    if not val.is_finite() or val < 0: raise WindowStoreError(f"invalid decimal in window store: {raw!r}")
    return val


class WindowStore:
    """SQLite-backed durable sliding-window, failure-burst, and reservation store."""

    def __init__(self, path: str, *, test_only_memory: bool = False, busy_timeout_ms: int = 5000) -> None:
        if not isinstance(path, str) or not path.strip():
            raise WindowStoreError("WindowStore requires an explicit SQLite database path")
        if _is_memory_path(path) and not test_only_memory:
            raise WindowStoreError("WindowStore refuses ':memory:' unless test_only_memory=True")
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or busy_timeout_ms < 0:
            raise WindowStoreError("busy_timeout_ms must be a non-negative integer")
        self.path = ":memory:" if _is_memory_path(path) else os.path.abspath(path)
        self.busy_timeout_ms = busy_timeout_ms
        if self.path != ":memory:" and os.path.dirname(self.path):
            try:
                os.makedirs(os.path.dirname(self.path), exist_ok=True, mode=0o700)
            except OSError as exc:
                raise WindowStoreError(f"cannot create window store dir: {exc}") from exc
        self._lock, self._conn = threading.RLock(), None
        try:
            conn = sqlite3.connect(self.path, timeout=max(0.05, busy_timeout_ms / 1000.0),
                                   isolation_level=None, check_same_thread=False)
            self._conn = conn
            conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            if self.path != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")
            check = conn.execute("PRAGMA quick_check").fetchone()
            if not check or str(check[0]).lower() != "ok":
                raise WindowStoreError(f"window store integrity check failed: {check!r}")
            conn.executescript(SCHEMA_SQL)
            conn.execute("INSERT OR IGNORE INTO store_meta (key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
        except (WindowStoreError, sqlite3.Error, OSError) as exc:
            self.close()
            if isinstance(exc, WindowStoreError):
                raise
            raise WindowStoreError(f"cannot open window store at {self.path}: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try: self._conn.close()
                except sqlite3.Error: pass
                self._conn = None

    @contextmanager
    def _immediate(self):
        with self._lock:
            if self._conn is None: raise WindowStoreError("window store is closed")
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise WindowStoreError(f"window store busy/unavailable: {exc}") from exc
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error: pass
                if isinstance(exc, sqlite3.Error): raise WindowStoreError(f"window store sqlite error: {exc}") from exc
                raise

    def _expire_orphans_locked(self, conn: sqlite3.Connection, now: float) -> int:
        rows = conn.execute(
            "SELECT reservation_id, node, tool, principal, amount, expires_at FROM reservations "
            "WHERE status IN ('active', 'abandoned') AND expires_at <= ?", (float(now),),
        ).fetchall()
        for rid, node, tool, principal, amt_text, exp in rows:
            conn.execute("UPDATE reservations SET status='expired_charged', actual_amount=amount, settled_at=? WHERE reservation_id=?", (float(exp), rid))
            conn.execute(
                "INSERT INTO window_events (node, tool, principal, verdict, executed_amount, ts, ledger_head_hash, reservation_id) "
                "VALUES (?, ?, ?, 'compliant', ?, ?, 'orphan_ttl_charge', ?)",
                (node, tool, principal, str(_parse_decimal(amt_text)), float(exp), rid),
            )
        return len(rows)

    def _usage_locked(self, conn: sqlite3.Connection, config: Any, node: str, now: float, principal: str | None = None):
        cutoff = float(now) - float(config.window_seconds)
        sql = "SELECT tool, executed_amount, ts FROM window_events WHERE node=? AND verdict='compliant' AND ts>=? AND ts<=?"
        params: tuple[Any, ...] = (node, cutoff, float(now)) if principal is None else (node, cutoff, float(now), principal)
        if principal is not None:
            sql += " AND principal=?"
        amount, calls, oldest = Decimal(0), 0, None
        for tool, amt_text, ts in conn.execute(sql, params).fetchall():
            if not config.in_scope(tool): continue
            if config.amount_cap is not None or config.principal_amount_cap is not None:
                amount += _parse_decimal(amt_text)
            calls += 1
            oldest = float(ts) if oldest is None else min(oldest, float(ts))
        return amount, calls, oldest

    def _holds_locked(self, conn: sqlite3.Connection, node: str, now: float, *, principal: str | None = None, config: Any = None):
        sql = "SELECT tool, amount, status, expires_at FROM reservations WHERE node=? AND status IN ('active', 'abandoned') AND expires_at>?"
        params: tuple[Any, ...] = (node, float(now)) if principal is None else (node, float(now), principal)
        if principal is not None:
            sql += " AND principal=?"
        amount, total_holds, active_only, earliest_exp = Decimal(0), 0, 0, None
        for tool, amt_text, status, exp in conn.execute(sql, params).fetchall():
            if config is not None and tool and not config.in_scope(tool): continue
            amount += _parse_decimal(amt_text)
            total_holds += 1
            active_only += int(status == "active")
            earliest_exp = float(exp) if earliest_exp is None else min(earliest_exp, float(exp))
        return amount, total_holds, active_only, earliest_exp

    def _burst_locked(self, conn: sqlite3.Connection, config: Any, node: str, now: float, principal: str | None):
        burst = config.denied_calls
        if burst is None: return None
        win = burst.window_seconds if burst.window_seconds is not None else config.window_seconds
        sql = "SELECT tool, ts FROM window_events WHERE node=? AND verdict='denied' AND ts>=? AND ts<=?"
        params: tuple[Any, ...] = (node, float(now) - float(win), float(now))
        if config.principal_scope == "per_agent":
            sql += " AND principal=?"
            params = (*params, principal)
        denied, last = 0, None
        for tool, ts in conn.execute(sql, params).fetchall():
            if config.in_scope(tool):
                denied += 1
                last = float(ts) if last is None else max(last, float(ts))
        if denied >= burst.max_denied and last is not None:
            rem = float(burst.cooldown_seconds) - (float(now) - last)
            if rem > 0:
                retry_s = max(1, int(math.ceil(rem)))
                return {"verdict": "FORBIDDEN", "calls_before": denied, "retry_after": retry_s,
                        "reason": f"sequence_failure_burst:denied={denied}>={burst.max_denied}:cooldown_remaining={retry_s}"}
        return None

    def admit_and_reserve(
        self, config: Any, node: str, tool: str, now: float, *, principal: str | None = None,
        requested_amount: Decimal | None = None, reserve_amount: Decimal | None = None,
        hold_ttl_seconds: float = 120.0, ledger_head_hash: str = "",
    ) -> dict[str, Any]:
        scopes = [("principal", principal), ("manifest", None)] if config.principal_scope == "per_agent" else [("manifest", None)]
        with self._immediate() as conn:
            self._expire_orphans_locked(conn, now)
            if (burst := self._burst_locked(conn, config, node, now, principal)) is not None: return burst
            measured = [
                (scope, *self._usage_locked(conn, config, node, now, who), *self._holds_locked(conn, node, now, principal=who, config=config))
                for scope, who in scopes
            ]
            # Tuple layout: (scope, u_amt, u_calls, oldest, r_amt, r_calls, act_cnt, e_exp)
            res_cfg = config.reservation
            if res_cfg is not None and getattr(res_cfg, "max_concurrent", None) is not None:
                for scope, _, u_calls, _, _, _, act_cnt, e_exp in measured:
                    if scope == "manifest" and act_cnt >= res_cfg.max_concurrent:
                        return {"verdict": "FORBIDDEN", "scope": scope, "calls_before": u_calls, "max_calls": config.max_calls,
                                "reason": f"sequence_concurrency_exceeded:{act_cnt}>={res_cfg.max_concurrent}",
                                "retry_after": max(1, int(math.ceil((e_exp - now) if e_exp else 1.0)))}
            for scope, _, u_calls, oldest, _, r_calls, _, e_exp in measured:
                cap_calls = config.max_calls if scope == "manifest" else config.principal_max_calls
                if cap_calls is not None and u_calls + r_calls >= cap_calls:
                    wait_s = (oldest + config.window_seconds - now) if oldest is not None else ((e_exp - now) if e_exp else config.window_seconds)
                    prefix = "sequence_" if scope == "manifest" else "sequence_principal_"
                    return {"verdict": "FORBIDDEN", "scope": scope, "calls_before": u_calls, "max_calls": cap_calls,
                            "reason": f"{prefix}calls_exceeded:{u_calls + r_calls}>={cap_calls}",
                            "retry_after": max(1, int(math.ceil(max(1.0, wait_s))))}
            executed_amount, clamped = requested_amount or Decimal(0), False
            for scope, u_amt, u_calls, oldest, r_amt, _, _, e_exp in measured:
                cap = config.amount_cap if scope == "manifest" else config.principal_amount_cap
                if cap is None: continue
                rem = cap - (u_amt + r_amt)
                wait_s = (oldest + config.window_seconds - now) if oldest is not None else ((e_exp - now) if e_exp else config.window_seconds)
                prefix = "sequence_" if scope == "manifest" else "sequence_principal_"
                if rem <= 0 or (requested_amount is not None and requested_amount > rem and config.on_exceed != "clamp"):
                    return {"verdict": "FORBIDDEN", "scope": scope, "reason": f"{prefix}cap_exceeded:{config.amount_arg}",
                            "requested": requested_amount if rem > 0 else None, "used_before": u_amt,
                            "remaining_after": max(Decimal(0), rem), "calls_before": u_calls,
                            "max_calls": config.max_calls, "retry_after": max(1, int(math.ceil(max(1.0, wait_s))))}
                if requested_amount is not None and requested_amount > rem:
                    executed_amount, clamped = (min(executed_amount, rem) if executed_amount else rem), True
            m_amt = next((u for s, u, *_ in measured if s == "manifest"), Decimal(0))
            m_calls = next((c for s, _, c, *_ in measured if s == "manifest"), 0)
            p_amt = next((u for s, u, *_ in measured if s == "principal"), Decimal(0))
            hold_amt = max(executed_amount, reserve_amount) if reserve_amount is not None else executed_amount
            ttl = float(res_cfg.ttl_seconds) if res_cfg is not None else float(hold_ttl_seconds)
            rid = f"res-{uuid.uuid4().hex[:16]}"
            conn.execute(
                "INSERT INTO reservations (reservation_id, node, tool, principal, amount, created_at, expires_at, status, ledger_head_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)",
                (rid, node, tool, principal, str(hold_amt), float(now), float(now) + ttl, ledger_head_hash),
            )
            if ledger_head_hash:
                conn.execute("INSERT OR REPLACE INTO store_meta (key, value) VALUES ('ledger_head_hash', ?)", (ledger_head_hash,))
            return {"verdict": "CLAMPED" if clamped else "ALLOW", "clamped": clamped, "executed_amount": executed_amount,
                    "manifest_amount": m_amt, "manifest_calls": m_calls, "principal_amount": p_amt, "reservation": rid}

    def reserve(self, node: str, tool: str, principal: str | None, amount: Decimal, now: float, ttl_seconds: float, *, ledger_head_hash: str = "") -> str:
        rid = f"res-{uuid.uuid4().hex[:16]}"
        with self._immediate() as conn:
            self._expire_orphans_locked(conn, now)
            conn.execute(
                "INSERT INTO reservations (reservation_id, node, tool, principal, amount, created_at, expires_at, status, ledger_head_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)",
                (rid, node, tool, principal, str(_parse_decimal(amount)), float(now), float(now) + float(ttl_seconds), ledger_head_hash),
            )
        return rid

    def _settle_locked(self, conn: sqlite3.Connection, rid: str, actual: Decimal | None, now: float, release: bool, head_hash: str):
        row = conn.execute("SELECT amount, status FROM reservations WHERE reservation_id=?", (rid,)).fetchone()
        if row is None: return None
        reserved, status = _parse_decimal(row[0]), row[1]
        if status in ("settled", "released", "expired_charged"):
            return {"reservation": rid, "reserved": float(reserved), "charged": 0.0 if status == "released" else float(reserved), "pending_ttl": False}
        if release:
            conn.execute("UPDATE reservations SET status='released', settled_at=?, ledger_head_hash=CASE WHEN ?!='' THEN ? ELSE ledger_head_hash END WHERE reservation_id=?",
                         (now, head_hash, head_hash, rid))
            return {"reservation": rid, "reserved": float(reserved), "actual": None, "charged": 0.0, "pending_ttl": False, "released": True}
        if actual is None:
            conn.execute("UPDATE reservations SET status='abandoned', ledger_head_hash=CASE WHEN ?!='' THEN ? ELSE ledger_head_hash END WHERE reservation_id=?",
                         (head_hash, head_hash, rid))
            return {"reservation": rid, "reserved": float(reserved), "actual": None, "charged": float(reserved), "pending_ttl": True}
        act = _parse_decimal(actual)
        conn.execute("UPDATE reservations SET status='settled', actual_amount=?, settled_at=?, ledger_head_hash=CASE WHEN ?!='' THEN ? ELSE ledger_head_hash END WHERE reservation_id=?",
                     (str(act), now, head_hash, head_hash, rid))
        return {"reservation": rid, "reserved": float(reserved), "actual": float(act), "charged": float(act), "pending_ttl": False}

    def settle(self, reservation_id: str, actual: Decimal | None = None, *, now: float | None = None, release: bool = False, ledger_head_hash: str = "") -> dict[str, Any] | None:
        with self._immediate() as conn:
            return self._settle_locked(conn, reservation_id, actual, float(now if now is not None else time.time()), release, ledger_head_hash)

    def record_decision(
        self, node: str, tool: str, verdict: str, now: float, *, principal: str | None = None,
        executed_amount: Decimal = Decimal(0), reservation_id: str | None = None, ledger_seq: int | None = None,
        ledger_head_hash: str = "", is_burst_block: bool = False, release_reservation: bool = False,
    ) -> dict[str, Any] | None:
        ev_verdict = "compliant" if verdict == "compliant" else ("burst_block" if is_burst_block else "denied")
        amt = _parse_decimal(executed_amount) if ev_verdict == "compliant" else Decimal(0)
        with self._immediate() as conn:
            settlement = (
                self._settle_locked(conn, reservation_id, amt if ev_verdict == "compliant" else None, float(now), release_reservation, ledger_head_hash)
                if reservation_id else None
            )
            conn.execute(
                "INSERT INTO window_events (node, tool, principal, verdict, executed_amount, ts, ledger_seq, ledger_head_hash, reservation_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (node, tool, principal, ev_verdict, str(amt), float(now), ledger_seq, ledger_head_hash, reservation_id),
            )
            if ledger_head_hash:
                conn.execute("INSERT OR REPLACE INTO store_meta (key, value) VALUES ('ledger_head_hash', ?)", (ledger_head_hash,))
            return settlement

    def active_reservations(self, node: str, now: float, *, principal: str | None = None, config: Any = None) -> tuple[Decimal, int]:
        with self._immediate() as conn:
            self._expire_orphans_locked(conn, now)
            return self._holds_locked(conn, node, now, principal=principal, config=config)[:2]

    def usage(self, config: Any, node: str, now: float, *, principal: str | None = None) -> tuple[Decimal, int]:
        with self._immediate() as conn:
            self._expire_orphans_locked(conn, now)
            return self._usage_locked(conn, config, node, now, principal)[:2]

    def rebuild_from_ledger(self, entries: Iterable[Mapping[str, Any]], node: str, config: Any, *, ledger_head_hash: str = "", only_if_empty: bool = False) -> int:
        inserted = 0
        with self._immediate() as conn:
            if only_if_empty and int(conn.execute("SELECT COUNT(*) FROM window_events WHERE node=?", (node,)).fetchone()[0]) > 0:
                return 0
            if not only_if_empty:
                conn.execute("DELETE FROM window_events WHERE node=?", (node,))
            last_hash = ledger_head_hash
            for entry in entries:
                if not isinstance(entry, Mapping) or entry.get("node") != node: continue
                tool = entry.get("tool")
                if not isinstance(tool, str) or not config.in_scope(tool): continue
                ts = entry.get("ts")
                if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                    raise WindowStoreError("ledger entry has unreadable timestamp during rebuild")
                reasons = entry.get("reasons") or ()
                is_burst = any(isinstance(r, str) and r.startswith("sequence_failure_burst") for r in reasons)
                ev = "compliant" if str(entry.get("verdict", "")) == "compliant" else ("burst_block" if is_burst else "denied")
                amt = Decimal(0)
                if ev == "compliant" and (config.amount_cap is not None or config.principal_amount_cap is not None):
                    rec = entry.get("sequence")
                    if not isinstance(rec, Mapping) or not isinstance(rec.get("executed"), Mapping):
                        raise WindowStoreError(f"ledger entry missing sequence.executed for {tool}")
                    amt = _parse_decimal(rec["executed"].get(config.amount_arg))
                eh = str(entry.get("hash", "") or "")
                last_hash = eh or last_hash
                seq_rec = entry.get("sequence")
                conn.execute(
                    "INSERT INTO window_events (node, tool, principal, verdict, executed_amount, ts, ledger_seq, ledger_head_hash, reservation_id) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (node, tool, entry.get("principal"), ev, str(amt), float(ts), entry.get("seq"), eh,
                     seq_rec.get("reservation") if isinstance(seq_rec, Mapping) else None),
                )
                inserted += 1
            if last_hash:
                conn.execute("INSERT OR REPLACE INTO store_meta (key, value) VALUES ('ledger_head_hash', ?)", (last_hash,))
            conn.execute("INSERT OR REPLACE INTO store_meta (key, value) VALUES ('rebuilt_at', ?)", (str(time.time()),))
        return inserted

    def ledger_head_hash(self) -> str:
        with self._lock:
            if self._conn is None: raise WindowStoreError("window store is closed")
            row = self._conn.execute("SELECT value FROM store_meta WHERE key='ledger_head_hash'").fetchone()
            return str(row[0]) if row else ""


def open_or_rebuild(
    path: str, *, entries: Iterable[Mapping[str, Any]] | None = None, node: str | None = None,
    config: Any = None, ledger_head_hash: str = "", ledger_readable: bool = True, busy_timeout_ms: int = 5000,
) -> WindowStore:
    """Open WindowStore or rebuild from verified ledger if missing/corrupt; refuse if unrecoverable."""
    existed = isinstance(path, str) and not _is_memory_path(path) and os.path.exists(os.path.abspath(path))
    try:
        store = WindowStore(path, busy_timeout_ms=busy_timeout_ms)
        if entries is not None and node and config is not None:
            store.rebuild_from_ledger(entries, node, config, ledger_head_hash=ledger_head_hash, only_if_empty=True)
        return store
    except WindowStoreError as exc:
        if not existed or not ledger_readable or entries is None or not node or config is None:
            raise
        abs_path = os.path.abspath(path)
        try:
            for sfx in ("", "-wal", "-shm"):
                if os.path.exists(abs_path + sfx):
                    os.remove(abs_path + sfx)
            store = WindowStore(abs_path, busy_timeout_ms=busy_timeout_ms)
            store.rebuild_from_ledger(entries, node, config, ledger_head_hash=ledger_head_hash, only_if_empty=False)
            return store
        except (OSError, WindowStoreError) as r_exc:
            raise WindowStoreError(f"window store at {abs_path} corrupt ({exc}) and rebuild failed: {r_exc}") from r_exc
