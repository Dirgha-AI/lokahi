# -*- coding: utf-8 -*-
"""Token and client revocation store for the Lokahi gateway (WP-A4).

SQLite-backed revocation lists checked by ``lokahi_oauth.JWTVerifier`` on every
verified bearer token:

* ``revoked_jti`` -- one row per revoked token id (``jti``) with the token's
  expiry (``expires_at``). Rows past ``expires_at`` are garbage-collected (the
  token is already rejected as expired by the verifier).
* ``revoked_client`` -- OAuth ``client_id`` values refused outright.

A revoked jti or client raises ``OAuthError("token_revoked")`` /
``OAuthError("client_revoked")`` (HTTP 401) before the gateway, ledger or
decision log is touched. The store requires an explicit database path
(``:memory:`` is refused unless ``test_only_memory=True`` is passed explicitly)
and every write runs in a ``BEGIN IMMEDIATE`` transaction so concurrent
processes cannot lose a revocation.

CLI: ``python -m tools.lokahi_revocation revoke|unrevoke|list``
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from typing import Any, Optional

DEFAULT_DB_ENV = "LOKAHI_REVOCATION_DB"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS revoked_jti (
  jti TEXT PRIMARY KEY,
  revoked_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS revoked_jti_expires ON revoked_jti (expires_at);
CREATE TABLE IF NOT EXISTS revoked_client (
  client_id TEXT PRIMARY KEY,
  revoked_at INTEGER NOT NULL
);
"""


class RevocationStoreError(ValueError):
    """Raised when the revocation store cannot be opened or a key is invalid."""


def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RevocationStoreError(f"{name} must be a non-empty string")
    return value.strip()


class RevocationStore:
    """SQLite revocation lists (revoked jti + revoked OAuth client ids)."""

    def __init__(self, path: str, *, test_only_memory: bool = False) -> None:
        if not isinstance(path, str) or not path.strip():
            raise RevocationStoreError("RevocationStore requires an explicit SQLite database path")
        if path == ":memory:" and not test_only_memory:
            raise RevocationStoreError("RevocationStore refuses ':memory:' unless test_only_memory=True")
        self.path = path if path == ":memory:" else os.path.abspath(path)
        if self.path != ":memory:":
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self.path, timeout=5.0, isolation_level=None, check_same_thread=False
            )
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = FULL")
            self._conn.executescript(SCHEMA_SQL)
        except (sqlite3.Error, OSError) as exc:
            raise RevocationStoreError(f"cannot open revocation store at {self.path}: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    @contextmanager
    def _write(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def gc(self, now: Optional[float] = None) -> int:
        """Delete revoked_jti rows whose token expiry has passed."""
        now_ms = int(time.time() if now is None else float(now))
        with self._write() as conn:
            cursor = conn.execute("DELETE FROM revoked_jti WHERE expires_at < ?", (now_ms,))
            return int(cursor.rowcount or 0)

    def revoke_jti(self, jti: str, expires_at: float, *, now: Optional[float] = None) -> None:
        key = _require_text(jti, "jti")
        if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool) or expires_at <= 0:
            raise RevocationStoreError("expires_at must be a positive epoch timestamp")
        now_ms = int(time.time() if now is None else float(now))
        with self._write() as conn:
            conn.execute(
                "INSERT INTO revoked_jti (jti, revoked_at, expires_at) VALUES (?, ?, ?) "
                "ON CONFLICT(jti) DO UPDATE SET revoked_at = excluded.revoked_at, "
                "expires_at = excluded.expires_at",
                (key, now_ms, int(expires_at)),
            )

    def unrevoke_jti(self, jti: str) -> bool:
        key = _require_text(jti, "jti")
        with self._write() as conn:
            cursor = conn.execute("DELETE FROM revoked_jti WHERE jti = ?", (key,))
            return bool(cursor.rowcount)

    def is_jti_revoked(self, jti: str, *, now: Optional[float] = None) -> bool:
        if not isinstance(jti, str) or not jti.strip():
            return False
        now_s = time.time() if now is None else float(now)
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at FROM revoked_jti WHERE jti = ?", (jti.strip(),)
            ).fetchone()
        if row is None:
            return False
        if float(row[0]) < now_s:
            self.gc(now_s)
            return False
        return True

    def revoke_client(self, client_id: str, *, now: Optional[float] = None) -> None:
        key = _require_text(client_id, "client_id")
        now_ms = int(time.time() if now is None else float(now))
        with self._write() as conn:
            conn.execute(
                "INSERT INTO revoked_client (client_id, revoked_at) VALUES (?, ?) "
                "ON CONFLICT(client_id) DO UPDATE SET revoked_at = excluded.revoked_at",
                (key, now_ms),
            )

    def unrevoke_client(self, client_id: str) -> bool:
        key = _require_text(client_id, "client_id")
        with self._write() as conn:
            cursor = conn.execute("DELETE FROM revoked_client WHERE client_id = ?", (key,))
            return bool(cursor.rowcount)

    def is_client_revoked(self, client_id: str) -> bool:
        if not isinstance(client_id, str) or not client_id.strip():
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM revoked_client WHERE client_id = ?", (client_id.strip(),)
            ).fetchone()
        return row is not None

    def list_revoked(self, *, now: Optional[float] = None) -> dict[str, Any]:
        self.gc(now)
        with self._lock:
            jtis = self._conn.execute(
                "SELECT jti, revoked_at, expires_at FROM revoked_jti ORDER BY revoked_at, jti"
            ).fetchall()
            clients = self._conn.execute(
                "SELECT client_id, revoked_at FROM revoked_client ORDER BY client_id"
            ).fetchall()
        return {
            "jti": [
                {"jti": row[0], "revoked_at": row[1], "expires_at": row[2]} for row in jtis
            ],
            "clients": [{"client_id": row[0], "revoked_at": row[1]} for row in clients],
        }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokahi_revocation",
        description="Lokahi token/client revocation store (WP-A4).",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get(DEFAULT_DB_ENV),
        help=f"SQLite database path (or set {DEFAULT_DB_ENV}).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    revoke = sub.add_parser("revoke", help="revoke a token jti and/or an OAuth client_id")
    revoke.add_argument("--jti", help="token id to revoke")
    revoke.add_argument("--expires-at", type=float, help="token expiry epoch (required with --jti)")
    revoke.add_argument("--client", help="OAuth client_id to revoke")
    unrevoke = sub.add_parser("unrevoke", help="remove a jti or client_id revocation")
    unrevoke.add_argument("--jti", help="token id to unrevoke")
    unrevoke.add_argument("--client", help="OAuth client_id to unrevoke")
    listing = sub.add_parser("list", help="list current revocations (expired jti rows GC'd)")
    listing.add_argument("--json", action="store_true", help="print one JSON object")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.db:
        parser.error(f"--db or {DEFAULT_DB_ENV} is required")
    try:
        store = RevocationStore(args.db)
    except RevocationStoreError as exc:
        print(f"lokahi_revocation: {exc}", file=sys.stderr)
        return 2
    try:
        if args.command == "revoke":
            if not args.jti and not args.client:
                parser.error("revoke requires --jti (with --expires-at) or --client")
            if args.jti and args.expires_at is None:
                parser.error("--jti requires --expires-at")
            if args.jti:
                store.revoke_jti(args.jti, args.expires_at)
            if args.client:
                store.revoke_client(args.client)
            print(json.dumps({"revoked": {"jti": args.jti, "client": args.client}}))
            return 0
        if args.command == "unrevoke":
            if not args.jti and not args.client:
                parser.error("unrevoke requires --jti or --client")
            removed_jti = store.unrevoke_jti(args.jti) if args.jti else False
            removed_client = store.unrevoke_client(args.client) if args.client else False
            print(json.dumps({"removed": {"jti": removed_jti, "client": removed_client}}))
            return 0
        revoked = store.list_revoked()
        if args.json:
            print(json.dumps(revoked))
        else:
            for row in revoked["jti"]:
                print(f"jti {row['jti']} expires_at={row['expires_at']} revoked_at={row['revoked_at']}")
            for row in revoked["clients"]:
                print(f"client {row['client_id']} revoked_at={row['revoked_at']}")
            if not revoked["jti"] and not revoked["clients"]:
                print("no revocations")
        return 0
    except RevocationStoreError as exc:
        print(f"lokahi_revocation: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
