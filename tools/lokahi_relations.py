# -*- coding: utf-8 -*-
"""Relationship-based authorization (tuple graph / userset algebra) for Lokahi.

This is the OpenFGA-style "tuple-graph/userset model" (competitive gap 1):
permission is derived from relationship tuples instead of attributes alone.

A *tuple* is ``(object, relation, subject)`` -- written ``document:doc1#viewer@user:alice``
in string form.  ``subject`` is either a plain principal (``user:alice`` or
``alice``) or a *userset* (``group:eng#member``: whoever stands in the
``member`` relation to ``group:eng``).

An *authorization model* declares, per object type, the relations and how
each relation is rewritten:

====================  =====================================================
construction          meaning (for relation R on object O)
====================  =====================================================
``this``              direct tuples ``O#R@subject``
``computed_userset``  another relation on the same object (``O#editor``)
``tuple_to_userset``  follow a tupleset relation to related objects, then
                      a computed relation on them
                      (``O#parent -> folder#viewer``)
``union``             any child grants
``intersection``      every child must grant
``exclusion``         base grants and subtract does not
====================  =====================================================

Model JSON (the canonical shape)::

    {
      "types": {
        "user": {},
        "group": {"relations": {"member": {"this": {}}}},
        "folder": {"relations": {
          "viewer": {"this": {}},
          "editor": {"this": {}}}},
        "document": {"relations": {
          "parent": {"this": {}},
          "owner":  {"this": {}},
          "editor": {"union": [{"this": {}},
                               {"computed_userset": "owner"}]},
          "viewer": {"union": [
              {"this": {}},
              {"computed_userset": "editor"},
              {"tuple_to_userset": {"tupleset": "parent",
                                     "computed_userset": "viewer"}}]}}
      }
    }

Forgiving input shapes are normalised at load: ``{"types": [...]}`` lists,
a bare ``{type: {relation: rewrite}}`` mapping, string shorthands
(``"this"``, ``"editor"``, ``"parent.viewer"`` / ``"parent#viewer"``), and
the alias keys ``computed`` / ``difference`` / ``subtract`` variations.

Resolution is cycle-safe (a visited set on the current path makes a cyclic
revisit False) and depth-bounded (default 25, like OpenFGA's resolution
bound): exceeding the bound fails closed (``check`` returns False) instead
of recursing forever on a hostile or mis-written graph.

``check``/``expand``/``list_objects`` accept the stored tuples plus
*contextual tuples* -- extra tuples merged for that one request only and
never persisted (gap 4's ephemeral facts).

Standard library only.
"""
from __future__ import annotations

import hashlib
import os
import json
import sqlite3
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Mapping, Optional, Union

__all__ = [
    "DEFAULT_MAX_DEPTH",
    "AuthorizationModel",
    "MemoryTupleStore",
    "InMemoryTupleStore",
    "SqliteTupleStore",
    "RelationError",
    "RelationModelError",
    "ResolutionDepthExceeded",
    "Tuple",
    "TupleStore",
    "check",
    "check_relation",
    "default_model",
    "example_model",
    "expand",
    "expand_relation",
    "flatten_expand",
    "list_objects",
    "list_objects_for_user",
    "list_users",
    "parse_tuple",
]

DEFAULT_MAX_DEPTH = 25


class RelationError(ValueError):
    """A relation model, tuple, or resolution request is malformed."""


class RelationModelError(RelationError):
    """The authorization model document is malformed or inconsistent."""


class ResolutionDepthExceeded(RelationError):
    """Internal control flow: the resolution depth bound was exceeded."""


# ---------------------------------------------------------------------------
# Tuples
# ---------------------------------------------------------------------------

def _check_no_space(value: str, what: str) -> str:
    if not value or any(ch.isspace() for ch in value):
        raise RelationError(f"{what} must be a non-empty string without whitespace: {value!r}")
    return value


@dataclass(frozen=True)
class Tuple:
    """One relationship tuple: ``object#relation@subject``."""

    object: str
    relation: str
    subject: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "object", _check_no_space(str(self.object), "tuple object"))
        object.__setattr__(self, "relation", _check_no_space(str(self.relation), "tuple relation"))
        object.__setattr__(self, "subject", _check_no_space(str(self.subject), "tuple subject"))
        if "#" in self.object or "@" in self.object:
            raise RelationError(f"tuple object must not contain '#' or '@': {self.object!r}")
        if "#" in self.relation or "@" in self.relation:
            raise RelationError(f"tuple relation must not contain '#' or '@': {self.relation!r}")
        if "@" in self.subject:
            raise RelationError(f"tuple subject must not contain '@': {self.subject!r}")
        if "#" in self.subject:
            subject_object, _, subject_relation = self.subject.partition("#")
            if not subject_object or not subject_relation or "#" in subject_relation:
                raise RelationError(
                    f"userset subject must look like '<object>#<relation>': {self.subject!r}"
                )

    # -- derived views -----------------------------------------------------
    @property
    def object_type(self) -> Optional[str]:
        """The ``type`` of a ``type:id`` object, or None for a bare id."""
        head, sep, _ = self.object.partition(":")
        return head if sep and head else None

    @property
    def object_id(self) -> str:
        return self.object.split(":", 1)[1] if ":" in self.object else self.object

    @property
    def is_userset_subject(self) -> bool:
        return "#" in self.subject

    @property
    def is_wildcard_subject(self) -> bool:
        return self.subject == "*" or self.subject.endswith(":*")

    @property
    def subject_object(self) -> Optional[str]:
        return self.subject.partition("#")[0] if self.is_userset_subject else None

    @property
    def subject_relation(self) -> Optional[str]:
        return self.subject.partition("#")[2] if self.is_userset_subject else None

    def to_dict(self) -> dict[str, str]:
        return {"object": self.object, "relation": self.relation, "subject": self.subject}

    def __str__(self) -> str:
        return f"{self.object}#{self.relation}@{self.subject}"

    @classmethod
    def parse(cls, value: Any) -> "Tuple":
        return parse_tuple(value)


def _subject_from_value(value: Any) -> str:
    """Normalise a tuple subject given as string or nested mapping."""
    if isinstance(value, Mapping):
        # {"type": "group", "id": "eng", "relation": "member"} userset form,
        # or {"type": "user", "id": "alice"} principal form.
        subject_type = value.get("type")
        subject_id = value.get("id")
        if not isinstance(subject_id, str) or not subject_id:
            raise RelationError(f"tuple subject object needs a non-empty id: {value!r}")
        base = f"{subject_type}:{subject_id}" if isinstance(subject_type, str) and subject_type else subject_id
        relation = value.get("relation")
        if relation is not None:
            if not isinstance(relation, str) or not relation:
                raise RelationError(f"tuple subject relation must be a non-empty string: {value!r}")
            return f"{base}#{relation}"
        return base
    if not isinstance(value, str):
        raise RelationError(f"tuple subject must be a string or object: {value!r}")
    return value


def parse_tuple(value: Any) -> Tuple:
    """Parse one tuple from a Tuple, dict, 3-sequence, or ``obj#rel@subj`` string."""
    if isinstance(value, Tuple):
        return value
    if isinstance(value, Mapping):
        obj = value.get("object")
        relation = value.get("relation")
        subject = value.get("subject", value.get("user", value.get("subject_id")))
        if not isinstance(obj, str) or not obj:
            raise RelationError(f"tuple object must be a non-empty string: {value!r}")
        if not isinstance(relation, str) or not relation:
            raise RelationError(f"tuple relation must be a non-empty string: {value!r}")
        if subject is None:
            raise RelationError(f"tuple subject is required: {value!r}")
        return Tuple(obj, relation, _subject_from_value(subject))
    if isinstance(value, (list, tuple)):
        if len(value) != 3 or not all(isinstance(v, str) for v in value):
            raise RelationError(
                f"a tuple sequence must be three strings (object, relation, subject): {value!r}"
            )
        return Tuple(value[0], value[1], value[2])
    if isinstance(value, str):
        text = value.strip()
        left, sep, subject = text.rpartition("@")
        if not sep or not left or not subject:
            raise RelationError(f"tuple string must look like '<object>#<relation>@<subject>': {value!r}")
        obj, sep, relation = left.partition("#")
        if not sep or not obj or not relation:
            raise RelationError(f"tuple string must look like '<object>#<relation>@<subject>': {value!r}")
        return Tuple(obj, relation, subject)
    raise RelationError(f"unsupported tuple shape: {value!r}")


def _is_single_tuple_sequence(value: Any) -> bool:
    """True for one ``(object, relation, subject)`` sequence of strings.

    A list of exactly three tuple *strings* (``"doc#viewer@user:alice"``)
    is a list of three tuples, not one tuple: those elements contain "@"
    (and "#" in the object/relation slots), which a plain
    object/relation/subject sequence never does.
    """
    if not (isinstance(value, (list, tuple)) and len(value) == 3):
        return False
    if not all(isinstance(v, str) for v in value):
        return False
    if any("@" in v for v in value):
        return False
    return "#" not in value[0] and "#" not in value[1]


def _flatten_tuple_items(items: Iterable[Any]) -> list[Tuple]:
    out: list[Tuple] = []
    for item in items:
        if _is_single_tuple_sequence(item):
            out.append(parse_tuple(item))
        elif isinstance(item, (list, tuple)):
            out.extend(parse_tuple(each) for each in item)
        else:
            out.append(parse_tuple(item))
    return out


def _coerce_tuples(tuples: Any) -> list[Tuple]:
    """Normalise a store / iterable / single tuple source into a tuple list."""
    if tuples is None:
        return []
    if isinstance(tuples, TupleStore):
        return tuples.read_all()
    read_all = getattr(tuples, "read_all", None)
    if callable(read_all) and not isinstance(tuples, (str, Mapping, list, tuple)):
        return [parse_tuple(t) for t in read_all()]
    if isinstance(tuples, (Tuple, str, Mapping)) or _is_single_tuple_sequence(tuples):
        return [parse_tuple(tuples)]
    if isinstance(tuples, (list, tuple)):
        return _flatten_tuple_items(tuples)
    # Any other iterable of tuples.
    try:
        iterator = iter(tuples)
    except TypeError as exc:
        raise RelationError(f"tuples must be a store or an iterable of tuples: {tuples!r}") from exc
    return [parse_tuple(t) for t in iterator]


# ---------------------------------------------------------------------------
# Tuple store
# ---------------------------------------------------------------------------

class TupleStore(ABC):
    """Storage interface for relationship tuples (memory today, SQL later)."""

    @abstractmethod
    def write(self, *tuples: Any) -> None:
        """Add tuples (idempotent: writing an existing tuple is a no-op)."""

    @abstractmethod
    def delete(self, *tuples: Any) -> None:
        """Remove tuples if present."""

    @abstractmethod
    def read(
        self,
        object: Optional[str] = None,
        relation: Optional[str] = None,
        subject: Optional[str] = None,
    ) -> list[Tuple]:
        """Read the tuples matching every given filter."""

    @abstractmethod
    def read_all(self) -> list[Tuple]:
        """Every stored tuple, in insertion order."""


class MemoryTupleStore(TupleStore):
    """In-process tuple store: insertion-ordered, de-duplicated, locked."""

    def __init__(self, tuples: Any = None) -> None:
        self._lock = threading.Lock()
        self._tuples: dict[Tuple, None] = {}
        if tuples is not None:
            self.write(tuples)

    def write(self, *tuples: Any) -> None:
        parsed = _flatten_tuple_items(tuples) if tuples else []
        with self._lock:
            for item in parsed:
                self._tuples[item] = None

    # Singular-name aliases, mirroring common store APIs.
    def write_tuple(self, *tuples: Any) -> None:
        self.write(*tuples)

    def add(self, *tuples: Any) -> None:
        self.write(*tuples)

    def delete(self, *tuples: Any) -> None:
        parsed = _flatten_tuple_items(tuples) if tuples else []
        with self._lock:
            for item in parsed:
                self._tuples.pop(item, None)

    def remove(self, *tuples: Any) -> None:
        self.delete(*tuples)

    def read(
        self,
        object: Optional[str] = None,
        relation: Optional[str] = None,
        subject: Optional[str] = None,
        **filters: Any,
    ) -> list[Tuple]:
        if subject is None and "user" in filters:
            subject = filters.pop("user")
        if filters:
            raise RelationError(f"unknown tuple filter(s): {sorted(filters)}")
        with self._lock:
            snapshot = list(self._tuples)
        return [
            item for item in snapshot
            if (object is None or item.object == object)
            and (relation is None or item.relation == relation)
            and (subject is None or item.subject == subject)
        ]

    def read_all(self) -> list[Tuple]:
        with self._lock:
            return list(self._tuples)

    # Friendly aliases.
    def all(self) -> list[Tuple]:
        return self.read_all()

    def list_tuples(self) -> list[Tuple]:
        return self.read_all()

    def objects_of_type(self, object_type: str) -> list[str]:
        return sorted({t.object for t in self.read_all() if t.object_type == object_type})

    def __iter__(self) -> Iterator[Tuple]:
        return iter(self.read_all())

    def __len__(self) -> int:
        with self._lock:
            return len(self._tuples)

    def __contains__(self, item: Any) -> bool:
        try:
            parsed = parse_tuple(item)
        except RelationError:
            return False
        with self._lock:
            return parsed in self._tuples


InMemoryTupleStore = MemoryTupleStore


class SqliteTupleStore(TupleStore):
    """Persistent SQLite tuple store with a revision consistency token.

    Rows keep insertion order (``seq``), duplicate writes are idempotent, and
    every committed mutation increments a monotonically increasing revision.
    ``consistency_token()`` returns the revision and a digest of the full
    tuple set; a caller holding an earlier token can compare it to detect
    stale reads (``is_current(token)``).
    """

    def __init__(self, path: Union[str, "os.PathLike[str]"] = ":memory:") -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS tuples ("
                "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                "object TEXT NOT NULL, relation TEXT NOT NULL, subject TEXT NOT NULL, "
                "UNIQUE(object, relation, subject))"
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = 'revision'"
            ).fetchone()
            self._revision = int(row[0]) if row is not None else 0
            self._conn.commit()

    def _bump(self) -> None:
        self._revision += 1
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES('revision', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(self._revision),),
        )

    def write(self, *tuples: Any) -> None:
        parsed = _flatten_tuple_items(tuples) if tuples else []
        if not parsed:
            return
        with self._lock:
            changed = False
            for item in parsed:
                cursor = self._conn.execute(
                    "INSERT OR IGNORE INTO tuples(object, relation, subject) VALUES (?, ?, ?)",
                    (item.object, item.relation, item.subject),
                )
                changed = changed or cursor.rowcount > 0
            if changed:
                self._bump()
            self._conn.commit()

    def write_tuple(self, *tuples: Any) -> None:
        self.write(*tuples)

    def add(self, *tuples: Any) -> None:
        self.write(*tuples)

    def delete(self, *tuples: Any) -> None:
        parsed = _flatten_tuple_items(tuples) if tuples else []
        if not parsed:
            return
        with self._lock:
            changed = False
            for item in parsed:
                cursor = self._conn.execute(
                    "DELETE FROM tuples WHERE object = ? AND relation = ? AND subject = ?",
                    (item.object, item.relation, item.subject),
                )
                changed = changed or cursor.rowcount > 0
            if changed:
                self._bump()
            self._conn.commit()

    def remove(self, *tuples: Any) -> None:
        self.delete(*tuples)

    def read(
        self,
        object: Optional[str] = None,
        relation: Optional[str] = None,
        subject: Optional[str] = None,
        **filters: Any,
    ) -> list[Tuple]:
        if subject is None and "user" in filters:
            subject = filters.pop("user")
        if filters:
            raise RelationError(f"unknown tuple filter(s): {sorted(filters)}")
        clauses: list[str] = []
        params: list[Any] = []
        if object is not None:
            clauses.append("object = ?")
            params.append(object)
        if relation is not None:
            clauses.append("relation = ?")
            params.append(relation)
        if subject is not None:
            clauses.append("subject = ?")
            params.append(subject)
        query = "SELECT object, relation, subject FROM tuples"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY seq"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [Tuple(o, r, s) for o, r, s in rows]

    def read_all(self) -> list[Tuple]:
        return self.read()

    def all(self) -> list[Tuple]:
        return self.read_all()

    def list_tuples(self) -> list[Tuple]:
        return self.read_all()

    def __iter__(self) -> Iterator[Tuple]:
        return iter(self.read_all())

    def __len__(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM tuples").fetchone()[0])

    def __contains__(self, item: Any) -> bool:
        try:
            parsed = parse_tuple(item)
        except RelationError:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM tuples WHERE object = ? AND relation = ? AND subject = ?",
                (parsed.object, parsed.relation, parsed.subject),
            ).fetchone()
        return row is not None

    def revision(self) -> int:
        with self._lock:
            return self._revision

    def consistency_token(self) -> dict[str, Any]:
        with self._lock:
            revision = self._revision
            rows = self._conn.execute(
                "SELECT object, relation, subject FROM tuples ORDER BY seq"
            ).fetchall()
        digest = hashlib.sha256(
            json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        return {"revision": revision, "tuple_count": len(rows), "digest": digest}

    def is_current(self, token: Mapping[str, Any]) -> bool:
        if not isinstance(token, Mapping):
            return False
        return token == self.consistency_token()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# Authorization model
# ---------------------------------------------------------------------------

def _relation_name(value: Any, what: str = "relation") -> str:
    if not isinstance(value, str) or not value.strip():
        raise RelationModelError(f"{what} must be a non-empty string: {value!r}")
    name = value.strip()
    if any(ch.isspace() for ch in name) or "#" in name or "@" in name:
        raise RelationModelError(f"{what} must not contain whitespace, '#' or '@': {value!r}")
    return name


def _normalize_rewrite(value: Any) -> dict[str, Any]:
    """Normalise one rewrite node (any accepted shape) to canonical dict form."""
    if value is None:
        return {"this": {}}
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise RelationModelError("rewrite string must not be empty")
        if text == "this":
            return {"this": {}}
        if "." in text or "#" in text:
            tupleset, _, computed = text.replace("#", ".").partition(".")
            return {
                "tuple_to_userset": {
                    "tupleset": _relation_name(tupleset, "tupleset relation"),
                    "computed_userset": _relation_name(computed, "computed userset relation"),
                }
            }
        return {"computed_userset": _relation_name(text)}
    if isinstance(value, (list, tuple)):
        return {"union": [_normalize_rewrite(child) for child in value]}
    if not isinstance(value, Mapping):
        raise RelationModelError(f"rewrite must be an object or string: {value!r}")
    if not value:
        return {"this": {}}

    keys = set(value)
    if "this" in keys:
        return {"this": {}}
    for key in ("union", "intersection"):
        if key in keys:
            children = value[key]
            if not isinstance(children, (list, tuple)) or not children:
                raise RelationModelError(f"{key} rewrite needs a non-empty list of children")
            return {key: [_normalize_rewrite(child) for child in children]}
    for key in ("exclusion", "difference"):
        if key in keys:
            inner = value[key]
            if isinstance(inner, (list, tuple)):
                if len(inner) != 2:
                    raise RelationModelError("exclusion rewrite needs exactly [base, subtract]")
                base, subtract = inner
            elif isinstance(inner, Mapping):
                base = inner.get("base")
                subtract = inner.get("subtract", inner.get("excluded", inner.get("minus")))
            else:
                raise RelationModelError(f"exclusion rewrite must be an object or [base, subtract]: {inner!r}")
            if base is None or subtract is None:
                raise RelationModelError("exclusion rewrite needs both a base and a subtract child")
            return {
                "exclusion": {
                    "base": _normalize_rewrite(base),
                    "subtract": _normalize_rewrite(subtract),
                }
            }
    if "tuple_to_userset" in keys:
        inner = value["tuple_to_userset"]
        if isinstance(inner, Mapping):
            tupleset = inner.get("tupleset", inner.get("tuple_set", inner.get("relation")))
            computed = inner.get(
                "computed_userset", inner.get("computed", inner.get("userset"))
            )
        elif isinstance(inner, (list, tuple)) and len(inner) == 2:
            tupleset, computed = inner
        else:
            raise RelationModelError(
                "tuple_to_userset needs {tupleset, computed_userset}: "
                f"{value!r}"
            )
        return {
            "tuple_to_userset": {
                "tupleset": _relation_name(tupleset, "tupleset relation"),
                "computed_userset": _relation_name(computed, "computed userset relation"),
            }
        }
    if "tupleset" in keys or "tuple_set" in keys:
        tupleset = value.get("tupleset", value.get("tuple_set"))
        computed = value.get("computed_userset", value.get("computed", value.get("userset")))
        return {
            "tuple_to_userset": {
                "tupleset": _relation_name(tupleset, "tupleset relation"),
                "computed_userset": _relation_name(computed, "computed userset relation"),
            }
        }
    for key in ("computed_userset", "computed", "computedUserset"):
        if key in keys:
            return {"computed_userset": _relation_name(value[key], "computed userset relation")}
    raise RelationModelError(f"unrecognised rewrite keys: {sorted(keys)} in {value!r}")


def _validate_rewrite(rewrite: Mapping[str, Any], relations: Mapping[str, Any], where: str) -> None:
    if "computed_userset" in rewrite:
        target = rewrite["computed_userset"]
        if target not in relations:
            raise RelationModelError(
                f"{where}: computed userset {target!r} is not a relation of this type"
            )
    elif "tuple_to_userset" in rewrite:
        node = rewrite["tuple_to_userset"]
        if node["tupleset"] not in relations:
            raise RelationModelError(
                f"{where}: tupleset relation {node['tupleset']!r} is not a relation of this type"
            )
        # The computed side lives on the *target* objects' type, which this
        # type cannot name -- it is not validated against this type.
    elif "union" in rewrite or "intersection" in rewrite:
        key = "union" if "union" in rewrite else "intersection"
        for child in rewrite[key]:
            _validate_rewrite(child, relations, where)
    elif "exclusion" in rewrite:
        node = rewrite["exclusion"]
        _validate_rewrite(node["base"], relations, where)
        _validate_rewrite(node["subtract"], relations, where)
    elif "this" not in rewrite:
        raise RelationModelError(f"{where}: malformed rewrite {rewrite!r}")


def _type_relations(type_name: str, spec: Any) -> dict[str, dict[str, Any]]:
    if spec is None:
        return {}
    if isinstance(spec, (list, tuple)):
        # ["member", "owner"] -- each a direct relation.
        return {_relation_name(r): {"this": {}} for r in spec}
    if not isinstance(spec, Mapping):
        raise RelationModelError(f"type {type_name!r} must be an object: {spec!r}")
    if "relations" in spec:
        relations = spec["relations"]
        if relations is None:
            return {}
        if not isinstance(relations, Mapping):
            raise RelationModelError(f"type {type_name!r} relations must be an object")
    else:
        # A bare {relation: rewrite} mapping for this type.
        relations = {k: v for k, v in spec.items() if k}
    return {
        _relation_name(name): _normalize_rewrite(definition)
        for name, definition in relations.items()
    }


class AuthorizationModel:
    """A validated userset model: ``{type: {relation: rewrite}}``."""

    def __init__(self, types: Optional[Mapping[str, Mapping[str, Any]]] = None) -> None:
        self.types: dict[str, dict[str, dict[str, Any]]] = {}
        for type_name, relations in (types or {}).items():
            name = _relation_name(type_name, "type name")
            self.types[name] = {
                _relation_name(rel): _normalize_rewrite(definition)
                for rel, definition in dict(relations).items()
            }
        self.validate()

    # -- construction ------------------------------------------------------
    @classmethod
    def from_dict(cls, data: Any) -> "AuthorizationModel":
        if isinstance(data, AuthorizationModel):
            return data
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except (ValueError, RecursionError) as exc:
                raise RelationModelError(f"model is not valid JSON: {exc}") from exc
        if not isinstance(data, Mapping):
            raise RelationModelError(f"authorization model must be an object: {data!r}")
        raw_types = data.get("types")
        types: dict[str, dict[str, Any]] = {}
        if isinstance(raw_types, Mapping):
            for type_name, spec in raw_types.items():
                types[str(type_name)] = _type_relations(str(type_name), spec)
        elif isinstance(raw_types, (list, tuple)):
            for entry in raw_types:
                if not isinstance(entry, Mapping):
                    raise RelationModelError(f"model type entries must be objects: {entry!r}")
                name = entry.get("name", entry.get("type"))
                if not isinstance(name, str) or not name:
                    raise RelationModelError(f"model type entry needs a name: {entry!r}")
                types[name] = _type_relations(name, entry)
        elif raw_types is None:
            # Bare {type: spec} document.
            for type_name, spec in data.items():
                types[str(type_name)] = _type_relations(str(type_name), spec)
        else:
            raise RelationModelError("model 'types' must be an object or a list")
        return cls(types)

    @classmethod
    def from_json(cls, text: str) -> "AuthorizationModel":
        return cls.from_dict(text)

    @classmethod
    def load(cls, path: str) -> "AuthorizationModel":
        with open(path, encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def validate(self) -> None:
        """Check every rewrite reference that can be checked locally."""
        for type_name, relations in self.types.items():
            for relation, rewrite in relations.items():
                _validate_rewrite(rewrite, relations, f"{type_name}#{relation}")

    # -- accessors ---------------------------------------------------------
    def relation_rewrite(self, type_name: Optional[str], relation: str) -> Optional[dict[str, Any]]:
        if type_name is None:
            return None
        relations = self.types.get(type_name)
        if relations is None:
            return None
        return relations.get(relation)

    def rewrites_for_object(self, obj: str, relation: str) -> list[dict[str, Any]]:
        """The rewrite(s) governing ``obj#relation``.

        Typed objects (``document:doc1``) use their type's rewrite.  Bare
        ids have no type to consult: every type defining the relation is a
        candidate (callers OR the candidates), which keeps bare-id tuples
        usable in small models without pretending a type is known.
        An undefined relation falls back to a direct (``this``) rewrite so
        plain direct tuples still resolve under a minimal model.
        """
        type_name = obj.split(":", 1)[0] if ":" in obj else None
        if type_name is not None and type_name in self.types:
            rewrite = self.types[type_name].get(relation)
            return [rewrite] if rewrite is not None else [{"this": {}}]
        if type_name is not None:
            return [{"this": {}}]
        candidates = [
            relations[relation]
            for relations in self.types.values()
            if relation in relations
        ]
        return candidates or [{"this": {}}]

    def to_dict(self) -> dict[str, Any]:
        return {
            "types": {
                type_name: {"relations": relations}
                for type_name, relations in sorted(self.types.items())
            }
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"AuthorizationModel(types={sorted(self.types)!r})"


RelationModel = AuthorizationModel


def _ensure_model(model: Any) -> AuthorizationModel:
    if isinstance(model, AuthorizationModel):
        return model
    return AuthorizationModel.from_dict(model)


def default_model() -> AuthorizationModel:
    """The example model from the module docstring (user/group/folder/document)."""
    return AuthorizationModel.from_dict({
        "types": {
            "user": {},
            "group": {"relations": {"member": {"this": {}}}},
            "folder": {"relations": {
                "viewer": {"this": {}},
                "editor": {"this": {}},
            }},
            "document": {"relations": {
                "parent": {"this": {}},
                "owner": {"this": {}},
                "editor": {"union": [{"this": {}}, {"computed_userset": "owner"}]},
                "viewer": {"union": [
                    {"this": {}},
                    {"computed_userset": "editor"},
                    {"tuple_to_userset": {
                        "tupleset": "parent",
                        "computed_userset": "viewer",
                    }},
                ]},
            }},
        }
    })


example_model = default_model


# ---------------------------------------------------------------------------
# Resolution core
# ---------------------------------------------------------------------------

def _subject_matches(subject: str, user: str) -> bool:
    if subject == user:
        return True
    # Wildcard subjects ("*" or "user:*") grant any principal. They are a
    # deliberate, visible model choice -- never inferred from a bare id.
    return subject == "*" or subject.endswith(":*")


_DEPTH_ALIASES = ("max_depth", "depth_limit", "resolution_depth", "max_resolution_depth")


def _resolve_depth(kwargs: dict[str, Any], default: int = DEFAULT_MAX_DEPTH) -> int:
    value = default
    for key in _DEPTH_ALIASES:
        if key in kwargs:
            value = kwargs.pop(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RelationError(f"max_depth must be a non-negative integer: {value!r}")
    return value


def _depth_from(explicit: int, kwargs: dict[str, Any]) -> int:
    """Pop depth aliases out of ``kwargs``; an alias wins over the explicit arg."""
    aliases = {key: kwargs.pop(key) for key in _DEPTH_ALIASES if key in kwargs}
    return _resolve_depth(aliases or {"max_depth": explicit}, DEFAULT_MAX_DEPTH)


def _resolve(
    model: AuthorizationModel,
    index: Mapping[tuple[str, str], list[Tuple]],
    user: str,
    obj: str,
    relation: str,
    depth: int,
    max_depth: int,
    visited: set[tuple[str, str, str]],
    budget: Optional[list[int]],
) -> bool:
    if depth > max_depth:
        raise ResolutionDepthExceeded(
            f"resolution depth {depth} exceeds bound {max_depth} at {obj}#{relation}"
        )
    if budget is not None:
        budget[0] -= 1
        if budget[0] < 0:
            raise ResolutionDepthExceeded("resolution step budget exceeded")
    key = (obj, relation, user)
    if key in visited:
        return False
    rewrites = model.rewrites_for_object(obj, relation)
    visited.add(key)
    try:
        # Multiple candidate rewrites (bare object ids) are OR-ed; a typed
        # object always yields exactly one.
        return any(
            _eval_rewrite(model, index, user, obj, relation, rewrite, depth, max_depth, visited, budget)
            for rewrite in rewrites
        )
    finally:
        visited.discard(key)


def _eval_rewrite(
    model: AuthorizationModel,
    index: Mapping[tuple[str, str], list[Tuple]],
    user: str,
    obj: str,
    relation: str,
    rewrite: Mapping[str, Any],
    depth: int,
    max_depth: int,
    visited: set[tuple[str, str, str]],
    budget: Optional[list[int]],
) -> bool:
    if "union" in rewrite:
        return any(
            _eval_rewrite(model, index, user, obj, relation, child, depth, max_depth, visited, budget)
            for child in rewrite["union"]
        )
    if "intersection" in rewrite:
        children = rewrite["intersection"]
        return bool(children) and all(
            _eval_rewrite(model, index, user, obj, relation, child, depth, max_depth, visited, budget)
            for child in children
        )
    if "exclusion" in rewrite:
        node = rewrite["exclusion"]
        if not _eval_rewrite(model, index, user, obj, relation, node["base"], depth, max_depth, visited, budget):
            return False
        return not _eval_rewrite(
            model, index, user, obj, relation, node["subtract"], depth, max_depth, visited, budget
        )
    if "computed_userset" in rewrite:
        return _resolve(
            model, index, user, obj, rewrite["computed_userset"],
            depth + 1, max_depth, visited, budget,
        )
    if "tuple_to_userset" in rewrite:
        node = rewrite["tuple_to_userset"]
        for item in index.get((obj, node["tupleset"]), ()):
            if item.is_userset_subject:
                continue  # a userset cannot be a tupleset target object
            if _resolve(
                model, index, user, item.subject, node["computed_userset"],
                depth + 1, max_depth, visited, budget,
            ):
                return True
        return False
    # {"this": {}} -- direct tuples on (object, relation).
    for item in index.get((obj, relation), ()):
        if item.is_userset_subject:
            if _resolve(
                model, index, user, item.subject_object, item.subject_relation,  # type: ignore[arg-type]
                depth + 1, max_depth, visited, budget,
            ):
                return True
        elif _subject_matches(item.subject, user):
            return True
    return False


def _index(tuples: Iterable[Tuple]) -> dict[tuple[str, str], list[Tuple]]:
    index: dict[tuple[str, str], list[Tuple]] = {}
    for item in tuples:
        index.setdefault((item.object, item.relation), []).append(item)
    return index


def _merged_tuples(tuples: Any, contextual: Any) -> list[Tuple]:
    merged: dict[Tuple, None] = {}
    for item in _coerce_tuples(tuples):
        merged[item] = None
    if contextual is not None:
        for item in _coerce_tuples(contextual):
            merged[item] = None
    return list(merged)


def _split_contextual(kwargs: dict[str, Any], explicit: Any) -> Any:
    contextual = explicit
    for key in ("contextual_tuples", "contextual", "extra_tuples", "ephemeral_tuples"):
        if key in kwargs:
            value = kwargs.pop(key)
            if contextual is None:
                contextual = value
    if kwargs:
        raise RelationError(f"unknown argument(s): {sorted(kwargs)}")
    return contextual


# ---------------------------------------------------------------------------
# Public operations
# ---------------------------------------------------------------------------

def check(
    model: Any,
    tuples: Any,
    user: str,
    relation: str,
    object: str,
    contextual_tuples: Any = None,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_steps: Optional[int] = None,
    **kwargs: Any,
) -> bool:
    """True iff ``user`` stands in ``relation`` to ``object`` under ``model``.

    ``tuples`` is a TupleStore or an iterable of tuples; ``contextual_tuples``
    are merged for this request only.  Resolution is cycle-safe and
    depth-bounded: exceeding ``max_depth`` (default 25) fails closed.
    """
    depth_limit = _depth_from(max_depth, kwargs)
    contextual = _split_contextual(kwargs, contextual_tuples)
    if not isinstance(user, str) or not user:
        raise RelationError("user must be a non-empty string")
    if not isinstance(relation, str) or not relation:
        raise RelationError("relation must be a non-empty string")
    if not isinstance(object, str) or not object:
        raise RelationError("object must be a non-empty string")
    resolved_model = _ensure_model(model)
    index = _index(_merged_tuples(tuples, contextual))
    budget: Optional[list[int]] = None
    if max_steps is not None:
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 0:
            raise RelationError(f"max_steps must be a non-negative integer or None: {max_steps!r}")
        budget = [max_steps]
    try:
        return _resolve(
            resolved_model, index, user, object, relation,
            0, depth_limit, set(), budget,
        )
    except ResolutionDepthExceeded:
        return False


check_relation = check


def _expand(
    model: AuthorizationModel,
    index: Mapping[tuple[str, str], list[Tuple]],
    obj: str,
    relation: str,
    depth: int,
    max_depth: int,
    path: set[tuple[str, str]],
) -> dict[str, Any]:
    node: dict[str, Any] = {"object": obj, "relation": relation}
    type_name = obj.split(":", 1)[0] if ":" in obj else None
    if type_name is not None:
        node["object_type"] = type_name
    key = (obj, relation)
    if key in path:
        node.update({"type": "cycle", "children": []})
        return node
    if depth > max_depth:
        node.update({"type": "depth_exceeded", "children": []})
        return node
    rewrites = model.rewrites_for_object(obj, relation)
    path.add(key)
    try:
        if len(rewrites) == 1:
            child = _expand_rewrite(model, index, obj, relation, rewrites[0], depth, max_depth, path)
        else:
            child = {
                "type": "union",
                "children": [
                    _expand_rewrite(model, index, obj, relation, rewrite, depth, max_depth, path)
                    for rewrite in rewrites
                ],
            }
    finally:
        path.discard(key)
    node.update(child)
    node.setdefault("object", obj)
    node.setdefault("relation", relation)
    return node


def _expand_rewrite(
    model: AuthorizationModel,
    index: Mapping[tuple[str, str], list[Tuple]],
    obj: str,
    relation: str,
    rewrite: Mapping[str, Any],
    depth: int,
    max_depth: int,
    path: set[tuple[str, str]],
) -> dict[str, Any]:
    if "union" in rewrite:
        return {
            "type": "union",
            "children": [
                _expand_rewrite(model, index, obj, relation, child, depth, max_depth, path)
                for child in rewrite["union"]
            ],
        }
    if "intersection" in rewrite:
        return {
            "type": "intersection",
            "children": [
                _expand_rewrite(model, index, obj, relation, child, depth, max_depth, path)
                for child in rewrite["intersection"]
            ],
        }
    if "exclusion" in rewrite:
        node = rewrite["exclusion"]
        base = _expand_rewrite(model, index, obj, relation, node["base"], depth, max_depth, path)
        base["role"] = "base"
        subtract = _expand_rewrite(model, index, obj, relation, node["subtract"], depth, max_depth, path)
        subtract["role"] = "subtract"
        return {"type": "exclusion", "children": [base, subtract]}
    if "computed_userset" in rewrite:
        target = rewrite["computed_userset"]
        return {
            "type": "computed_userset",
            "object": obj,
            "relation": target,
            "children": [_expand(model, index, obj, target, depth + 1, max_depth, path)],
        }
    if "tuple_to_userset" in rewrite:
        node = rewrite["tuple_to_userset"]
        children: list[dict[str, Any]] = []
        for item in index.get((obj, node["tupleset"]), ()):
            if item.is_userset_subject:
                continue
            child = _expand(
                model, index, item.subject, node["computed_userset"],
                depth + 1, max_depth, path,
            )
            child["tuple"] = str(item)
            child["tupleset"] = node["tupleset"]
            children.append(child)
        return {
            "type": "tuple_to_userset",
            "object": obj,
            "relation": relation,
            "tupleset": node["tupleset"],
            "computed_userset": node["computed_userset"],
            "children": children,
        }
    children = []
    for item in index.get((obj, relation), ()):
        if item.is_userset_subject:
            child = _expand(
                model, index, item.subject_object, item.subject_relation,  # type: ignore[arg-type]
                depth + 1, max_depth, path,
            )
            child["subject"] = item.subject
            child["via_tuple"] = str(item)
            children.append(child)
        else:
            children.append({
                "type": "direct",
                "object": obj,
                "relation": relation,
                "subject": item.subject,
                "tuple": str(item),
            })
    return {"type": "this", "object": obj, "relation": relation, "children": children}


def expand(
    model: Any,
    tuples: Any,
    object: str,
    relation: str,
    contextual_tuples: Any = None,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    **kwargs: Any,
) -> dict[str, Any]:
    """Return the derivation tree proving who stands in ``relation`` to ``object``.

    The tree is user-agnostic (as in OpenFGA's Expand): ``direct`` leaves
    name concrete subjects, userset subjects nest their own expansion, and
    cyclic or over-depth branches are marked ``cycle`` /
    ``depth_exceeded`` instead of recursing forever.
    """
    depth_limit = _depth_from(max_depth, kwargs)
    contextual = _split_contextual(kwargs, contextual_tuples)
    if not isinstance(object, str) or not object:
        raise RelationError("object must be a non-empty string")
    if not isinstance(relation, str) or not relation:
        raise RelationError("relation must be a non-empty string")
    resolved_model = _ensure_model(model)
    index = _index(_merged_tuples(tuples, contextual))
    return _expand(resolved_model, index, object, relation, 0, depth_limit, set())


expand_relation = expand


def flatten_expand(tree: Mapping[str, Any]) -> list[str]:
    """Sorted unique direct subjects named anywhere in an expand tree."""
    subjects: set[str] = set()
    stack: list[Any] = [tree]
    while stack:
        node = stack.pop()
        if not isinstance(node, Mapping):
            continue
        if node.get("type") == "direct" and isinstance(node.get("subject"), str):
            subjects.add(node["subject"])
        stack.extend(node.get("children") or ())
        for value in node.values():
            if isinstance(value, Mapping) and value.get("type") == "direct":
                stack.append(value)
    return sorted(subjects)


def _object_matches_type(obj: str, object_type: Optional[str]) -> bool:
    if not object_type:
        return True
    if ":" not in obj:
        # A bare id carries no type to disprove; include it rather than
        # silently dropping candidate objects from a bare-id store.
        return True
    return obj.split(":", 1)[0] == object_type


def list_objects(
    model: Any,
    tuples: Any,
    user: str,
    relation: str,
    object_type: str,
    contextual_tuples: Any = None,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    **kwargs: Any,
) -> list[str]:
    """Every object of ``object_type`` that ``user`` may act on via ``relation``.

    Candidates are the objects present in the tuple store (plus contextual
    tuples); each candidate is confirmed with :func:`check`, so the answer
    always agrees with forward checks.
    """
    depth_limit = _depth_from(max_depth, kwargs)
    contextual = _split_contextual(kwargs, contextual_tuples)
    if not isinstance(user, str) or not user:
        raise RelationError("user must be a non-empty string")
    if not isinstance(relation, str) or not relation:
        raise RelationError("relation must be a non-empty string")
    resolved_model = _ensure_model(model)
    all_tuples = _merged_tuples(tuples, contextual)
    candidates = sorted({
        item.object for item in all_tuples if _object_matches_type(item.object, object_type)
    })
    index = _index(all_tuples)
    granted: list[str] = []
    for obj in candidates:
        try:
            allowed = _resolve(resolved_model, index, user, obj, relation, 0, depth_limit, set(), None)
        except ResolutionDepthExceeded:
            allowed = False
        if allowed:
            granted.append(obj)
    return granted


list_objects_for_user = list_objects


def list_users(
    model: Any,
    tuples: Any,
    object: str,
    relation: str,
    contextual_tuples: Any = None,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    **kwargs: Any,
) -> list[str]:
    """Every concrete principal standing in ``relation`` to ``object``.

    The inverse of :func:`list_objects`: candidate principals are the
    non-userset subjects in the store, each confirmed with :func:`check`
    (so intersection/exclusion semantics are honoured exactly).
    """
    depth_limit = _depth_from(max_depth, kwargs)
    contextual = _split_contextual(kwargs, contextual_tuples)
    resolved_model = _ensure_model(model)
    all_tuples = _merged_tuples(tuples, contextual)
    candidates = sorted({
        item.subject for item in all_tuples
        if not item.is_userset_subject and not item.is_wildcard_subject
    })
    index = _index(all_tuples)
    granted: list[str] = []
    for candidate in candidates:
        try:
            allowed = _resolve(
                resolved_model, index, candidate, object, relation, 0, depth_limit, set(), None
            )
        except ResolutionDepthExceeded:
            allowed = False
        if allowed:
            granted.append(candidate)
    return granted
