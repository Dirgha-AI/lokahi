# -*- coding: utf-8 -*-
"""Credential injection broker for tool arguments (G-39).

An agent tool call often needs a credential the agent itself should never
hold. This module resolves ``cred://<name>`` references at the execution
boundary and returns the resolved arguments together with an audit record
that carries the credential name, the backend, and a SHA-256 fingerprint of
the value — never the secret. Backends are pluggable:

* :class:`StaticCredentialBackend` — an in-memory mapping (tests, small hosts).
* :class:`FileCredentialBackend` — a JSON object on disk (mode 0600).
* :class:`CommandCredentialBackend` — a bounded argv command that prints the
  JSON mapping on stdout (an OS keychain or vault CLI wrapper).
* :class:`VaultCredentialBackend` — a Vault KV v2 HTTP read
  (``GET <address>/v1/<mount>/data/<name>``) with the token read from a file,
  never from an environment variable or the request.

Failures are named and fail closed: an unresolved reference raises
:class:`CredentialError` with a ``code`` and the caller must refuse the call.
Secrets never appear in exceptions, audit records or ``repr`` of a result.
The broker is stdlib-only and adds no runtime dependency.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Optional

__all__ = [
    "CredentialError",
    "CREDENTIAL_REF_PREFIX",
    "StaticCredentialBackend",
    "FileCredentialBackend",
    "CommandCredentialBackend",
    "VaultCredentialBackend",
    "CredentialBroker",
    "credential_references",
    "redact_secrets",
    "secret_fingerprint",
]

CREDENTIAL_REF_PREFIX = "cred://"
_ALLOWED_NAME = re.compile(r"^[A-Za-z0-9._:/-]+$")
_MAX_SECRET_BYTES = 1024 * 1024


class CredentialError(ValueError):
    """A credential reference or backend failed. ``code`` names the reason."""

    def __init__(self, message: str, code: str = "credential_error") -> None:
        super().__init__(message)
        self.code = code


def secret_fingerprint(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _validate_name(name: Any) -> str:
    if not isinstance(name, str) or not name or not _ALLOWED_NAME.match(name):
        raise CredentialError("credential name is invalid", "credential_name_invalid")
    if ".." in name.split("/"):
        raise CredentialError("credential name may not contain '..'", "credential_name_invalid")
    return name


def _is_reference(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(CREDENTIAL_REF_PREFIX)


def _reference_name(value: str) -> str:
    name = value[len(CREDENTIAL_REF_PREFIX):]
    if not name or _is_reference(name) or "${" in name:
        raise CredentialError("credential reference is malformed", "credential_ref_invalid")
    return _validate_name(name)


def credential_references(value: Any) -> list[str]:
    """Return every ``cred://<name>`` referenced from a JSON-like value."""
    found: list[str] = []

    def walk(node: Any) -> None:
        if _is_reference(node):
            found.append(_reference_name(node))
        elif isinstance(node, Mapping):
            for item in node.values():
                walk(item)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(value)
    return found


def redact_secrets(text: str, secrets: list[str]) -> str:
    """Replace every known secret value in ``text`` with its fingerprint."""
    if not isinstance(text, str):
        return text
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        text = text.replace(secret, "[REDACTED:" + secret_fingerprint(secret) + "]")
    return text


class _Backend:
    label = "backend"

    def resolve(self, name: str) -> str:  # pragma: no cover - interface
        raise NotImplementedError


class StaticCredentialBackend(_Backend):
    label = "static"

    def __init__(self, values: Mapping[str, str]) -> None:
        if not isinstance(values, Mapping):
            raise CredentialError("static credentials must be a mapping", "backend_invalid")
        self._values = dict(values)

    def resolve(self, name: str) -> str:
        value = self._values.get(name)
        if not isinstance(value, str) or not value:
            raise CredentialError(f"credential {name!r} not found", "credential_not_found")
        return value


class FileCredentialBackend(_Backend):
    label = "file"

    def __init__(self, path: str) -> None:
        self.path = path

    def resolve(self, name: str) -> str:
        try:
            mode = os.stat(self.path).st_mode
            raw = open(self.path, "r", encoding="utf-8").read()
        except OSError as exc:
            raise CredentialError(f"credential file unreadable: {exc}", "backend_unavailable") from exc
        if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise CredentialError(
                "credential file must not be readable by group or others (chmod 600)",
                "credential_file_permissions",
            )
        try:
            document = json.loads(raw)
        except ValueError as exc:
            raise CredentialError("credential file is not valid JSON", "backend_invalid") from exc
        if not isinstance(document, Mapping):
            raise CredentialError("credential file must hold a JSON object", "backend_invalid")
        value = document.get(name)
        if not isinstance(value, str) or not value:
            raise CredentialError(f"credential {name!r} not found", "credential_not_found")
        return value


class CommandCredentialBackend(_Backend):
    label = "command"

    def __init__(self, argv: list[str], *, timeout_s: float = 10.0) -> None:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise CredentialError("command backend needs a non-empty argv list", "backend_invalid")
        self.argv = list(argv)
        self.timeout_s = timeout_s

    def resolve(self, name: str) -> str:
        try:
            proc = subprocess.run(
                self.argv + [name], capture_output=True, timeout=self.timeout_s, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise CredentialError(f"credential command failed: {type(exc).__name__}", "backend_unavailable") from exc
        if proc.returncode != 0:
            raise CredentialError(
                f"credential command exited {proc.returncode}", "backend_unavailable",
            )
        if len(proc.stdout) > _MAX_SECRET_BYTES:
            raise CredentialError("credential command output is too large", "backend_invalid")
        try:
            document = json.loads(proc.stdout.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise CredentialError("credential command output is not JSON", "backend_invalid") from exc
        if isinstance(document, Mapping):
            value = document.get(name)
        elif isinstance(document, str):
            value = document
        else:
            value = None
        if not isinstance(value, str) or not value:
            raise CredentialError(f"credential {name!r} not found", "credential_not_found")
        return value


class VaultCredentialBackend(_Backend):
    """HashiCorp Vault KV v2 read; the token is read from a file, never env."""

    label = "vault"

    def __init__(
        self,
        address: str,
        token_file: str,
        *,
        mount: str = "secret",
        timeout_s: float = 5.0,
        opener: Optional[Callable[..., Any]] = None,
    ) -> None:
        if not isinstance(address, str) or not address.startswith(("http://", "https://")):
            raise CredentialError("vault address must be an http(s) URL", "backend_invalid")
        self.address = address.rstrip("/")
        self.token_file = token_file
        self.mount = mount.strip("/")
        self.timeout_s = timeout_s
        self._opener = opener or urllib.request.urlopen

    def _token(self) -> str:
        try:
            return open(self.token_file, "r", encoding="utf-8").read().strip()
        except OSError as exc:
            raise CredentialError("vault token file unreadable", "backend_unavailable") from exc

    def resolve(self, name: str) -> str:
        token = self._token()
        if not token:
            raise CredentialError("vault token is empty", "backend_unavailable")
        url = f"{self.address}/v1/{self.mount}/data/{urllib.parse.quote(name)}"
        request = urllib.request.Request(url, headers={"X-Vault-Token": token})
        try:
            with self._opener(request, timeout=self.timeout_s) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            status = getattr(exc, "code", 0)
            raise CredentialError(
                f"vault read failed with HTTP {status}", "credential_not_found" if status == 404 else "backend_unavailable",
            ) from exc
        except Exception as exc:  # noqa: BLE001 - any transport failure is a refusal
            raise CredentialError("vault read failed", "backend_unavailable") from exc
        data = payload.get("data") if isinstance(payload, Mapping) else None
        inner = data.get("data") if isinstance(data, Mapping) else data
        value = inner.get(name) if isinstance(inner, Mapping) else None
        if not isinstance(value, str) or not value:
            value = inner.get("value") if isinstance(inner, Mapping) else None
        if not isinstance(value, str) or not value:
            raise CredentialError(f"credential {name!r} not in vault record", "credential_not_found")
        return value


class CredentialBroker:
    """Resolve ``cred://`` references against one backend and audit the result."""

    def __init__(self, backend: _Backend) -> None:
        if not hasattr(backend, "resolve"):
            raise CredentialError("backend must implement resolve(name)", "backend_invalid")
        self.backend = backend

    def resolve_reference(self, reference: str) -> str:
        if not _is_reference(reference):
            raise CredentialError("not a credential reference", "credential_ref_invalid")
        return self.backend.resolve(_reference_name(reference))

    def inject(self, arguments: Any) -> tuple[Any, list[dict[str, str]]]:
        """Return ``(resolved_arguments, audit_records)``.

        Every exact ``cred://<name>`` string is replaced by the backend value.
        References inside a larger string are refused: a partial substitution
        would put the secret into a composite value. The audit record holds
        the credential name, backend label and fingerprint — never the secret.
        """
        records: list[dict[str, str]] = []

        def walk(node: Any) -> Any:
            if _is_reference(node):
                name = _reference_name(node)
                secret = self.backend.resolve(name)
                records.append({
                    "credential": name,
                    "backend": getattr(self.backend, "label", "backend"),
                    "fingerprint": secret_fingerprint(secret),
                })
                return secret
            if isinstance(node, Mapping):
                return {key: walk(value) for key, value in node.items()}
            if isinstance(node, list):
                return [walk(value) for value in node]
            if isinstance(node, str) and CREDENTIAL_REF_PREFIX in node:
                raise CredentialError(
                    "a credential reference must be the whole argument value",
                    "credential_ref_embedded",
                )
            return node

        resolved = walk(arguments)
        return resolved, records

    def __repr__(self) -> str:  # never includes secrets
        return f"CredentialBroker(backend={getattr(self.backend, 'label', 'backend')!r})"
