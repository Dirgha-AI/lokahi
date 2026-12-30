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


def _read_owner_only_file(path: str, *, label: str, permission_code: str) -> str:
    """Open one regular owner-only file via a descriptor and bounded read."""
    if not isinstance(path, str) or not path:
        raise CredentialError(f"{label} path must be a non-empty string", "backend_invalid")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise CredentialError(f"{label} unreadable", "backend_unavailable") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialError(f"{label} must be a regular file", "backend_invalid")
        if os.name == "posix" and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise CredentialError(
                f"{label} must not be readable by group or others (chmod 600)",
                permission_code,
            )
        chunks = []
        remaining = _MAX_SECRET_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > _MAX_SECRET_BYTES:
        raise CredentialError(f"{label} is too large", "backend_invalid")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CredentialError(f"{label} is not UTF-8", "backend_invalid") from exc


class CredentialError(ValueError):
    """A credential reference or backend failed. ``code`` names the reason."""

    def __init__(self, message: str, code: str = "credential_error") -> None:
        super().__init__(message)
        self.code = code


def secret_fingerprint(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _validate_name(name: Any) -> str:
    if not isinstance(name, str) or not name or not _ALLOWED_NAME.fullmatch(name):
        raise CredentialError("credential name is invalid", "credential_name_invalid")
    if name.startswith("-") or any(part.startswith("-") for part in name.split("/")):
        raise CredentialError("credential name may not start with '-'", "credential_name_invalid")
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
        name = _validate_name(name)
        raw = _read_owner_only_file(
            self.path, label="credential file", permission_code="credential_file_permissions",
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
        name = _validate_name(name)
        try:
            proc = subprocess.run(
                self.argv + ["--", name], capture_output=True, timeout=self.timeout_s, check=False,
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _is_loopback(host: Optional[str]) -> bool:
    return host in ("localhost", "127.0.0.1", "::1")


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
        if not isinstance(address, str):
            raise CredentialError("vault address must be a URL string", "backend_invalid")
        parsed = urllib.parse.urlparse(address)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise CredentialError("vault address must be an http(s) URL", "backend_invalid")
        if parsed.scheme != "https" and not _is_loopback(parsed.hostname):
            raise CredentialError(
                "vault address must use https (http is only allowed for loopback)",
                "backend_insecure_address",
            )
        if parsed.username or parsed.password:
            raise CredentialError(
                "vault address must not embed credentials", "backend_invalid",
            )
        self.address = address.rstrip("/")
        self.token_file = token_file
        self.mount = mount.strip("/")
        self.timeout_s = timeout_s
        if opener is not None:
            self._opener = opener
        else:
            self._opener = urllib.request.build_opener(_NoRedirectHandler()).open

    def _token(self) -> str:
        return _read_owner_only_file(
            self.token_file, label="vault token file", permission_code="token_file_permissions",
        ).strip()

    def resolve(self, name: str) -> str:
        name = _validate_name(name)
        token = self._token()
        if not token:
            raise CredentialError("vault token is empty", "backend_unavailable")
        url = f"{self.address}/v1/{self.mount}/data/{urllib.parse.quote(name)}"
        request = urllib.request.Request(url, headers={"X-Vault-Token": token})
        try:
            with self._opener(request, timeout=self.timeout_s) as response:
                raw = response.read(_MAX_SECRET_BYTES + 1)
            if len(raw) > _MAX_SECRET_BYTES:
                raise CredentialError("vault response is too large", "backend_invalid")
            payload = json.loads(raw.decode("utf-8"))
        except CredentialError:
            raise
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

        def check_embedded(node: Any) -> Any:
            if isinstance(node, str) and CREDENTIAL_REF_PREFIX in node:
                raise CredentialError(
                    "a credential reference must be the whole argument value",
                    "credential_ref_embedded",
                )
            return node

        def walk(node: Any, *, allow_ref: bool = True) -> Any:
            if allow_ref and _is_reference(node):
                name = _reference_name(node)
                secret = self.backend.resolve(name)
                records.append({
                    "credential": name,
                    "backend": getattr(self.backend, "label", "backend"),
                    "fingerprint": secret_fingerprint(secret),
                })
                return secret
            if isinstance(node, Mapping):
                out = {}
                for key, value in node.items():
                    if isinstance(key, str) and CREDENTIAL_REF_PREFIX in key:
                        raise CredentialError(
                            "a credential reference may not be a mapping key",
                            "credential_ref_embedded",
                        )
                    out[key] = walk(value)
                return out
            if isinstance(node, (list, tuple)):
                return type(node)(walk(value) for value in node)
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
