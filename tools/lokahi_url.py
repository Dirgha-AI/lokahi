# -*- coding: utf-8 -*-
"""Scheme-checked outbound HTTP for the modules that call urllib.

Every outbound request goes through :func:`open_http`, which accepts only
``http://`` and ``https://`` URLs (or a ``urllib.request.Request`` whose URL
uses one of those schemes). ``file://`` and custom schemes are refused before
``urlopen`` is called: that allowlist is the mitigation bandit's B310 asks
for, and it is enforced in one place instead of at each call site.

Standard library only.
"""
from __future__ import annotations

import urllib.parse
import urllib.request
from typing import Any, Optional


class UrlSchemeError(ValueError):
    """The URL is not an http(s) URL and will not be opened."""


def require_http_url(url: Any) -> str:
    """Return ``url`` when it is an absolute http(s) URL, else raise."""
    if not isinstance(url, str):
        raise UrlSchemeError(f"URL must be a string, got {type(url).__name__}")
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise UrlSchemeError(
            f"unsupported URL scheme {parsed.scheme!r}; only http:// and https:// are allowed"
        )
    if not parsed.netloc:
        raise UrlSchemeError(f"URL has no host: {url!r}")
    return url


def open_http(target: Any, timeout: Optional[float] = None):
    """``urllib.request.urlopen`` restricted to http(s) URLs."""
    if isinstance(target, urllib.request.Request):
        require_http_url(target.full_url)
    else:
        require_http_url(target)
    return urllib.request.urlopen(target, timeout=timeout)  # nosec B310 - scheme allowlist enforced above
