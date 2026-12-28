# -*- coding: utf-8 -*-
"""Hardened XML parsing for the places Lokahi reads XML (URDF, JUnit reports).

``defusedxml`` (the optional ``xml`` extra) is used when it is installed. When
it is not, the stdlib parser is used only after the document is refused if it
declares a DOCTYPE or ENTITY — the XXE and entity-expansion vectors — so the
fallback never parses a document that can expand entities or fetch external
resources. A malformed document still raises the parser's ``ParseError``; a
refused declaration raises :class:`XmlRefusedError`.

Standard library only; ``defusedxml`` is optional.
"""
from __future__ import annotations

import re

try:
    from defusedxml import ElementTree as _ElementTree
    from defusedxml.common import DefusedXmlException as _DefusedXmlException

    DEFUSED = True
except ImportError:  # pragma: no cover - exercised when the xml extra is absent
    import xml.etree.ElementTree as _ElementTree  # nosec B405 - fallback guarded by the DTD/ENTITY refusal below

    class _DefusedXmlException(ValueError):
        pass

    DEFUSED = False

ParseError = _ElementTree.ParseError
_FORBIDDEN_DECLARATION = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class XmlRefusedError(ValueError):
    """The document declares a DTD or entity and is refused unparsed."""


def _refuse_declarations(document: object) -> None:
    if isinstance(document, bytes):
        if b"\x00" in document:
            raise XmlRefusedError("XML with NUL bytes (UTF-16/UTF-32 encoding) is refused")
        text = document.decode("utf-8", errors="replace")
    elif isinstance(document, str):
        text = document
    else:
        raise XmlRefusedError(f"XML document must be str or bytes, got {type(document).__name__}")
    if "\x00" in text:
        raise XmlRefusedError("XML with NUL characters is refused")
    if _FORBIDDEN_DECLARATION.search(text):
        raise XmlRefusedError("XML with a DOCTYPE or ENTITY declaration is refused")


def fromstring(document: object):
    """Parse an XML string or bytes with DTD/entity declarations refused."""
    _refuse_declarations(document)
    try:
        return _ElementTree.fromstring(document)  # nosec B314 - defusedxml when installed; stdlib only after the DTD/ENTITY refusal
    except _DefusedXmlException as exc:
        raise XmlRefusedError(f"XML refused: {exc}") from exc


def parse(path: str):
    """Parse an XML file and return its root element, with DTD/entity declarations refused."""
    with open(path, "rb") as handle:
        return fromstring(handle.read())
