"""Regression tests for the issue #19 SAST hardening.

`tools/lokahi_xml.py` refuses DTD/entity declarations before parsing and uses
`defusedxml` when the optional `xml` extra is installed; `tools/lokahi_url.py`
allows only http(s) URLs before calling `urlopen`.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

import lokahi_url  # noqa: E402
import lokahi_xml  # noqa: E402
from vla.kinematics import KinematicsError, UrdfChain  # noqa: E402


def test_xml_parses_a_benign_document():
    root = lokahi_xml.fromstring("<robot name='arm'><link name='base'/></robot>")
    assert root.tag == "robot"
    assert root.find("link").get("name") == "base"


def test_xml_refuses_doctype_and_entity_declarations():
    billion_laughs = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        "<robot>&lol2;</robot>"
    )
    with pytest.raises(lokahi_xml.XmlRefusedError):
        lokahi_xml.fromstring(billion_laughs)
    with pytest.raises(lokahi_xml.XmlRefusedError):
        lokahi_xml.fromstring(b"<!ENTITY xxe SYSTEM 'file:///etc/passwd'><robot/>")


def test_xml_refuses_utf16_encoded_doctype():
    document = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE robot [<!ENTITY x "y">]><robot>&x;</robot>'
    with pytest.raises(lokahi_xml.XmlRefusedError):
        lokahi_xml.fromstring(document.encode("utf-16"))


def test_xml_malformed_document_raises_parse_error():
    with pytest.raises(lokahi_xml.ParseError):
        lokahi_xml.fromstring("<robot><joint")


def test_xml_parse_returns_the_root_element(tmp_path):
    path = tmp_path / "doc.xml"
    path.write_text("<robot><link name='tool'/></robot>", encoding="utf-8")
    root = lokahi_xml.parse(str(path))
    assert root.tag == "robot"


def test_urdf_with_a_doctype_is_refused():
    with pytest.raises(KinematicsError):
        UrdfChain.from_urdf('<!DOCTYPE robot [<!ENTITY x "y">]><robot>&x;</robot>')


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8787/healthz",
    "https://example.com/path?q=1",
])
def test_http_urls_are_accepted(url):
    assert lokahi_url.require_http_url(url) == url


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "ftp://example.com/x",
    "javascript:alert(1)",
    "data:text/plain,hi",
    "http://",
    "/relative/path",
    "",
    None,
    123,
])
def test_non_http_urls_are_refused(url):
    with pytest.raises(lokahi_url.UrlSchemeError):
        lokahi_url.require_http_url(url)


def test_open_http_refuses_before_calling_urlopen(monkeypatch):
    called = []

    def fake_urlopen(*args, **kwargs):  # pragma: no cover - must not run
        called.append((args, kwargs))
        raise AssertionError("urlopen must not be called for a refused scheme")

    monkeypatch.setattr(lokahi_url.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(lokahi_url.UrlSchemeError):
        lokahi_url.open_http("file:///etc/passwd", timeout=1)
    assert called == []


def test_open_http_accepts_a_request_with_an_http_url(monkeypatch):
    seen = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(target, timeout=None):
        seen.append((target.full_url, timeout))
        return Response()

    monkeypatch.setattr(lokahi_url.urllib.request, "urlopen", fake_urlopen)
    request = lokahi_url.urllib.request.Request("https://example.com/x", data=b"{}")
    with lokahi_url.open_http(request, timeout=3) as response:
        assert response is not None
    assert seen == [("https://example.com/x", 3)]
