#!/usr/bin/env python3
"""Tests for RFC 3339 timestamp parsing on Python 3.10 and newer."""

from __future__ import annotations

import re
import sys
import unittest
from datetime import datetime as _real_datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
WITNESS = TOOLS / "witness"
import os as _os
_os.environ["PYTHONPATH"] = str(TOOLS) + (_os.pathsep + _os.environ["PYTHONPATH"] if _os.environ.get("PYTHONPATH") else "")
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness.attestation import AttestationError, timestamp_to_unix, validate_timestamp  # noqa: E402
from witness.attestation.sigstore import _parse_time  # noqa: E402
from witness.attestation.timestamps import parse_rfc3339  # noqa: E402
from witness.attestation.tuf import _parse_tuf_timestamp  # noqa: E402


class _Python310Datetime:
    """Emulates Python 3.10's stricter datetime.fromisoformat."""

    @staticmethod
    def fromisoformat(value):
        if value.endswith(("Z", "z")):
            raise ValueError("Invalid isoformat string: %r" % value)
        match = re.search(r"\.(\d+)", value)
        if match and len(match.group(1)) not in (3, 6):
            raise ValueError("Invalid isoformat string: %r" % value)
        return _real_datetime.fromisoformat(value)


class ParseRfc3339Test(unittest.TestCase):
    def test_fractional_seconds_any_length(self):
        cases = (
            ("2026-12-27T11:00:00Z", 0),
            ("2026-12-27T11:00:00.52Z", 520000),
            ("2026-12-27T11:00:00.5Z", 500000),
            ("2026-12-27T11:00:00.520Z", 520000),
            ("2026-12-27T11:00:00.99008Z", 990080),
            ("2026-12-27T11:00:00.123456Z", 123456),
            ("2026-12-27T11:00:00.1234567Z", 123456),
            ("2026-12-27T11:00:00.123456789Z", 123456),
        )
        for value, microsecond in cases:
            with self.subTest(value=value):
                self.assertEqual(parse_rfc3339(value).microsecond, microsecond)

    def test_offsets_and_lowercase_separators(self):
        parsed = parse_rfc3339("2021-12-18t13:28:12.99008-06:00")
        self.assertEqual(parsed.microsecond, 990080)
        self.assertEqual(int(parsed.timestamp()), 1639855692)
        self.assertEqual(parse_rfc3339("2026-12-27T11:00:00.52z").microsecond, 520000)

    def test_python310_strictness_is_emulated(self):
        with mock.patch("witness.attestation.timestamps.datetime", _Python310Datetime):
            with self.assertRaises(ValueError):
                _Python310Datetime.fromisoformat("2026-12-27T11:00:00.52+00:00")
            self.assertEqual(parse_rfc3339("2026-12-27T11:00:00.52Z").microsecond, 520000)
            self.assertEqual(parse_rfc3339("2021-12-18T13:28:12.99008-06:00").microsecond, 990080)
            self.assertEqual(parse_rfc3339("2026-12-27T11:00:00.1234567Z").microsecond, 123456)

    def test_statement_timestamps_under_python310_rules(self):
        with mock.patch("witness.attestation.timestamps.datetime", _Python310Datetime):
            self.assertEqual(validate_timestamp("2026-12-27T11:00:00.52Z"), "2026-12-27T11:00:00.52Z")
            self.assertEqual(timestamp_to_unix("2026-12-27T11:00:00.52Z"), 1798369200)
            self.assertEqual(timestamp_to_unix("2026-12-27T11:00:00.99008Z"), 1798369200)
            with self.assertRaises(AttestationError):
                validate_timestamp("2026-12-27T11:00:00.52")

    def test_tuf_and_sigstore_timestamps_under_python310_rules(self):
        with mock.patch("witness.attestation.timestamps.datetime", _Python310Datetime):
            value, unix = _parse_tuf_timestamp("2021-12-18T13:28:12.99008-06:00", "expires")
            self.assertEqual(value, "2021-12-18T13:28:12.99008-06:00")
            self.assertEqual(unix, 1639855692)
            self.assertEqual(_parse_time("2026-12-27T11:00:00.52Z", "integratedTime"), 1798369200)
            with self.assertRaises(AttestationError):
                _parse_tuf_timestamp("2021-12-18T13:28:12.99008", "expires")


if __name__ == "__main__":
    unittest.main()
