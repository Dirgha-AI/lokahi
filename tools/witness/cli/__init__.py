#!/usr/bin/env python3
"""Command-line front ends for Dirgha Witness (folded into lokahi.witness).

Verbs: ``witness`` (verify, replay, ledger, monitor), ``anchor``, ``attest``,
``verify``, ``inspect``, ``layout``, ``run``, ``record``, ``sign``, ``trust``,
``conformance`` and ``version``. ``lokahi-witness --help`` lists them.
"""

from __future__ import annotations

import lokahi as _lokahi

__version__ = _lokahi.__version__
