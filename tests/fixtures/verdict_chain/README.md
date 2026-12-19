# Verdict chain fixture

`bundle.json` is a deterministic end-to-end chain built from the allow-call
fixture in `tests/test_verdict_chain.py` (manifest signed with the test-only
HMAC key in `bundle.key.txt`, fixed clock `1800000000`). The test suite rebuilds
it byte-for-byte, so a schema or canonicalisation change that would break an
existing bundle fails loudly.

Verify offline:

    python3 tools/lokahi_verdict_chain.py verify-chain \
        tests/fixtures/verdict_chain/bundle.json \
        --key-file tests/fixtures/verdict_chain/bundle.key.txt
