# Contributing to Lokahi

Thanks for helping. Lokahi is a deterministic, fail-closed policy engine, so the
bar for a change is that the code, the tests and the documentation agree.

## Setup

Python 3.10 or newer.

```bash
git clone https://github.com/Dirgha-AI/lokahi.git
cd lokahi

pip install "lokahi[signatures]"     # Ed25519 signing, approval and consent path
# or, for the zero-dependency core only:
pip install lokahi
```

For the WebAssembly pre-flight you also need a Rust toolchain:

```bash
rustup target add wasm32-unknown-unknown
(cd tools/wasm_preflight && cargo build --target wasm32-unknown-unknown --release)
```

## Run the tests

CI installs `pytest`, `cryptography`, `wasmtime`, `numpy` and `hypothesis`, then runs:

```bash
python -m pytest tests -q
```

A green run has no failures; the exact collected/passed/skipped counts live in
the generated [`STATUS.md`](STATUS.md), because they change with the tree and
with what the box has installed. CI asserts a minimum collected count before it
runs the suite, so a test file that disappears fails the job. Skips are
conditional on optional modules (`cryptography`, `lokahi_consent`,
`lokahi_failsecure`/`lokahi_webxr`) or the compiled WASM module, and each one
names its reason.

## What a change needs

1. **A test that fails before the change.** Every behavior change, and every bug
   fix, arrives with a test that reproduces the old behavior.
2. **Documentation that matches the code.** If a claim in `README.md` or
   `docs/` no longer matches the implementation, fix the claim in the same
   change. Do not let a number drift.
3. **No new runtime dependency in the core.** `dependencies = []` in
   `pyproject.toml` is deliberate. Optional paths go behind an extra.
4. **Fail closed.** A missing key, an expired window or an unreadable value must
   refuse the action, never allow it.

## Pull requests

Open a pull request against `main`. Describe what the change does and how you
verified it (the command and its output). Keep the diff focused.

There is no CLA file in this repository today. Contributions are accepted under
the project's [Apache-2.0 License](LICENSE); by opening a pull request you agree
your contribution may be distributed under that license.

## Questions

Email [`hello@dirgha.ai`](mailto:hello@dirgha.ai). For a security issue, do not
open a public issue — see [`SECURITY.md`](SECURITY.md).
