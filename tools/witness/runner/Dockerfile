# Dirgha Witness replay harness — runs the recorded trace's rule evaluation with no
# network and no writable mounts, so the harness is the image, not the host.
#
# Build context is tools/witness (the folded lokahi.witness package):
#   docker build -f tools/witness/runner/Dockerfile -t dirgha-witness-replay:verify tools/witness
#
# The base image MUST be pinned by digest before production use; a mutable tag
# would let the harness change silently between epochs. The production line
# looks like:  FROM <base>@sha256:<digest>
# To produce the digest:
#   docker pull python:3.11-slim
#   docker image inspect --format '{{index .RepoDigests 0}}' python:3.11-slim
# then replace the FROM line below with python:3.11-slim@sha256:<digest>.
# run_replay.py refuses any image reference without @sha256:, so an unpinned
# Dockerfile alone cannot reach production.
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /dirgha-witness
COPY __init__.py witness/__init__.py
COPY verifier/ witness/verifier/
COPY schemas/ witness/schemas/
COPY runner/ witness/runner/
# policy/ is the isolated worker's code (policy/worker.py imports
# policy.bundle + policy.engine, which import verifier.verify_witness);
# it runs in this image under `python3 -S` exactly as on the host, so the
# worker-in-container parity gate exercises the same entrypoint.
COPY policy/ witness/policy/

# --no-cache-dir keeps no wheel cache in the image; the import checks fail
# the build early if a dependency is missing at runtime. The second check
# imports the isolated worker under the exact conditions it runs — `python3 -S`
# (no site-packages) with PYTHONPATH=/dirgha-witness, mirroring policy.worker's
# _child_argv/_child_env — so a missing COPY or a bad relative import in
# policy/ fails the build instead of only failing at runtime. The worker
# chain (witness.policy.worker -> witness.policy.bundle/engine ->
# witness.verifier.verify_witness.canonicalise) is stdlib-only at import time:
# verifier's third-party loaders are lazy and bundle.rehydrate binds the
# parent-supplied digest, so no third-party package is needed under -S.
RUN pip install --no-cache-dir "blake3==1.0.11" "cryptography==50.0.2" "jsonschema==4.26.0" \
    && python3 -c "import blake3, cryptography, jsonschema" \
    && PYTHONPATH=/dirgha-witness python3 -S -c "import witness.policy.worker"

# Drop to the unprivileged nobody UID/GID; run_replay.py passes the same IDs.
USER 65534:65534

# HEALTHCHECK is omitted deliberately: there is no long-lived process to probe.

# No network, read-only scenario mount, no capabilities: the miner supplies the
# scenario, nothing in it can fetch code or data at replay time.
CMD ["python3", "/dirgha-witness/witness/runner/replay_entrypoint.py", "/scenario.json"]
