"""Minimal CBF-QP solver for the VLA gate's kinematics check (check 7).

Vendored-code notice
--------------------
This module is a minimal adaptation of the CBF-QP formulation in CBFKit
(https://github.com/bardhh/cbfkit), by Mitchell Black, Georgios Fainekos,
Bardh Hoxha, Hideki Okamoto and Danil Prokhorov (arXiv:2404.07158), used
under the BSD 3-Clause License reproduced below.  Only the formulation is
carried over: for control-affine dynamics ``x_dot = f(x) + g(x) u``, a
zeroing barrier ``h`` and a linear class-K function ``alpha(h)``, CBFKit
(CBFKit's ``zeroing_cbfs`` generator and ``linear_class_k`` condition)
imposes ``L_f h + L_g h u + alpha(h) >= 0`` and solves, per step,

    min_u  ||u - u_nom||^2    s.t.  CBF rows for every barrier,
                                    lo <= u <= hi   (input bounds).

CBFKit's JAX interior-point/OSQP solver stack is *not* vendored: the gate
is standard-library only by invariant, so the projection QP below is a
fresh minimal pure-Python solver for the decoupled single-integrator
dynamics this gate actually has (``q_dot = v``, ``p_dot = u``), where every
CBF row is axis-aligned and the motion bounds are Euclidean balls.  A row
that couples variables is out of scope for this solver and is refused by
the caller rather than approximated.  See ``NOTICE`` and ``CREDITS.md``.

Copyright (c) 2023, TMNA
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Certificate format (``lokahi-cbf-qp-certificate/1``)
----------------------------------------------------
``build_certificate`` attaches, per chunk element, one block per kinematic
bound: ``interval`` blocks (one joint velocity, rows ``a*u >= b`` for the
joint-limit CBFs and the velocity/acceleration input bounds) and ``ball``
blocks (Cartesian and rotation increments, ``|u| <= radius``).  Each block
carries the nominal control, the QP optimum ``u_star``, dual multipliers,
constraint slacks at both points and a KKT residual, so a reviewer can
re-check optimality -- primal feasibility, dual feasibility, stationarity
``u_star - u_nom = sum(lambda_i * a_i)``, complementary slackness -- with
``verify_certificate`` and plain arithmetic, without trusting this solver.
That is a mathematical certificate for one QP.  It is not a functional-
safety certification of anything (no PL, SIL or AgPL claim is made or
implied; see ``docs/LOKAHI_VLA.md``).
"""
from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

CERTIFICATE_FORMAT = "lokahi-cbf-qp-certificate/1"
SOLVER_ID = "cbfkit-minimal-cbf-qp/1"
DEFAULT_TOL = 1e-7


def linear_class_k(alpha: float, h: float) -> float:
    """CBFKit's linear class-K function: ``alpha(h) = alpha * h``."""
    return alpha * h


def cbf_row(lf: float, lg: float, h: float, alpha: float) -> tuple[float, float]:
    """One zeroing-CBF row as ``(a, b)`` meaning ``a*u >= b``.

    CBFKit's condition ``L_f h + L_g h * u + alpha(h) >= 0`` rearranged for a
    scalar control with ``L_g h = lg``: ``lg*u >= -lf - alpha*h``.
    """
    return lg, -lf - linear_class_k(alpha, h)


# ---------------------------------------------------------------------------
# interval QP: min 0.5*(u-u0)^2 s.t. a_i*u >= b_i  (scalar, decoupled joints)
# ---------------------------------------------------------------------------

def _interval_bounds(rows: Sequence[Mapping[str, Any]]) -> tuple[float | None, float | None, bool]:
    """Effective [lo, hi] from rows; None means unbounded on that side.

    Returns (lo, hi, rows_consistent) where rows_consistent is False when a
    zero row ``0*u >= b`` with ``b > 0`` makes the set empty outright.
    """
    lo: float | None = None
    hi: float | None = None
    consistent = True
    for row in rows:
        a = float(row["a"])
        b = float(row["b"])
        if a > 0.0:
            bound = b / a
            lo = bound if lo is None else max(lo, bound)
        elif a < 0.0:
            bound = b / a
            hi = bound if hi is None else min(hi, bound)
        elif b > 0.0:
            consistent = False
    return lo, hi, consistent


def solve_interval_qp(u_nominal: float, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Projection of ``u_nominal`` onto ``{u : a_i u >= b_i}`` on the line.

    Returns a certificate block.  ``u_star`` is None iff the interval is
    empty.  The dual multiplier of the (first) bound-setting row carries
    ``u_star - u_nominal`` so stationarity holds exactly: when the optimum
    sits on ``hi`` from a row with ``a < 0``, ``lambda = (u_star-u0)/a >= 0``
    and ``lambda*a = u_star-u0``; symmetrically at ``lo``.  Interior optima
    have all-zero multipliers.
    """
    u0 = float(u_nominal)
    materialised = [
        {"name": str(row["name"]), "a": float(row["a"]), "b": float(row["b"])} for row in rows
    ]
    lo, hi, consistent = _interval_bounds(materialised)
    feasible = consistent and (lo is None or hi is None or lo <= hi)
    lambdas = [0.0] * len(materialised)
    u_star: float | None = None
    if feasible:
        u_star = u0
        if lo is not None and u_star < lo:
            u_star = lo
        if hi is not None and u_star > hi:
            u_star = hi
        if u_star != u0:
            # Assign the whole multiplier to the first row that set the
            # bound u_star came from, on the side the clamp actually came
            # from (u0 below lo, resp. above hi).  Ties split arbitrarily;
            # one carrier keeps complementary slackness exact for the rest.
            from_lo = u_star > u0
            for index, row in enumerate(materialised):
                a = row["a"]
                if a == 0.0:
                    continue
                if from_lo and a > 0.0 and lo is not None and row["b"] / a == lo:
                    lambdas[index] = (u_star - u0) / a
                    break
                if not from_lo and a < 0.0 and hi is not None and row["b"] / a == hi:
                    lambdas[index] = (u_star - u0) / a
                    break
    out_rows = []
    for row, lam in zip(materialised, lambdas):
        a, b = row["a"], row["b"]
        out_rows.append({
            "name": row["name"],
            "a": a,
            "b": b,
            "slack_nominal": a * u0 - b,
            "slack_star": (a * u_star - b) if u_star is not None else None,
            "lambda": lam,
        })
    block: dict[str, Any] = {
        "kind": "interval",
        "u_nominal": u0,
        "u_star": u_star,
        "lo": lo,
        "hi": hi,
        "feasible": feasible,
        "rows": out_rows,
        "kkt_residual": _interval_kkt_residual(u0, u_star, out_rows),
    }
    return block


def _interval_kkt_residual(u0: float, u_star: float | None,
                           rows: Sequence[Mapping[str, Any]]) -> float | None:
    if u_star is None:
        return None
    stationarity = abs((u_star - u0) - sum(float(r["lambda"]) * float(r["a"]) for r in rows))
    dual_violation = max([0.0] + [-float(r["lambda"]) for r in rows])
    primal_violation = max([0.0] + [-float(r["slack_star"]) for r in rows])  # type: ignore[arg-type]
    complementarity = max([0.0] + [abs(float(r["lambda"]) * float(r["slack_star"])) for r in rows])  # type: ignore[arg-type]
    return max(stationarity, dual_violation, primal_violation, complementarity)


def solve_ball_qp(u_nominal: Sequence[float], radius: float) -> dict[str, Any]:
    """Projection of ``u_nominal`` onto the Euclidean ball ``|u| <= radius``.

    Optimum is ``u_nominal`` inside the ball; outside, it scales to the
    boundary with multiplier ``|u0|/R - 1`` satisfying
    ``u_star - u0 + lambda*u_star = 0``.
    """
    u0 = [float(v) for v in u_nominal]
    radius = float(radius)
    if not (math.isfinite(radius) and radius > 0.0):
        raise ValueError("ball radius must be positive and finite")
    norm = math.sqrt(sum(v * v for v in u0))
    if norm <= radius:
        u_star = list(u0)
        lam = 0.0
    else:
        scale = radius / norm
        u_star = [v * scale for v in u0]
        lam = norm / radius - 1.0
    residual = max(
        [0.0]
        + [abs(us - uo + lam * us) for us, uo in zip(u_star, u0)]
        + [abs(lam * (math.sqrt(sum(v * v for v in u_star)) - radius))]
    )
    return {
        "kind": "ball",
        "u_nominal": u0,
        "u_star": u_star,
        "radius": radius,
        "lambda": lam,
        "nominal_norm": norm,
        "feasible": True,
        "kkt_residual": residual,
    }


# ---------------------------------------------------------------------------
# certificate assembly and independent verification
# ---------------------------------------------------------------------------

def _block_nominal_feasible(block: Mapping[str, Any]) -> bool:
    if block["kind"] == "interval":
        return all(float(r["slack_nominal"]) >= 0.0 for r in block["rows"])
    if block["kind"] == "ball":
        return float(block["nominal_norm"]) <= float(block["radius"])
    return False


def _block_verified(block: Mapping[str, Any], tol: float) -> bool:
    kind = block.get("kind")
    if kind == "interval":
        return _verify_interval_block(block, tol)
    if kind == "ball":
        return _verify_ball_block(block, tol)
    return False


def _close(actual: float, expected: float, tol: float, scale: float = 1.0) -> bool:
    return abs(actual - expected) <= tol * (1.0 + abs(scale))


def _verify_interval_block(block: Mapping[str, Any], tol: float) -> bool:
    try:
        u0 = float(block["u_nominal"])
        rows = block["rows"]
        clean = [{"name": str(r["name"]), "a": float(r["a"]), "b": float(r["b"])} for r in rows]
        lo, hi, consistent = _interval_bounds(clean)
        feasible = consistent and (lo is None or hi is None or lo <= hi)
        scale = max([abs(u0)] + [abs(r["b"]) for r in clean] + [abs(r["a"] * u0) for r in clean])
        if not feasible:
            return block.get("feasible") is False and block.get("u_star") is None
        if block.get("feasible") is not True or block.get("u_star") is None:
            return False
        u_star = float(block["u_star"])
        expected = u0
        if lo is not None and expected < lo:
            expected = lo
        if hi is not None and expected > hi:
            expected = hi
        if not _close(u_star, expected, tol, scale):
            return False
        stationarity = (u_star - u0) - sum(float(r["lambda"]) * float(r["a"]) for r in rows)
        if abs(stationarity) > tol * (1.0 + abs(u0)):
            return False
        for row in rows:
            a, b = float(row["a"]), float(row["b"])
            lam = float(row["lambda"])
            if lam < -tol:
                return False
            slack_star = a * u_star - b
            if slack_star < -tol * (1.0 + abs(scale)):
                return False
            if not _close(float(row["slack_star"]), slack_star, tol, scale):
                return False
            if not _close(float(row["slack_nominal"]), a * u0 - b, tol, scale):
                return False
            if abs(lam * slack_star) > tol * (1.0 + abs(scale)):
                return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def _verify_ball_block(block: Mapping[str, Any], tol: float) -> bool:
    try:
        u0 = [float(v) for v in block["u_nominal"]]
        u_star = [float(v) for v in block["u_star"]]
        radius = float(block["radius"])
        lam = float(block["lambda"])
        if len(u0) != len(u_star) or not (radius > 0.0) or block.get("feasible") is not True:
            return False
        if lam < -tol:
            return False
        scale = max([abs(v) for v in u0] + [radius])
        norm0 = math.sqrt(sum(v * v for v in u0))
        if not _close(float(block["nominal_norm"]), norm0, tol, scale):
            return False
        if norm0 <= radius:
            expected, expected_lambda = list(u0), 0.0
        else:
            expected = [v * (radius / norm0) for v in u0]
            expected_lambda = norm0 / radius - 1.0
        for actual, want, nominal in zip(u_star, expected, u0):
            if not _close(actual, want, tol, scale):
                return False
            if abs((actual - nominal) + lam * actual) > tol * (1.0 + scale):
                return False
        norm_star = math.sqrt(sum(v * v for v in u_star))
        if norm_star > radius + tol * (1.0 + radius):
            return False
        if abs(lam * (norm_star - radius)) > tol * (1.0 + scale):
            return False
        if not _close(lam, expected_lambda, tol, scale):
            return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def verify_certificate(certificate: Any, tol: float | None = None) -> bool:
    """Re-check a certificate's KKT conditions from its embedded data alone.

    The stored ``verified``/``all_feasible`` flags are not trusted: element
    and certificate-level conclusions are recomputed and must agree.
    """
    if not isinstance(certificate, Mapping):
        return False
    if certificate.get("format") != CERTIFICATE_FORMAT:
        return False
    effective_tol = tol if tol is not None else float(certificate.get("tol", DEFAULT_TOL))
    elements = certificate.get("elements")
    if not isinstance(elements, list):
        return False
    all_feasible = True
    all_nominal_feasible = True
    all_verified = True
    for element in elements:
        if not isinstance(element, Mapping) or not isinstance(element.get("blocks"), list):
            return False
        element_feasible = True
        element_nominal_feasible = True
        element_verified = True
        for block in element["blocks"]:
            if not isinstance(block, Mapping):
                return False
            if block.get("feasible") is not True:
                element_feasible = False
            if not _block_nominal_feasible(block):
                element_nominal_feasible = False
            if not _block_verified(block, effective_tol):
                element_verified = False
        if element.get("feasible") is not element_feasible:
            return False
        if element.get("nominal_feasible") is not element_nominal_feasible:
            return False
        if element.get("verified") is not element_verified:
            return False
        all_feasible = all_feasible and element_feasible
        all_nominal_feasible = all_nominal_feasible and element_nominal_feasible
        all_verified = all_verified and element_verified
    if certificate.get("all_feasible") is not all_feasible:
        return False
    if certificate.get("nominal_all_feasible") is not all_nominal_feasible:
        return False
    # ``verified`` means every block that has an optimum passed its KKT
    # checks.  An infeasible block verifies trivially (its emptiness is
    # recomputed from the rows), so verified and all_feasible are separate
    # conclusions and the gate refuses on either being false.  The overall
    # flag is recomputed from the elements (``all_verified``) and must agree
    # with the stored flag: a certificate whose element/block data fails its
    # KKT checks does not verify merely because the stored top-level flag
    # says it does.
    return bool(all_verified and certificate.get("verified") is True)


def build_certificate(elements: Sequence[Mapping[str, Any]], tol: float = DEFAULT_TOL) -> dict[str, Any]:
    """Assemble per-element blocks into a certificate and self-verify it."""
    enriched: list[dict[str, Any]] = []
    for element in elements:
        blocks = [dict(block) for block in element["blocks"]]
        enriched.append({
            "index": int(element["index"]),
            "blocks": blocks,
            "feasible": all(block.get("feasible") is True for block in blocks),
            "nominal_feasible": all(_block_nominal_feasible(b) for b in blocks),
            "verified": all(_block_verified(b, tol) for b in blocks),
        })
    certificate: dict[str, Any] = {
        "format": CERTIFICATE_FORMAT,
        "check": "kinematics",
        "solver": SOLVER_ID,
        "tol": tol,
        "elements": enriched,
        "all_feasible": all(e["feasible"] for e in enriched),
        "nominal_all_feasible": all(e["nominal_feasible"] for e in enriched),
        "verified": all(e["verified"] for e in enriched),
    }
    # Self-check through the verifier (same arithmetic, stored flags
    # recomputed): a certificate this build cannot verify is marked
    # unverified, and the gate refuses on that.  The function itself stays
    # pure over the dict it is handed.
    certificate["verified"] = bool(certificate["verified"] and verify_certificate(certificate))
    return certificate


__all__ = [
    "CERTIFICATE_FORMAT",
    "DEFAULT_TOL",
    "SOLVER_ID",
    "build_certificate",
    "cbf_row",
    "linear_class_k",
    "solve_ball_qp",
    "solve_interval_qp",
    "verify_certificate",
]
