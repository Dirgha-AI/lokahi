#!/usr/bin/env node
// dirgha.merge-train/v1 — exact-head train/batch-N merge gate for Lokahi and Arniko.
//
// Implements the P1-08 merge-car semantics (dirgha#607) on the GitHub merge flow:
//   1. every member must be an approved pull request at the exact reviewed head
//      with all required checks green on that exact head;
//   2. the batch is merged onto an unchanged base snapshot (expected_old_main)
//      as a single linear commit whose tree is the combined reviewed tree;
//   3. the combined train commit `train/batch-N` is gated by one observed
//      workflow run on that exact SHA/tree;
//   4. publish is a fast-forward of main from expected_old_main only — if main
//      moved, the stale base is refused and the car must be rebuilt.
//
// usage:
//   node scripts/merge-train.mjs run --repo Dirgha-AI/lokahi --prs 78 [--dry-run]
//   node scripts/merge-train.mjs run --repo Dirgha-AI/lokahi --eligible [--dry-run]
//   node scripts/merge-train.mjs plan --repo Dirgha-AI/lokahi --prs 78
//   node scripts/merge-train.mjs run --forge local --local-dir /tmp/proof --prs 1
//
// exit codes: 0 merged | 10 refused (see decision JSON) | 2 usage/other error

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EXIT_REFUSED = 10;
const DEFAULT_CONFIG = {
  schema: "dirgha.merge-rail-config/v1",
  base: "main",
  train_prefix: "train/batch-",
  gate_workflow: "CI fast",
  review_contexts: ["river-review"],
  review_labels: ["review:approved"],
  review_label_fallback: true,
  max_members: 6,
  eligible_batch_size: 1,
  gate_timeout_seconds: 1800,
  poll_seconds: 15,
  repos: {
    lokahi: {
      required_checks: [
        "lint", "unit", "dak-rust", "drift", "secret-scan", "review-guard",
        "drift-gate / Drift gate (lokahi)",
      ],
    },
    arniko: {
      required_checks: [
        "lint", "typecheck", "unit", "drift", "secret-scan", "review-guard",
        "drift-gate / Drift gate (arniko)",
      ],
    },
  },
};

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") { out.dryRun = true; continue; }
    if (a === "--eligible") { out.eligible = true; continue; }
    if (a === "--json") { out.json = true; continue; }
    if (a.startsWith("--")) {
      const key = a.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      const val = argv[i + 1];
      if (val === undefined || val.startsWith("--")) throw new Error(`missing value for ${a}`);
      out[key] = val;
      i++;
      continue;
    }
    out._.push(a);
  }
  return out;
}

function fail(message, code = 2) {
  console.error(`merge-train: ${message}`);
  process.exit(code);
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function nowIso() {
  return new Date().toISOString();
}

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, {
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
    ...opts,
  });
}

// ---------------------------------------------------------------- GitHub forge

class GitHubForge {
  constructor(repo) {
    this.kind = "github";
    this.repo = repo;
  }

  api(pathname, { method = "GET", body } = {}) {
    const args = ["api", "-X", method, `repos/${this.repo}/${pathname}`, "-H", "Accept: application/vnd.github+json"];
    if (body !== undefined) args.push("--input", "-");
    try {
      const out = run("gh", args, { input: body === undefined ? undefined : JSON.stringify(body) });
      return out.trim() ? JSON.parse(out) : null;
    } catch (error) {
      const text = `${error.stderr || ""}\n${error.stdout || ""}`;
      const err = new Error(text.trim() || error.message);
      err.httpStatus = /HTTP 4\d\d/.exec(text) ? Number(/HTTP (\d+)/.exec(text)[1]) : null;
      throw err;
    }
  }

  resolveRef(ref) {
    return this.api(`git/ref/heads/${ref}`).object.sha;
  }

  getCommit(sha) {
    const c = this.api(`git/commits/${sha}`);
    return {
      sha: c.sha,
      tree: c.tree.sha,
      parents: (c.parents || []).map((p) => p.sha),
      date: c.committer?.date || c.author?.date || null,
    };
  }

  createBranch(name, sha) {
    this.api("git/refs", { method: "POST", body: { ref: `refs/heads/${name}`, sha } });
    return sha;
  }

  deleteBranch(name) {
    try { this.api(`git/refs/heads/${name}`, { method: "DELETE" }); } catch { /* best effort */ }
  }

  updateRef(ref, sha, { force = false } = {}) {
    return this.api(`git/refs/heads/${ref}`, { method: "PATCH", body: { sha, force } });
  }

  createLinearCommit({ tree, parent, message }) {
    return this.api("git/commits", { method: "POST", body: { message, tree, parents: [parent] } }).sha;
  }

  mergeBranch(baseBranch, headSha) {
    try {
      const r = this.api("merges", {
        method: "POST",
        body: { base: baseBranch, head: headSha, commit_message: `merge-train: merge ${headSha}` },
      });
      if (r === null) {
        const c = this.getCommit(this.resolveRef(baseBranch));
        return { sha: c.sha, tree: c.tree };
      }
      return { sha: r.sha, tree: this.getCommit(r.sha).tree };
    } catch (error) {
      if (error.httpStatus === 409 || /Merge conflict/i.test(error.message)) {
        const err = new Error("merge_conflict");
        err.code = "merge_conflict";
        throw err;
      }
      throw error;
    }
  }

  getPr(n) {
    const p = this.api(`pulls/${n}`);
    const commit = this.getCommit(p.head.sha);
    const files = [];
    for (let page = 1; page <= 3; page++) {
      const batch = this.api(`pulls/${n}/files?per_page=100&page=${page}`);
      files.push(...batch.map((f) => f.filename));
      if (batch.length < 100) break;
    }
    return {
      number: p.number,
      state: String(p.state).toUpperCase(),
      draft: p.draft,
      baseRef: p.base.ref,
      head: p.head.sha,
      title: p.title,
      labels: (p.labels || []).map((l) => l.name),
      files,
      headCommittedDate: commit.date,
    };
  }

  reviewLabelAt(n, label) {
    const events = this.api(`issues/${n}/events?per_page=100`);
    const times = (events || [])
      .filter((e) => e.event === "labeled" && e.label && e.label.name === label)
      .map((e) => e.created_at)
      .sort();
    return times.length ? times[times.length - 1] : null;
  }

  checksAt(sha) {
    const cr = this.api(`commits/${sha}/check-runs?per_page=100`);
    const st = this.api(`commits/${sha}/status`);
    const runs = (cr.check_runs || []).map((c) => ({
      name: c.name,
      status: c.status,
      conclusion: c.conclusion,
      app: c.app?.slug || null,
      startedAt: c.started_at,
      completedAt: c.completed_at,
      url: c.details_url || c.html_url || null,
      runId: /(\d+)\/job\//.exec(c.details_url || "")?.[1] || null,
    }));
    const statuses = (st.statuses || []).map((s) => ({
      context: s.context,
      state: s.state,
      url: s.target_url || null,
      updatedAt: s.updated_at,
    }));
    return { runs, statuses };
  }

  workflowRun(runId) {
    try {
      const r = this.api(`actions/runs/${runId}`);
      return { id: String(r.id), name: r.name, event: r.event, headSha: r.head_sha, conclusion: r.conclusion, status: r.status, path: r.path };
    } catch {
      return null;
    }
  }

  listOpenPrs() {
    return this.api("pulls?state=open&per_page=100").map((p) => ({
      number: p.number,
      draft: p.draft,
      baseRef: p.base.ref,
      head: p.head.sha,
      labels: (p.labels || []).map((l) => l.name),
      title: p.title,
    }));
  }

  comment(n, body) {
    try { this.api(`issues/${n}/comments`, { method: "POST", body: { body } }); } catch { /* best effort */ }
  }
}

// ----------------------------------------------------------------- local forge
// A bare git repository plus a JSON state file, used for the proof run so the
// full gate (stale base, head drift, red gate, conflict) is exercised offline.

class LocalForge {
  constructor(dir) {
    this.kind = "local";
    this.repo = "local";
    this.dir = dir;
    this.remote = path.join(dir, "remote.git");
    this.work = path.join(dir, "work");
    this.statePath = path.join(dir, "state.json");
    this.repoDir = dir;
  }

  get state() {
    return JSON.parse(readFileSync(this.statePath, "utf8"));
  }

  saveState(state) {
    writeFileSync(this.statePath, `${JSON.stringify(state, null, 2)}\n`);
  }

  gitBare(args) {
    return run("git", ["--git-dir", this.remote, ...args]).trim();
  }

  gitWork(args) {
    return run("git", ["-C", this.work, ...args]).trim();
  }

  resolveRef(ref) {
    return this.gitBare(["rev-parse", `refs/heads/${ref}`]);
  }

  getCommit(sha) {
    const tree = this.gitBare(["show", "-s", "--format=%T", sha]);
    const parents = this.gitBare(["show", "-s", "--format=%P", sha]).split(/\s+/).filter(Boolean);
    const date = this.gitBare(["show", "-s", "--format=%cI", sha]);
    return { sha, tree, parents, date };
  }

  createBranch(name, sha) {
    this.gitBare(["update-ref", `refs/heads/${name}`, sha]);
    return sha;
  }

  deleteBranch(name) {
    try { this.gitBare(["update-ref", "-d", `refs/heads/${name}`]); } catch { /* best effort */ }
  }

  updateRef(ref, sha, { force = false } = {}) {
    const current = this.gitBare(["rev-parse", `refs/heads/${ref}`]);
    if (!force) {
      let ancestor = true;
      try { this.gitBare(["merge-base", "--is-ancestor", current, sha]); } catch { ancestor = false; }
      if (!ancestor) {
        const err = new Error("non_fast_forward");
        err.code = "non_fast_forward";
        throw err;
      }
    }
    this.gitBare(["update-ref", `refs/heads/${ref}`, sha]);
    return sha;
  }

  createLinearCommit({ tree, parent, message }) {
    return this.gitBare(["commit-tree", tree, "-p", parent, "-m", message]);
  }

  mergeBranch(baseBranch, headSha) {
    this.gitWork(["fetch", "--quiet", "origin"]);
    this.gitWork(["checkout", "--quiet", "--force", "-B", baseBranch, `origin/${baseBranch}`]);
    try {
      this.gitWork(["merge", "--quiet", "--no-ff", "--no-edit", "-m", `merge-train: merge ${headSha}`, headSha]);
    } catch {
      try { this.gitWork(["merge", "--abort"]); } catch { /* ignore */ }
      const err = new Error("merge_conflict");
      err.code = "merge_conflict";
      throw err;
    }
    const sha = this.gitWork(["rev-parse", "HEAD"]);
    this.gitWork(["push", "--quiet", "origin", `${sha}:refs/heads/${baseBranch}`]);
    return { sha, tree: this.getCommit(sha).tree };
  }

  getPr(n) {
    const pr = this.state.prs?.[String(n)];
    if (!pr) throw new Error(`unknown local PR ${n}`);
    return {
      number: Number(n),
      state: pr.state,
      draft: Boolean(pr.draft),
      baseRef: pr.base,
      head: pr.head,
      title: pr.title || "",
      labels: pr.labels || [],
      files: pr.files || [],
      headCommittedDate: pr.headCommittedAt || this.getCommit(pr.head).date,
    };
  }

  reviewLabelAt(n, label) {
    return this.state.prs?.[String(n)]?.reviewLabelAt || null;
  }

  checksAt(sha) {
    const entry = this.state.checks?.[sha] || {};
    return { runs: entry.runs || [], statuses: entry.statuses || [] };
  }

  workflowRun(runId) {
    return this.state.runs?.[String(runId)] || null;
  }

  listOpenPrs() {
    return Object.entries(this.state.prs || {}).map(([n, p]) => ({
      number: Number(n), draft: Boolean(p.draft), baseRef: p.base, head: p.head, labels: p.labels || [], title: p.title || "",
    }));
  }

  comment() {}
}

// ------------------------------------------------------------------- decisions

class Refusal extends Error {
  constructor(code, detail) {
    super(code);
    this.code = code;
    this.detail = detail || {};
  }
}

function loadConfig(forge, opts) {
  let cfg = structuredClone(DEFAULT_CONFIG);
  const candidates = [
    opts.config,
    path.join(path.dirname(fileURLToPath(import.meta.url)), "merge-rail.config.json"),
    path.resolve("scripts/merge-rail.config.json"),
  ].filter(Boolean);
  for (const file of candidates) {
    if (existsSync(file)) {
      const raw = JSON.parse(readFileSync(file, "utf8"));
      cfg = { ...cfg, ...raw, repos: { ...cfg.repos, ...(raw.repos || {}) } };
      break;
    }
  }
  if (opts.requiredChecks) cfg.required_checks = opts.requiredChecks.split(",").map((s) => s.trim()).filter(Boolean);
  const repoName = forge.kind === "github" ? forge.repo.split("/").pop() : opts.repoName;
  const repoCfg = cfg.repos[repoName] || {};
  return { ...cfg, ...repoCfg, repoName, required_checks: cfg.required_checks || repoCfg.required_checks || [] };
}

function latestRun(runs, name) {
  return runs
    .filter((r) => r.name === name)
    .sort((a, b) => String(b.startedAt || "").localeCompare(String(a.startedAt || "")))[0];
}

function evaluateChecks(forge, sha, requiredChecks) {
  const { runs, statuses } = forge.checksAt(sha);
  const failed = [];
  const pending = [];
  const passed = [];
  for (const name of requiredChecks) {
    const run = latestRun(runs, name);
    if (!run || run.status !== "completed") { pending.push(name); continue; }
    if (run.conclusion !== "success") { failed.push({ name, conclusion: run.conclusion, url: run.url || null }); continue; }
    passed.push(name);
  }
  const distinctRuns = new Set(
    requiredChecks.map((name) => latestRun(runs, name)).filter(Boolean).map((r) => r.runId).filter(Boolean)
  );
  return { runs, statuses, failed, pending, passed, distinctRunIds: [...distinctRuns] };
}

function evaluateReview(forge, pr, cfg) {
  const head = pr.head;
  const { statuses, runs } = forge.checksAt(head);
  for (const ctx of cfg.review_contexts || []) {
    const status = statuses.filter((s) => s.context === ctx).sort((a, b) => String(b.updatedAt || "").localeCompare(String(a.updatedAt || "")))[0];
    if (status && status.state === "success") return { proof: `status:${ctx}`, at: status.updatedAt || null };
    const check = latestRun(runs, ctx);
    if (check && check.status === "completed" && check.conclusion === "success") return { proof: `check:${ctx}`, at: check.completedAt || null };
  }
  if (cfg.review_label_fallback !== false) {
    for (const label of cfg.review_labels || []) {
      if (!pr.labels.includes(label)) continue;
      const at = forge.reviewLabelAt(pr.number, label);
      const headDate = pr.headCommittedDate;
      if (!at) return { proof: `label:${label}`, at: null, stale: true, reason: "label event timestamp unavailable" };
      if (headDate && new Date(at).getTime() + 1000 < new Date(headDate).getTime()) {
        return { proof: `label:${label}`, at, stale: true, reason: `head ${head} was pushed after review label at ${at}` };
      }
      return { proof: `label:${label}`, at };
    }
  }
  return null;
}

function evaluateMember(forge, n, base, cfg) {
  const pr = forge.getPr(n);
  const record = { pr: pr.number, title: pr.title, state: pr.state, draft: pr.draft, base: pr.baseRef, reviewed_head: pr.head, files: pr.files };
  if (pr.state !== "OPEN") throw Object.assign(new Refusal("pr_not_open", { member: record }), { member: record });
  if (pr.draft) throw Object.assign(new Refusal("pr_is_draft", { member: record }), { member: record });
  if (pr.baseRef !== base) throw Object.assign(new Refusal("pr_base_mismatch", { member: record, expected_base: base }), { member: record });
  const checks = evaluateChecks(forge, pr.head, cfg.required_checks);
  record.checks = { passed: checks.passed, pending: checks.pending, failed: checks.failed, distinct_run_ids: checks.distinctRunIds };
  if (checks.failed.length) throw Object.assign(new Refusal("checks_failed", { member: record, failed: checks.failed }), { member: record });
  if (checks.pending.length) throw Object.assign(new Refusal("checks_pending", { member: record, pending: checks.pending }), { member: record });
  const review = evaluateReview(forge, pr, cfg);
  record.review = review;
  if (!review) throw Object.assign(new Refusal("review_missing", { member: record }), { member: record });
  if (review.stale) throw Object.assign(new Refusal("review_stale", { member: record, reason: review.reason }), { member: record });
  return record;
}

function checkDisjoint(members) {
  const overlaps = [];
  for (let i = 0; i < members.length; i++) {
    for (let j = i + 1; j < members.length; j++) {
      const a = new Set(members[i].files);
      for (const f of members[j].files) if (a.has(f)) overlaps.push({ a: members[i].pr, b: members[j].pr, path: f });
    }
  }
  if (overlaps.length) throw new Refusal("car_overlap", { overlaps });
}

function plan(forge, cfg, opts) {
  const base = opts.base || cfg.base || "main";
  const expectedOld = forge.resolveRef(base);
  const limit = Number(opts.maxMembers || cfg.eligible_batch_size || 1);
  if (opts.prs) {
    const numbers = String(opts.prs).split(",").map((s) => Number(s.trim())).filter(Boolean);
    if (!numbers.length) throw new Refusal("no_members", {});
    if (numbers.length > (Number(opts.maxMembers) || cfg.max_members || 6)) {
      throw new Refusal("car_size_invalid", { requested: numbers.length, max: Number(opts.maxMembers) || cfg.max_members });
    }
    const members = [];
    for (const n of numbers) members.push(evaluateMember(forge, n, base, cfg));
    checkDisjoint(members);
    return { base, expectedOld, members, skipped: [] };
  }
  if (opts.eligible) {
    const candidates = forge
      .listOpenPrs()
      .filter((p) => !p.draft && p.baseRef === base && p.labels.includes("auto-merge") && !p.labels.includes("needs-human") && !p.labels.includes("founder-gate"))
      .map((p) => p.number)
      .sort((a, b) => a - b);
    const members = [];
    const skipped = [];
    for (const n of candidates) {
      if (members.length >= limit) break;
      try {
        const m = evaluateMember(forge, n, base, cfg);
        const trial = [...members, m];
        checkDisjoint(trial);
        members.push(m);
      } catch (error) {
        if (error instanceof Refusal) skipped.push({ pr: n, code: error.code });
        else throw error;
      }
    }
    if (!members.length) return { base, expectedOld, members: [], skipped, idle: true };
    return { base, expectedOld, members, skipped };
  }
  throw new Refusal("no_members", { hint: "pass --prs N[,N] or --eligible" });
}

function gateResult(forge, sha, cfg) {
  const checks = evaluateChecks(forge, sha, cfg.required_checks);
  if (checks.failed.length) return { verdict: "fail", checks };
  if (checks.pending.length) return { verdict: "pending", checks };
  if (checks.distinctRunIds.length !== 1) return { verdict: "ambiguous", checks };
  const run = checks.distinctRunIds[0] ? forge.workflowRun(checks.distinctRunIds[0]) : null;
  if (run && cfg.gate_workflow && run.name !== cfg.gate_workflow) {
    return { verdict: "wrong_workflow", checks, run };
  }
  return { verdict: "pass", checks, run };
}

function waitForGate(forge, sha, cfg, opts) {
  const timeoutMs = Number(opts.gateTimeout || cfg.gate_timeout_seconds || 1800) * 1000;
  const pollMs = Number(opts.pollSeconds || cfg.poll_seconds || 15) * 1000;
  const started = Date.now();
  let last = null;
  for (;;) {
    last = gateResult(forge, sha, cfg);
    if (last.verdict === "pass") return last;
    if (last.verdict === "fail") throw new Refusal("gate_failed", summarizeChecks(last.checks));
    if (last.verdict === "ambiguous") throw new Refusal("gate_run_ambiguous", summarizeChecks(last.checks));
    if (last.verdict === "wrong_workflow") throw new Refusal("gate_workflow_mismatch", { run: last.run });
    if (Date.now() - started > timeoutMs) throw new Refusal("gate_timeout", summarizeChecks(last.checks));
    if (opts.localGateHook) {
      run(process.execPath, [opts.localGateHook, sha], { env: { ...process.env, MERGE_TRAIN_SHA: sha } });
    }
    sleep(pollMs);
  }
}

function summarizeChecks(checks) {
  return {
    passed: checks.passed,
    pending: checks.pending,
    failed: checks.failed,
    distinct_run_ids: checks.distinctRunIds,
  };
}

function main() {
  const raw = parseArgs(process.argv.slice(2));
  const command = raw._[0] || "run";
  const forge = raw.forge === "local" ? new LocalForge(raw.localDir) : new GitHubForge(raw.repo);
  if (!raw.repo && raw.forge !== "local") fail("--repo OWNER/REPO is required");
  const cfg = loadConfig(forge, raw);
  const receipt = {
    schema: "dirgha.merge-train-receipt/v1",
    command,
    repo: forge.kind === "github" ? forge.repo : "local",
    base: raw.base || cfg.base || "main",
    at: nowIso(),
    decision: "refuse",
    code: null,
    expected_old_main: null,
    batch_branch: null,
    integrated_commit: null,
    integrated_tree: null,
    members: [],
    gate: null,
    published: null,
  };
  try {
    receipt.expected_old_main = forge.resolveRef(raw.base || cfg.base || "main");
    const planned = plan(forge, cfg, raw);
    receipt.base = planned.base;
    receipt.expected_old_main = planned.expectedOld;
    if (planned.skipped?.length) receipt.skipped = planned.skipped;
    if (planned.idle) {
      receipt.decision = "idle";
      receipt.detail = { reason: "no eligible member passed the exact-head preconditions", skipped: planned.skipped };
      console.log(JSON.stringify(receipt, null, 2));
      return;
    }
    receipt.members = planned.members.map((m) => ({
      pr: m.pr,
      reviewed_head: m.reviewed_head,
      files: m.files,
      checks: m.checks.passed,
      review: m.review,
    }));
    if (command === "plan" || raw.dryRun) {
      receipt.decision = "proceed";
      console.log(JSON.stringify(receipt, null, 2));
      return;
    }
    const batchNo = raw.batch ? String(raw.batch) : null;
    if (!batchNo) throw new Refusal("batch_number_required", { hint: "pass --batch N (the next free train/batch-N index)" });
    const trainBranch = `${cfg.train_prefix}${batchNo}`;
    receipt.batch_branch = trainBranch;
    // Build the integrated tree on an unchanged base snapshot.
    forge.createBranch(trainBranch, planned.expectedOld);
    let mergedTree = null;
    for (const m of planned.members) {
      try {
        const merged = forge.mergeBranch(trainBranch, m.reviewed_head);
        mergedTree = merged.tree;
      } catch (error) {
        if (error.code === "merge_conflict") throw new Refusal("merge_conflict", { pr: m.pr });
        throw error;
      }
    }
    // Linearise: one commit on top of expected_old_main carrying the combined tree.
    const integratedCommit = forge.createLinearCommit({
      tree: mergedTree,
      parent: planned.expectedOld,
      message: `merge-train ${trainBranch}: ${planned.members.map((m) => `#${m.pr}@${m.reviewed_head.slice(0, 12)}`).join(" ")}`,
    });
    forge.updateRef(trainBranch, integratedCommit, { force: true });
    const head = forge.getCommit(integratedCommit);
    if (head.tree !== mergedTree || head.parents.length !== 1 || head.parents[0] !== planned.expectedOld) {
      throw new Refusal("integrated_tree_mismatch", { integrated_commit: integratedCommit });
    }
    receipt.integrated_commit = integratedCommit;
    receipt.integrated_tree = mergedTree;
    // Gate the combined train commit at its exact SHA/tree.
    const gate = waitForGate(forge, integratedCommit, cfg, raw);
    receipt.gate = {
      verdict: gate.verdict,
      run_id: gate.run?.id || gate.checks.distinctRunIds[0] || null,
      workflow: gate.run?.name || cfg.gate_workflow,
      checks: gate.checks.passed,
    };
    // Pre-publish invariants: base unchanged, heads unchanged, tree unchanged.
    const currentMain = forge.resolveRef(planned.base);
    if (currentMain !== planned.expectedOld) {
      throw new Refusal("expected_old_main_mismatch", { expected_old_main: planned.expectedOld, current_main: currentMain });
    }
    for (const m of planned.members) {
      const pr = forge.getPr(m.pr);
      if (pr.state !== "OPEN") throw new Refusal("pr_not_open", { pr: m.pr, state: pr.state });
      if (pr.head !== m.reviewed_head) throw new Refusal("head_changed", { pr: m.pr, reviewed_head: m.reviewed_head, current_head: pr.head });
    }
    if (forge.getCommit(integratedCommit).tree !== mergedTree) throw new Refusal("changed_tree", { integrated_commit: integratedCommit });
    // Publish: fast-forward main from expected_old_main only.
    try {
      forge.updateRef(planned.base, integratedCommit, { force: false });
    } catch (error) {
      if (error.code === "non_fast_forward" || error.httpStatus === 422) {
        throw new Refusal("expected_old_main_mismatch", { expected_old_main: planned.expectedOld, current_main: forge.resolveRef(planned.base), detail: error.message });
      }
      throw error;
    }
    if (forge.resolveRef(planned.base) !== integratedCommit) throw new Refusal("publish_readback_mismatch", {});
    receipt.decision = "merged";
    receipt.published = { ref: `${planned.base}`, sha: integratedCommit, old: planned.expectedOld, mode: "fast_forward" };
    forge.deleteBranch(trainBranch);
    for (const m of planned.members) {
      forge.comment(m.pr, `<!-- merge-train:${trainBranch}:${integratedCommit} -->\nMerged by exact-head merge train \`${trainBranch}\` on unchanged base \`${planned.expectedOld.slice(0, 12)}\`: reviewed head \`${m.reviewed_head.slice(0, 12)}\`, gate \`${receipt.gate.run_id || "n/a"}\` green at \`${integratedCommit.slice(0, 12)}\`.`);
    }
    console.log(JSON.stringify(receipt, null, 2));
  } catch (error) {
    if (error instanceof Refusal) {
      receipt.decision = "refuse";
      receipt.code = error.code;
      receipt.detail = error.detail;
      if (error.member) receipt.members = [error.member];
      console.log(JSON.stringify(receipt, null, 2));
      process.exit(EXIT_REFUSED);
    }
    throw error;
  }
}

try {
  main();
} catch (error) {
  console.error(`merge-train: ${error.stack || error.message}`);
  process.exit(2);
}
