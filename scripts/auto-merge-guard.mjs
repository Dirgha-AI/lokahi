#!/usr/bin/env node
// Deterministic guard for the autonomous Build -> Test -> Auto-Merge rail.
//
//   --mode review    required check in ci-fast.yml: declared scope, tests added
//                    for source changes, zero founder-gate paths, blast radius.
//   --mode merge     auto-merge.yml: classify, apply labels, enable GitHub
//                    auto-merge when the rail is green, bounce failures with the
//                    exact log tail (max 3 attempts, then needs-human).
//   --mode classify  offline: classify a files JSON (used by the tests).
//
// Usage:
//   node scripts/auto-merge-guard.mjs --mode review --pr 12 --repo Dirgha-AI/arniko
//   node scripts/auto-merge-guard.mjs --mode merge  --pr 12 --repo Dirgha-AI/arniko [--dry-run]
//   node scripts/auto-merge-guard.mjs --mode classify --files-json files.json --body-file body.md --repo Dirgha-AI/arniko
//
// Requires node >= 20 and an authenticated `gh` on PATH (GH_TOKEN).

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const MAX_FILES = 15;
const MAX_LOC = 800;
const MAX_ATTEMPTS = 3;
const REVIEW_CONTEXT = "river-review";
const REVIEW_LABEL = "review:approved";
const ATTEMPT_MARKER = "<!-- loop-attempt:";

const USAGE = `usage: auto-merge-guard.mjs --mode review|merge|classify [--pr N] [--repo owner/repo]
       [--files-json FILE] [--body-file FILE] [--labels a,b] [--sha SHA] [--dry-run] [--json]`;

const REPO_CONFIG = {
  arniko: {
    requiredChecks: [
      "lint",
      "typecheck",
      "unit",
      "drift",
      "secret-scan",
      "review-guard",
      "drift-gate / Drift gate (arniko)",
    ],
    founderPatterns: [
      ".github/workflows/publish*",
      ".github/workflows/ci-fast.yml",
      ".github/workflows/ci-heavy.yml",
      ".github/workflows/auto-merge.yml",
      ".github/workflows/drift-gate.yml",
      ".github/workflows/sign-release*",
      ".github/CODEOWNERS",
      "CODEOWNERS",
      "scripts/auto-merge-guard.mjs",
      "scripts/secret-scan.mjs",
      "scripts/setup-auto-merge.sh",
      "scripts/post-merge-heavy.sh",
      "src/auth/**",
      "src/security/**",
      "src/contract/**",
      "src/scanners/execution.ts",
      "src/vex/**",
      "src/policy/**",
      "crates/**",
      "packaging/**",
      "RELEASE-NOTES*",
      "website/**",
    ],
    versionFiles: [
      { pattern: "package.json", regex: "\"version\"\\s*:" },
      { pattern: "Cargo.toml", regex: "^\\s*version\\s*=" },
      { pattern: "crates/*/Cargo.toml", regex: "^\\s*version\\s*=" },
    ],
    sourcePatterns: ["src/**", "crates/**", "scripts/**/*.mjs", "scripts/**/*.ts", "scripts/**/*.js"],
    testPatterns: ["tests/**", "**/*.test.ts", "**/*.test.mjs", "**/*.test.js", "**/*.spec.ts", "**/__tests__/**"],
    excludePatterns: [
      "tests/fixtures/**",
      "data/**",
      "benchmark/**",
      "assets/**",
      "website/**",
      "**/*.lock",
      "pnpm-lock.yaml",
      "Cargo.lock",
      "**/*.snap",
      "dist/**",
      "native/**",
      "wasm/**",
      "**/*.png",
      "**/*.jpg",
      "**/*.jpeg",
      "**/*.gif",
      "**/*.webp",
      "**/*.svg",
      "**/*.ico",
      "**/*.pdf",
      "**/*.woff",
      "**/*.woff2",
      "**/*.ttf",
      "**/*.zip",
      "**/*.gz",
      "**/*.tgz",
      "**/*.wasm",
      "**/*.node",
    ],
  },
  lokahi: {
    requiredChecks: [
      "lint",
      "unit",
      "dak-rust",
      "drift",
      "secret-scan",
      "review-guard",
      "drift-gate / Drift gate (lokahi)",
    ],
    founderPatterns: [
      ".github/workflows/publish*",
      ".github/workflows/ci-fast.yml",
      ".github/workflows/ci-heavy.yml",
      ".github/workflows/auto-merge.yml",
      ".github/workflows/drift-gate.yml",
      ".github/CODEOWNERS",
      "CODEOWNERS",
      "scripts/auto-merge-guard.mjs",
      "scripts/secret-scan.mjs",
      "scripts/setup-auto-merge.sh",
      "scripts/post-merge-heavy.sh",
      "tools/lokahi.py",
      "tools/mcp_stdio_proxy.py",
      "tools/lokahi_policy_frontends.py",
      "tools/lokahi_failsecure.py",
      "tools/lokahi_killswitch.py",
      "tools/lokahi_sign.py",
      "tools/lokahi_approve.py",
      "tools/lokahi_consent.py",
      "tools/lokahi_evidence.py",
      "tools/lokahi_acl.py",
      "tools/lokahi_authzen.py",
      "tools/lokahi_oauth.py",
      "tools/ledger_signing.py",
      "tools/lokahi_verify.py",
      "tools/lokahi_verdict_chain.py",
      "tools/witness/verifier/**",
      "tools/witness/attestation/**",
      "tools/witness/ledger/**",
      "dak/crates/dak-policy/**",
      "dak/crates/dak-gateway/**",
      "dak/crates/dak-sandbox/**",
      "deploy/helm/**",
      "paper/**",
      "docs/paper/**",
      "submissions/**",
      "grants/**",
    ],
    versionFiles: [
      { pattern: "pyproject.toml", regex: "^\\s*version\\s*=" },
      { pattern: "CITATION.cff", regex: "^\\s*version\\s*:" },
      { pattern: "deploy/helm/lokahi/Chart.yaml", regex: "^\\s*appVersion\\s*:" },
      { pattern: "tools/lokahi.py", regex: "__version__\\s*=" },
    ],
    sourcePatterns: ["tools/**", "dak/**", "scripts/**"],
    testPatterns: ["tests/**", "**/test_*.py", "**/*_test.py", "dak/**/tests/**", "conformance/**"],
    excludePatterns: [
      "tests/fixtures/**",
      "data/**",
      "benchmarks/**",
      "assets/**",
      "**/*.lock",
      "Cargo.lock",
      "**/*.snap",
      "**/*.png",
      "**/*.jpg",
      "**/*.jpeg",
      "**/*.gif",
      "**/*.webp",
      "**/*.svg",
      "**/*.ico",
      "**/*.pdf",
      "**/*.woff",
      "**/*.woff2",
      "**/*.ttf",
      "**/*.zip",
      "**/*.gz",
      "**/*.tgz",
      "**/*.wasm",
    ],
  },
  savvy: {
    requiredChecks: [
      "lint",
      "unit",
      "drift",
      "secret-scan",
      "review-guard",
      "drift-gate / Drift gate (savvy)",
    ],
    founderPatterns: [
      ".github/workflows/publish*",
      ".github/workflows/ci-fast.yml",
      ".github/workflows/ci-heavy.yml",
      ".github/workflows/auto-merge.yml",
      ".github/workflows/drift-gate.yml",
      ".github/CODEOWNERS",
      "CODEOWNERS",
      "scripts/auto-merge-guard.mjs",
      "scripts/secret-scan.mjs",
      "scripts/setup-auto-merge.sh",
      "scripts/post-merge-heavy.sh",
      "src/savvy/gate.py",
      "src/savvy/approval.py",
      "src/savvy/identity_gate.py",
      "src/savvy/receipts.py",
      "src/savvy/receipt_v1.py",
      "src/savvy/receipt_schema.py",
      "src/savvy/action_receipts.py",
      "src/savvy/ed25519.py",
      "src/savvy/privacy.py",
      "src/savvy/vault.py",
      "src/savvy/actuator.py",
      "src/savvy/safe_mode.py",
      "rust/src/gate.rs",
      "rust/src/approval.rs",
      "rust/src/receipts.rs",
      "rust/src/sha256.rs",
      "rust/src/identity.rs",
      "rust/src/verify.rs",
      "extension/manifest.json",
      "paper/**",
      "docs/paper/**",
      "submissions/**",
      "grants/**",
    ],
    versionFiles: [
      { pattern: "pyproject.toml", regex: "^\\s*version\\s*=" },
      { pattern: "rust/Cargo.toml", regex: "^\\s*version\\s*=" },
      { pattern: "src/savvy/__init__.py", regex: "__version__\\s*=" },
      { pattern: "extension/manifest.json", regex: "\"version\"\\s*:" },
    ],
    sourcePatterns: ["src/**", "rust/**", "scripts/**"],
    testPatterns: ["tests/**", "**/test_*.py", "**/*_test.py", "rust/tests/**", "packages/**/tests/**"],
    excludePatterns: [
      "tests/fixtures/**",
      "tests/golden/**",
      "datasets/**",
      "catalogs/**",
      "benchmarks/**",
      "assets/**",
      "**/*.lock",
      "Cargo.lock",
      "**/*.snap",
      "**/*.png",
      "**/*.jpg",
      "**/*.jpeg",
      "**/*.gif",
      "**/*.webp",
      "**/*.svg",
      "**/*.ico",
      "**/*.pdf",
      "**/*.woff",
      "**/*.woff2",
      "**/*.ttf",
      "**/*.zip",
      "**/*.gz",
      "**/*.tgz",
      "**/*.wasm",
    ],
  },
};

function parseArgs(argv) {
  const args = { mode: "review", dryRun: false, json: false, labels: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--mode") args.mode = argv[++i];
    else if (a === "--pr") args.pr = argv[++i];
    else if (a === "--repo") args.repo = argv[++i];
    else if (a === "--sha") args.sha = argv[++i];
    else if (a === "--files-json") args.filesJson = argv[++i];
    else if (a === "--body-file") args.bodyFile = argv[++i];
    else if (a === "--labels") args.labels = String(argv[++i] || "").split(",").filter(Boolean);
    else if (a === "--dry-run") args.dryRun = true;
    else if (a === "--json") args.json = true;
    else if (a === "--help" || a === "-h") {
      console.log(USAGE);
      process.exit(0);
    } else {
      console.error(`auto-merge-guard: unknown argument ${a}`);
      process.exit(2);
    }
  }
  return args;
}

function configFor(repo) {
  const name = String(repo || "").split("/").pop();
  const config = REPO_CONFIG[name];
  if (!config) {
    console.error(`auto-merge-guard: no config for repo ${repo} (known: ${Object.keys(REPO_CONFIG).join(", ")})`);
    process.exit(2);
  }
  return config;
}

function gh(args, input) {
  try {
    return execFileSync("gh", args, {
      encoding: "utf8",
      input,
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
      maxBuffer: 64 * 1024 * 1024,
    }).trim();
  } catch (error) {
    const stderr = error.stderr ? String(error.stderr).trim() : "";
    const stdout = error.stdout ? String(error.stdout).trim() : "";
    throw new Error(`gh ${args.slice(0, 3).join(" ")} failed: ${stderr || stdout || error.message}`);
  }
}

function ghJson(args) {
  return JSON.parse(gh(args));
}

function ghPaginatedArray(path) {
  const pages = JSON.parse(gh(["api", "--paginate", "--slurp", path]));
  return pages.flatMap((page) => (Array.isArray(page) ? page : []));
}

function ghCheckRuns(repo, sha) {
  const pages = JSON.parse(gh(["api", "--paginate", "--slurp", `repos/${repo}/commits/${sha}/check-runs?per_page=100`]));
  return pages.flatMap((page) => page.check_runs || []);
}

function globToRegExp(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        if (glob[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 2;
        } else {
          out += ".*";
          i += 1;
        }
      } else {
        out += "[^/]*";
      }
    } else if (c === "?") {
      out += "[^/]";
    } else {
      out += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${out}$`);
}

function matchesAny(patterns, path) {
  return patterns.some((pattern) => {
    if (!pattern.includes("/") && !pattern.includes("*")) {
      return path === pattern || path.endsWith(`/${pattern}`);
    }
    return globToRegExp(pattern).test(path);
  });
}

function isExcluded(path, config) {
  return matchesAny(config.excludePatterns, path);
}

function isTestFile(path, config) {
  return matchesAny(config.testPatterns, path);
}

function parseScope(body, labels) {
  const globs = [];
  const lines = String(body || "").split(/\r?\n/);
  let inScope = false;
  for (const line of lines) {
    if (/^#{1,6}\s+/.test(line)) {
      inScope = /^#{1,6}\s+scope\b/i.test(line);
      continue;
    }
    if (!inScope) continue;
    const match = /^\s*(?:[-*+]|\d+\.)\s+(.+?)\s*$/.exec(line);
    if (!match) continue;
    const value = match[1].replace(/`/g, "").trim().split(/\s+/)[0];
    if (value && !/^(none|n\/a|-)$/i.test(value)) globs.push(value);
  }
  for (const label of labels || []) {
    const name = typeof label === "string" ? label : label.name;
    if (name && name.startsWith("scope:")) {
      const value = name.slice("scope:".length).trim();
      if (value) globs.push(value);
    }
  }
  return [...new Set(globs)];
}

function classify(files, body, labels, config) {
  const changed = files.map((f) => f.filename);
  const effective = files.filter((f) => !isExcluded(f.filename, config));
  const fileCount = effective.length;
  const loc = effective.reduce((sum, f) => sum + (f.additions || 0) + (f.deletions || 0), 0);
  const founderReasons = [];
  for (const file of files) {
    for (const pattern of config.founderPatterns) {
      if (matchesAny([pattern], file.filename)) {
        founderReasons.push(`${file.filename} matches founder-gate path ${pattern}`);
        break;
      }
    }
    for (const vf of config.versionFiles) {
      if (matchesAny([vf.pattern], file.filename) && file.patch) {
        const re = new RegExp(vf.regex);
        const bumped = file.patch
          .split("\n")
          .some((line) => /^[+-]/.test(line) && !/^(\+\+\+|---)/.test(line) && re.test(line.slice(1)));
        if (bumped) founderReasons.push(`${file.filename} changes a version field`);
      }
    }
  }
  if (fileCount > MAX_FILES) founderReasons.push(`blast radius: ${fileCount} files changed (limit ${MAX_FILES})`);
  if (loc > MAX_LOC) founderReasons.push(`blast radius: ${loc} changed LOC (limit ${MAX_LOC})`);
  const founderGate = founderReasons.length > 0;
  const risk = founderGate ? "high" : fileCount <= 5 && loc <= 200 ? "low" : "medium";
  const scopeGlobs = parseScope(body, labels);
  const scopeDeclared = scopeGlobs.length > 0;
  const outOfScope = scopeDeclared ? changed.filter((path) => !matchesAny(scopeGlobs, path)) : [];
  const sourceChanged = changed.filter((path) => matchesAny(config.sourcePatterns, path) && !isTestFile(path, config));
  const testChanged = changed.some((path) => isTestFile(path, config));
  const testsOk = sourceChanged.length === 0 || testChanged;
  return {
    changed,
    fileCount,
    loc,
    founderGate,
    founderReasons,
    risk,
    scopeGlobs,
    scopeDeclared,
    outOfScope,
    sourceChanged,
    testChanged,
    testsOk,
  };
}

function fetchPr(repo, pr) {
  const view = ghJson([
    "pr",
    "view",
    String(pr),
    "--repo",
    repo,
    "--json",
    "number,title,body,state,isDraft,labels,headRefOid,baseRefName,mergeable,mergeStateStatus,autoMergeRequest,url",
  ]);
  const files = ghPaginatedArray(`repos/${repo}/pulls/${pr}/files?per_page=100`).map((f) => ({
    filename: f.filename,
    additions: f.additions || 0,
    deletions: f.deletions || 0,
    status: f.status,
    patch: f.patch || "",
  }));
  return { ...view, files };
}

function resolvePrFromSha(repo, sha) {
  const pulls = ghPaginatedArray(`repos/${repo}/commits/${sha}/pulls?per_page=100`);
  if (pulls.length === 0) throw new Error(`no pull request is associated with commit ${sha}`);
  return pulls[0].number;
}

function fetchComments(repo, pr) {
  return ghPaginatedArray(`repos/${repo}/issues/${pr}/comments?per_page=100`).map((c) => c.body || "");
}

function fetchStatuses(repo, sha) {
  return ghPaginatedArray(`repos/${repo}/commits/${sha}/statuses?per_page=100`);
}

function postComment(args, body) {
  if (args.dryRun) {
    console.log(`auto-merge: would comment on #${args.pr}:\n${body}`);
    return;
  }
  gh(["pr", "comment", String(args.pr), "--repo", args.repo, "--body-file", "-"], body);
}

function addLabel(args, name) {
  if (args.dryRun) {
    console.log(`auto-merge: would add label ${name}`);
    return;
  }
  try {
    gh(["pr", "edit", String(args.pr), "--repo", args.repo, "--add-label", name]);
  } catch {
    try {
      gh(["label", "create", name, "--repo", args.repo, "--color", "ededed"]);
    } catch {
      // the label already exists
    }
    gh(["pr", "edit", String(args.pr), "--repo", args.repo, "--add-label", name]);
  }
}

function removeLabel(args, name) {
  if (args.dryRun) {
    console.log(`auto-merge: would remove label ${name}`);
    return;
  }
  try {
    gh(["pr", "edit", String(args.pr), "--repo", args.repo, "--remove-label", name]);
  } catch {
    // the label was not on the pull request
  }
}

function modeReview(args) {
  const config = configFor(args.repo);
  let prNumber = args.pr;
  if (!prNumber && args.sha) prNumber = resolvePrFromSha(args.repo, args.sha);
  if (!prNumber) {
    console.error("auto-merge-guard: --mode review needs --pr or --sha");
    process.exit(2);
  }
  const pr = fetchPr(args.repo, prNumber);
  const verdict = classify(pr.files, pr.body, pr.labels, config);
  const failures = [];
  if (!verdict.scopeDeclared) {
    failures.push("no declared scope: add a `## Scope` block with bullet globs to the PR body or `scope:<glob>` labels");
  }
  if (verdict.outOfScope.length > 0) {
    failures.push(`paths outside the declared scope: ${verdict.outOfScope.join(", ")}`);
  }
  if (!verdict.testsOk) {
    failures.push(`source files changed without a test change: ${verdict.sourceChanged.join(", ")}`);
  }
  if (verdict.founderGate) {
    failures.push(`founder-gate: ${verdict.founderReasons.join("; ")}`);
  }
  const pass = failures.length === 0;
  console.log(
    `review-guard ${pass ? "PASS" : "FAIL"} — ${args.repo}#${prNumber} risk=${verdict.risk} files=${verdict.fileCount} loc=${verdict.loc} founder_gate=${verdict.founderGate}`,
  );
  for (const failure of failures) console.log(`  - ${failure}`);
  if (args.json) console.log(JSON.stringify({ ...verdict, pass, failures }, null, 2));
  process.exit(pass ? 0 : 1);
}

function bounce(args, sha, failed, comments) {
  if (comments.some((body) => body.includes(ATTEMPT_MARKER) && body.includes(`sha=${sha}`))) {
    console.log(`auto-merge: bounce already posted for ${sha}`);
    return;
  }
  const attempts = comments.filter((body) => body.includes(ATTEMPT_MARKER)).length;
  const attempt = attempts + 1;
  const names = failed.map((f) => f.name).join(", ");
  let tail = "";
  let runUrl = failed.find((f) => f.url)?.url || "";
  const ciFailed = failed.some((f) => f.name !== REVIEW_CONTEXT);
  if (ciFailed) {
    try {
      const runs = JSON.parse(
        gh([
          "run",
          "list",
          "--repo",
          args.repo,
          "--workflow",
          "ci-fast.yml",
          "--commit",
          sha,
          "--limit",
          "10",
          "--json",
          "databaseId,conclusion,status,url,createdAt",
        ]),
      );
      const run =
        runs.find((r) => r.conclusion === "failure" || r.conclusion === "timed_out") ||
        runs.find((r) => r.conclusion && r.conclusion !== "success" && r.conclusion !== "cancelled");
      if (run) {
        runUrl = run.url || runUrl;
        tail = gh(["run", "view", String(run.databaseId), "--repo", args.repo, "--log-failed"])
          .split("\n")
          .slice(-60)
          .join("\n");
      }
    } catch (error) {
      tail = `could not fetch the failing log: ${error.message}`;
    }
  }
  if (!tail) tail = failed.map((f) => `${f.name}: ${f.conclusion}`).join("\n");
  if (tail.length > 3500) tail = tail.slice(-3500);
  const exhausted = attempt >= MAX_ATTEMPTS;
  const body = [
    `${ATTEMPT_MARKER}${attempt} sha=${sha} -->`,
    `**Auto-merge bounce — attempt ${attempt} of ${MAX_ATTEMPTS}**`,
    "",
    `Required check(s) failed on \`${sha}\`: ${names}.`,
    runUrl ? `Run: ${runUrl}` : "",
    "",
    "<details><summary>Failing log tail</summary>",
    "",
    "```",
    tail,
    "```",
    "</details>",
    exhausted ? "\nRetry budget exhausted: adding `needs-human` and removing `auto-merge`." : "",
  ]
    .filter((line) => line !== "")
    .join("\n");
  postComment(args, body);
  if (exhausted) {
    addLabel(args, "needs-human");
    removeLabel(args, "auto-merge");
  }
  console.log(`auto-merge: bounced ${sha} (attempt ${attempt}/${MAX_ATTEMPTS})${exhausted ? " — needs-human" : ""}`);
}

function needsHuman(args, sha, reason, comments) {
  const marker = `<!-- auto-merge-guard:needs-human sha=${sha} -->`;
  if (!comments.some((body) => body.includes(marker))) {
    postComment(args, `${marker}\n**Auto-merge stopped — needs a person.**\n\n${reason}`);
  }
  addLabel(args, "needs-human");
  removeLabel(args, "auto-merge");
  console.log(`auto-merge: needs-human — ${reason}`);
}

function modeMerge(args) {
  const config = configFor(args.repo);
  let prNumber = args.pr;
  if (!prNumber && args.sha) prNumber = resolvePrFromSha(args.repo, args.sha);
  if (!prNumber) {
    console.error("auto-merge-guard: --mode merge needs --pr or --sha");
    process.exit(2);
  }
  args.pr = prNumber;
  const pr = fetchPr(args.repo, prNumber);
  if (pr.state !== "OPEN") {
    console.log(`auto-merge: #${prNumber} is ${pr.state}; nothing to do`);
    return;
  }
  const verdict = classify(pr.files, pr.body, pr.labels, config);
  const labelNames = pr.labels.map((l) => l.name);
  const current = new Set(labelNames);
  const sha = pr.headRefOid;
  const comments = fetchComments(args.repo, prNumber);
  const log = (msg) => console.log(`auto-merge: ${msg}`);

  const riskLabel = `risk:${verdict.risk}`;
  for (const other of ["risk:low", "risk:medium", "risk:high"]) {
    if (other !== riskLabel && current.has(other)) removeLabel(args, other);
  }
  if (!current.has(riskLabel)) addLabel(args, riskLabel);

  if (verdict.founderGate) {
    if (!current.has("founder-gate")) addLabel(args, "founder-gate");
    if (current.has("auto-merge")) removeLabel(args, "auto-merge");
    const marker = "<!-- auto-merge-guard:founder-gate -->";
    if (!comments.some((body) => body.includes(marker))) {
      const body = [
        marker,
        "**Founder gate — this PR never auto-merges.**",
        "",
        ...verdict.founderReasons.map((reason) => `- ${reason}`),
        "",
        "A founder (or the Captain) must approve and merge this PR.",
      ].join("\n");
      postComment(args, body);
    }
    log(`founder-gate: ${verdict.founderReasons.join("; ")}`);
    return;
  }
  if (current.has("founder-gate")) removeLabel(args, "founder-gate");
  if (current.has("needs-human")) {
    log("needs-human label present; waiting for a person");
    return;
  }
  if (!current.has("auto-merge")) {
    log("no auto-merge label; nothing to enable");
    return;
  }

  const checks = ghCheckRuns(args.repo, sha);
  const statuses = fetchStatuses(args.repo, sha);
  const failed = [];
  const pending = [];
  for (const name of config.requiredChecks) {
    const runs = checks
      .filter((c) => c.name === name)
      .sort((a, b) => String(b.started_at || "").localeCompare(String(a.started_at || "")));
    const run = runs[0];
    if (!run || run.status !== "completed") {
      pending.push(name);
      continue;
    }
    if (run.conclusion !== "success") {
      failed.push({ name, conclusion: run.conclusion, url: run.details_url || run.html_url || "" });
    }
  }
  const reviewStatus = statuses.find((s) => s.context === REVIEW_CONTEXT);
  const reviewCheck = checks
    .filter((c) => c.name === REVIEW_CONTEXT)
    .sort((a, b) => String(b.started_at || "").localeCompare(String(a.started_at || "")))[0];
  const reviewOk =
    current.has(REVIEW_LABEL) ||
    (reviewStatus && reviewStatus.state === "success") ||
    (reviewCheck && reviewCheck.status === "completed" && reviewCheck.conclusion === "success");
  const reviewFailed =
    !reviewOk &&
    ((reviewStatus && (reviewStatus.state === "failure" || reviewStatus.state === "error")) ||
      (reviewCheck && reviewCheck.status === "completed" && reviewCheck.conclusion !== "success"));
  if (reviewFailed) {
    failed.push({
      name: REVIEW_CONTEXT,
      conclusion: reviewStatus ? reviewStatus.state : reviewCheck.conclusion,
      url: reviewStatus ? reviewStatus.target_url || "" : reviewCheck.details_url || "",
    });
  }

  if (failed.length > 0) {
    bounce(args, sha, failed, comments);
    return;
  }
  if (pending.length > 0) {
    log(`waiting on required checks: ${pending.join(", ")}`);
    return;
  }
  if (!reviewOk) {
    log(`waiting on ${REVIEW_CONTEXT} success on ${sha} or the ${REVIEW_LABEL} label`);
    return;
  }
  if (pr.mergeable === "CONFLICTING") {
    needsHuman(args, sha, "merge conflict with the base branch", comments);
    return;
  }
  if (pr.mergeStateStatus === "BEHIND") {
    if (args.dryRun) {
      log("would run gh pr update-branch");
      return;
    }
    try {
      gh(["pr", "update-branch", String(prNumber), "--repo", args.repo]);
      log("updated the branch from the base; waiting for the next run");
    } catch (error) {
      needsHuman(args, sha, `could not update the branch: ${error.message}`, comments);
    }
    return;
  }
  if (pr.autoMergeRequest) {
    log("auto-merge is already enabled");
    return;
  }
  if (args.dryRun) {
    log("would run gh pr merge --auto --squash --delete-branch");
    return;
  }
  try {
    gh(["pr", "merge", String(prNumber), "--repo", args.repo, "--auto", "--squash", "--delete-branch"]);
    log(`enabled auto-merge (--auto --squash --delete-branch) on ${sha}`);
  } catch (error) {
    if (/already|clean status/i.test(error.message)) {
      log("auto-merge already enabled or merged");
      return;
    }
    throw error;
  }
}

function modeClassify(args) {
  const config = configFor(args.repo);
  if (!args.filesJson) {
    console.error("auto-merge-guard: --mode classify needs --files-json");
    process.exit(2);
  }
  const files = JSON.parse(readFileSync(args.filesJson, "utf8")).map((f) => ({
    filename: f.filename,
    additions: f.additions || 0,
    deletions: f.deletions || 0,
    patch: f.patch || "",
  }));
  const body = args.bodyFile ? readFileSync(args.bodyFile, "utf8") : "";
  const verdict = classify(files, body, args.labels, config);
  console.log(JSON.stringify(verdict, null, 2));
}

const args = parseArgs(process.argv.slice(2));
if (args.mode === "review") modeReview(args);
else if (args.mode === "merge") modeMerge(args);
else if (args.mode === "classify") modeClassify(args);
else {
  console.error(`auto-merge-guard: unknown mode ${args.mode}`);
  process.exit(2);
}
