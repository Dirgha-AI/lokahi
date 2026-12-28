#!/usr/bin/env node
// secret-scan.mjs — scan the added lines of a git diff for secret-shaped strings.
//
// Usage:
//   node scripts/secret-scan.mjs [--base origin/main] [--diff-file path] [--json]
//
// The scan reads only added lines (`+` lines in the diff), skips fixture and
// lockfile paths, and honours an inline `secret-scan:allow` or `gitleaks:allow`
// comment on a line. Exit codes: 0 clean, 1 findings, 2 usage or git error.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const RULES = [
  { id: "private-key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/ },
  { id: "openai-key", re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { id: "github-token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { id: "github-pat", re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { id: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: "npm-token", re: /\bnpm_[A-Za-z0-9]{30,}\b/ },
  { id: "pypi-token", re: /\bpypi-[A-Za-z0-9_-]{30,}\b/ },
  { id: "jwt", re: /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: "bearer-token", re: /\bBearer\s+[A-Za-z0-9._-]{24,}/ },
  { id: "assigned-secret", re: /\b(?:api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*['"][A-Za-z0-9_\-+/=]{16,}['"]/i },
];

const EXCLUDE = [
  /^tests\/fixtures\//,
  /(^|\/)fixtures\//,
  /\.lock$/,
  /^pnpm-lock\.yaml$/,
  /^Cargo\.lock$/,
  /\.snap$/,
  /^dist\//,
  /^node_modules\//,
];

const ALLOW = /secret-scan:allow|gitleaks:allow/;

function scanDiff(diff) {
  const findings = [];
  let file = "";
  let lineNo = 0;
  for (const line of diff.split("\n")) {
    if (line.startsWith("+++ b/")) {
      file = line.slice(6);
      continue;
    }
    if (line.startsWith("+++ /dev/null")) {
      file = "";
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) {
      lineNo = Number(hunk[1]);
      continue;
    }
    if (line.startsWith("+") && !line.startsWith("+++")) {
      const text = line.slice(1);
      if (file && !EXCLUDE.some((re) => re.test(file)) && !ALLOW.test(text)) {
        for (const rule of RULES) {
          if (rule.re.test(text)) findings.push({ file, line: lineNo, rule: rule.id });
        }
      }
      lineNo += 1;
    } else if (!line.startsWith("-") && !line.startsWith("\\")) {
      lineNo += 1;
    }
  }
  return findings;
}

function main(argv) {
  let base = "origin/main";
  let diffFile = null;
  let json = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--base") base = argv[++i];
    else if (a === "--diff-file") diffFile = argv[++i];
    else if (a === "--json") json = true;
    else if (a === "--help" || a === "-h") {
      console.log("usage: node scripts/secret-scan.mjs [--base origin/main] [--diff-file path] [--json]");
      return 0;
    } else {
      console.error(`secret-scan: unknown argument ${a}`);
      return 2;
    }
  }
  let diff;
  if (diffFile) {
    diff = readFileSync(diffFile, "utf8");
  } else {
    try {
      diff = execFileSync("git", ["diff", "--unified=0", "--no-color", `${base}...HEAD`], {
        encoding: "utf8",
        maxBuffer: 64 * 1024 * 1024,
      });
    } catch (error) {
      console.error(`secret-scan: git diff ${base}...HEAD failed: ${error.message}`);
      return 2;
    }
  }
  const findings = scanDiff(diff);
  if (json) console.log(JSON.stringify(findings, null, 2));
  if (findings.length === 0) {
    console.log("secret-scan: no secret-shaped strings in the added lines");
    return 0;
  }
  for (const finding of findings) console.log(`${finding.file}:${finding.line}: ${finding.rule}`);
  console.log(`secret-scan: ${findings.length} finding(s)`);
  return 1;
}

process.exit(main(process.argv.slice(2)));
