import assert from "node:assert/strict";
import { test } from "node:test";
import {
  compactSuppressionLabel,
  concernLabel,
  countsLabel,
  effectiveQuery,
  formatCompactCount,
  formatRepoLabels,
  isEphemeralWorktreePath,
  isRawUuid,
  migrateLegacyTabQuery,
  sortStatuses,
  Status,
  statusBar,
  statusForPath,
  suppressionHintMode,
} from "../format";
import {
  binaryName,
  fouineBinaryName,
  fouineReleaseAsset,
  isInsecureRemote,
  normalizeServer,
  parseBinVersion,
  parseSha256Sums,
  platformKey,
  safeVersionDir,
  sha256Hex,
} from "../platform";

test("platformKey maps Node platforms to the server's os/arch keys", () => {
  assert.equal(platformKey("linux", "x64"), "linux/amd64");
  assert.equal(platformKey("darwin", "arm64"), "darwin/arm64");
  assert.equal(platformKey("win32", "x64"), "windows/amd64");
  assert.equal(platformKey("linux", "ia32"), undefined);
  assert.equal(platformKey("freebsd", "x64"), undefined);
  assert.equal(binaryName("win32"), "hibou.exe");
  assert.equal(binaryName("linux"), "hibou");
  assert.equal(fouineBinaryName("win32"), "fouine.exe");
  assert.equal(fouineBinaryName("linux"), "fouine");
});

test("fouineReleaseAsset and parseSha256Sums resolve checksummed GitHub release assets", () => {
  const linux = fouineReleaseAsset("linux", "x64");
  assert.deepEqual(linux, {
    assetName: "fouine-linux-amd64",
    binaryName: "fouine",
  });
  const win = fouineReleaseAsset("win32", "x64");
  assert.deepEqual(win, {
    assetName: "fouine-windows-amd64.exe",
    binaryName: "fouine.exe",
  });
  assert.equal(fouineReleaseAsset("win32", "arm64"), undefined);

  const sums = [
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  fouine-linux-amd64",
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *./fouine-windows-amd64.exe",
  ].join("\n");
  assert.equal(
    parseSha256Sums(sums, "fouine-linux-amd64"),
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  );
  assert.equal(
    parseSha256Sums(sums, "fouine-windows-amd64.exe"),
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  );
  assert.equal(parseSha256Sums(sums, "fouine-darwin-arm64"), undefined);
});

test("sha256Hex", () => {
  assert.equal(sha256Hex(new TextEncoder().encode("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("normalizeServer follows the CLI rules", () => {
  assert.equal(normalizeServer("hibou.example.com"), "https://hibou.example.com");
  assert.equal(normalizeServer(" https://h.example.com/sub/ "), "https://h.example.com/sub");
  assert.equal(normalizeServer("ftp://x"), undefined);
  assert.equal(normalizeServer(""), undefined);
  assert.equal(isInsecureRemote("http://localhost:8080"), false);
  assert.equal(isInsecureRemote("http://127.0.0.1"), false);
  assert.equal(isInsecureRemote("http://[::1]:8080"), false);
  assert.equal(isInsecureRemote("http://hibou.example.com"), true);
  assert.equal(isInsecureRemote("https://hibou.example.com"), false);
});

test("parseBinVersion reads the data envelope and rejects anything else", () => {
  assert.deepEqual(parseBinVersion({ data: { version: "v1.2.3", sha256: { "linux/amd64": "ab" } } }), { version: "v1.2.3", sha256: { "linux/amd64": "ab" } });
  assert.throws(() => parseBinVersion({ version: "v1" }));
  assert.throws(() => parseBinVersion({ data: { version: "v1", sha256: null } }));
  assert.equal(safeVersionDir("../../etc"), ".._.._etc");
  assert.equal(safeVersionDir(""), "unknown");
});

test("status bar reflects counts, gates, and calm local fallback states without false warnings", () => {
  const st: Status = {
    root: "/w/app",
    state: "ready",
    repo: { provider: "github", org: "acme", repo: "app" },
    counts: { high: 2, critical: 1, low: 4 },
    gate: { pr: "7", state: "failure", passed: false, reasons: ["1 new high"] },
    snapshot: { id: "s", commit: "0123456789abcdef", ref: "main", createdAt: "2026-10-13T10:00:00Z", atHead: false },
  };
  const view = statusBar(st);
  assert.equal(view.text, "$(shield) 1 critical · 2 high …  $(x) gate");
  assert.equal(view.warning, true);
  assert.match(view.tooltip, /ancestor 01234567 on main/);
  assert.match(view.tooltip, /1 new high/);
  assert.equal(countsLabel({}), "no open findings");

  for (const state of ["signedOut", "untracked", "noSnapshot", "unconfigured", "setupNeeded", "unset"] as const) {
    const res = statusBar({ root: "/w/app", state });
    assert.equal(res.warning, false, `expected warning=false for state=${state}`);
  }
  assert.equal(statusBar({ root: "", state: "signedOut" }).text, "$(sign-in) hibou: sign in");

  const localFallback = statusBar({
    root: "/w/app",
    state: "signedOut",
    counts: { high: 2 },
    local: { state: "ready", engine: "fouine", version: "0.4.0", ruleCount: 120 },
  });
  assert.equal(localFallback.warning, false);
  assert.match(localFallback.text, /sign in/);
  assert.match(localFallback.tooltip, /Local analysis active/);

  const offlineWithLocal = statusBar({
    root: "/w/app",
    state: "error",
    counts: { medium: 3 },
    local: { state: "ready", engine: "fouine" },
  });
  assert.equal(offlineWithLocal.warning, false);
  assert.match(offlineWithLocal.text, /\(offline\)/);

  assert.equal(statusBar({ root: "/w/app", state: "error" }).warning, true);
});

test("worktree detection, UUID suppression, and compact counts behave cleanly", () => {
  assert.equal(isEphemeralWorktreePath("/w/app/.claude/worktrees/feat-x"), true);
  assert.equal(isEphemeralWorktreePath("/w/app/.worktrees/agent-1"), true);
  assert.equal(isEphemeralWorktreePath("/w/app/.kilo/worktrees/w1"), true);
  assert.equal(isEphemeralWorktreePath("/w/app/.cursor/worktrees/w1"), true);
  assert.equal(isEphemeralWorktreePath("/w/app/packages/api"), false);

  assert.equal(isRawUuid("550e8400-e29b-41d4-a716-446655440000"), true);
  assert.equal(isRawUuid("CVE-2025-1234"), false);
  assert.equal(isRawUuid(undefined), false);

  assert.equal(formatCompactCount(42), "42");
  assert.equal(formatCompactCount(1000), "1.0k");
  assert.equal(formatCompactCount(1240), "1.2k");
  assert.equal(formatCompactCount(12500), "13k");

  assert.equal(effectiveQuery("local", "code", ""), "category:sast");
  assert.equal(effectiveQuery("local", "code", "severity:high"), "category:sast severity:high");
  assert.equal(effectiveQuery("local", "code", "category:iac"), "category:iac");
  assert.equal(effectiveQuery("connected", "code", ""), "-type:dependency,container,malware,secret");
  assert.deepEqual(migrateLegacyTabQuery("all", "-type:dependency,container,malware,secret severity:high"), {
    tab: "code",
    query: "severity:high",
  });
  assert.deepEqual(migrateLegacyTabQuery("all", "category:iac"), {
    tab: "iac",
    query: "",
  });
});

test("sortStatuses and formatRepoLabels prioritize workspace root, omit shared org, and disambiguate worktrees", () => {
  const worktree: Status = {
    root: "/w/app-wt",
    relPath: "../app-wt",
    isPrimary: false,
    isWorktree: true,
    state: "ready",
    repo: { provider: "github", org: "acme", repo: "app" },
    snapshot: { id: "s1", commit: "abc", ref: "feat/foo", createdAt: "2026-10-13T10:00:00Z", atHead: true },
  };
  const nested: Status = {
    root: "/w/app/vendor/lib",
    relPath: "vendor/lib",
    isPrimary: false,
    isWorktree: false,
    state: "untracked",
    repo: { provider: "github", org: "acme", repo: "lib" },
  };
  const primary: Status = {
    root: "/w/app",
    isPrimary: true,
    isWorktree: false,
    state: "ready",
    repo: { provider: "github", org: "acme", repo: "app" },
    snapshot: { id: "s2", commit: "def", ref: "main", createdAt: "2026-10-13T10:00:00Z", atHead: true },
  };

  const sorted = sortStatuses([worktree, nested, primary]);
  assert.equal(sorted[0], primary);
  assert.equal(sorted[1], nested);
  assert.equal(sorted[2], worktree);

  const labels = formatRepoLabels(sorted);
  assert.equal(labels.get(nested.root)?.label, "lib");
  assert.notEqual(labels.get(primary.root)?.label, labels.get(worktree.root)?.label);
  assert.equal(labels.get(worktree.root)?.badge, "worktree");
});

test("statusForPath picks the innermost workspace", () => {
  const a: Status = { root: "/w", state: "ready" };
  const b: Status = { root: "/w/nested", state: "untracked" };
  assert.equal(statusForPath([a, b], "/w/nested/x.go"), b);
  assert.equal(statusForPath([a, b], "/w/other.go"), a);
  assert.equal(statusForPath([a, b], "C:\\elsewhere"), a);
  assert.equal(statusForPath([b], "/w/nestedfile.go"), b); // falls back to the first
});

test("concernLabel and legacy category:security query migration", () => {
  assert.equal(concernLabel("security"), "Security");
  assert.equal(concernLabel("RELIABILITY"), "Reliability");
  assert.equal(concernLabel("performance"), "Performance");
  assert.equal(concernLabel("maintainability"), "Maintainability");
  assert.equal(concernLabel("unknown"), "");
  assert.deepEqual(migrateLegacyTabQuery("all", "category:security severity:high"), {
    tab: "all",
    query: "concern:security severity:high",
  });
  assert.deepEqual(migrateLegacyTabQuery("all", "category:iac tag:cis"), {
    tab: "iac",
    query: "tag:cis",
  });
});

test("suppressionHintMode and compactSuppressionLabel handle name, icon, off, and status suffixes", () => {
  assert.equal(suppressionHintMode("name"), "name");
  assert.equal(suppressionHintMode("icon"), "icon");
  assert.equal(suppressionHintMode("off"), "off");
  assert.equal(suppressionHintMode("bogus"), "name");
  assert.equal(suppressionHintMode(undefined), "name");

  assert.equal(compactSuppressionLabel("🛡️ open-redirect", "name"), "🛡️ open-redirect");
  assert.equal(compactSuppressionLabel("🛡️ open-redirect", "icon"), "🛡️");
  assert.equal(compactSuppressionLabel("🛡️ open-redirect ×2", "icon"), "🛡️ ×2");
  assert.equal(compactSuppressionLabel("🔧 unchecked-defer-error · no match", "icon"), "🔧 · no match");
  assert.equal(compactSuppressionLabel("⊘ excluded", "icon"), "⊘");
  assert.equal(compactSuppressionLabel("•", "icon"), "•");
  assert.equal(compactSuppressionLabel("🛡️ open-redirect", "off"), undefined);
});
