// Pure formatting of hibou/status and fouine/status payloads (`PROTOCOL.md`).

export interface RepoRef {
  provider: string;
  org: string;
  repo: string;
}

export interface GateStatus {
  pr: string;
  state: string;
  passed: boolean;
  reasons?: string[];
  url?: string;
}

export interface LocalEngineStatus {
  state: "disabled" | "starting" | "ready" | "error";
  engine?: "fouine";
  version?: string;
  ruleCount?: number;
  indexedFiles?: number;
  lastScanMs?: number;
  message?: string;
  counts?: Record<string, number>;
}

export interface Status {
  root: string;
  state: "unset" | "setupNeeded" | "noWorkspace" | "unconfigured" | "signedOut" | "untracked" | "noSnapshot" | "ready" | "error";
  mode?: "unset" | "local" | "connected";
  message?: string;
  server?: string;
  user?: string;
  repo?: RepoRef;
  webUrl?: string;
  branch?: string;
  isPrimary?: boolean;
  isWorktree?: boolean;
  mainRoot?: string;
  relPath?: string;
  snapshot?: { id: string; commit: string; ref: string; createdAt: string; atHead: boolean };
  counts?: Record<string, number>;
  truncated?: boolean;
  gate?: GateStatus;
  local?: LocalEngineStatus;
}

const order = ["critical", "high", "medium", "low", "info", "unknown"];

/** "2 critical · 5 high" for the severities present, most severe first. */
export function countsLabel(counts: Record<string, number> | undefined, max = 2): string {
  if (!counts) return "";
  const parts = order.filter((s) => (counts[s] ?? 0) > 0).map((s) => `${counts[s]} ${s}`);
  if (parts.length === 0) return "no open findings";
  return parts.slice(0, max).join(" · ") + (parts.length > max ? " …" : "");
}

export function formatCompactCount(n: number): string {
  if (n < 1000) return String(n);
  if (n < 10_000) return `${(n / 1000).toFixed(1)}k`;
  return `${Math.round(n / 1000)}k`;
}

export function isEphemeralWorktreePath(fsPath: string): boolean {
  const norm = fsPath.replace(/\\/g, "/");
  return /\/(?:\.claude|\.kilo|\.cursor)\/worktrees(?:\/|$)|\/\.worktrees(?:\/|$)/.test(norm);
}

export function isRawUuid(value: string | undefined): boolean {
  if (!value) return false;
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value.trim());
}

export type FindingTab = "all" | "code" | "iac" | "dependencies" | "secrets";
export type FindingConcern = "security" | "reliability" | "performance" | "maintainability";

export function concernLabel(concern: string | undefined): string {
  switch ((concern ?? "").toLowerCase()) {
    case "security":
      return "Security";
    case "reliability":
      return "Reliability";
    case "performance":
      return "Performance";
    case "maintainability":
      return "Maintainability";
    default:
      return "";
  }
}

const LEGACY_TAB_MAP: Record<string, FindingTab> = {
  "-type:dependency,container,malware,secret": "code",
  "category:sast": "code",
  "category:iac": "iac",
  "type:dependency,container,malware": "dependencies",
  "type:secret": "secrets",
};

export function migrateLegacyTabQuery(tab: FindingTab | undefined, query: string | undefined): { tab: FindingTab; query: string } {
  const currentTab: FindingTab = tab || "all";
  const raw = (query ?? "").trim();
  if (!raw) return { tab: currentTab, query: "" };
  const tokens = raw.split(/\s+/);
  let extracted: FindingTab | undefined;
  let changed = false;
  const kept: string[] = [];
  for (const tok of tokens) {
    const lower = tok.toLowerCase();
    const mapped = LEGACY_TAB_MAP[lower];
    if (mapped && !extracted) {
      extracted = mapped;
      changed = true;
    } else if (lower === "category:security") {
      kept.push("concern:security");
      changed = true;
    } else {
      kept.push(tok);
    }
  }
  if (!changed) return { tab: currentTab, query: raw };
  return {
    tab: currentTab === "all" && extracted ? extracted : currentTab,
    query: kept.join(" ").trim(),
  };
}

export function effectiveQuery(mode: "unset" | "local" | "connected", tab: FindingTab, query: string): string {
  const q = query.trim();
  if (/(^|\s)(?:-?type:\S+|category:\S+)/.test(q)) {
    return q;
  }
  let term = "";
  if (mode === "local") {
    if (tab === "code") term = "category:sast";
    else if (tab === "iac") term = "category:iac";
    else if (tab === "secrets") term = "category:secret";
  } else {
    if (tab === "code") term = "-type:dependency,container,malware,secret";
    else if (tab === "iac") term = "category:iac";
    else if (tab === "dependencies") term = "type:dependency,container,malware";
    else if (tab === "secrets") term = "type:secret";
  }
  return [term, q].filter(Boolean).join(" ");
}

export interface RepoDisplayLabel {
  label: string;
  detail: string;
  badge?: "workspace" | "worktree";
}

/** Sorts primary workspace roots first, then nested checkouts, then linked worktrees. */
export function sortStatuses(statuses: Status[]): Status[] {
  const rank = (s: Status) => (s.isWorktree ? 2 : s.isPrimary === false ? 1 : 0);
  return [...statuses].sort((a, b) => rank(a) - rank(b) || (a.repo?.repo ?? a.root).localeCompare(b.repo?.repo ?? b.root));
}

/** Disambiguates duplicate `org/repo` entries (worktrees / forks) and omits redundant shared org prefixes. */
export function formatRepoLabels(statuses: Status[]): Map<string, RepoDisplayLabel> {
  const out = new Map<string, RepoDisplayLabel>();
  const valid = statuses.filter((s) => s.root);
  const orgs = new Set(valid.map((s) => s.repo?.org).filter((o): o is string => !!o));
  const sharedOrg = orgs.size === 1 && valid.length > 1 ? [...orgs][0] : undefined;

  const baseName = (s: Status) => {
    if (!s.repo) return s.relPath || s.root.split(/[\\/]/).pop() || s.root;
    return sharedOrg && s.repo.org === sharedOrg ? s.repo.repo : `${s.repo.org}/${s.repo.repo}`;
  };

  const dupCounts = new Map<string, number>();
  for (const s of valid) {
    const key = s.repo ? `${s.repo.org}/${s.repo.repo}` : baseName(s);
    dupCounts.set(key, (dupCounts.get(key) ?? 0) + 1);
  }

  for (const s of valid) {
    const fullKey = s.repo ? `${s.repo.org}/${s.repo.repo}` : baseName(s);
    const isDup = (dupCounts.get(fullKey) ?? 0) > 1;
    let label = baseName(s);
    if (isDup) {
      const qualifiers = [s.branch, s.relPath].filter(Boolean);
      if (qualifiers.length > 0) label = `${label} (${qualifiers.join(" · ")})`;
    }
    const badge = s.isWorktree ? "worktree" : isDup && s.isPrimary ? "workspace" : undefined;
    const detail = [s.repo ? `${s.repo.org}/${s.repo.repo}` : "", s.branch ? `branch ${s.branch}` : "", s.root].filter(Boolean).join(" · ");
    out.set(s.root, { label, detail, badge });
  }
  return out;
}

export interface StatusBarView {
  text: string;
  tooltip: string;
  warning: boolean;
}

/** Status bar text for the workspace the active editor belongs to (ADR-062 §2). */
export function statusBar(st: Status | undefined): StatusBarView {
  if (!st) return { text: "$(shield) hibou", tooltip: "hibou is starting", warning: false };

  if (st.mode === "local") {
    switch (st.state) {
      case "setupNeeded":
        return { text: "$(shield) hibou (local): setup", tooltip: st.message ?? "Configure Fouine binary for Local Mode", warning: false };
      case "noWorkspace":
        return { text: "$(shield) hibou (local)", tooltip: st.message ?? "Open a folder to scan locally", warning: false };
      case "error":
        return { text: "$(warning) hibou (local)", tooltip: st.message ?? "Local analyzer error", warning: true };
      case "ready": {
        const label = countsLabel(st.counts) || "scanning…";
        const meta = st.local?.ruleCount ? `Fouine ${st.local.version ?? ""} · ${st.local.ruleCount} rules`.trim() : "Local mode";
        return { text: `$(shield) hibou (local): ${label}`, tooltip: `${meta}\n${st.root}`, warning: false };
      }
      default:
        return { text: "$(shield) hibou (local): scanning…", tooltip: "Fouine local analysis is starting", warning: false };
    }
  }

  const localReady = st.local?.state === "ready";
  const localSuffix = localReady && st.local?.counts ? ` · ${countsLabel(st.local.counts)} (local)` : "";

  switch (st.state) {
    case "unset":
      return { text: "$(shield) hibou", tooltip: "Click to Connect to Hibou or Scan Locally", warning: false };
    case "noWorkspace":
      return { text: "$(shield) hibou", tooltip: st.message ?? "Open a folder or repository", warning: false };
    case "unconfigured":
      return { text: "$(shield) hibou: choose mode", tooltip: st.message ?? "Connect to Hibou or Scan Locally", warning: false };
    case "setupNeeded":
      return { text: "$(shield) hibou: setup", tooltip: st.message ?? "Setup required", warning: false };
    case "signedOut":
      return {
        text: localReady ? `$(shield) hibou${localSuffix} · sign in` : "$(sign-in) hibou: sign in",
        tooltip: localReady ? `Local analysis active · ${st.message ?? "Sign in to sync with Hibou"}` : st.message ?? "Sign in to hibou",
        warning: false, // Calm by design (ADR-062 §2)
      };
    case "untracked":
      return {
        text: localReady ? `$(shield) hibou${localSuffix}` : "$(shield) hibou: not tracked",
        tooltip: localReady ? `Local analysis active · ${st.message ?? "Repository is not tracked by hibou"}` : st.message ?? "This repository is not tracked by hibou",
        warning: false,
      };
    case "noSnapshot":
      return {
        text: localReady ? `$(shield) hibou${localSuffix}` : "$(shield) hibou: no scan",
        tooltip: localReady ? `Local analysis active · ${st.message ?? "No server scan for this commit yet"}` : st.message ?? "No hibou scan for this commit",
        warning: false,
      };
    case "error":
      return {
        text: localReady ? `$(shield) hibou${localSuffix} (offline)` : "$(warning) hibou",
        tooltip: localReady ? `Local analysis active · ${st.message ?? "Server unreachable"}` : st.message ?? "hibou error",
        warning: !localReady,
      };
  }

  const parts = [`$(shield) ${countsLabel(st.counts)}`];
  if (st.gate) {
    if (st.gate.state === "pending") parts.push("$(sync) gate pending");
    else parts.push(st.gate.passed ? "$(check) gate" : "$(x) gate");
  }
  const lines = [`hibou — ${st.repo ? `${st.repo.org}/${st.repo.repo}` : st.root}`];
  if (st.snapshot) {
    const at = st.snapshot.atHead ? "this commit" : `ancestor ${st.snapshot.commit.slice(0, 8)} on ${st.snapshot.ref}`;
    lines.push(`Scan of ${at}, ${new Date(st.snapshot.createdAt).toLocaleString()}`);
  }
  if (st.local?.state === "ready") {
    lines.push(`Live local analysis: Fouine ${st.local.version ?? ""} (${st.local.ruleCount ?? 0} rules)`.trim());
  }
  if (st.truncated) lines.push("Only the first 10,000 findings are shown.");
  if (st.gate) {
    lines.push(`PR #${st.gate.pr}: gate ${st.gate.state}${st.gate.passed ? " (passed)" : ""}`);
    for (const r of st.gate.reasons ?? []) lines.push(`  • ${r}`);
  }
  if (st.user) lines.push(`Signed in as ${st.user}`);
  const failing = !!st.gate && st.gate.state !== "pending" && !st.gate.passed;
  return { text: parts.join("  "), tooltip: lines.join("\n"), warning: failing };
}

/** Picks the status of the workspace containing a file path. */
export function statusForPath(statuses: Status[], fsPath: string | undefined): Status | undefined {
  const ordered = sortStatuses(statuses);
  if (ordered.length === 0) return undefined;
  if (fsPath) {
    const norm = (p: string) => p.replace(/\\/g, "/").toLowerCase();
    const target = norm(fsPath);
    const match = ordered
      .filter((s) => s.root && (target === norm(s.root) || target.startsWith(norm(s.root) + "/")))
      .sort((a, b) => b.root.length - a.root.length)[0];
    if (match) return match;
  }
  return ordered[0];
}

export type DiffScope = "uncommitted" | "staged" | "branch";
export type PreCommitBlockOn = "secrets" | "secrets-and-critical" | "off";

export interface DomainSummary {
  domain: "code" | "iac" | "secrets" | "dependencies" | "licenses";
  state: "clean" | "added" | "fixed" | "unverified" | "not_evaluated" | "stale";
  added: number;
  fixed: number;
  note?: string;
}

export interface ChangeFinding {
  fingerprint: string;
  matchBasedId?: string;
  root?: string;
  title: string;
  severity: string;
  status: string;
  accepted: boolean;
  type: string;
  category?: "sast" | "iac" | "dependency" | "secret" | "license";
  origin?: "server" | "local" | "merged";
  rule?: string;
  ruleId?: string;
  scanner?: string;
  path?: string;
  uri?: string;
  range: { start: { line: number; character: number }; end: { line: number; character: number } };
  baselinePath?: string;
  baselineRange?: { start: { line: number; character: number }; end: { line: number; character: number } };
  delta: "added" | "fixed" | "unverified";
  confidence: "verified_local" | "preview" | "unverified";
  resolution?: "removed" | "suppressed" | "file_deleted" | "excluded_by_modified_config";
  reason?: string;
  blocking: boolean;
  webUrl?: string;
  edited?: boolean;
  history?: boolean;
  commit?: string;
}

export interface ChangesResult {
  root: string;
  scope: DiffScope;
  baseRef: string;
  baseCommit?: string;
  headCommit?: string;
  changedFiles: number;
  unstagedFiles?: number;
  truncated?: boolean;
  configModified?: boolean;
  stale?: boolean;
  error?: string;
  domains: DomainSummary[];
  added: ChangeFinding[];
  fixed: ChangeFinding[];
  unverified: ChangeFinding[];
  warnings?: string[];
}

export function isBlockingChange(finding: ChangeFinding, blockOn: PreCommitBlockOn): boolean {
  if (blockOn === "off") return false;
  const cat = (finding.category ?? finding.type ?? "").toLowerCase();
  const sev = (finding.severity ?? "").toLowerCase();
  const isSecret = cat === "secret" || cat === "secrets";
  const isPolicyRefusal = (cat === "dependency" || cat === "dependencies" || cat === "license" || cat === "licenses") && finding.blocking === true;
  if (blockOn === "secrets") {
    return isSecret || isPolicyRefusal;
  }
  return isSecret || sev === "critical" || isPolicyRefusal;
}

export interface PreCommitSummaryView {
  title: string;
  badgeCount: number;
  badgeTooltip: string;
  emptyMessage?: string;
}

export function formatPreCommitSummary(res: ChangesResult | undefined, manualDirty: boolean): PreCommitSummaryView {
  if (manualDirty) {
    return {
      title: "Outdated — click Refresh to rescan",
      badgeCount: 0,
      badgeTooltip: "Manual rescan mode: edits pending rescan",
      emptyMessage: "Outdated in Manual mode — click Refresh to rescan changes.",
    };
  }
  if (!res) {
    return {
      title: "Loading…",
      badgeCount: 0,
      badgeTooltip: "Checking local changes…",
    };
  }
  if (res.scope === "staged" && res.changedFiles === 0) {
    const unstaged = res.unstagedFiles ?? 0;
    const emptyMessage =
      unstaged > 0
        ? `Nothing staged yet (${unstaged} unstaged ${unstaged === 1 ? "file" : "files"})`
        : "Nothing staged yet";
    return {
      title: emptyMessage,
      badgeCount: 0,
      badgeTooltip: emptyMessage,
      emptyMessage,
    };
  }
  const added = res.added.length;
  const fixed = res.fixed.length;
  const unverified = res.unverified.length;
  if (added === 0 && fixed === 0 && unverified === 0 && !res.configModified) {
    return {
      title: "✓ Clean",
      badgeCount: 0,
      badgeTooltip: "No new findings introduced in this diff",
      emptyMessage: "✓ Clean — no new findings in these changes",
    };
  }
  const parts: string[] = [];
  if (added > 0) parts.push(`+${added} added`);
  if (fixed > 0) parts.push(`✓${fixed} fixed`);
  if (unverified > 0) parts.push(`~${unverified} unverified`);
  const summary = parts.length > 0 ? parts.join(" · ") : "✓ Clean";
  return {
    title: summary,
    badgeCount: added,
    badgeTooltip: added > 0 ? `${added} new finding${added === 1 ? "" : "s"} in changes` : summary,
  };
}

export function statusBarWithDelta(base: StatusBarView, res: ChangesResult | undefined, blockOn: PreCommitBlockOn): StatusBarView {
  if (!res || (res.added.length === 0 && res.fixed.length === 0)) {
    return base;
  }
  const deltaParts = [`Δ +${res.added.length}`];
  if (res.fixed.length > 0) {
    deltaParts.push(`✓${res.fixed.length}`);
  }
  const hasBlocking = res.added.some((f) => isBlockingChange(f, blockOn));
  const deltaSummary = [
    `Changes (${res.scope} vs ${res.baseRef}): +${res.added.length} added`,
    res.fixed.length > 0 ? `${res.fixed.length} fixed locally` : "",
    res.unverified.length > 0 ? `${res.unverified.length} unverified` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return {
    text: `${base.text} · ${deltaParts.join(" · ")}`,
    tooltip: base.tooltip ? `${base.tooltip}\n${deltaSummary}` : deltaSummary,
    warning: base.warning || hasBlocking,
  };
}

export type SuppressionHintMode = "name" | "icon" | "off";

export function suppressionHintMode(raw: unknown): SuppressionHintMode {
  return raw === "icon" || raw === "off" ? raw : "name";
}

export function compactSuppressionLabel(label: string, mode: SuppressionHintMode): string | undefined {
  if (mode === "off") return undefined;
  if (mode === "name") return label;
  const wsIdx = label.search(/\s/u);
  if (wsIdx === -1) return label;
  const icon = label.slice(0, wsIdx);
  if (label.startsWith("⊘")) return "⊘";
  const rest = label.slice(wsIdx);
  const suffix = rest.match(/(\s×\d+|\s·\s.+)$/u)?.[1] ?? "";
  return icon + suffix;
}
