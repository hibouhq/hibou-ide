import { execFile } from "node:child_process";
import * as path from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";
import { LanguageClient, ResponseError, State } from "vscode-languageclient/node";
import type { ExtensionMode } from "./extension";
import { ChangeFinding, ChangesResult, DiffScope, formatPreCommitSummary } from "./format";

const execFileAsync = promisify(execFile);

export type ChangesLoadStatus = "idle" | "loading" | "ready" | "unsupported" | "error";

export interface PreCommitSnapshot {
  status: ChangesLoadStatus;
  result?: ChangesResult;
  scope: DiffScope;
  error?: string;
}

export type PreCommitNode =
  | { kind: "warning"; message: string; tooltip: string }
  | { kind: "group"; group: "added" | "fixed" | "unverified"; label: string; items: ChangeFinding[] }
  | { kind: "finding"; group: "added" | "fixed" | "unverified"; scope: DiffScope; finding: ChangeFinding; baseCommit: string; root: string };

/** Read-only fallback document content provider (`hibou-base:`) for baseline commits and `:0` staged blobs. */
export class HibouBaseContentProvider implements vscode.TextDocumentContentProvider {
  async provideTextDocumentContent(uri: vscode.Uri): Promise<string> {
    const params = new URLSearchParams(uri.query);
    const root = params.get("root") ?? "";
    const commit = params.get("commit") ?? "HEAD";
    const rel = uri.path.replace(/^\/+/, "");
    if (
      !root ||
      !rel ||
      rel.startsWith("-") ||
      rel.includes("\0") ||
      rel.split("/").some((seg) => seg === "..") ||
      !/^:0$|^[0-9a-fA-F]{4,64}$|^HEAD(?:~\d+)?$/.test(commit)
    ) {
      return "";
    }
    const resolvedRoot = path.resolve(root);
    const folders = vscode.workspace.workspaceFolders ?? [];
    const inWorkspace = folders.some((f) => {
      const ws = path.resolve(f.uri.fsPath);
      return resolvedRoot === ws || resolvedRoot.startsWith(ws + path.sep);
    });
    if (!inWorkspace) {
      return "";
    }
    const nullDev = process.platform === "win32" ? "NUL" : "/dev/null";
    const spec = commit === ":0" ? `:0:${rel}` : `${commit}:${rel}`;
    try {
      const { stdout } = await execFileAsync(
        "git",
        [
          "--no-optional-locks",
          "-c",
          "protocol.allow=never",
          "-c",
          "core.fsmonitor=false",
          "-c",
          `core.hooksPath=${nullDev}`,
          "-c",
          "diff.external=",
          "-C",
          resolvedRoot,
          "show",
          spec,
        ],
        {
          maxBuffer: 8 * 1024 * 1024,
          timeout: 5000,
          env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0" },
        },
      );
      return stdout;
    } catch {
      return "";
    }
  }
}

export class PreCommitTreeProvider implements vscode.TreeDataProvider<PreCommitNode>, vscode.Disposable {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<PreCommitNode | undefined | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private readonly _onDidUpdate = new vscode.EventEmitter<PreCommitSnapshot>();
  readonly onDidUpdate = this._onDidUpdate.event;

  private treeView: vscode.TreeView<PreCommitNode> | undefined;
  private _scope: DiffScope;
  private _status: ChangesLoadStatus = "idle";
  private _error = "";
  private _lastResult: ChangesResult | undefined;
  private timer: NodeJS.Timeout | undefined;
  private activeRequest: vscode.CancellationTokenSource | undefined;
  private inFlight = false;
  private queuedRefresh: { force: boolean } | undefined;
  private unsupported = false;
  private readonly subs: vscode.Disposable[] = [];

  constructor(
    private readonly client: () => LanguageClient | undefined,
    private readonly mode: () => ExtensionMode,
    private readonly supports: (request: string) => boolean,
    private readonly activeRoot: () => string,
    private readonly isManualDirty: () => boolean,
  ) {
    const configured = vscode.workspace.getConfiguration("hibou").get<string>("preCommit.defaultScope");
    this._scope = configured === "staged" || configured === "branch" ? configured : "uncommitted";
    this.subs.push(this._onDidChangeTreeData, this._onDidUpdate);
  }

  get scope(): DiffScope {
    return this._scope;
  }

  get lastResult(): ChangesResult | undefined {
    return this._lastResult;
  }

  get snapshot(): PreCommitSnapshot {
    return {
      status: this._status,
      result: this._lastResult,
      scope: this._scope,
      error: this._error || undefined,
    };
  }

  attachView(view: vscode.TreeView<PreCommitNode>): void {
    this.treeView = view;
    this.syncChrome();
  }

  setScope(scope: DiffScope): void {
    if (this._scope === scope) return;
    this._scope = scope;
    this.unsupported = false;
    this.queuedRefresh = undefined;
    this.activeRequest?.cancel();
    this.inFlight = false;
    this.scheduleRefresh(0, true);
  }

  resetCapability(): void {
    this.unsupported = false;
    this._error = "";
  }

  clear(): void {
    clearTimeout(this.timer);
    this.queuedRefresh = undefined;
    this.inFlight = false;
    this.activeRequest?.cancel();
    this.activeRequest?.dispose();
    this.activeRequest = undefined;
    this._lastResult = undefined;
    this._status = "idle";
    this._error = "";
    this._onDidChangeTreeData.fire();
    this._onDidUpdate.fire(this.snapshot);
    this.syncChrome();
  }

  scheduleRefresh(debounceMs = 200, force = false): void {
    if (!force && this.isManualDirty()) {
      this.syncChrome();
      return;
    }
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      void this.refresh(force);
    }, debounceMs);
  }

  async refresh(force = false): Promise<ChangesResult | undefined> {
    const enabled = vscode.workspace.getConfiguration("hibou").get<boolean>("preCommit.enabled") !== false;
    if (!enabled) {
      this.clear();
      return undefined;
    }
    if (!force && this.isManualDirty()) {
      this.syncChrome();
      return this._lastResult;
    }
    const mode = this.mode();
    const client = this.client();
    if (mode === "unset" || !client || client.state !== State.Running) {
      this._lastResult = undefined;
      this._status = "idle";
      this._error = "";
      this._onDidChangeTreeData.fire();
      this._onDidUpdate.fire(this.snapshot);
      this.syncChrome();
      return undefined;
    }
    const method = mode === "local" ? "fouine/changes" : "hibou/changes";
    if (!this.supports(method) || this.unsupported) {
      this._lastResult = undefined;
      this._status = "unsupported";
      this._error = "The running language server binary does not support pre-commit diff yet. Rebuild/upgrade fouine or hibou and restart the language server.";
      this._onDidChangeTreeData.fire();
      this._onDidUpdate.fire(this.snapshot);
      this.syncChrome();
      return undefined;
    }

    if (this.inFlight) {
      this.queuedRefresh = { force: force || (this.queuedRefresh?.force ?? false) };
      return this._lastResult;
    }

    this.inFlight = true;
    this.activeRequest?.cancel();
    this.activeRequest?.dispose();
    const cts = new vscode.CancellationTokenSource();
    this.activeRequest = cts;
    this._status = "loading";
    this._error = "";
    this._onDidUpdate.fire(this.snapshot);
    this.syncChrome();

    try {
      const root = this.activeRoot();
      const params: Record<string, unknown> = {
        scope: this._scope,
        includeUnchangedCount: true,
      };
      if (root) params.root = root;
      const res = await client.sendRequest<ChangesResult>(method, params, cts.token);
      if (cts.token.isCancellationRequested) return undefined;
      const normalized = normalizeChangesResult(res);
      this._lastResult = normalized;
      if (normalized.error) {
        this._status = "error";
        this._error = normalized.error;
      } else {
        this._status = "ready";
        this._error = "";
      }
      this._onDidChangeTreeData.fire();
      this._onDidUpdate.fire(this.snapshot);
      this.syncChrome();
      return this._lastResult;
    } catch (err) {
      if (cts.token.isCancellationRequested) return undefined;
      if (err instanceof ResponseError && err.code === -32601) {
        this.unsupported = true;
        this._status = "unsupported";
        this._error = "The running language server binary does not support pre-commit diff yet. Rebuild/upgrade fouine or hibou and restart the language server.";
      } else {
        this._status = "error";
        this._error = err instanceof Error ? err.message : String(err);
      }
      this._lastResult = undefined;
      this._onDidChangeTreeData.fire();
      this._onDidUpdate.fire(this.snapshot);
      this.syncChrome();
      return undefined;
    } finally {
      this.inFlight = false;
      const next = this.queuedRefresh;
      this.queuedRefresh = undefined;
      if (next) {
        void this.refresh(next.force);
      }
    }
  }

  getTreeItem(element: PreCommitNode): vscode.TreeItem {
    if (element.kind === "warning") {
      const item = new vscode.TreeItem(element.message, vscode.TreeItemCollapsibleState.None);
      item.iconPath = new vscode.ThemeIcon("warning", new vscode.ThemeColor("charts.yellow"));
      item.tooltip = element.tooltip;
      return item;
    }
    if (element.kind === "group") {
      const addedCount = this._lastResult?.added.length ?? 0;
      const state =
        element.group === "added"
          ? vscode.TreeItemCollapsibleState.Expanded
          : element.group === "fixed" && addedCount === 0
            ? vscode.TreeItemCollapsibleState.Expanded
            : vscode.TreeItemCollapsibleState.Collapsed;
      const item = new vscode.TreeItem(`${element.label} (${element.items.length})`, state);
      item.iconPath =
        element.group === "added"
          ? new vscode.ThemeIcon("diff-added", new vscode.ThemeColor("charts.red"))
          : element.group === "fixed"
            ? new vscode.ThemeIcon("pass", new vscode.ThemeColor("charts.green"))
            : new vscode.ThemeIcon("question", new vscode.ThemeColor("charts.yellow"));
      return item;
    }

    const f = element.finding;
    const label = f.title || f.ruleId || f.rule || "Finding";
    const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
    const line = (f.range?.start?.line ?? f.baselineRange?.start?.line ?? 0) + 1;
    const rel = f.path || f.baselinePath || "";
    const fileLabel = rel ? `${path.posix.basename(rel.replace(/\\/g, "/"))}:${line}` : `L${line}`;
    item.description = f.ruleId || f.rule ? `${f.ruleId || f.rule} · ${fileLabel}` : fileLabel;
    item.tooltip = [
      f.title,
      f.severity ? `Severity: ${f.severity}` : "",
      f.ruleId || f.rule ? `Rule: ${f.ruleId || f.rule}` : "",
      rel ? `Location: ${rel}:${line}` : "",
      element.group === "fixed" ? "Click to open before/after diff" : "Click to open file location",
    ]
      .filter(Boolean)
      .join("\n");
    item.contextValue = "hibouPreCommitFinding";
    if (element.group === "fixed") {
      item.iconPath = new vscode.ThemeIcon("check", new vscode.ThemeColor("charts.green"));
      item.command = {
        command: "hibou.preCommit.openDiff",
        title: "Open Diff",
        arguments: [element],
      };
    } else if (element.group === "unverified") {
      item.iconPath = new vscode.ThemeIcon("warning", new vscode.ThemeColor("charts.yellow"));
      item.command = {
        command: "hibou.preCommit.openItem",
        title: "Open Finding",
        arguments: [element],
      };
    } else {
      item.iconPath = severityIcon(f.severity, f.blocking);
      item.command = {
        command: "hibou.preCommit.openItem",
        title: "Open Finding",
        arguments: [element],
      };
    }
    return item;
  }

  getChildren(element?: PreCommitNode): PreCommitNode[] {
    if (element?.kind === "group") {
      const baseCommit = this._lastResult?.baseCommit || this._lastResult?.baseRef || "HEAD";
      const root = this._lastResult?.root || this.activeRoot();
      const scope = this._lastResult?.scope ?? this._scope;
      return element.items.map((finding) => ({
        kind: "finding",
        group: element.group,
        scope,
        finding,
        baseCommit,
        root,
      }));
    }
    if (element) return [];

    const res = this._lastResult;
    if (!res) return [];
    const nodes: PreCommitNode[] = [];
    if (res.configModified) {
      nodes.push({
        kind: "warning",
        message: "Security config modified — excluded findings marked unverified",
        tooltip: "A .fouineignore or .hibou.yaml file changed in this diff; baseline findings excluded by the updated config are shown under Unverified.",
      });
    }
    if (res.added.length > 0) {
      nodes.push({ kind: "group", group: "added", label: "Added", items: res.added });
    }
    if (res.fixed.length > 0) {
      nodes.push({ kind: "group", group: "fixed", label: "Fixed locally", items: res.fixed });
    }
    if (res.unverified.length > 0) {
      nodes.push({ kind: "group", group: "unverified", label: "Changed, unverified", items: res.unverified });
    }
    return nodes;
  }

  private syncChrome(): void {
    if (!this.treeView) return;
    const scopeLabel = this._scope === "staged" ? "Staged" : this._scope === "branch" ? "Branch" : "Uncommitted";
    const baseRef = this._lastResult?.baseRef || (this._scope === "branch" ? "origin" : "HEAD");
    this.treeView.description = `${scopeLabel} · vs ${baseRef}`;

    if (this.isManualDirty()) {
      const summary = formatPreCommitSummary(this._lastResult, true);
      this.treeView.badge = undefined;
      this.treeView.message = summary.emptyMessage;
      return;
    }

    if (this._status === "idle") {
      this.treeView.badge = undefined;
      this.treeView.message = "Waiting for language server…";
      return;
    }
    if (this._status === "loading" && !this._lastResult) {
      this.treeView.badge = undefined;
      this.treeView.message = "Checking changes…";
      return;
    }
    if (this._status === "unsupported") {
      this.treeView.badge = undefined;
      this.treeView.message = "Binary predates pre-commit diff — upgrade/rebuild and restart language server.";
      return;
    }
    if (this._status === "error") {
      this.treeView.badge = undefined;
      this.treeView.message = this._error || "Pre-commit check failed.";
      return;
    }

    const summary = formatPreCommitSummary(this._lastResult, false);
    this.treeView.badge = summary.badgeCount > 0 ? { value: summary.badgeCount, tooltip: summary.badgeTooltip } : undefined;
    if (this._lastResult?.truncated) {
      this.treeView.message = "Diff exceeds 200 files / 8 MiB — showing prioritized subset (run `hibou diff --all-files` for full scan).";
    } else {
      this.treeView.message = summary.emptyMessage;
    }
  }

  dispose(): void {
    clearTimeout(this.timer);
    this.activeRequest?.cancel();
    this.activeRequest?.dispose();
    for (const s of this.subs) s.dispose();
  }
}

export async function openPreCommitItem(node: PreCommitNode | undefined): Promise<void> {
  if (!node || node.kind !== "finding") return;
  const relPath = node.finding.path || node.finding.baselinePath || "";
  const targetUri =
    node.scope === "staged" && node.root && relPath
      ? resolveStagedUri(node.root, relPath)
      : resolveFindingUri(node.finding, node.root);
  if (!targetUri) return;
  const selection = findingSelectionRange(node.finding);
  await vscode.window.showTextDocument(targetUri, { selection, preview: true });
}

export async function openPreCommitDiff(node: PreCommitNode | undefined): Promise<void> {
  if (!node || node.kind !== "finding") return;
  const f = node.finding;
  const worktreeUri = resolveFindingUri(f, node.root);
  if (!worktreeUri) return;

  const basePath = f.baselinePath || f.path || "";
  const targetRel = f.path || basePath;
  const commit = node.baseCommit || "HEAD";
  const leftUri = await resolveBaselineGitUri(worktreeUri, node.root, basePath, commit);
  const rightUri =
    node.scope === "staged" && node.root && targetRel
      ? resolveStagedUri(node.root, targetRel)
      : worktreeUri;
  const selection = findingSelectionRange(f, node.group === "fixed");
  const label = path.posix.basename((basePath || worktreeUri.path).replace(/\\/g, "/"));
  if (f.resolution === "file_deleted") {
    await vscode.window.showTextDocument(leftUri, { selection, preview: true });
    return;
  }
  const rightLabel = node.scope === "staged" ? "Staged" : "Working";
  await vscode.commands.executeCommand("vscode.diff", leftUri, rightUri, `${label} (${commit.slice(0, 7)} ↔ ${rightLabel})`, {
    selection,
    preview: true,
  });
}

function findingSelectionRange(f: ChangeFinding, preferBaseline = false): vscode.Range {
  const r = preferBaseline ? (f.baselineRange ?? f.range) : (f.range ?? f.baselineRange);
  const start = new vscode.Position(r?.start?.line ?? 0, r?.start?.character ?? 0);
  const end = new vscode.Position(r?.end?.line ?? r?.start?.line ?? 0, r?.end?.character ?? r?.start?.character ?? 0);
  return new vscode.Range(start, end);
}

function resolveStagedUri(root: string, relPath: string): vscode.Uri {
  const cleanRel = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  return vscode.Uri.parse(`hibou-base:/${cleanRel}?root=${encodeURIComponent(root)}&commit=%3A0`);
}

function resolveFindingUri(f: ChangeFinding, root: string): vscode.Uri | undefined {
  if (f.uri) return vscode.Uri.parse(f.uri);
  const rel = f.path || f.baselinePath;
  if (!rel || !root) return undefined;
  return vscode.Uri.file(path.join(root, ...rel.split(/[\\/]/)));
}

async function resolveBaselineGitUri(targetUri: vscode.Uri, root: string, relPath: string, commit: string): Promise<vscode.Uri> {
  interface GitExtensionAPI {
    toGitUri?: (uri: vscode.Uri, ref: string) => vscode.Uri;
  }
  const gitExt = vscode.extensions.getExtension<{ getAPI(version: 1): GitExtensionAPI }>("vscode.git");
  try {
    const api = gitExt ? (gitExt.isActive ? gitExt.exports : await gitExt.activate()).getAPI(1) : undefined;
    if (api?.toGitUri) {
      const baseUri = root && relPath ? vscode.Uri.file(path.join(root, ...relPath.split(/[\\/]/))) : targetUri;
      return api.toGitUri(baseUri, commit);
    }
  } catch {
    // Fall back to read-only hibou-base provider below.
  }
  const cleanRel = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  return vscode.Uri.parse(`hibou-base:/${cleanRel}?root=${encodeURIComponent(root)}&commit=${encodeURIComponent(commit)}`);
}

function severityIcon(severity: string, blocking: boolean): vscode.ThemeIcon {
  const s = (severity || "").toLowerCase();
  if (blocking || s === "critical") return new vscode.ThemeIcon("error", new vscode.ThemeColor("charts.red"));
  if (s === "high") return new vscode.ThemeIcon("warning", new vscode.ThemeColor("charts.orange"));
  if (s === "medium") return new vscode.ThemeIcon("info", new vscode.ThemeColor("charts.yellow"));
  return new vscode.ThemeIcon("info", new vscode.ThemeColor("charts.blue"));
}

function normalizeChangesResult(res: ChangesResult): ChangesResult {
  return {
    ...res,
    domains: Array.isArray(res.domains) ? res.domains : [],
    added: Array.isArray(res.added) ? res.added : [],
    fixed: Array.isArray(res.fixed) ? res.fixed : [],
    unverified: Array.isArray(res.unverified) ? res.unverified : [],
    warnings: Array.isArray(res.warnings) ? res.warnings : [],
  };
}
