import { randomBytes } from "node:crypto";
import * as vscode from "vscode";
import { LanguageClient, State } from "vscode-languageclient/node";
import type { ExtensionMode } from "./extension";
import { ChangeFinding, ChangesResult, DiffScope, effectiveQuery, formatRepoLabels, isRawUuid, migrateLegacyTabQuery, Status } from "./format";
import type { ChangesLoadStatus, PreCommitSnapshot } from "./preCommitTree";

export interface CodeFlowHop {
  uri: string;
  path: string;
  line: number;
  column?: number;
  message: string;
}

/** A row of hibou/findings or fouine/findings (PROTOCOL.md). */
export interface PanelFinding {
  fingerprint: string;
  matchBasedId?: string;
  title: string;
  severity: string;
  status: string;
  accepted: boolean;
  type: string;
  category?: "sast" | "iac" | "dependency" | "secret";
  concern?: string;
  tags?: string[];
  origin?: "server" | "local" | "merged";
  rule?: string;
  scanner?: string;
  component?: string;
  package?: string;
  version?: string;
  advisoryId?: string;
  path?: string;
  uri?: string;
  root?: string;
  range: { start: { line: number; character: number }; end: { line: number; character: number } };
  edited?: boolean;
  kev?: boolean;
  presence?: string;
  history?: boolean;
  commit?: string;
  cvss?: number;
  cvssVersion?: string;
  epss?: number;
  epssPercentile?: number;
  cwes?: { id: number; name: string }[];
  codeFlow?: CodeFlowHop[];
  webUrl: string;
}

export interface PresetItem {
  id: string;
  name: string;
  query: string;
  scope: "builtin" | "org" | "user" | "local";
  editable: boolean;
}

/** View options the user changes in the panel; kept per workspace. */
interface ViewState {
  tab: "all" | "code" | "iac" | "dependencies" | "secrets";
  groupBy: "file" | "severity" | "rule";
  query: string;
  thisFile: boolean;
  viewScope?: "changes" | "workspace" | "file";
  hideUnconfirmed: boolean;
  collapsed: string[];
  /** Work tree shown; "" follows the active/primary repository, "*" shows
   * every repository of the workspace, grouped by repository. */
  root: string;
}

// Default to active/primary repository instead of "*" to prevent double-counting
// nested checkouts or worktrees.
const defaultView: ViewState = { tab: "all", groupBy: "file", query: "", thisFile: false, hideUnconfirmed: false, collapsed: [], root: "" };
const stateKey = "hibou.panel.v3";
const localPresetsKey = "hibou.localPresets.v1";

const connectedBuiltins: PresetItem[] = [
  { id: "builtin:open-risk", name: "Open risk", query: "status:detected", scope: "builtin", editable: false },
  { id: "builtin:exploited", name: "Exploited open risk", query: "status:detected exploited:true", scope: "builtin", editable: false },
];

const localBuiltins: PresetItem[] = [
  { id: "builtin:high-critical", name: "High & Critical", query: "severity:high", scope: "builtin", editable: false },
  { id: "builtin:iac", name: "IaC issues", query: "category:iac", scope: "builtin", editable: false },
];

type FromWebview =
  | { type: "ready" }
  | { type: "open"; uri: string; line: number; column?: number }
  | { type: "openWeb"; url: string }
  | { type: "setView"; patch: Partial<ViewState> }
  | { type: "setViewScope"; viewScope: "changes" | "workspace" | "file" }
  | { type: "setDiffScope"; scope: DiffScope }
  | { type: "refreshChanges" }
  | { type: "openChangeDiff"; finding: ChangeFinding; scope?: DiffScope; baseCommit?: string; root?: string }
  | { type: "openChangeItem"; finding: ChangeFinding; scope?: DiffScope; baseCommit?: string; root?: string }
  | { type: "setRescanMode"; mode: "auto" | "manual" }
  | { type: "refresh" }
  | { type: "command"; command: string }
  | { type: "cweSets" }
  | { type: "cweSearch"; id: number; query: string; roots?: boolean }
  | { type: "savePreset"; query: string }
  | { type: "deletePreset"; id: string; name: string; scope: "org" | "user" | "local" };

/**
 * The hibou side panel: welcome onboarding, calm local fallback banner,
 * overview, multi-tier filter presets, and grouped findings.
 */
export class FindingsPanel implements vscode.WebviewViewProvider, vscode.Disposable {
  static readonly viewType = "hibou.findings";

  private view: vscode.WebviewView | undefined;
  private state: ViewState;
  private findings: PanelFinding[] = [];
  /** Every finding, unfiltered: tab counts and "in this view" completion. */
  private all: PanelFinding[] = [];
  private totalCount = 0;
  private hiddenBlockerCount = 0;
  private concernCounts: Record<string, number> = {};
  private error = "";
  private serverPresets: PresetItem[] = [];
  private canWriteUser = false;
  private canWriteOrg = false;
  private presetsError = "";
  private loading = false;
  private reloadQueued = false;
  /** Root the current findings were fetched for. */
  private loadedRoot = "";
  private timer: NodeJS.Timeout | undefined;
  private timerDueAt = 0;
  private changesResult: ChangesResult | undefined;
  private diffScope: DiffScope = "uncommitted";
  private changesStatus: ChangesLoadStatus = "idle";
  private changesError = "";
  private readonly subs: vscode.Disposable[] = [];

  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly client: () => LanguageClient | undefined,
    private readonly status: () => Status | undefined,
    private readonly supports: (request: string) => boolean,
    private readonly statuses: () => Status[],
    private readonly mode: () => ExtensionMode,
    private readonly rescanMode: () => "auto" | "manual" = () => "auto",
    private readonly rescanStale: () => boolean = () => false,
    private readonly rescanning: () => boolean = () => false,
    private readonly onSwitchDiffScope: (scope: DiffScope) => void = () => undefined,
    private readonly onRefreshChanges: () => void = () => undefined,
    private readonly onOpenChangeDiff: (finding: ChangeFinding, scope: DiffScope, baseCommit: string, root: string) => void = () => undefined,
    private readonly onOpenChangeItem: (finding: ChangeFinding, scope: DiffScope, baseCommit: string, root: string) => void = () => undefined,
  ) {
    const saved = context.workspaceState.get<Partial<ViewState>>(stateKey, {});
    const merged = { ...defaultView, ...saved };
    const migrated = migrateLegacyTabQuery(merged.tab, merged.query);
    this.state = { ...merged, tab: migrated.tab, query: migrated.query };
    this.subs.push(
      // Switching to a file of another repository switches the panel to it.
      vscode.window.onDidChangeActiveTextEditor(() =>
        this.state.root !== "*" && (this.current()?.root ?? "") !== this.loadedRoot ? this.refresh(0) : this.post(),
      ),
      vscode.languages.onDidChangeDiagnostics(() => this.refresh(1500)),
    );
  }

  resolveWebviewView(view: vscode.WebviewView): void {
    this.view = view;
    const media = vscode.Uri.joinPath(this.context.extensionUri, "media");
    const codicons = vscode.Uri.joinPath(this.context.extensionUri, "dist", "codicons");
    view.webview.options = { enableScripts: true, localResourceRoots: [media, codicons] };
    view.webview.html = this.html(view.webview, media, codicons);
    view.webview.onDidReceiveMessage((msg: FromWebview) => this.onMessage(msg), undefined, this.subs);
    view.onDidChangeVisibility(() => view.visible && this.refresh(0), undefined, this.subs);
  }

  /** Re-fetches findings (and presets) after delay ms; preserves an earlier pending refresh. */
  refresh(delay = 300): void {
    const due = Date.now() + delay;
    if (this.timer && this.timerDueAt <= due) return;
    clearTimeout(this.timer);
    this.timerDueAt = due;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.timerDueAt = 0;
      void this.load();
    }, delay);
  }

  private localPresets(): PresetItem[] {
    const saved = this.context.globalState.get<{ id: string; name: string; query: string }[]>(localPresetsKey, []);
    return saved.map((p) => ({ ...p, scope: "local" as const, editable: true }));
  }

  private allPresets(): PresetItem[] {
    const builtins = this.mode() === "local" ? localBuiltins : connectedBuiltins;
    return [...builtins, ...this.serverPresets, ...this.localPresets()];
  }

  private isDisplayable(s: Status): boolean {
    return s.state === "ready" || s.local?.state === "ready";
  }

  /** The repository shown: the one chosen in the panel, else the active/primary editor's. */
  private current(): Status | undefined {
    const all = this.statuses();
    if (this.state.root && this.state.root !== "*") {
      const chosen = all.find((s) => s.root === this.state.root);
      if (chosen) return chosen;
    }
    if (this.state.root === "*") {
      const ready = all.find((s) => this.isDisplayable(s));
      if (ready) return ready;
    }
    return this.status();
  }

  refreshChanges(snap: PreCommitSnapshot): void {
    this.changesResult = snap.result;
    this.diffScope = snap.scope;
    this.changesStatus = snap.status;
    this.changesError = snap.error ?? "";
    void this.view?.webview.postMessage({
      type: "changes",
      result: this.changesResult,
      scope: this.diffScope,
      status: this.changesStatus,
      error: this.changesError,
      manualDirty: this.rescanStale(),
    });
  }

  async openChangesScope(scope?: DiffScope): Promise<void> {
    if (scope && scope !== this.diffScope) {
      this.diffScope = scope;
      this.onSwitchDiffScope(scope);
    }
    this.state = { ...this.state, viewScope: "changes", thisFile: false };
    await this.context.workspaceState.update(stateKey, this.state);
    this.view?.show?.(false);
    this.post();
    this.onRefreshChanges();
  }

  /** Re-renders without fetching (status or active editor changed). */
  post(): void {
    const statuses = this.statuses();
    const status = this.current();
    const labels = formatRepoLabels(statuses);
    const repos = statuses
      .filter((s) => s.root)
      .map((s) => {
        const meta = labels.get(s.root);
        return {
          root: s.root,
          label: meta?.label ?? (s.repo ? `${s.repo.org}/${s.repo.repo}` : s.root.split(/[\\/]/).pop() || s.root),
          detail: meta?.detail ?? s.root,
          badge: meta?.badge,
          state: s.state,
          localReady: s.local?.state === "ready",
        };
      });
    void this.view?.webview.postMessage({
      type: "update",
      mode: this.mode(),
      rescanMode: this.rescanMode(),
      rescanStale: this.rescanStale(),
      rescanning: this.rescanning(),
      state: this.state,
      status,
      findings: this.findings,
      all: this.all,
      totalCount: this.totalCount || this.all.length,
      hiddenBlockerCount: this.hiddenBlockerCount,
      concernCounts: this.concernCounts,
      error: this.error,
      presets: this.allPresets(),
      canWriteUser: this.canWriteUser,
      canWriteOrg: this.canWriteOrg,
      presetsError: this.presetsError,
      repos,
      followsEditor: !this.state.root,
      allRepos: this.state.root === "*",
      loading: this.loading,
      activeUri: vscode.window.activeTextEditor?.document.uri.toString() ?? "",
      changesResult: this.changesResult,
      diffScope: this.diffScope,
      changesStatus: this.changesStatus,
      changesError: this.changesError,
    });
  }

  private async load(): Promise<void> {
    const client = this.client();
    if (!this.view?.visible) return;
    const mode = this.mode();
    if (mode === "unset" || !client || client.state !== State.Running) {
      this.findings = [];
      this.all = [];
      this.error = "";
      this.post();
      return;
    }

    if (this.loading) {
      this.reloadQueued = true;
      return;
    }
    this.loading = true;
    this.post();

    try {
      if (mode === "local") {
        try {
          const all = await client.sendRequest<{ findings: PanelFinding[]; totalCount?: number; concernCounts?: Record<string, number> }>("fouine/findings", {});
          this.all = sanitizeFindings(all.findings ?? []);
          this.totalCount = all.totalCount ?? this.all.length;
          this.concernCounts = all.concernCounts ?? {};
          const q = effectiveQuery(mode, this.state.tab, this.state.query);
          if (q) {
            const res = await client.sendRequest<{ findings: PanelFinding[]; totalCount?: number; hiddenBlockerCount?: number; concernCounts?: Record<string, number>; error?: string }>("fouine/findings", { query: q });
            this.findings = sanitizeFindings(res.findings ?? []);
            this.totalCount = res.totalCount ?? this.totalCount;
            this.hiddenBlockerCount = res.hiddenBlockerCount ?? computeHiddenBlockers(this.all, this.findings);
            this.concernCounts = res.concernCounts ?? this.concernCounts;
            this.error = res.error ?? "";
          } else {
            this.findings = this.all;
            this.hiddenBlockerCount = 0;
            this.error = "";
          }
        } catch (err) {
          this.findings = [];
          this.totalCount = 0;
          this.hiddenBlockerCount = 0;
          this.concernCounts = {};
          this.error = err instanceof Error ? err.message : String(err);
        }
        this.serverPresets = [];
        this.canWriteUser = false;
        this.canWriteOrg = false;
        this.presetsError = "";
        return;
      }

      // "*": every repository (the language server's list is unscoped).
      const root = this.state.root === "*" ? "" : (this.current()?.root ?? "");
      this.loadedRoot = this.state.root === "*" ? "*" : root;
      try {
        const all = await client.sendRequest<{ findings: PanelFinding[] }>("hibou/findings", { root });
        this.all = sanitizeFindings(all.findings ?? []);
        this.totalCount = this.all.length;
        this.concernCounts = {};
        const q = effectiveQuery(mode, this.state.tab, this.state.query);
        if (q) {
          const res = await client.sendRequest<{ findings: PanelFinding[]; error?: string }>("hibou/findings", { root, query: q });
          this.findings = sanitizeFindings(res.findings ?? []);
          this.hiddenBlockerCount = computeHiddenBlockers(this.all, this.findings);
          this.error = res.error ?? "";
        } else {
          this.findings = this.all;
          this.hiddenBlockerCount = 0;
          this.error = "";
        }
      } catch (err) {
        this.findings = [];
        this.error = err instanceof Error ? err.message : String(err);
      }
      if (this.supports("hibou/presets")) {
        try {
          const res = await client.sendRequest<{
            presets: { id: string; name: string; query: string; scope?: "user" | "org"; editable?: boolean }[];
            canWriteUser?: boolean;
            canWriteOrg?: boolean;
            error?: string;
          }>("hibou/presets", root ? { root } : undefined);
          this.serverPresets = (res.presets ?? []).map((p) => ({
            id: p.id,
            name: p.name,
            query: p.query,
            scope: p.scope ?? "user",
            editable: p.editable ?? (p.scope ?? "user") === "user",
          }));
          this.canWriteUser = res.canWriteUser ?? this.supports("hibou/presetSave");
          this.canWriteOrg = res.canWriteOrg ?? false;
          this.presetsError = res.error ?? "";
        } catch {
          this.serverPresets = [];
          this.canWriteUser = false;
          this.canWriteOrg = false;
        }
      }
    } finally {
      this.loading = false;
      this.post();
      if (this.reloadQueued) {
        this.reloadQueued = false;
        void this.load();
      }
    }
  }

  private async onMessage(msg: FromWebview): Promise<void> {
    switch (msg.type) {
      case "ready":
        this.post();
        this.refresh(0);
        if ((this.state.viewScope ?? (this.state.thisFile ? "file" : "workspace")) === "changes") {
          this.onRefreshChanges();
        }
        return;
      case "open": {
        const pos = new vscode.Position(msg.line, msg.column ?? 0);
        await vscode.window.showTextDocument(vscode.Uri.parse(msg.uri), { selection: new vscode.Range(pos, pos), preview: true });
        return;
      }
      case "openWeb":
        if (/^https?:\/\//.test(msg.url)) await vscode.env.openExternal(vscode.Uri.parse(msg.url));
        return;
      case "setView": {
        const queryChanged =
          (msg.patch.tab !== undefined && msg.patch.tab !== this.state.tab) ||
          (msg.patch.query !== undefined && msg.patch.query !== this.state.query) ||
          (msg.patch.root !== undefined && msg.patch.root !== this.state.root);
        const nextPatch: Partial<ViewState> = { ...msg.patch };
        if (msg.patch.thisFile !== undefined && msg.patch.viewScope === undefined) {
          nextPatch.viewScope = msg.patch.thisFile ? "file" : "workspace";
        }
        this.state = { ...this.state, ...nextPatch };
        await this.context.workspaceState.update(stateKey, this.state);
        if (queryChanged) this.refresh(0);
        else this.post();
        return;
      }
      case "setViewScope": {
        this.state = {
          ...this.state,
          viewScope: msg.viewScope,
          thisFile: msg.viewScope === "file",
        };
        await this.context.workspaceState.update(stateKey, this.state);
        this.post();
        if (msg.viewScope === "changes") {
          this.onRefreshChanges();
        }
        return;
      }
      case "setDiffScope":
        this.diffScope = msg.scope;
        this.onSwitchDiffScope(msg.scope);
        this.post();
        return;
      case "refreshChanges":
        this.onRefreshChanges();
        return;
      case "openChangeDiff":
        this.onOpenChangeDiff(
          msg.finding,
          msg.scope || this.changesResult?.scope || this.diffScope,
          msg.baseCommit || this.changesResult?.baseCommit || this.changesResult?.baseRef || "HEAD",
          msg.root || this.changesResult?.root || this.current()?.root || "",
        );
        return;
      case "openChangeItem":
        this.onOpenChangeItem(
          msg.finding,
          msg.scope || this.changesResult?.scope || this.diffScope,
          msg.baseCommit || this.changesResult?.baseCommit || this.changesResult?.baseRef || "HEAD",
          msg.root || this.changesResult?.root || this.current()?.root || "",
        );
        return;
      case "setRescanMode":
        await vscode.workspace.getConfiguration("hibou").update("rescanMode", msg.mode === "manual" ? "manual" : "auto", vscode.ConfigurationTarget.Global);
        this.post();
        return;
      case "refresh":
        await vscode.commands.executeCommand("hibou.refresh");
        this.refresh(0);
        return;
      case "cweSets":
      case "cweSearch": {
        const client = this.client();
        const request = msg.type === "cweSets" ? "hibou/cweSets" : "hibou/cweSearch";
        if (this.mode() !== "connected" || !client || client.state !== State.Running || !this.supports(request)) return;
        try {
          const data = await client.sendRequest(request, msg.type === "cweSearch" ? { query: msg.query, roots: msg.roots } : undefined);
          void this.view?.webview.postMessage({ type: "cwe", kind: msg.type, id: msg.type === "cweSearch" ? msg.id : 0, query: msg.type === "cweSearch" ? msg.query : "", data });
        } catch {
          // Completion is best effort.
        }
        return;
      }
      case "savePreset":
        await this.handleSavePreset(msg.query);
        return;
      case "deletePreset":
        await this.handleDeletePreset(msg);
        return;
      case "command":
        if (
          [
            "hibou.connect",
            "hibou.scanLocally",
            "hibou.setFouinePath",
            "hibou.showLogs",
            "hibou.signIn",
            "hibou.setServer",
            "hibou.openRepo",
            "hibou.restart",
            "hibou.refresh",
            "workbench.action.files.openFolder",
          ].includes(msg.command)
        ) {
          await vscode.commands.executeCommand(msg.command);
        }
        return;
    }
  }

  private async handleSavePreset(query: string): Promise<void> {
    const trimmed = query.trim();
    if (!trimmed) return;
    const name = (
      await vscode.window.showInputBox({
        title: "Save filter preset",
        prompt: `Query: ${trimmed}`,
        placeHolder: "Critical dependencies",
        ignoreFocusOut: true,
        validateInput: (v) => (v.trim() ? undefined : "Enter a preset name."),
      })
    )?.trim();
    if (!name) return;

    let scope: "user" | "org" | "local" = this.mode() === "connected" && this.supports("hibou/presetSave") && this.canWriteUser ? "user" : "local";
    if (this.mode() === "connected" && this.supports("hibou/presetSave") && this.canWriteOrg) {
      const choice = await vscode.window.showQuickPick(
        [
          { label: "Mine (personal)", description: "Visible only to you across web UI & IDEs", scope: "user" as const },
          { label: "Team (shared with org)", description: "Visible to everyone in the repository org", scope: "org" as const },
        ],
        { title: `Save "${name}" to…` },
      );
      if (!choice) return;
      scope = choice.scope;
    }

    if (scope === "local") {
      const list = this.localPresets();
      const existing = list.find((p) => p.name.toLowerCase() === name.toLowerCase());
      if (existing) {
        const replace = await vscode.window.showWarningMessage(`Local preset "${name}" already exists. Replace its query?`, { modal: true }, "Replace");
        if (replace !== "Replace") return;
      }
      const next = list.filter((p) => p.name.toLowerCase() !== name.toLowerCase()).map(({ id, name: n, query: q }) => ({ id, name: n, query: q }));
      next.push({ id: existing?.id ?? `local:${Date.now()}`, name, query: trimmed });
      await this.context.globalState.update(localPresetsKey, next);
      this.post();
      return;
    }

    const existing = this.serverPresets.find((p) => p.scope === scope && p.name.toLowerCase() === name.toLowerCase());
    if (existing) {
      const replace = await vscode.window.showWarningMessage(`Preset "${name}" already exists in ${scope === "org" ? "Team" : "Mine"}. Replace its query?`, { modal: true }, "Replace");
      if (replace !== "Replace") return;
    }
    const client = this.client();
    if (!client) return;
    try {
      const root = this.state.root === "*" ? (this.current()?.root ?? "") : this.state.root;
      await client.sendRequest("hibou/presetSave", { name, query: trimmed, scope, root: root || undefined, replaceId: existing?.id });
      this.refresh(0);
    } catch (err) {
      void vscode.window.showErrorMessage(`hibou: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private async handleDeletePreset(msg: { id: string; name: string; scope: "org" | "user" | "local" }): Promise<void> {
    const detail = msg.scope === "org" ? "Removes this Team preset for everyone in the organization." : undefined;
    const ok = await vscode.window.showWarningMessage(`Delete preset "${msg.name}"?`, { modal: true, detail }, "Delete");
    if (ok !== "Delete") return;

    if (msg.scope === "local") {
      const next = this.localPresets().filter((p) => p.id !== msg.id).map(({ id, name, query }) => ({ id, name, query }));
      await this.context.globalState.update(localPresetsKey, next);
      this.post();
      return;
    }

    const client = this.client();
    if (!client || !this.supports("hibou/presetDelete")) return;
    try {
      const root = this.state.root === "*" ? (this.current()?.root ?? "") : this.state.root;
      await client.sendRequest("hibou/presetDelete", { id: msg.id, scope: msg.scope, root: root || undefined });
      this.refresh(0);
    } catch (err) {
      void vscode.window.showErrorMessage(`hibou: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  private html(webview: vscode.Webview, media: vscode.Uri, codicons: vscode.Uri): string {
    const nonce = randomBytes(18).toString("base64url");
    const uri = (base: vscode.Uri, file: string) => webview.asWebviewUri(vscode.Uri.joinPath(base, file));
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource}; font-src ${webview.cspSource}; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="stylesheet" href="${uri(codicons, "codicon.css")}?v=${nonce}">
<link rel="stylesheet" href="${uri(media, "panel.css")}?v=${nonce}">
</head>
<body>
<div id="app"></div>
<script nonce="${nonce}" src="${uri(media, "panel.js")}?v=${nonce}"></script>
</body>
</html>`;
  }

  dispose(): void {
    clearTimeout(this.timer);
    this.timer = undefined;
    this.timerDueAt = 0;
    for (const s of this.subs) s.dispose();
  }
}

function sanitizeFindings(list: PanelFinding[]): PanelFinding[] {
  return list.map((f) => (isRawUuid(f.advisoryId) ? { ...f, advisoryId: undefined } : f));
}

function computeHiddenBlockers(all: PanelFinding[], visible: PanelFinding[]): number {
  const seen = new Set(visible.map((f) => f.fingerprint));
  let hidden = 0;
  for (const f of all) {
    if (f.status === "suppressed" || f.accepted) continue;
    if (seen.has(f.fingerprint)) continue;
    if (f.severity === "critical" || f.severity === "high" || f.severity === "error") {
      hidden++;
    }
  }
  return hidden;
}
