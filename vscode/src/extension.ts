import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";
import { LanguageClient, LanguageClientOptions, Middleware, ResponseError, ServerOptions, State, WorkspaceEdit } from "vscode-languageclient/node";
import { FouineSetupNeededError, resolveBinary, resolveFouineBinary, userLevelSetting, userLevelStringSetting } from "./binary";

const execFileAsync = promisify(execFile);
import { compactSuppressionLabel, DiffScope, isEphemeralWorktreePath, LocalEngineStatus, PreCommitBlockOn, sortStatuses, Status, statusBar, statusBarWithDelta, statusForPath, suppressionHintMode } from "./format";
import { FindingsPanel } from "./panel";
import { isInsecureRemote, normalizeServer } from "./platform";
import { HibouBaseContentProvider, openPreCommitDiff, openPreCommitItem, PreCommitNode, PreCommitTreeProvider } from "./preCommitTree";
import { DependencyPatchReview } from "./remediation";

/** JSON-RPC error the language server returns when the hibou server predates
 * device login (ADR-043): fall back to pasting a token. */
const loginUnsupported = -32901;

/** Highest hibou/* protocol version this extension understands. `hibou lsp`
 * ships with each hibou release while the extension updates from the stores,
 * so it must cope with older and newer servers (PROTOCOL.md). */
export const supportedProtocol = 1;

export type ExtensionMode = "unset" | "local" | "connected";

interface LocalLspStatus {
  root: string;
  state: "starting" | "ready" | "error";
  engineVersion?: string;
  ruleCount?: number;
  indexedFiles?: number;
  lastScanMs?: number;
  counts?: Record<string, number>;
  message?: string;
}

let ext: Extension | undefined;

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  ext = new Extension(context);
  await ext.restart();
}

export async function deactivate(): Promise<void> {
  await ext?.stop();
}

class Extension {
  private client: LanguageClient | undefined;
  private server: string | undefined;
  private mode: ExtensionMode = "unset";
  private statuses: Status[] = [];
  private readonly log: vscode.LogOutputChannel;
  private readonly statusItem: vscode.StatusBarItem;
  private readonly panel: FindingsPanel;
  private readonly preCommit: PreCommitTreeProvider;
  private readonly coverage: CoverageGutter;
  private readonly dependencyPatches: DependencyPatchReview;
  private schemaRegistered = false;
  /** hibou/* or fouine/* requests the running server advertised at initialize. */
  private serverRequests = new Set<string>();
  private gitSubs: vscode.Disposable[] = [];
  private watchedRepos = new Set<string>();
  private manualDirty = false;
  private rescanning = false;

  constructor(private readonly context: vscode.ExtensionContext) {
    this.log = vscode.window.createOutputChannel("hibou", { log: true });
    this.statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
    this.statusItem.command = "hibou.showMenu";
    this.preCommit = new PreCommitTreeProvider(
      () => this.client,
      () => this.mode,
      (request) => this.serverRequests.has(request),
      () => this.current()?.root ?? vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "",
      () => this.manualDirty,
    );
    this.panel = new FindingsPanel(
      context,
      () => this.client,
      () => this.current(),
      (request) => this.serverRequests.has(request),
      () => this.statuses,
      () => this.mode,
      () => this.rescanMode(),
      () => this.manualDirty,
      () => this.rescanning,
      (scope) => {
        this.preCommit.setScope(scope);
      },
      () => {
        void this.preCommit.refresh(true);
      },
      (finding, scope, baseCommit, root) => {
        void openPreCommitDiff({
          kind: "finding",
          group: finding.delta === "fixed" ? "fixed" : finding.delta === "unverified" ? "unverified" : "added",
          scope,
          finding,
          baseCommit,
          root,
        });
      },
      (finding, scope, baseCommit, root) => {
        void openPreCommitItem({
          kind: "finding",
          group: finding.delta === "fixed" ? "fixed" : finding.delta === "unverified" ? "unverified" : "added",
          scope,
          finding,
          baseCommit,
          root,
        });
      },
    );
    this.coverage = new CoverageGutter(() => this.client, () => this.mode);
    this.dependencyPatches = new DependencyPatchReview(context.extensionUri);
    const preCommitView = vscode.window.createTreeView("hibou.preCommit", {
      treeDataProvider: this.preCommit,
      showCollapseAll: true,
    });
    this.preCommit.attachView(preCommitView);
    const c = context.subscriptions;
    c.push(
      this.log,
      this.statusItem,
      this.coverage,
      this.panel,
      this.preCommit,
      preCommitView,
      vscode.workspace.registerTextDocumentContentProvider("hibou-base", new HibouBaseContentProvider()),
      this.dependencyPatches,
    );
    c.push(vscode.window.registerWebviewViewProvider(FindingsPanel.viewType, this.panel, { webviewOptions: { retainContextWhenHidden: true } }));
    c.push(
      this.preCommit.onDidUpdate((snap) => {
        this.panel.refreshChanges(snap);
        this.renderStatus();
      }),
      vscode.languages.onDidChangeDiagnostics((e) => {
        if (this.manualDirty) return;
        if (e.uris.some((u) => u.scheme === "file")) {
          this.preCommit.scheduleRefresh(450);
        }
      }),
    );

    const cmd = (id: string, fn: (...args: any[]) => unknown) => c.push(vscode.commands.registerCommand(id, fn));
    cmd("hibou.connect", () => this.connect());
    cmd("hibou.scanLocally", () => this.scanLocally());
    cmd("hibou.setFouinePath", () => this.setFouinePath());
    cmd("hibou.showLogs", () => this.log.show(true));
    cmd("hibou.signIn", () => this.signIn());
    cmd("hibou.signOut", () => this.signOut());
    cmd("hibou.setServer", () => this.setServer());
    cmd("hibou.refresh", () => this.refresh());
    cmd("hibou.toggleRescanMode", () => this.toggleRescanMode());
    cmd("hibou.openRepo", () => this.openRepo());
    cmd("hibou.toggleCoverage", () => this.toggleCoverage());
    cmd("hibou.showMenu", () => this.showMenu());
    cmd("hibou.restart", () => this.restart());
    cmd("hibou.checkStagedSecrets", () => this.checkStagedSecrets());
    cmd("hibou.reviewDependencyPatch", async () => {
      if (!this.supports("hibou/remediationApply") || !this.client) return;
      try {
        await this.dependencyPatches.open(this.client, this.statuses.map((s) => s.root));
      } catch (err) {
        void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
      }
    });
    cmd("hibou.prepareDependencyFixes", async () => {
      if (!this.supports("hibou/remediationPrepare") || !this.supports("hibou/remediationGenerate") || !this.supports("hibou/remediationRevise") || !this.client) return;
      try {
        await this.dependencyPatches.generate(this.client, this.statuses.map((s) => s.root), {
          managedPublication:
            this.serverRequests.has("hibou/remediationManagedGenerate") && this.serverRequests.has("hibou/remediationManagedPublish"),
          managedCancel: this.serverRequests.has("hibou/remediationCancel"),
        });
      } catch (err) {
        void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
      }
    });
    cmd("hibou.suppress", (arg: { uri: string; fingerprint: string; line: number }) => this.suppress(arg));
    cmd("hibou.triage", (arg: { uri: string; fingerprint: string; action: string }) => this.triage(arg));
    cmd("hibou.preCommit.switchScope", () => this.switchPreCommitScope());
    cmd("hibou.preCommit.refresh", () => this.refreshPreCommit());
    cmd("hibou.preCommit.openInPanel", () => this.openPreCommitInPanel());
    cmd("hibou.preCommit.openDiff", (node?: PreCommitNode) => openPreCommitDiff(node));
    cmd("hibou.preCommit.openItem", (node?: PreCommitNode) => openPreCommitItem(node));

    c.push(vscode.window.onDidChangeActiveTextEditor(() => this.renderStatus()));
    c.push(
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (
          [
            "hibou.mode",
            "hibou.server",
            "hibou.path",
            "hibou.fouine.path",
            "hibou.fouine.autoDownload",
            "hibou.localAnalysis.enabled",
            "hibou.includeWorktrees",
            "hibou.org",
            "hibou.repo",
            "hibou.notifyPush",
            "hibou.pollSeconds",
            "hibou.showSuppressed",
            "hibou.secretCheck.enabled",
          ].some((k) => e.affectsConfiguration(k))
        ) {
          void this.restart();
        } else if (e.affectsConfiguration("hibou.coverage.enabled")) {
          this.coverage.refreshAll();
        } else if (e.affectsConfiguration("hibou.inlayHints.suppressions")) {
          this.refreshInlayHints();
        } else if (e.affectsConfiguration("hibou.rescanMode")) {
          if (this.rescanMode() === "auto") {
            this.manualDirty = false;
          }
          this.renderStatus();
          this.panel.post();
          if (this.rescanMode() === "auto" && this.client) {
            this.syncOpenDocuments();
            void this.refresh();
          }
        } else if (e.affectsConfiguration("hibou.preCommit")) {
          if (e.affectsConfiguration("hibou.preCommit.defaultScope")) {
            const next = vscode.workspace.getConfiguration("hibou").get<string>("preCommit.defaultScope");
            if (next === "uncommitted" || next === "staged" || next === "branch") {
              this.preCommit.setScope(next);
            }
          }
          this.preCommit.scheduleRefresh(0, true);
          this.renderStatus();
        }
      }),
    );
  }

  private async effectiveMode(): Promise<{ mode: ExtensionMode; server?: string }> {
    const rawMode = userLevelStringSetting("mode");
    const server = await resolveServer();
    if (rawMode === "local") return { mode: "local", server };
    if (rawMode === "connected") return { mode: "connected", server };
    // Migrate existing installations that already configured a server URL.
    if (server) return { mode: "connected", server };
    return { mode: "unset", server: undefined };
  }

  async start(): Promise<void> {
    const resolved = await this.effectiveMode();
    this.mode = resolved.mode;
    this.server = resolved.server;
    this.serverRequests.clear();
    this.manualDirty = false;

    if (this.mode === "unset") {
      this.setStatuses([{ root: "", mode: "unset", state: "unset", message: "Connect to a Hibou server or scan locally with Fouine." }]);
      return;
    }

    if (this.mode === "local") {
      await this.startLocal();
      return;
    }

    await this.startConnected();
  }

  private async startLocal(): Promise<void> {
    const wsRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "";
    let binary: string;
    try {
      binary = await resolveFouineBinary(this.context, this.log);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.log.appendLine(`Local mode setup needed: ${msg}`);
      this.setStatuses([{
        root: wsRoot,
        mode: "local",
        state: err instanceof FouineSetupNeededError ? "setupNeeded" : "error",
        message: msg,
      }]);
      return;
    }

    if (!wsRoot) {
      this.setStatuses([{
        root: "",
        mode: "local",
        state: "noWorkspace",
        message: "Open a folder or repository to run local Fouine analysis.",
      }]);
      return;
    }

    const args = ["lsp", "--stdio"];
    if (this.context.globalStorageUri.fsPath) {
      args.push("--cache-dir", path.join(this.context.globalStorageUri.fsPath, "fouine-cache"));
    }
    const includeWorktrees = vscode.workspace.getConfiguration("hibou").get<boolean>("includeWorktrees") === true;
    if (!includeWorktrees) {
      for (const pat of [".claude/worktrees/**", ".worktrees/**", ".kilo/worktrees/**", ".cursor/worktrees/**"]) {
        args.push("--exclude", pat);
      }
    }

    const serverOptions: ServerOptions = { command: binary, args, options: { env: process.env } };
    const clientOptions: LanguageClientOptions = {
      documentSelector: [{ scheme: "file" }],
      outputChannel: this.log,
      middleware: this.lspMiddleware(),
      initializationOptions: {
        mode: "local",
        clientId: "hibou-vscode",
      },
    };
    const client = new LanguageClient("hibou-fouine", "hibou (Fouine)", serverOptions, clientOptions);
    this.client = client;
    this.setStatuses([{ root: wsRoot, mode: "local", state: "ready", isPrimary: true, local: { state: "starting", engine: "fouine" } }]);
    client.onDidChangeState((e) => {
      if (e.newState === State.Stopped && this.client === client) {
        this.setStatuses([{
          root: wsRoot,
          mode: "local",
          state: "error",
          message: "The Fouine language server stopped. Run “hibou: Restart Language Server”.",
        }]);
      }
    });
    try {
      await client.start();
    } catch (err) {
      const msg = errorText(err);
      this.log.appendLine(`Fouine language server failed to start: ${msg}`);
      this.client = undefined;
      await client.dispose().catch(() => undefined);
      this.setStatuses([{ root: wsRoot, mode: "local", state: "error", message: `Fouine failed to start: ${msg}` }]);
      return;
    }

    const advertised = (client.initializeResult?.capabilities as { experimental?: { fouine?: { protocol?: number; requests?: string[] } } } | undefined)?.experimental?.fouine;
    if (!advertised || typeof advertised.protocol !== "number") {
      this.setStatuses([{ root: wsRoot, mode: "local", state: "error", message: `${binary} is not a compatible Fouine language server. Upgrade fouine, or fix hibou.fouine.path.` }]);
      await this.stop();
      return;
    }
    this.serverRequests = new Set(advertised.requests ?? []);
    if (advertised.protocol > supportedProtocol) {
      void vscode.window.showWarningMessage(`hibou: your Fouine binary speaks a newer IDE protocol (${advertised.protocol}) than this extension (${supportedProtocol}). Update the hibou extension.`);
    }
    client.onNotification("fouine/statusChanged", (lst: LocalLspStatus) => {
      this.setStatuses([mapLocalStatus(lst, wsRoot)]);
      this.panel.refresh();
      if (lst.state === "ready" && !this.manualDirty) {
        this.preCommit.scheduleRefresh(150);
      }
    });
    try {
      const lst = await client.sendRequest<LocalLspStatus>("fouine/status");
      this.setStatuses([mapLocalStatus(lst, wsRoot)]);
    } catch (err) {
      this.setStatuses([{ root: wsRoot, mode: "local", state: "error", message: errorText(err) }]);
    }
    this.preCommit.resetCapability();
    void this.hookGitRepositories();
    this.preCommit.scheduleRefresh(100);
  }

  private async startConnected(): Promise<void> {
    if (!this.server) {
      this.setStatuses([{ root: "", mode: "connected", state: "unconfigured", message: "Set your Hibou server URL or switch to Local Mode." }]);
      return;
    }
    if (isInsecureRemote(this.server)) {
      this.setStatuses([{ root: "", mode: "connected", state: "error", message: `Refusing plain http to ${this.server}: use https.` }]);
      return;
    }

    let binary: string;
    try {
      binary = await resolveBinary(this.context, this.server, this.log);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.log.appendLine(`Cannot start the language server: ${msg}`);
      this.setStatuses([{ root: "", mode: "connected", state: "error", message: msg }]);
      return;
    }

    // A hibou release older than the IDE support has no `lsp` command; say so
    // instead of letting the client restart it in a loop.
    try {
      await execFileAsync(binary, ["lsp", "--help"], { timeout: 10_000 });
    } catch {
      const msg = `${binary} has no 'lsp' command: the hibou server (${this.server}) runs a release older than the IDE support. Upgrade hibou, or set hibou.path to a newer hibou binary.`;
      this.log.error(msg);
      this.setStatuses([{ root: "", mode: "connected", state: "error", message: msg }]);
      return;
    }

    const env: NodeJS.ProcessEnv = { ...process.env, HIBOU_SERVER: this.server };
    const token = await this.context.secrets.get(secretKey(this.server));
    if (token) env.HIBOU_TOKEN = token; // environment, never argv (ADR-042 §3)

    const cfg = vscode.workspace.getConfiguration("hibou");
    const fouinePath = userLevelStringSetting("fouine.path") ?? "";
    const serverOptions: ServerOptions = { command: binary, args: ["lsp"], options: { env } };
    const clientOptions: LanguageClientOptions = {
      documentSelector: [{ scheme: "file" }],
      outputChannel: this.log,
      middleware: this.lspMiddleware(),
      initializationOptions: {
        server: this.server,
        clientId: "hibou-vscode",
        clientName: os.hostname(),
        org: cfg.get<string>("org") ?? "",
        repo: cfg.get<string>("repo") ?? "",
        notifyPush: cfg.get<boolean>("notifyPush") ?? true,
        pollSeconds: cfg.get<number>("pollSeconds") ?? 120,
        showSuppressed: cfg.get<boolean>("showSuppressed") ?? false,
        // Consent to send staged diffs is read from user settings only.
        secretCheck: userLevelSetting<boolean>("secretCheck.enabled") === true,
        localAnalysis: cfg.get<boolean>("localAnalysis.enabled") ?? true,
        fouinePath,
        includeWorktrees: cfg.get<boolean>("includeWorktrees") ?? false,
      },
    };
    const client = new LanguageClient("hibou", "hibou", serverOptions, clientOptions);
    this.client = client;
    client.onDidChangeState((e) => {
      if (e.newState === State.Stopped && this.client === client) {
        this.setStatuses([{ root: "", mode: "connected", state: "error", message: "The hibou language server stopped. Run “hibou: Restart Language Server”." }]);
      }
    });
    try {
      await client.start();
    } catch (err) {
      const msg = errorText(err);
      this.log.appendLine(`Language server failed to start: ${msg}`);
      // Dispose, not just stop: a failed client keeps its registered
      // commands, and the next start would collide with them.
      this.client = undefined;
      await client.dispose().catch(() => undefined);
      this.setStatuses([{ root: "", mode: "connected", state: "error", message: `Language server failed to start: ${msg}` }]);
      return;
    }
    const advertised = (client.initializeResult?.capabilities as { experimental?: { hibou?: { protocol?: number; requests?: string[] } } } | undefined)?.experimental?.hibou;
    if (!advertised || typeof advertised.protocol !== "number") {
      this.setStatuses([{ root: "", mode: "connected", state: "error", message: `${binary} is not a compatible hibou language server. Upgrade your hibou server, or fix hibou.path.` }]);
      await this.stop();
      return;
    }
    this.serverRequests = new Set(advertised.requests ?? []);
    if (advertised.protocol > supportedProtocol) {
      void vscode.window.showWarningMessage(`hibou: your server speaks a newer IDE protocol (${advertised.protocol}) than this extension (${supportedProtocol}). Update the hibou extension.`);
    }
    client.onNotification("hibou/statusChanged", (st: Status) => {
      const tagged: Status = { ...st, mode: "connected" };
      const next = sortStatuses([...this.statuses.filter((s) => s.root !== st.root && s.root !== ""), tagged]);
      this.statuses = next;
      this.renderStatus();
      this.panel.refresh();
      this.coverage.refreshAll();
      if (!this.manualDirty) {
        this.preCommit.scheduleRefresh(200);
      }
    });
    const list = (await client.sendRequest<Status[]>("hibou/status")).map((s) => ({ ...s, mode: "connected" as const }));
    if (list.length === 0) {
      this.setStatuses([{ root: "", mode: "connected", state: "noWorkspace", message: "Open a Git repository folder to inspect Hibou findings." }]);
    } else {
      this.setStatuses(sortStatuses(list));
    }
    void this.registerYamlSchema();
    void this.hookGitRepositories(client);
    this.preCommit.resetCapability();
    this.preCommit.scheduleRefresh(100);
  }

  async stop(): Promise<void> {
    for (const sub of this.gitSubs) sub.dispose();
    this.gitSubs = [];
    this.watchedRepos.clear();
    this.preCommit.clear();
    const client = this.client;
    this.client = undefined;
    this.serverRequests.clear();
    if (!client) return;
    try {
      if (client.state === State.Running) {
        await client.stop(2000);
      }
      // dispose() also unregisters the commands the client registered, so it
      // runs on a stopped client too: one that crashed still holds them.
      await client.dispose();
    } catch (err) {
      // A client whose start failed cannot be stopped; nothing to clean up.
      this.log.info(`stop: ${errorText(err)}`);
    }
  }

  private ready: Promise<void> = Promise.resolve();

  restart(): Promise<void> {
    // Queued: a settings change and the Restart command at once would start
    // two clients, and the second collides with the first one's commands.
    this.ready = this.ready.catch(() => undefined).then(async () => {
      await this.stop();
      await this.start();
      this.panel.refresh();
    });
    return this.ready;
  }

  private setStatuses(statuses: Status[]): void {
    this.statuses = statuses;
    this.renderStatus();
    this.panel.refresh();
  }

  private current(): Status | undefined {
    return statusForPath(this.statuses, vscode.window.activeTextEditor?.document.uri.fsPath);
  }

  private renderStatus(): void {
    this.panel.post();
    const st = this.current();
    const preCommitEnabled = vscode.workspace.getConfiguration("hibou").get<boolean>("preCommit.enabled") !== false;
    const rawBlockOn = vscode.workspace.getConfiguration("hibou").get<string>("preCommit.blockOn");
    const blockOn: PreCommitBlockOn =
      rawBlockOn === "off" || rawBlockOn === "secrets-and-critical" ? rawBlockOn : "secrets";
    const view = statusBarWithDelta(
      statusBar(st),
      preCommitEnabled && !this.manualDirty ? this.preCommit.lastResult : undefined,
      blockOn,
    );
    this.statusItem.text = view.text;
    this.statusItem.tooltip = view.tooltip;
    this.statusItem.backgroundColor = view.warning ? new vscode.ThemeColor("statusBarItem.warningBackground") : undefined;
    this.statusItem.show();
    void vscode.commands.executeCommand("setContext", "hibou.mode", this.mode);
    void vscode.commands.executeCommand("setContext", "hibou.state", st?.state ?? "unset");
  }

  private async connect(): Promise<void> {
    if (!(await this.setServer())) return;
    const cfg = vscode.workspace.getConfiguration("hibou");
    await cfg.update("mode", "connected", vscode.ConfigurationTarget.Global);
    // Let any onDidChangeConfiguration restart enqueue, then wait until ready.
    await new Promise((r) => setTimeout(r, 20));
    await this.ready;
    if (!this.client) await this.restart();
    const st = this.current();
    if (st?.state === "signedOut") {
      await this.signIn();
    }
  }

  private async scanLocally(): Promise<void> {
    await vscode.workspace.getConfiguration("hibou").update("mode", "local", vscode.ConfigurationTarget.Global);
    await new Promise((r) => setTimeout(r, 20));
    await this.ready;
    if (this.mode !== "local") await this.restart();
  }

  private async setFouinePath(): Promise<void> {
    const current = userLevelStringSetting("fouine.path") ?? "";
    const value = await vscode.window.showInputBox({
      title: "Fouine binary path",
      value: current,
      placeHolder: "/usr/local/bin/fouine (leave empty for PATH / cache / release)",
      ignoreFocusOut: true,
    });
    if (value === undefined) return;
    await vscode.workspace.getConfiguration("hibou").update("fouine.path", value.trim(), vscode.ConfigurationTarget.Global);
  }

  private async signIn(): Promise<void> {
    if (!this.server || this.mode !== "connected") {
      const ok = await this.setServer();
      if (!ok) return;
      await vscode.workspace.getConfiguration("hibou").update("mode", "connected", vscode.ConfigurationTarget.Global);
      await new Promise((r) => setTimeout(r, 20));
      await this.ready;
    }
    if (!this.client && this.server) {
      await this.restart();
    }
    const client = this.client;
    if (!client || !this.server) {
      void vscode.window.showErrorMessage("hibou: the language server is not running. Check the hibou output.");
      return;
    }
    let start: { userCode: string; verificationUri: string; verificationUriComplete: string; expiresIn: number };
    try {
      start = await client.sendRequest("hibou/login/start");
    } catch (err) {
      if (err instanceof ResponseError && err.code === loginUnsupported) return this.pasteToken(client);
      void vscode.window.showErrorMessage(`hibou: sign-in failed: ${errorText(err)}`);
      return;
    }

    const target = sameOrigin(start.verificationUriComplete, this.server) ?? sameOrigin(start.verificationUri, this.server) ?? `${this.server}/device`;
    const open = "Copy Code and Open Browser";
    const choice = await vscode.window.showInformationMessage(
      `Sign in to hibou with the code ${start.userCode}`,
      { modal: true, detail: `Approve this request in your browser and check that it shows the same code: ${start.userCode}.\nThe code expires in ${Math.round(start.expiresIn / 60)} minutes.` },
      open,
    );
    if (choice !== open) {
      void client.sendRequest("hibou/login/cancel");
      return;
    }
    await vscode.env.clipboard.writeText(start.userCode);
    await vscode.env.openExternal(vscode.Uri.parse(target));

    await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: `hibou: waiting for approval of ${start.userCode} in the browser…`, cancellable: true },
      async (_progress, cancel) => {
        cancel.onCancellationRequested(() => void client.sendRequest("hibou/login/cancel"));
        try {
          const res = await client.sendRequest<{ token: string; tokenName?: string; user?: string; expiresAt?: string; preset?: string }>("hibou/login/wait", undefined, cancel);
          await this.context.secrets.store(secretKey(this.server!), res.token);
          const until = res.expiresAt ? ` until ${new Date(res.expiresAt).toLocaleDateString()}` : "";
          const access = res.preset === "triage" ? "read-only + triage" : "read-only";
          void vscode.window.showInformationMessage(`hibou: signed in${res.user ? ` as ${res.user}` : ""} (${access} token${until}).`);
        } catch (err) {
          if (!cancel.isCancellationRequested) void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
        }
      },
    );
  }

  private async pasteToken(client: LanguageClient): Promise<void> {
    const token = await vscode.window.showInputBox({
      title: "hibou: this server predates browser sign-in",
      prompt: `Create a read-only API key in ${this.server}/settings (API Keys) and paste it here.`,
      password: true,
      ignoreFocusOut: true,
    });
    if (!token) return;
    try {
      await client.sendRequest("hibou/setToken", { token });
      await this.context.secrets.store(secretKey(this.server!), token.trim());
      void vscode.window.showInformationMessage("hibou: signed in.");
    } catch (err) {
      void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
    }
  }

  private async signOut(): Promise<void> {
    if (this.client && this.mode === "connected") {
      try {
        await this.client.sendRequest("hibou/logout");
      } catch (err) {
        this.log.appendLine(`logout: ${errorText(err)}`);
      }
    }
    if (this.server) await this.context.secrets.delete(secretKey(this.server));
    void vscode.window.showInformationMessage("hibou: signed out. A token borrowed from `hibou login` stays valid for the CLI.");
  }

  private async setServer(): Promise<boolean> {
    const value = await vscode.window.showInputBox({
      title: "hibou server URL",
      value: this.server ?? "",
      placeHolder: "https://hibou.example.com",
      ignoreFocusOut: true,
      validateInput: (v) => {
        const s = normalizeServer(v);
        if (!s) return "Enter the URL of your hibou server.";
        if (isInsecureRemote(s)) return "Use https:// (plain http is only allowed to localhost).";
        return undefined;
      },
    });
    const server = value ? normalizeServer(value) : undefined;
    if (!server) return false;
    try {
      const resp = await fetch(`${server}/api/v1/version`, { signal: AbortSignal.timeout(10_000) });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    } catch (err) {
      const go = await vscode.window.showWarningMessage(`${server} does not answer like a hibou server (${errorText(err)}). Use it anyway?`, "Use Anyway");
      if (go !== "Use Anyway") return false;
    }
    const cfg = vscode.workspace.getConfiguration("hibou");
    await cfg.update("server", server, vscode.ConfigurationTarget.Global);
    if (cfg.inspect<string>("mode")?.globalValue === "local") {
      await cfg.update("mode", "connected", vscode.ConfigurationTarget.Global);
    }
    return true;
  }

  private rescanMode(): "auto" | "manual" {
    return vscode.workspace.getConfiguration("hibou").get<string>("rescanMode") === "manual" ? "manual" : "auto";
  }

  private async toggleRescanMode(): Promise<void> {
    const next = this.rescanMode() === "manual" ? "auto" : "manual";
    await vscode.workspace.getConfiguration("hibou").update("rescanMode", next, vscode.ConfigurationTarget.Global);
  }

  private markManualDirty(): void {
    if (this.manualDirty) return;
    this.manualDirty = true;
    this.renderStatus();
  }

  private lspMiddleware(): Middleware {
    return {
      didOpen: (doc, next) => (this.rescanMode() === "manual" ? Promise.resolve() : next(doc)),
      didChange: (e, next) => {
        if (this.rescanMode() !== "manual") return next(e);
        if (e.document.uri.scheme === "file" && e.contentChanges.length > 0) {
          this.markManualDirty();
        }
        return Promise.resolve();
      },
      didSave: (doc, next) => {
        if (this.rescanMode() !== "manual") return next(doc);
        if (doc.uri.scheme === "file") {
          this.markManualDirty();
        }
        return Promise.resolve();
      },
      didClose: (doc, next) => (this.rescanMode() === "manual" ? Promise.resolve() : next(doc)),
      provideInlayHints: async (document, viewPort, token, next) => {
        const mode = suppressionHintMode(vscode.workspace.getConfiguration("hibou", document.uri).get("inlayHints.suppressions"));
        if (mode === "off") return [];
        const hints = await next(document, viewPort, token);
        if (!hints || mode === "name") return hints;
        for (const h of hints) {
          if (typeof h.label === "string") {
            const label = compactSuppressionLabel(h.label, mode);
            if (label !== undefined) h.label = label;
          }
        }
        return hints;
      },
    };
  }

  private refreshInlayHints(): void {
    try {
      const feature = this.client?.getFeature("textDocument/inlayHint");
      if (!feature) return;
      for (const editor of vscode.window.visibleTextEditors) {
        feature.getProvider(editor.document)?.onDidChangeInlayHints.fire();
      }
    } catch {
      // Hints refresh on the next edit or scroll if the client is not ready.
    }
  }

  private syncOpenDocuments(): void {
    const client = this.client;
    if (!client || client.state !== State.Running) return;
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme !== "file") continue;
      void client.sendNotification("textDocument/didChange", {
        textDocument: { uri: doc.uri.toString(), version: doc.version },
        contentChanges: [{ text: doc.getText() }],
      });
    }
  }

  private async refresh(): Promise<void> {
    if (!this.client) return this.restart();
    this.rescanning = true;
    this.panel.post();
    try {
      if (this.rescanMode() === "manual") {
        this.syncOpenDocuments();
      }
      if (this.mode === "local") {
        const wsRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? "";
        if (this.serverRequests.has("fouine/rescan")) {
          const lst = await this.client.sendRequest<LocalLspStatus>("fouine/rescan");
          this.manualDirty = false;
          this.setStatuses([mapLocalStatus(lst, wsRoot)]);
        } else {
          await this.restart();
        }
        return;
      }
      const list = (await this.client.sendRequest<Status[]>("hibou/refresh")).map((s) => ({ ...s, mode: "connected" as const }));
      this.manualDirty = false;
      this.setStatuses(list.length ? sortStatuses(list) : [{ root: "", mode: "connected", state: "noWorkspace", message: "Open a Git repository folder to inspect Hibou findings." }]);
    } finally {
      this.rescanning = false;
      this.panel.post();
      void this.preCommit.refresh(true);
    }
  }

  private async switchPreCommitScope(): Promise<void> {
    const current = this.preCommit.scope;
    const pick = await vscode.window.showQuickPick<{ label: string; description: string; scope: DiffScope }>(
      [
        { label: "Uncommitted", description: `${current === "uncommitted" ? "Current · " : ""}Staged + unstaged + untracked vs HEAD`, scope: "uncommitted" },
        { label: "Staged", description: `${current === "staged" ? "Current · " : ""}Git index (:0) vs HEAD`, scope: "staged" },
        { label: "Branch", description: `${current === "branch" ? "Current · " : ""}Working tree vs branch merge-base`, scope: "branch" },
      ],
      { title: "Hibou Pre-Commit Diff Scope" },
    );
    if (!pick) return;
    this.preCommit.setScope(pick.scope);
    this.panel.refreshChanges(this.preCommit.snapshot);
  }

  private async refreshPreCommit(): Promise<void> {
    if (this.manualDirty && this.rescanMode() === "manual") {
      await this.refresh();
      return;
    }
    await this.preCommit.refresh(true);
  }

  private async openPreCommitInPanel(): Promise<void> {
    await vscode.commands.executeCommand("hibou.findings.focus");
    await this.panel.openChangesScope(this.preCommit.scope);
  }

  private openRepo(): void {
    const url = this.current()?.webUrl ?? this.server;
    if (url) void vscode.env.openExternal(vscode.Uri.parse(url));
  }

  private async toggleCoverage(): Promise<void> {
    const cfg = vscode.workspace.getConfiguration("hibou");
    await cfg.update("coverage.enabled", !cfg.get<boolean>("coverage.enabled"), vscode.ConfigurationTarget.Global);
  }

  private async showMenu(): Promise<void> {
    const st = this.current();
    const cfg = vscode.workspace.getConfiguration("hibou");
    const covOn = cfg.get<boolean>("coverage.enabled") === true;
    const hasToken = this.server ? !!(await this.context.secrets.get(secretKey(this.server))) : false;

    const items: (vscode.QuickPickItem & { run?: () => unknown })[] = [];
    if (st?.message) {
      items.push({ label: st.message, kind: vscode.QuickPickItemKind.Separator });
    }
    if (this.mode === "unset") {
      items.push(
        { label: "$(plug) Connect to Hibou", description: "Server findings, dependencies & PR gates", run: () => this.connect() },
        { label: "$(shield) Scan Locally", description: "Offline SAST & IaC via Fouine", run: () => this.scanLocally() },
      );
    } else if (this.mode === "local") {
      const rescanMode = this.rescanMode();
      items.push(
        { label: "$(refresh) Rescan workspace", run: () => this.refresh() },
        {
          label: `$(sync) Rescan mode: ${rescanMode === "manual" ? "Manual" : "Auto"}`,
          description: rescanMode === "manual" ? "Rescan only when triggered · Click to switch to Auto" : "Updates on edits & saves · Click to switch to Manual",
          run: () => this.toggleRescanMode(),
        },
        { label: "$(plug) Connect to Hibou", description: "Sync dependencies, secrets & PR gates", run: () => this.connect() },
        { label: "$(file-binary) Set Fouine binary path", run: () => this.setFouinePath() },
      );
    } else {
      if (st?.state === "signedOut" || st?.state === "unconfigured") {
        items.push({ label: "$(sign-in) Sign in", run: () => this.signIn() });
      }
      if (st?.gate?.url) {
        items.push({ label: `$(git-pull-request) Gate for PR #${st.gate.pr}: ${st.gate.state}`, run: () => vscode.env.openExternal(vscode.Uri.parse(st.gate!.url!)) });
      }
      if (st?.webUrl) {
        items.push({ label: "$(link-external) Open repository in hibou", run: () => this.openRepo() });
      }
      if (this.serverRequests.has("hibou/remediationPrepare") && this.serverRequests.has("hibou/remediationGenerate") && this.serverRequests.has("hibou/remediationRevise")) {
        items.push({ label: "$(wrench) Prepare batch dependency fixes", run: () => vscode.commands.executeCommand("hibou.prepareDependencyFixes") });
      }
      const rescanMode = this.rescanMode();
      items.push(
        { label: "$(refresh) Refresh findings", run: () => this.refresh() },
        {
          label: `$(sync) Rescan mode: ${rescanMode === "manual" ? "Manual" : "Auto"}`,
          description: rescanMode === "manual" ? "Rescan only when triggered · Click to switch to Auto" : "Updates on edits & saves · Click to switch to Manual",
          run: () => this.toggleRescanMode(),
        },
        { label: `$(graph-line) Coverage gutter: ${covOn ? "On" : "Off"}`, description: "Click to toggle", run: () => this.toggleCoverage() },
        { label: "$(server) Set server URL", description: this.server, run: () => this.setServer() },
        { label: "$(shield) Switch to Local Mode", description: "Offline Fouine analysis only", run: () => this.scanLocally() },
      );
      if (st?.user || hasToken) {
        items.push({ label: "$(sign-out) Sign out", description: st?.user, run: () => this.signOut() });
      }
    }

    items.push(
      { label: "$(debug-restart) Restart language server", run: () => this.restart() },
      { label: "$(output) Show output logs", run: () => this.log.show(true) },
    );
    const pick = await vscode.window.showQuickPick(items, { title: "hibou" });
    await pick?.run?.();
  }

  private async suppress(arg: { uri: string; fingerprint: string; line: number }): Promise<void> {
    const client = this.client;
    if (!client || !this.supports("hibou/suppressionEdit")) return;
    const reason = await vscode.window.showInputBox({
      title: "Suppress with a native directive",
      prompt: "Why is this safe? The scanner records it as the suppression's justification.",
      ignoreFocusOut: true,
      validateInput: (v) => (v.trim() ? undefined : "A justification is required."),
    });
    if (!reason) return;
    try {
      const edit = await client.sendRequest<WorkspaceEdit>("hibou/suppressionEdit", { ...arg, reason });
      await vscode.workspace.applyEdit(await client.protocol2CodeConverter.asWorkspaceEdit(edit));
    } catch (err) {
      void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
    }
  }

  private async triage(arg: { uri: string; fingerprint: string; action: string }): Promise<void> {
    const client = this.client;
    if (!client || !this.supports("hibou/triage")) return;
    let reason = "";
    let expiresInDays = 0;
    const ask = async (title: string, prompt: string) =>
      vscode.window.showInputBox({ title, prompt, ignoreFocusOut: true, validateInput: (v) => (v.trim() ? undefined : "A justification is required.") });
    switch (arg.action) {
      case "accept": {
        const r = await ask("Accept the risk", "Why is the risk acceptable?");
        if (!r) return;
        const exp = await vscode.window.showQuickPick(
          [
            { label: "30 days", days: 30 },
            { label: "90 days", days: 90 },
            { label: "180 days", days: 180 },
            { label: "No expiry", days: 0 },
          ],
          { title: "Re-review the acceptance after" },
        );
        if (!exp) return;
        reason = r;
        expiresInDays = exp.days;
        break;
      }
      case "false_positive": {
        const r = await ask("Mark as false positive", "Why is this not a real issue?");
        if (!r) return;
        reason = r;
        break;
      }
      case "dispute": {
        const r = await ask("Dispute the suppression", "Why should this suppressed finding count again?");
        if (!r) return;
        reason = r;
        break;
      }
      default: {
        const ok = await vscode.window.showWarningMessage(arg.action === "reopen" ? "Remove the acceptance and reopen this finding?" : "Withdraw the dispute?", { modal: true }, "Confirm");
        if (ok !== "Confirm") return;
      }
    }
    try {
      const res = await client.sendRequest<{ ok: boolean; message: string; webUrl?: string }>("hibou/triage", { ...arg, reason, expiresInDays });
      if (res.ok) {
        void vscode.window.showInformationMessage(`hibou: ${res.message}`);
        return;
      }
      const pick = await vscode.window.showWarningMessage(`hibou: ${res.message}`, ...(res.webUrl ? ["Open in Browser"] : []));
      if (pick && res.webUrl) void vscode.env.openExternal(vscode.Uri.parse(res.webUrl));
    } catch (err) {
      void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
    }
  }

  /** Reports whether the running server advertises `request`, distinguishing
   * unconfigured/stopped/local states from genuinely older Hibou servers. */
  private supports(request: string): boolean {
    if (this.mode === "unset") {
      void vscode.window.showInformationMessage("hibou: Connect to Hibou or choose Scan Locally first.");
      return false;
    }
    if (!this.client || this.client.state !== State.Running) {
      void vscode.window.showWarningMessage("hibou: the language server is not running yet. Try again or check hibou logs.");
      return false;
    }
    if (this.serverRequests.has(request)) return true;
    void vscode.window.showWarningMessage("hibou: your hibou server is too old for this feature. Upgrade hibou to use it.");
    return false;
  }

  private async checkStagedSecrets(): Promise<void> {
    if (!this.supports("hibou/secretCheck")) return;
    const cfg = vscode.workspace.getConfiguration("hibou");
    if (userLevelSetting<boolean>("secretCheck.enabled") !== true) {
      const enable = "Enable and Check";
      const pick = await vscode.window.showWarningMessage(
        "Check staged changes for secrets?",
        { modal: true, detail: `This sends your staged diff (git diff --cached) to ${this.server ?? "your hibou server"}. The server scans it and stores nothing. You can turn it off with the hibou.secretCheck.enabled setting.` },
        enable,
      );
      if (pick !== enable) return;
      await cfg.update("secretCheck.enabled", true, vscode.ConfigurationTarget.Global);
      await new Promise((r) => setTimeout(r, 0));
      await this.ready;
    }
    const client = this.client;
    if (!client) return;
    type Finding = { tool: string; ruleId: string; severity: string; path: string; uri?: string; line: number; secretType: string; verified: boolean };
    try {
      const res = await vscode.window.withProgress({ location: vscode.ProgressLocation.SourceControl, title: "hibou: checking staged changes for secrets" }, () =>
        client.sendRequest<{ block: boolean; findings: Finding[]; message: string }>("hibou/secretCheck", { root: this.current()?.root ?? "" }),
      );
      if (res.findings.length === 0) {
        void vscode.window.showInformationMessage(`hibou: ${res.message}`);
        return;
      }
      const show = "Show";
      if ((await vscode.window.showWarningMessage(`hibou: ${res.findings.length} secret(s) in the staged changes. Remove them before committing.`, show)) !== show) return;
      const pick = await vscode.window.showQuickPick(
        res.findings.map((f) => ({
          label: `${f.verified ? "$(flame) " : ""}${f.secretType || f.ruleId}`,
          description: `${f.path}:${f.line + 1}`,
          detail: `${f.tool} · ${f.severity}${f.verified ? " · verified live: rotate it" : ""}`,
          f,
        })),
        { title: "Secrets in staged changes" },
      );
      if (pick?.f.uri) {
        const pos = new vscode.Position(pick.f.line, 0);
        await vscode.window.showTextDocument(vscode.Uri.parse(pick.f.uri), { selection: new vscode.Range(pos, pos) });
      }
    } catch (err) {
      void vscode.window.showErrorMessage(`hibou: ${errorText(err)}`);
    }
  }

  /** Subscribes to VS Code's git extension for Pre-Commit refreshes (all modes)
   * and repository discovery (Connected Mode). */
  private async hookGitRepositories(client?: LanguageClient): Promise<void> {
    interface GitRepo {
      rootUri: vscode.Uri;
      state: { onDidChange: vscode.Event<void> };
    }
    interface GitAPI {
      state: string;
      repositories: GitRepo[];
      onDidOpenRepository: vscode.Event<GitRepo>;
      onDidChangeState: vscode.Event<string>;
    }
    const ext = vscode.extensions.getExtension<{ getAPI(version: 1): GitAPI }>("vscode.git");
    if (!ext) return;
    let git: GitAPI;
    try {
      git = (ext.isActive ? ext.exports : await ext.activate()).getAPI(1);
    } catch {
      return;
    }
    const watchRepo = (repo: GitRepo) => {
      const key = repo.rootUri.toString();
      if (this.watchedRepos.has(key)) return;
      this.watchedRepos.add(key);
      this.gitSubs.push(
        repo.state.onDidChange(() => {
          this.preCommit.scheduleRefresh(200);
        }),
      );
    };
    const sync = () => {
      for (const r of git.repositories) watchRepo(r);
      if (client && this.client === client && client.state === State.Running) {
        const includeWorktrees = vscode.workspace.getConfiguration("hibou").get<boolean>("includeWorktrees") === true;
        const topFolders = new Set((vscode.workspace.workspaceFolders ?? []).map((f) => f.uri.fsPath));
        const roots = git.repositories
          .filter((r) => includeWorktrees || topFolders.has(r.rootUri.fsPath) || !isEphemeralWorktreePath(r.rootUri.fsPath))
          .map((r) => r.rootUri.toString());
        void client.sendNotification("hibou/repositories", { roots });
      }
    };
    this.gitSubs.push(
      git.onDidOpenRepository(() => {
        sync();
        this.preCommit.scheduleRefresh(200);
      }),
      git.onDidChangeState(sync),
    );
    sync();
  }

  /** Validates .hibou.yaml against the server's schema through the Red Hat
   * YAML extension, when it is installed. */
  private async registerYamlSchema(): Promise<void> {
    if (this.schemaRegistered) return;
    const yaml = vscode.extensions.getExtension("redhat.vscode-yaml");
    if (!yaml) return;
    try {
      const api = (await yaml.activate()) as {
        registerContributor?: (schema: string, request: (resource: string) => string | undefined, content: (uri: string) => Promise<string>, label?: string) => boolean;
      };
      if (!api?.registerContributor) return;
      api.registerContributor(
        "hibou",
        (resource) => (/(^|[\\/])\.hibou\.ya?ml$/.test(resource) ? "hibou:/hibou-config.schema.json" : undefined),
        async () => {
          if (!this.server) return "{}";
          const resp = await fetch(`${this.server}/api/v1/schemas/hibou-config.schema.json`, { signal: AbortSignal.timeout(10_000) });
          return resp.ok ? await resp.text() : "{}";
        },
        "hibou",
      );
      this.schemaRegistered = true;
    } catch (err) {
      this.log.appendLine(`YAML schema registration skipped: ${errorText(err)}`);
    }
  }
}

function mapLocalStatus(lst: LocalLspStatus, fallbackRoot: string): Status {
  const local: LocalEngineStatus = {
    state: lst.state,
    engine: "fouine",
    version: lst.engineVersion,
    ruleCount: lst.ruleCount,
    indexedFiles: lst.indexedFiles,
    lastScanMs: lst.lastScanMs,
    message: lst.message,
    counts: lst.counts,
  };
  return {
    root: lst.root || fallbackRoot,
    mode: "local",
    state: lst.state === "error" ? "error" : "ready",
    message: lst.message,
    counts: lst.counts,
    isPrimary: true,
    local,
  };
}

function secretKey(server: string): string {
  return `hibou.token:${server}`;
}

/** Returns url when it points at the configured server's origin. The device
 * page must be on the server the user configured, never elsewhere. */
function sameOrigin(url: string | undefined, server: string): string | undefined {
  if (!url) return undefined;
  try {
    return new URL(url).origin === new URL(server).origin ? url : undefined;
  } catch {
    return undefined;
  }
}

function errorText(err: unknown): string {
  // -32601: the server predates this request (an older hibou release).
  if (err instanceof ResponseError && err.code === -32601) return "your hibou server is too old for this feature; upgrade hibou to use it";
  return err instanceof Error ? err.message : String(err);
}

/** Server URL: the hibou.server user setting, HIBOU_SERVER, then the server
 * saved by `hibou login`. */
async function resolveServer(): Promise<string | undefined> {
  const configured = userLevelStringSetting("server");
  for (const candidate of [configured, process.env.HIBOU_SERVER, await cliConfigServer()]) {
    const s = candidate ? normalizeServer(candidate) : undefined;
    if (s) return s;
  }
  return undefined;
}

/** Reads `server:` from the CLI config (Go's os.UserConfigDir()/hibou/config.yaml). */
async function cliConfigServer(): Promise<string | undefined> {
  const base =
    process.platform === "win32"
      ? process.env.APPDATA
      : process.platform === "darwin"
        ? path.join(os.homedir(), "Library", "Application Support")
        : process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  if (!base) return undefined;
  try {
    const text = await fs.readFile(path.join(base, "hibou", "config.yaml"), "utf8");
    const m = /^server:\s*["']?([^"'\s#]+)/m.exec(text);
    return m?.[1];
  } catch {
    return undefined;
  }
}

/** Line coverage of the last scan, as a thin left border (ADR-018 hits). */
class CoverageGutter implements vscode.Disposable {
  private readonly covered = vscode.window.createTextEditorDecorationType(border("rgba(46,160,67,0.8)"));
  private readonly uncovered = vscode.window.createTextEditorDecorationType(border("rgba(248,81,73,0.8)"));
  private readonly partial = vscode.window.createTextEditorDecorationType(border("rgba(210,153,34,0.8)"));
  private readonly subs: vscode.Disposable[] = [];
  private timer: NodeJS.Timeout | undefined;

  constructor(
    private readonly client: () => LanguageClient | undefined,
    private readonly mode: () => ExtensionMode,
  ) {
    this.subs.push(
      vscode.window.onDidChangeVisibleTextEditors(() => this.refreshAll()),
      vscode.workspace.onDidChangeTextDocument((e) => {
        if (vscode.window.visibleTextEditors.some((ed) => ed.document === e.document)) this.refreshAll();
      }),
    );
  }

  refreshAll(): void {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      for (const editor of vscode.window.visibleTextEditors) void this.render(editor);
    }, 800);
  }

  private async render(editor: vscode.TextEditor): Promise<void> {
    const enabled = vscode.workspace.getConfiguration("hibou").get<boolean>("coverage.enabled");
    const client = this.client();
    if (!enabled || this.mode() !== "connected" || !client || client.state !== State.Running || editor.document.uri.scheme !== "file") {
      this.clear(editor);
      return;
    }
    try {
      const res = await client.sendRequest<{ covered: number[]; uncovered: number[]; partial: number[] }>("hibou/coverage", { uri: editor.document.uri.toString() });
      const ranges = (lines: number[]) => lines.filter((l) => l < editor.document.lineCount).map((l) => editor.document.lineAt(l).range);
      editor.setDecorations(this.covered, ranges(res.covered));
      editor.setDecorations(this.uncovered, ranges(res.uncovered));
      editor.setDecorations(this.partial, ranges(res.partial));
    } catch {
      this.clear(editor);
    }
  }

  private clear(editor: vscode.TextEditor): void {
    for (const d of [this.covered, this.uncovered, this.partial]) editor.setDecorations(d, []);
  }

  dispose(): void {
    clearTimeout(this.timer);
    for (const s of this.subs) s.dispose();
    this.covered.dispose();
    this.uncovered.dispose();
    this.partial.dispose();
  }
}

function border(color: string): vscode.DecorationRenderOptions {
  return { isWholeLine: true, borderWidth: "0 0 0 3px", borderStyle: "solid", borderColor: color, overviewRulerColor: color, overviewRulerLane: vscode.OverviewRulerLane.Left };
}
