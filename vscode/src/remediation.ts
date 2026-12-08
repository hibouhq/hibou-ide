import * as fs from "node:fs/promises";
import * as path from "node:path";
import * as vscode from "vscode";
import { LanguageClient } from "vscode-languageclient/node";
import { decodeArtifact, DecodedArtifact, validateArtifact } from "./remediationArtifact";
import {
  cancelManagedDraft,
  generateManagedDraft,
  ManagedDraft,
  openPullRequestUrl,
  publishManagedDraft,
} from "./remediationManaged";
import { PreparedRemediation, PublishedPR, showRemediationPlan } from "./remediationPlan";

export type GenerateOptions = {
  managedPublication?: boolean;
  managedCancel?: boolean;
};

async function canonicalPath(filePath: string): Promise<string> {
  const resolved = path.resolve(filePath);
  try {
    return await fs.realpath(resolved);
  } catch {
    return resolved;
  }
}

export class DependencyPatchReview implements vscode.Disposable {
  private readonly previews = new Map<string, string>();
  private readonly busyRoots = new Set<string>();
  private readonly provider: vscode.Disposable;
  private applying = false;

  constructor(private readonly extensionUri: vscode.Uri) {
    this.provider = vscode.workspace.registerTextDocumentContentProvider("hibou-remediation", {
      provideTextDocumentContent: (uri) => this.previews.get(uri.toString()) ?? "This patch preview has expired.",
    });
  }

  dispose(): void {
    this.provider.dispose();
    this.previews.clear();
  }

  async open(client: LanguageClient, roots: string[]): Promise<void> {
    if (!vscode.workspace.isTrusted) throw new Error("Trust this workspace before applying dependency changes.");
    if (this.applying) throw new Error("A dependency patch is already being applied.");
    const root = await this.pickRepository(roots, "Choose the repository for this dependency patch");
    if (!root) return;
    const files = await vscode.window.showOpenDialog({
      canSelectMany: false,
      filters: { "Hibou dependency-patch artifact": ["json"] },
      title: "Open a trusted Hibou dependency-patch artifact",
    });
    if (!files?.length) return;
    const info = await fs.stat(files[0].fsPath);
    if (info.size > 48 * 1024 * 1024) throw new Error("Dependency-patch artifact exceeds the size limit.");
    const review = decodeArtifact(await fs.readFile(files[0].fsPath, "utf8"));
    await this.reviewStandalone(client, root, review);
  }

  async generate(client: LanguageClient, roots: string[], options: GenerateOptions = {}): Promise<void> {
    if (!vscode.workspace.isTrusted) throw new Error("Trust this workspace before running local dependency tools.");
    const root = await this.pickRepository(roots, "Choose the repository for dependency fixes");
    if (!root) return;
    if (this.busyRoots.has(root)) throw new Error("A remediation operation is already running for this repository.");
    const consent = await vscode.window.showWarningMessage(
      "Prepare dependency fixes using local tooling?",
      {
        modal: true,
        detail: `Repository: ${root}\nSupported manifests: npm (package-lock.json v3), Maven (pom.xml), and Python (requirements*.txt). Hibou reads committed HEAD in a temporary workspace and runs local tooling (with install scripts disabled for npm). Package identities/versions are sent to your Hibou server and configured registries; source files are not uploaded. No automatic tool installation, edits to your working tree, commit or push.`,
      },
      "Prepare locally",
    );
    if (consent !== "Prepare locally") return;

    let prepared: PreparedRemediation;
    this.busyRoots.add(root);
    try {
      prepared = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: "hibou: discovering committed dependency modules",
          cancellable: true,
        },
        (_progress, token) =>
          client.sendRequest<PreparedRemediation>(
            "hibou/remediationPrepare",
            { root, consent_local: true, upgrade_level: "minor" },
            token,
          ),
      );
    } finally {
      this.busyRoots.delete(root);
    }

    let latest: DecodedArtifact | undefined;
    let managed: ManagedDraft | undefined;
    let published: PublishedPR | undefined;
    const cancelPendingManaged = async () => {
      if (!managed || published || !options.managedCancel) return;
      const jobId = managed.job_id;
      managed = undefined;
      await cancelManagedDraft(client, prepared.root, jobId);
    };

    await showRemediationPlan({
      extensionUri: this.extensionUri,
      prepared,
      managedAvailable: Boolean(options.managedPublication),
      generate: async (selection, panelToken) => {
        if (this.busyRoots.has(prepared.root)) {
          throw new Error("A remediation operation is already running for this repository.");
        }
        this.busyRoots.add(prepared.root);
        try {
          const generated = await vscode.window.withProgress(
            {
              location: vscode.ProgressLocation.Notification,
              title: "hibou: resolving, relocking and verifying dependency batch",
              cancellable: true,
            },
            async (_progress, progressToken) => {
              const cancellation = new vscode.CancellationTokenSource();
              const links = [
                panelToken.onCancellationRequested(() => cancellation.cancel()),
                progressToken.onCancellationRequested(() => cancellation.cancel()),
              ];
              try {
                return await client.sendRequest<unknown>(
                  "hibou/remediationGenerate",
                  {
                    root: prepared.root,
                    id: prepared.id,
                    unit_ids: selection.unit_ids,
                    version_targets: selection.version_targets,
                    upgrade_level: selection.upgrade_level,
                    allow_major: selection.allow_major,
                  },
                  cancellation.token,
                );
              } finally {
                links.forEach((link) => link.dispose());
                cancellation.dispose();
              }
            },
          );
          latest = validateArtifact(generated);
          return {
            changes: latest.artifact.changes.length,
            units: latest.artifact.units.length,
            sha256: latest.artifact.sha256,
          };
        } finally {
          this.busyRoots.delete(prepared.root);
        }
      },
      revise: async () => {
        if (this.busyRoots.has(prepared.root)) {
          throw new Error("A remediation operation is already running for this repository.");
        }
        this.busyRoots.add(prepared.root);
        try {
          await cancelPendingManaged().catch(() => undefined);
          prepared = await client.sendRequest<PreparedRemediation>("hibou/remediationRevise", {
            root: prepared.root,
            id: prepared.id,
          });
          latest = undefined;
          managed = undefined;
          published = undefined;
          return prepared;
        } finally {
          this.busyRoots.delete(prepared.root);
        }
      },
      openDiff: async () => {
        if (!latest) throw new Error("No generated patch is ready to preview.");
        await this.previewPatch(latest, "dependency-fixes.diff");
      },
      apply: async () => {
        if (!latest) throw new Error("No generated patch is ready to apply.");
        return this.applyArtifact(client, prepared.root, latest);
      },
      exportPatch: async () => {
        if (!latest) throw new Error("No generated patch is ready to export.");
        return this.exportArtifact(prepared.root, latest, "patch");
      },
      exportArtifact: async () => {
        if (!latest) throw new Error("No generated patch is ready to export.");
        return this.exportArtifact(prepared.root, latest, "artifact");
      },
      managedGenerate: options.managedPublication
        ? async (panelToken) => {
            const draft = await generateManagedDraft(
              client,
              prepared.root,
              { id: prepared.id, branch: prepared.branch || "" },
              (review) => this.previewPatch(review, "managed-dependency-fixes.diff"),
              panelToken,
            );
            if (!draft) return undefined;
            managed = draft;
            published = undefined;
            return {
              job_id: draft.job_id,
              revision: draft.revision,
              repository: draft.repository,
              target_branch: draft.target_branch,
              proposal_branch: draft.proposal_branch,
              base_sha: draft.reviewed.artifact.base_sha,
              changes: draft.reviewed.artifact.changes.length,
              sha256: draft.reviewed.artifact.sha256,
            };
          }
        : undefined,
      managedDiff: options.managedPublication
        ? async () => {
            if (!managed) throw new Error("No managed patch is ready to preview.");
            await this.previewPatch(managed.reviewed, "managed-dependency-fixes.diff");
          }
        : undefined,
      managedPublish: options.managedPublication
        ? async () => {
            if (!managed) throw new Error("Generate and review a managed patch before publishing.");
            const pr = await publishManagedDraft(client, prepared.root, managed);
            if (!pr) return undefined;
            published = pr;
            return pr;
          }
        : undefined,
      managedCancel: options.managedPublication
        ? async () => {
            if (!managed) return;
            const jobId = managed.job_id;
            if (options.managedCancel) {
              await cancelManagedDraft(client, prepared.root, jobId);
            }
            managed = undefined;
            published = undefined;
          }
        : undefined,
      openPR: options.managedPublication
        ? async () => {
            if (!published) throw new Error("No pull request has been created yet.");
            await openPullRequestUrl(published.html_url);
          }
        : undefined,
      onDispose: () => {
        void cancelPendingManaged().catch(() => undefined);
      },
    });
  }

  private async pickRepository(roots: string[], title: string): Promise<string | undefined> {
    const repositories = [...new Set(roots.filter(Boolean))];
    if (repositories.length === 0) throw new Error("No Git repository is registered with hibou.");
    if (repositories.length === 1) return repositories[0];
    return (
      await vscode.window.showQuickPick(
        repositories.map((r) => ({ label: path.basename(r), description: r, root: r })),
        { title },
      )
    )?.root;
  }

  private async reviewStandalone(client: LanguageClient, root: string, review: DecodedArtifact): Promise<void> {
    await this.previewPatch(review, "dependency-fixes.diff");
    const apply = "Apply batch to working tree";
    const choice = await vscode.window.showInformationMessage(
      `Read-only dependency patch opened: ${review.artifact.changes.length} file(s), ${review.artifact.units.length} resolution unit(s). Review the diff, then apply.`,
      apply,
      "Export Git patch",
      "Export artifact",
    );
    if (choice === "Export Git patch" || choice === "Export artifact") {
      const kind = choice === "Export artifact" ? "artifact" : "patch";
      if (await this.exportArtifact(root, review, kind)) {
        void vscode.window.showInformationMessage("hibou: dependency patch exported; nothing was applied.");
      }
      return;
    }
    if (choice !== apply) return;
    const res = await this.applyArtifact(client, root, review);
    if (res.applied) {
      void vscode.window.showInformationMessage(
        res.alreadyApplied
          ? "hibou: this dependency patch is already applied."
          : "hibou: dependency patch applied locally. Review changes in Source Control; build/tests were not run.",
      );
    }
  }

  private async exportArtifact(root: string, review: DecodedArtifact, kind: "patch" | "artifact"): Promise<boolean> {
    const isArtifact = kind === "artifact";
    const target = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(path.join(root, isArtifact ? "hibou-fix.json" : "hibou-fix.patch")),
      filters: isArtifact ? { "Hibou artifact": ["json"] } : { "Git patch": ["patch", "diff"] },
    });
    if (!target) return false;
    await vscode.workspace.fs.writeFile(
      target,
      Buffer.from(isArtifact ? JSON.stringify(review.artifact, null, 2) : review.patch, "utf8"),
    );
    return true;
  }

  private async applyArtifact(
    client: LanguageClient,
    root: string,
    review: DecodedArtifact,
  ): Promise<{ applied: boolean; alreadyApplied?: boolean }> {
    const apply = "Apply batch to working tree";
    const confirmed = await vscode.window.showWarningMessage(
      "Apply the reviewed dependency batch?",
      {
        modal: true,
        detail: `Repository: ${root}\nBase: ${review.artifact.base_sha}\nOnly open artifacts from a trusted source. Reported dependency verification is not a signature of origin. Application build/tests are not run. No commit, staging or push will occur.`,
      },
      apply,
    );
    if (confirmed !== apply) return { applied: false };

    const dirtyDocs = vscode.workspace.textDocuments.filter((d) => d.uri.scheme === "file" && d.isDirty);
    if (dirtyDocs.length > 0) {
      const dirtyPaths = new Set(await Promise.all(dirtyDocs.map((d) => canonicalPath(d.uri.fsPath))));
      for (const change of review.artifact.changes) {
        const affected = await canonicalPath(path.resolve(root, change.path));
        if (dirtyPaths.has(affected)) {
          throw new Error(`Save or resolve the unsaved buffer for ${change.path} before applying.`);
        }
      }
    }

    if (this.applying) throw new Error("A dependency patch is already being applied.");
    this.applying = true;
    try {
      const result = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: "hibou: applying reviewed dependency batch",
        },
        () =>
          client.sendRequest<{ already_applied: boolean }>("hibou/remediationApply", {
            root,
            artifact: review.artifact,
          }),
      );
      return { applied: true, alreadyApplied: result.already_applied };
    } finally {
      this.applying = false;
    }
  }

  private async previewPatch(review: DecodedArtifact, name: string): Promise<void> {
    const uri = vscode.Uri.parse(`hibou-remediation:/${review.artifact.sha256}/${name}`);
    if (this.previews.size >= 10) this.previews.delete(this.previews.keys().next().value || "");
    this.previews.set(uri.toString(), review.patch);
    const document = await vscode.workspace.openTextDocument(uri);
    await vscode.languages.setTextDocumentLanguage(document, "diff");
    await vscode.window.showTextDocument(document, { preview: false });
  }
}
