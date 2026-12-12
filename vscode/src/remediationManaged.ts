import * as vscode from "vscode";
import { LanguageClient } from "vscode-languageclient/node";
import { DecodedArtifact, validateArtifact } from "./remediationArtifact";
import { PublishedPR } from "./remediationPlan";

export type ManagedDraft = {
  job_id: string;
  revision: number;
  repository: string;
  target_branch: string;
  proposal_branch: string;
  reviewed: DecodedArtifact;
};

type ManagedResponse = {
  job_id: string;
  revision: number;
  repository: string;
  target_branch: string;
  proposal_branch: string;
  artifact: unknown;
};

export async function generateManagedDraft(
  client: LanguageClient,
  root: string,
  draft: { id: string; branch: string },
  preview: (review: DecodedArtifact) => Promise<void>,
  panelToken: vscode.CancellationToken,
): Promise<ManagedDraft | undefined> {
  const branch = await vscode.window.showInputBox({
    title: "Existing branch for the remediation PR",
    value: draft.branch,
    prompt: "Hibou regenerates from the same commit using its managed profile. No local source or patch is uploaded.",
    validateInput: (value) => (value.trim() ? undefined : "Choose an existing target branch."),
  });
  if (!branch?.trim()) return undefined;
  const consent = await vscode.window.showWarningMessage(
    "Regenerate and review a managed patch?",
    {
      modal: true,
      detail:
        "This uses Hibou-managed compute and your saved version choices. The remote branch must still match the locally reviewed base. The managed patch can differ from the local patch and must be reviewed before publication.",
    },
    "Generate managed patch",
  );
  if (consent !== "Generate managed patch") return undefined;

  const managed = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: "hibou: preparing and verifying managed remediation",
      cancellable: true,
    },
    async (_progress, progressToken) => {
      const cancellation = new vscode.CancellationTokenSource();
      const links = [
        panelToken.onCancellationRequested(() => cancellation.cancel()),
        progressToken.onCancellationRequested(() => cancellation.cancel()),
      ];
      try {
        return await client.sendRequest<ManagedResponse>(
          "hibou/remediationManagedGenerate",
          {
            root,
            local_id: draft.id,
            target_branch: branch.trim(),
            consent_managed: true,
          },
          cancellation.token,
        );
      } finally {
        links.forEach((link) => link.dispose());
        cancellation.dispose();
      }
    },
  );
  const reviewed = validateArtifact(managed.artifact);
  await preview(reviewed);
  return {
    job_id: managed.job_id,
    revision: managed.revision,
    repository: managed.repository,
    target_branch: managed.target_branch,
    proposal_branch: managed.proposal_branch,
    reviewed,
  };
}

export async function publishManagedDraft(
  client: LanguageClient,
  root: string,
  managed: ManagedDraft,
): Promise<PublishedPR | undefined> {
  const confirm = await vscode.window.showWarningMessage(
    "Publish the reviewed managed patch?",
    {
      modal: true,
      detail: `Repository: ${managed.repository}\nTarget: ${managed.target_branch}\nProposal: ${managed.proposal_branch}\nBase: ${managed.reviewed.artifact.base_sha}\nNo merge, tag or release publishing will occur. Your working tree will not be pushed.`,
    },
    "Create branch and PR",
  );
  if (confirm !== "Create branch and PR") return undefined;

  return vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: "hibou: creating proposal branch and pull request",
    },
    () =>
      client.sendRequest<PublishedPR>("hibou/remediationManagedPublish", {
        root,
        job_id: managed.job_id,
        revision: managed.revision,
        sha256: managed.reviewed.artifact.sha256,
      }),
  );
}

export async function cancelManagedDraft(client: LanguageClient, root: string, jobId: string): Promise<void> {
  await client.sendRequest("hibou/remediationCancel", { root, job_id: jobId });
}

export async function openPullRequestUrl(htmlUrl: string): Promise<void> {
  const target = vscode.Uri.parse(htmlUrl);
  if (target.scheme !== "https" && target.scheme !== "http") {
    throw new Error("The forge returned an invalid pull-request URL.");
  }
  await vscode.env.openExternal(target);
}
