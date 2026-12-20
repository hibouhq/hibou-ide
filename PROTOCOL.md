# hibou IDE protocol

The extensions in this repository are clients of `hibou lsp`, the language
server built into the `hibou` binary (`internal/lsp` in hibouhq/hibou). The
binary ships with each hibou release and the extensions download it from the
user's own server, so **the server side always matches the user's hibou
version, while the extensions update from the stores on their own schedule.**
One extension version therefore talks to every hibou version still in use.

This file is the contract between the two. Standard LSP 3.18 covers
diagnostics, hover, inlay hints (suppression labels, directive hovers, and
suppressed-code hovers proxied to `fouine lsp` when active), and code actions;
everything hibou-specific is below.

## Versioning

`initialize` returns:

```jsonc
{
  "capabilities": {
    "experimental": {
      "hibou": {
        "protocol": 1,                       // incremented on incompatible changes only
        "requests": ["hibou/status", "…"],   // hibou/* requests this server answers
        "localEngine": "fouine"              // optional: present when supervised local analysis is available
      }
    }
  }
}
```

Rules:

- **Additive change** (new request, new optional field): add it to `requests`
  on the server; the protocol number does not change. Clients check `requests`
  before offering the feature and say "upgrade hibou" when it is missing.
- **Incompatible change** (renamed request, changed meaning or required field):
  increment `protocol`, and keep answering the previous protocol for at least
  one release cycle where possible.
- **Clients** support every protocol from 1 to their `supportedProtocol`
  (`vscode/src/extension.ts`, `SUPPORTED_PROTOCOL` in
  `jetbrains/.../LanguageServer.kt`). A server with a higher protocol gets an
  "update the extension" warning; a server without the `hibou` block is not a
  hibou language server.
- A `-32601` (method not found) answer means the server predates the request;
  clients turn it into "upgrade hibou".

CI (`scripts/compat.mjs`) starts `hibou lsp` from the latest hibou release and
checks this handshake.

## Startup

The client spawns `hibou lsp` with:

- `HIBOU_SERVER`: server URL (also in `initializationOptions.server`).
- `HIBOU_TOKEN`: the token from the IDE's secret store, **never** on the
  command line.

`initializationOptions`:

| Field | Type | Meaning |
|---|---|---|
| `server` | string | hibou base URL |
| `clientId` | `hibou-vscode` \| `hibou-intellij` | device-login client (ADR-043) |
| `clientName` | string | device name shown on the approval page |
| `org`, `repo` | string | override git-remote detection (`provider/slug`, repo slug) |
| `notifyPush` | bool | Connected Mode only, send pushed branch names and commit IDs to wake forge polling (default true) |
| `pollSeconds` | number | server poll interval, minimum 30 |
| `showSuppressed` | bool | also show suppressed and accepted findings |
| `secretCheck` | bool | user consented to `hibou/secretCheck` |
| `localAnalysis` | bool | enable supervised local `fouine` analysis in Connected Mode (default `true` when supported) |
| `fouinePath` | string | optional machine/app-level override path for the `fouine` binary |
| `includeWorktrees` | bool | include linked git worktrees discovered under nested/agent directories such as `.claude/worktrees/` (default `false`) |

## Requests (client → server)

| Request | Params | Result |
|---|---|---|
| `hibou/status` | — | `Status[]`, one per git work tree |
| `hibou/findings` | `{uri?, root?, query?}`; `root` limits the list to one work tree (a `Status.root`); `query` is the web UI's filter language, evaluated by the server | `{findings: PanelFinding[], error?}`; positions mapped onto the current code (open buffer or file on disk); `error` explains an invalid query. Optional additive `PanelFinding` fields: `root?`, `origin?: "server" \| "local" \| "merged"`, `category?: "sast" \| "iac" \| "dependency" \| "secret"`, `matchBasedId?`, `codeFlow?: [{uri, path, line, column?, message}]`, `cvss?`, `cvssVersion?`, `epss?`, `epssPercentile?`. |
| | | A secret whose flagged lines no longer exist in the code has `history: true` (and `commit`, where it was found) and no `uri`: it is not underlined, but stays listed, since it remains in git history. |
| `hibou/cweSets` | — | the server's CWE lists and categories, `{version, sets: [{slug, name, kind, member_count}], categories: [...]}` (filter completion for `cwe-set:` / `cwe-category:`) |
| `hibou/cweSearch` | `{query, roots?}` | CWE catalog entries matching an id or title, `{version, entries: [{id, name, abstraction, …}]}`; `roots` with an empty query lists the pillars |
| `hibou/presets` | `{root?}` | `{presets: [{id, name, query, scope?: "user" \| "org", editable?: boolean}], canWriteUser?: boolean, canWriteOrg?: boolean, error?}`: the user's (and, per ADR-033 when supported, the repository org's) findings search presets; servers before ADR-042 answer `error` |
| `hibou/presetSave` | `{name, query, scope?: "user" \| "org", root?, replaceId?}` | `{preset: {id, name, query, scope, editable}, replaced?: boolean}`; creates or replaces a personal (or org-admin ADR-033) preset, validated by the server's query parser |
| `hibou/presetDelete` | `{id, scope?: "user" \| "org", root?}` | `{ok: true}`; deletes a personal (or org-admin ADR-033) preset |
| `hibou/refresh` | — | `Status[]` after re-querying hibou |
| `hibou/rescanLocal` | `{root?}` | `Status[]` after re-running supervised local `fouine` analysis |
| `hibou/changes` | `{root?, scope?: "uncommitted" \| "staged" \| "branch", baseRef?, defaultBranch?, paths?, allFiles?, includeUnchangedCount?}` | `ChangesResult` (ADR-069): pre-commit / branch delta combining local `fouine/changes` analysis with Connected Mode snapshot triage masking, `snap.Commit..HEAD` alignment, `history: true` secrets, and edited third-party findings under `unverified`. Never uploads uncommitted source code. |
| `hibou/login/start` | — | `{userCode, verificationUri, verificationUriComplete, expiresIn}`; error `-32901` = server predates device login |
| `hibou/login/wait` | — | `{token, tokenName?, user?, expiresAt?, preset?}`; the client stores `token` |
| `hibou/login/cancel` | — | — |
| `hibou/logout` | — | revokes the IDE's own token, forgets it |
| `hibou/setToken` | `{token}` | verifies and installs a pasted token |
| `hibou/suppressionEdit` | `{uri, fingerprint, line, reason}` | `WorkspaceEdit` inserting the scanner's native directive |
| `hibou/triage` | `{uri, fingerprint, action, reason?, expiresInDays?}`, action ∈ `accept`, `false_positive`, `reopen`, `dispute`, `undispute` | `{ok, message, webUrl?}`; `webUrl` set when the token cannot triage |
| `hibou/coverage` | `{uri}` | `{covered[], uncovered[], partial[], commit?, message?}`, 0-based current lines |
| `hibou/secretCheck` | `{root?}` | `{block, findings[], message}`; sends the staged diff, stores nothing server-side |
| `hibou/remediationApply` | `{root, artifact}` | `{already_applied}`; explicitly applies a reviewed dependency batch to the exact base HEAD. Artifact contains `base_sha`, SHA-256, base64 `patch`, before/after hashes for each changed file, unit results and mandatory verification outcomes. Rejects staged/working-tree changes to affected files, unsaved buffers, undeclared patch paths and invalid hashes. No upload, commit, staging or push. Clients must check advertised support and confirm workspace trust, source trust and user review. Artifact verification fields are generator reports, not a cryptographic signature of origin. Generation, exact-version selection and managed execution are not implied by this apply capability. |
| `hibou/remediationPrepare` | `{root, consent_local, manifests?, vulns?, upgrade_level?}` | Local draft `{id, root, base_sha, branch, manager_version, manager_path, runtime_version, units[], unavailable[], expires_at}`. Supported manifests: npm (`package-lock.json` v3), Maven (`pom.xml`), and Python (`requirements*.txt`). Reads committed inputs, discovers installed tools after consent, sends PURLs to Hibou, never uploads source or installs tools. |
| `hibou/remediationGenerate` | `{root, id, unit_ids, version_targets?, upgrade_level?, allow_major?}` | Verified JSON artifact. `version_targets` maps unit IDs to `{name, mode: exact|gossip, version, allow_prerelease}` arrays; omit for Automatic. The backend validates versions, policy, fresh Gossip recommendations and final resolved targets. Generation uses temporary local workspaces; no working-tree edit. Requests are cancellable; closing the review tab cancels an active local generation. |
| `hibou/remediationRevise` | `{root, id}` | New draft ID at the same unchanged HEAD/profile; existing artifacts/generation requests remain immutable. Preserves valid unit selection context; fresh source/suggestions require Prepare again. |
| `hibou/remediationManagedGenerate` | `{root, local_id, target_branch, consent_managed}` | Managed ready artifact plus `{job_id, revision, repository, target_branch, proposal_branch}`. Explicitly regenerates saved local choices through managed jobs at the same server-accessible commit; no local artifact/source upload. Requires managed capability/permissions and consent. Returned managed diff must be reviewed independently. |
| `hibou/remediationManagedPublish` | `{root, job_id, revision, sha256}` | Forge PR `{number, title, html_url}`. Only for a managed artifact generated/reviewed in this session at the matching revision/digest; server rechecks authorization, organization consent, forge permissions, artifact readiness and target head. No automatic merge/tag/release. |
| `hibou/remediationCancel` | `{root, job_id}` | `{state: "cancelled"}`. Cancels an unpublished managed remediation job created for this workspace and removes it from the session cache. |

## Notifications (client → server)

| Notification | Params |
|---|---|
| `hibou/repositories` | `{roots: [uri or path]}`: repositories the client knows (VS Code: the git extension's list, as in Source Control). The server tracks them in addition to its own shallow scan for nested checkouts. |

## Notifications (server → client)

| Notification | Params |
|---|---|
| `hibou/statusChanged` | one `Status` |

`Status`: `{root, state, message?, server?, user?, repo?{provider,org,repo}, webUrl?, branch?, isPrimary?, isWorktree?, mainRoot?, relPath?, snapshot?{id,commit,ref,createdAt,atHead}, counts?, truncated?, gate?{pr,state,passed,reasons?,url?}, local?}`,
with `state` ∈ `unconfigured`, `signedOut`, `untracked`, `noSnapshot`, `ready`, `error`.

Optional `Status` worktree/primacy fields: `isPrimary` (true when `root` is a top-level workspace folder), `isWorktree` (true when `root` is a linked git worktree), `mainRoot` (path of the primary checkout when `isWorktree` is true), and `relPath` (path relative to the workspace root). Clients sort `isPrimary` checkouts first and use `branch` / `relPath` / `isWorktree` to disambiguate duplicate `org/repo` entries.

Optional `Status.local` (`LocalEngineStatus`): `{state, engine?, version?, ruleCount?, indexedFiles?, lastScanMs?, message?, counts?}`, with `state` ∈ `disabled`, `starting`, `ready`, `error`. Reporting `local` separately allows `Status.state` to remain accurate (`signedOut`, `untracked`, `noSnapshot`, `error`, `ready`) while keeping local analysis active with a calm banner.

### Pre-Commit & Branch Delta Schema (`ChangesResult`)

`hibou/changes` (Connected Mode) and `fouine/changes` (Local Mode) share `ChangesResult` additively under `protocol: 1`. Clients check `capabilities.experimental.hibou.requests` (or `fouine.requests`) before calling, and ignore `-32601` gracefully on older binaries.

**Request parameters:**
`{root?, scope?: "uncommitted" | "staged" | "branch", baseRef?, defaultBranch?, paths?: string[], allFiles?: boolean, includeUnchangedCount?: boolean}` (default `scope`: `"uncommitted"`).

**Result fields:**
- `root`, `scope`, `baseRef`, `baseCommit?`, `headCommit?`
- `changedFiles`: number of files analyzed in `scope`
- `unstagedFiles?`: unstaged/untracked file count returned for `staged` scope (distinguishes `"Nothing staged yet (N unstaged files)"` from `"✓ Clean"`)
- `truncated?`: `true` when the diff exceeded the interactive 200-file / 8 MiB safety budget (unless `allFiles: true`)
- `configModified?`: `true` when `.fouineignore`, `.hibou.yaml`, or `.hibou.yml` changed in `scope`
- `stale?`: optional client/manual-mode indicator
- `domains`: `DomainSummary[]` where each entry is `{domain: "code" | "iac" | "secrets" | "dependencies" | "licenses", state: "clean" | "added" | "fixed" | "unverified" | "not_evaluated" | "stale", added, fixed, note?}`
- `added`, `fixed`, `unverified`: sorted `ChangeFinding[]` (extends `PanelFinding` with `delta: "added" | "fixed" | "unverified"`, `confidence: "verified_local" | "preview" | "unverified"`, `baselinePath?`, `baselineRange?`, `resolution?: "removed" | "suppressed" | "file_deleted" | "excluded_by_modified_config"`, `reason?`, `blocking: boolean`)
- `warnings?`: optional diagnostic strings

## Client-side commands

Code actions may carry commands the server does not advertise in
`executeCommandProvider`; the client implements them because they need a
dialog:

| Command | Argument | Client does |
|---|---|---|
| `hibou.suppress` | `{uri, fingerprint, line}` | asks for a justification, calls `hibou/suppressionEdit`, applies the edit |
| `hibou.triage` | `{uri, fingerprint, action}` | asks for a reason (and expiry for `accept`), calls `hibou/triage` |

Server-side commands, advertised in `executeCommandProvider` under the
`hibou.server.*` prefix so they never collide with the extensions' own
`hibou.*` commands: `hibou.server.openFinding [fingerprint]` (opens the browser
via `window/showDocument`), `hibou.server.refresh`.

## Standalone Local Mode (`fouine lsp`)

When the user selects **Scan Locally** (no Hibou server configured), the
extensions start `fouine lsp --stdio` directly. Standard LSP 3.17/3.18 covers
diagnostics, `DiagnosticRelatedInformation` taint/IaC traces, hover, and
code actions; `fouine`-specific extensions mirror the `hibou/*` pattern:

`initialize` returns:

```jsonc
{
  "capabilities": {
    "experimental": {
      "fouine": {
        "protocol": 1,
        "requests": ["fouine/status", "fouine/findings", "fouine/rescan", "fouine/changes"],
        "engineVersion": "0.1.0",
        "ruleCount": 123
      }
    }
  }
}
```

### Requests (client → server)

| Request | Params | Result |
|---|---|---|
| `fouine/status` | — | `LocalStatus` (`{root, state, engineVersion, ruleCount, indexedFiles, lastScanMs?, counts?, message?}`, `state` ∈ `starting`, `ready`, `error`) |
| `fouine/findings` | `{uri?, query?}` | `{findings: PanelFinding[], error?}` using the shared `PanelFinding` schema with `origin: "local"` |
| `fouine/rescan` | — | `LocalStatus` after re-scanning the workspace |
| `fouine/changes` | `{root?, scope?: "uncommitted" \| "staged" \| "branch", baseRef?, defaultBranch?, paths?, allFiles?, includeUnchangedCount?}` | `ChangesResult` (ADR-069): baseline vs target delta for SAST, IaC, and Secrets using local `fouine` analysis only |

### Notifications (server → client)

| Notification | Params |
|---|---|
| `fouine/statusChanged` | one `LocalStatus` |

### Standard LSP diagnostic `data`

Diagnostics emitted by `fouine lsp` carry `data`:

```jsonc
{
  "ruleId": "FJ089",
  "matchBasedId": "…",   // deterministic fingerprint used for Connected Mode merge/dedup
  "category": "sast",    // "sast" | "iac"
  "cwe": 89,             // optional primary CWE integer
  "suppressed": false    // optional true when in-source #nosec matches
}
```
