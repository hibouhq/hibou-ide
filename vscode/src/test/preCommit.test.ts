import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import * as vm from "node:vm";
import { ChangeFinding, ChangesResult, formatPreCommitSummary, isBlockingChange, StatusBarView, statusBarWithDelta } from "../format";

function makeFinding(overrides: Partial<ChangeFinding>): ChangeFinding {
  return {
    fingerprint: "fp-1",
    title: "Test finding",
    severity: "medium",
    status: "detected",
    accepted: false,
    type: "sast",
    category: "sast",
    range: { start: { line: 4, character: 0 }, end: { line: 4, character: 10 } },
    delta: "added",
    confidence: "verified_local",
    blocking: false,
    ...overrides,
  };
}

function makeChanges(overrides: Partial<ChangesResult> = {}): ChangesResult {
  return {
    root: "/workspaces/repo",
    scope: "uncommitted",
    baseRef: "HEAD",
    baseCommit: "abc1234",
    changedFiles: 1,
    domains: [
      { domain: "code", state: "clean", added: 0, fixed: 0 },
      { domain: "iac", state: "clean", added: 0, fixed: 0 },
      { domain: "secrets", state: "clean", added: 0, fixed: 0 },
      { domain: "dependencies", state: "not_evaluated", added: 0, fixed: 0 },
      { domain: "licenses", state: "not_evaluated", added: 0, fixed: 0 },
    ],
    added: [],
    fixed: [],
    unverified: [],
    ...overrides,
  };
}

test("isBlockingChange respects secrets, secrets-and-critical, and off", () => {
  const secretFinding = makeFinding({ category: "secret", type: "secret", severity: "high", blocking: true });
  const criticalSast = makeFinding({ category: "sast", severity: "critical", blocking: true });
  const highSastBlockingFlag = makeFinding({ category: "sast", severity: "high", blocking: true });
  const mediumSast = makeFinding({ category: "sast", severity: "medium", blocking: false });
  const depPolicy = makeFinding({ category: "dependency", type: "dependency", severity: "high", blocking: true });

  assert.equal(isBlockingChange(secretFinding, "secrets"), true);
  assert.equal(isBlockingChange(criticalSast, "secrets"), false);
  assert.equal(isBlockingChange(highSastBlockingFlag, "secrets"), false);
  assert.equal(isBlockingChange(mediumSast, "secrets"), false);
  assert.equal(isBlockingChange(depPolicy, "secrets"), true);

  assert.equal(isBlockingChange(secretFinding, "secrets-and-critical"), true);
  assert.equal(isBlockingChange(criticalSast, "secrets-and-critical"), true);
  assert.equal(isBlockingChange(highSastBlockingFlag, "secrets-and-critical"), false);
  assert.equal(isBlockingChange(mediumSast, "secrets-and-critical"), false);

  assert.equal(isBlockingChange(secretFinding, "off"), false);
  assert.equal(isBlockingChange(criticalSast, "off"), false);
  assert.equal(isBlockingChange(depPolicy, "off"), false);
});

test("formatPreCommitSummary distinguishes empty staged index with unstaged files from clean", () => {
  const clean = formatPreCommitSummary(makeChanges({ scope: "uncommitted", changedFiles: 2 }), false);
  assert.equal(clean.title, "✓ Clean");
  assert.equal(clean.badgeCount, 0);

  const emptyStagedWithUnstaged = formatPreCommitSummary(
    makeChanges({ scope: "staged", changedFiles: 0, unstagedFiles: 3 }),
    false,
  );
  assert.equal(emptyStagedWithUnstaged.emptyMessage, "Nothing staged yet (3 unstaged files)");
  assert.notEqual(emptyStagedWithUnstaged.title, "✓ Clean");

  const emptyStagedNone = formatPreCommitSummary(
    makeChanges({ scope: "staged", changedFiles: 0, unstagedFiles: 0 }),
    false,
  );
  assert.equal(emptyStagedNone.emptyMessage, "Nothing staged yet");

  const delta = formatPreCommitSummary(
    makeChanges({
      added: [makeFinding({ delta: "added" }), makeFinding({ fingerprint: "fp-2", delta: "added" })],
      fixed: [makeFinding({ fingerprint: "fp-3", delta: "fixed" })],
    }),
    false,
  );
  assert.equal(delta.title, "+2 added · ✓1 fixed");
  assert.equal(delta.badgeCount, 2);

  const dirty = formatPreCommitSummary(delta ? makeChanges({ added: [makeFinding({})] }) : undefined, true);
  assert.equal(dirty.badgeCount, 0);
  assert.match(dirty.title, /Outdated/);
});

test("statusBarWithDelta leaves clean status unchanged and warns only on blocking additions", () => {
  const base: StatusBarView = { text: "$(shield) 2 high", tooltip: "hibou", warning: false };
  assert.deepEqual(statusBarWithDelta(base, makeChanges(), "secrets"), base);

  const nonBlocking = makeChanges({
    added: [makeFinding({ category: "sast", severity: "medium", blocking: false })],
    fixed: [makeFinding({ fingerprint: "fp-f", delta: "fixed" })],
  });
  const nonBlockView = statusBarWithDelta(base, nonBlocking, "secrets");
  assert.equal(nonBlockView.text, "$(shield) 2 high · Δ +1 · ✓1");
  assert.equal(nonBlockView.warning, false);

  const blocking = makeChanges({
    added: [makeFinding({ category: "secret", type: "secret", severity: "high", blocking: true })],
  });
  const blockView = statusBarWithDelta(base, blocking, "secrets");
  assert.equal(blockView.text, "$(shield) 2 high · Δ +1");
  assert.equal(blockView.warning, true);
});

class MiniNode {
  children: MiniNode[] = [];
}
class MiniText extends MiniNode {
  constructor(public textContent: string) {
    super();
  }
}
class MiniEl extends MiniNode {
  className = "";
  attrs: Record<string, string> = {};
  style: Record<string, string> = {};
  listeners: Record<string, ((...args: unknown[]) => unknown)[]> = {};
  id = "";
  private _text = "";
  constructor(public tagName: string) {
    super();
  }
  get textContent(): string {
    if (this.children.length > 0) {
      return this.children.map((c) => (c instanceof MiniText || c instanceof MiniEl ? c.textContent : "")).join("");
    }
    return this._text;
  }
  set textContent(v: string) {
    this._text = String(v);
    this.children = [];
  }
  setAttribute(k: string, v: string): void {
    this.attrs[k] = String(v);
    if (k === "id") this.id = String(v);
  }
  addEventListener(type: string, fn: (...args: unknown[]) => unknown): void {
    (this.listeners[type] ||= []).push(fn);
  }
  append(...nodes: MiniNode[]): void {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes: MiniNode[]): void {
    this.children = [...nodes];
  }
}

function collectTexts(root: MiniNode, out: string[] = []): string[] {
  if (root instanceof MiniText) {
    if (root.textContent) out.push(root.textContent);
  } else if (root instanceof MiniEl) {
    if (root.children.length === 0 && root.textContent) out.push(root.textContent);
    for (const c of root.children) collectTexts(c, out);
  }
  return out;
}

function walkEls(root: MiniNode, out: MiniEl[] = []): MiniEl[] {
  if (root instanceof MiniEl) {
    out.push(root);
    for (const c of root.children) walkEls(c, out);
  }
  return out;
}

test("panel.js renders Changes scope with 4-domain scorecard and diff action", () => {
  const app = new MiniEl("div");
  app.id = "app";
  const listeners: Record<string, ((ev: { data?: unknown }) => void)[]> = {};
  const posted: unknown[] = [];
  const findById = (node: MiniNode, id: string): MiniEl | null => {
    if (node instanceof MiniEl) {
      if (node.id === id) return node;
      for (const c of node.children) {
        const hit = findById(c, id);
        if (hit) return hit;
      }
    }
    return null;
  };
  const sandbox = {
    Node: MiniNode,
    document: {
      activeElement: null,
      getElementById: (id: string) => findById(app, id),
      createElement: (tag: string) => new MiniEl(tag),
      createElementNS: (_ns: string, tag: string) => new MiniEl(tag),
      createTextNode: (t: string) => new MiniText(String(t)),
    },
    window: {
      addEventListener: (type: string, fn: (ev: { data?: unknown }) => void) => {
        (listeners[type] ||= []).push(fn);
      },
    },
    acquireVsCodeApi: () => ({ postMessage: (m: unknown) => posted.push(m) }),
    setTimeout,
    clearTimeout,
    Date,
    Set,
    Map,
  };
  const panelPath = path.resolve(__dirname, "../../media/panel.js");
  vm.runInNewContext(fs.readFileSync(panelPath, "utf8"), sandbox, { filename: "panel.js" });

  const dispatch = (data: unknown) => {
    for (const fn of listeners.message ?? []) fn({ data });
  };
  dispatch({
    type: "update",
    mode: "local",
    state: { tab: "all", groupBy: "file", query: "", thisFile: false, viewScope: "changes", hideUnconfirmed: false, collapsed: [], root: "" },
    status: { root: "/workspaces/repo", mode: "local", state: "ready", local: { state: "ready", version: "1.0.0", ruleCount: 10, indexedFiles: 20 } },
    findings: [],
    all: [],
    error: "",
    presets: [],
    repos: [],
    loading: false,
    diffScope: "staged",
    changesResult: makeChanges({
      scope: "staged",
      domains: [
        { domain: "code", state: "added", added: 1, fixed: 0 },
        { domain: "iac", state: "fixed", added: 0, fixed: 1 },
        { domain: "secrets", state: "clean", added: 0, fixed: 0 },
        { domain: "dependencies", state: "not_evaluated", added: 0, fixed: 0 },
      ],
      added: [
        makeFinding({
          title: "New SQLi",
          ruleId: "H-GO-001",
          path: "app.go",
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } },
          baselineRange: { start: { line: 9, character: 0 }, end: { line: 9, character: 5 } },
        }),
      ],
      fixed: [makeFinding({ fingerprint: "fp-fixed", delta: "fixed", title: "Privileged container", ruleId: "H-K8S-001", path: "pod.yaml" })],
      unverified: [],
    }),
  });

  const texts = collectTexts(app);
  assert.ok(texts.includes("Code"));
  assert.ok(texts.includes("IaC"));
  assert.ok(texts.includes("Secrets"));
  assert.ok(texts.includes("Dependencies"));
  assert.ok(texts.includes("New SQLi"));
  assert.ok(texts.includes("Privileged container"));
  assert.ok(texts.some((t) => t.includes("vs HEAD (abc1234)")), "expected baseRef (shortBase) header");
  assert.ok(texts.includes("app.go:1"), "line 0 must not fall back to baselineRange line 10");

  const fixedRow = walkEls(app).find((e) => e.className.includes("changes-item") && collectTexts(e).includes("Privileged container"));
  assert.ok(fixedRow);
  fixedRow.listeners.click[0]({});
  const last = JSON.parse(JSON.stringify(posted[posted.length - 1]));
  assert.equal(last.type, "openChangeDiff");
  assert.equal(last.scope, "staged");
  assert.equal(last.finding.fingerprint, "fp-fixed");

  const addedRow = walkEls(app).find((e) => e.className.includes("changes-item") && collectTexts(e).includes("New SQLi"));
  assert.ok(addedRow);
  addedRow.listeners.click[0]({});
  const addedMsg = JSON.parse(JSON.stringify(posted[posted.length - 1]));
  assert.equal(addedMsg.type, "openChangeItem");
  assert.equal(addedMsg.scope, "staged");
  assert.equal(addedMsg.finding.ruleId, "H-GO-001");

  dispatch({
    type: "changes",
    scope: "uncommitted",
    status: "unsupported",
    error: "Binary predates pre-commit diff",
    result: undefined,
  });
  const unsupportedTexts = collectTexts(app);
  assert.ok(!unsupportedTexts.includes("Checking changes…"));
  assert.ok(unsupportedTexts.includes("Binary predates pre-commit diff"));
  assert.ok(unsupportedTexts.includes("Restart Server"));
});
