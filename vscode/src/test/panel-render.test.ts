import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import * as vm from "node:vm";

class FakeNode {
  children: FakeNode[] = [];
}

class FakeText extends FakeNode {
  constructor(public textContent: string) {
    super();
  }
}

class FakeElement extends FakeNode {
  className = "";
  attrs: Record<string, string> = {};
  style: Record<string, string> = {};
  listeners: Record<string, ((...args: unknown[]) => unknown)[]> = {};
  private _text = "";

  constructor(public tagName: string) {
    super();
  }

  get textContent(): string {
    if (this.children.length > 0) {
      return this.children
        .map((c) => (c instanceof FakeText || c instanceof FakeElement ? c.textContent : ""))
        .join("");
    }
    return this._text;
  }

  set textContent(v: string) {
    this._text = String(v);
    this.children = [];
  }

  setAttribute(k: string, v: string): void {
    this.attrs[k] = String(v);
    if (k === "id") {
      this.id = String(v);
    }
  }

  id = "";

  addEventListener(type: string, fn: (...args: unknown[]) => unknown): void {
    (this.listeners[type] ||= []).push(fn);
  }

  append(...nodes: FakeNode[]): void {
    for (const n of nodes) this.children.push(n);
  }

  replaceChildren(...nodes: FakeNode[]): void {
    this.children = [...nodes];
  }
}

function walkElements(root: FakeNode, out: FakeElement[] = []): FakeElement[] {
  if (root instanceof FakeElement) {
    out.push(root);
    for (const child of root.children) walkElements(child, out);
  }
  return out;
}

function collectTexts(root: FakeNode, out: string[] = []): string[] {
  if (root instanceof FakeText) {
    if (root.textContent) out.push(root.textContent);
  } else if (root instanceof FakeElement) {
    if (root.children.length === 0 && root.textContent) out.push(root.textContent);
    for (const c of root.children) collectTexts(c, out);
  }
  return out;
}

test("panel.js renders loading spinner cleanly and renders Local Mode findings without crashing", () => {
  const app = new FakeElement("div");
  app.id = "app";
  const listeners: Record<string, ((ev: { data?: unknown }) => void)[]> = {};
  const posted: unknown[] = [];

  const findById = (node: FakeNode, id: string): FakeElement | null => {
    if (node instanceof FakeElement) {
      if (node.id === id) return node;
      for (const c of node.children) {
        const hit = findById(c, id);
        if (hit) return hit;
      }
    }
    return null;
  };

  const sandbox = {
    Node: FakeNode,
    document: {
      activeElement: null as FakeElement | null,
      getElementById: (id: string) => findById(app, id),
      createElement: (tag: string) => new FakeElement(tag),
      createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
      createTextNode: (t: string) => new FakeText(String(t)),
    },
    window: {
      addEventListener: (type: string, fn: (ev: { data?: unknown }) => void) => {
        (listeners[type] ||= []).push(fn);
      },
    },
    acquireVsCodeApi: () => ({
      postMessage: (m: unknown) => posted.push(m),
    }),
    setTimeout,
    clearTimeout,
    Date,
    Set,
    Map,
  };

  const panelPath = path.resolve(__dirname, "../../media/panel.js");
  const script = fs.readFileSync(panelPath, "utf8");
  vm.runInNewContext(script, sandbox, { filename: "panel.js" });

  assert.equal(posted.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(posted[0])), { type: "ready" });

  const dispatchMessage = (data: unknown) => {
    for (const fn of listeners.message ?? []) fn({ data });
  };

  const baseState = {
    tab: "code",
    groupBy: "file",
    query: "",
    thisFile: false,
    hideUnconfirmed: false,
    collapsed: [],
    root: "",
  };
  const readyStatus = {
    root: "/workspaces/hibou",
    mode: "local",
    state: "ready",
    isPrimary: true,
    local: { state: "ready", engine: "fouine", version: "0.0.0-dev", ruleCount: 762, indexedFiles: 1587, lastScanMs: 11645 },
  };

  // 1. Loading state: codicon-modifier-spin present, single "Loading findings…" text
  dispatchMessage({
    type: "update",
    mode: "local",
    state: baseState,
    status: readyStatus,
    findings: [],
    all: [],
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: true,
    activeUri: "",
  });

  const loadingEls = walkElements(app);
  assert.ok(
    loadingEls.some((e) => e.className.includes("codicon-loading") && e.className.includes("codicon-modifier-spin")),
    "expected animated codicon-modifier-spin spinner while loading",
  );
  const loadingMsgs = collectTexts(app).filter((t) => t === "Loading findings…");
  assert.equal(loadingMsgs.length, 1, `expected single 'Loading findings…' label, got ${loadingMsgs.length}`);

  // 2. Loaded findings state with SAST + codeFlow hops, IaC, Secret, and raw UUID advisoryId
  const loadedFindings = [
    {
      fingerprint: "fp-sast",
      title: "Untrusted input flows into os/exec Command invocation (CWE-78)",
      severity: "high",
      status: "detected",
      accepted: false,
      type: "sast",
      category: "sast",
      origin: "local",
      rule: "H-GO-002",
      scanner: "fouine",
      path: "internal/server/taint_demo_sink.go",
      uri: "file:///workspaces/hibou/internal/server/taint_demo_sink.go",
      range: { start: { line: 13, character: 8 }, end: { line: 13, character: 36 } },
      codeFlow: [
        { uri: "file:///workspaces/hibou/internal/server/server.go", path: "internal/server/server.go", line: 1794, message: "Taint source" },
        { uri: "file:///workspaces/hibou/internal/server/taint_demo_sink.go", path: "internal/server/taint_demo_sink.go", line: 13, message: "Sink" },
      ],
      advisoryId: "550e8400-e29b-41d4-a716-446655440000",
      webUrl: "",
    },
    {
      fingerprint: "fp-iac",
      title: "Privileged container",
      severity: "medium",
      status: "detected",
      accepted: false,
      type: "iac",
      category: "iac",
      origin: "local",
      rule: "H-K8S-001",
      scanner: "fouine",
      path: "deploy/pod.yaml",
      uri: "file:///workspaces/hibou/deploy/pod.yaml",
      range: { start: { line: 9, character: 2 }, end: { line: 9, character: 18 } },
      webUrl: "",
    },
    {
      fingerprint: "fp-sec",
      title: "Hibou personal access token",
      severity: "high",
      status: "detected",
      accepted: false,
      type: "secret",
      category: "secret",
      origin: "local",
      rule: "H-SEC-001",
      scanner: "fouine",
      path: ".env.example",
      uri: "file:///workspaces/hibou/.env.example",
      range: { start: { line: 0, character: 0 }, end: { line: 0, character: 20 } },
      webUrl: "",
    },
  ];

  dispatchMessage({
    type: "update",
    mode: "local",
    state: baseState,
    status: readyStatus,
    findings: loadedFindings.slice(0, 2),
    all: loadedFindings,
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
  });

  const texts = collectTexts(app);
  assert.ok(texts.includes("Untrusted input flows into os/exec Command invocation (CWE-78)"));
  assert.ok(texts.includes("Privileged container"));
  assert.ok(!texts.some((t) => t.includes("550e8400-e29b-41d4-a716-446655440000")), "raw UUID advisoryId must be hidden");
  assert.ok(texts.some((t) => t.includes("2 hops")));
  assert.ok(texts.some((t) => t.includes("11.6 s")), "expected formatted scan duration >= 1s as '11.6 s'");

  const allEls = walkElements(app);
  const searchInput = allEls.find((e) => e.id === "q");
  assert.ok(searchInput, "expected search input #q");
  assert.equal(searchInput.attrs.value ?? "", "", "clicking a tab must keep search box clean");

  const zeroBadges = allEls.filter((e) => e.className.includes("tab-count") && e.className.includes("zero"));
  const nonZeroBadges = allEls.filter((e) => e.className.includes("tab-count") && !e.className.includes("zero"));
  assert.equal(zeroBadges.length, 0, "all 4 tabs have >= 1 finding in allFindings fixture");
  assert.equal(nonZeroBadges.length, 4, "expected 4 non-zero tab badges");

  // Simulate clicking Secrets tab when IaC has 0 findings, and verify sub-second scan duration ('148 ms').
  dispatchMessage({
    type: "update",
    mode: "local",
    state: { ...baseState, tab: "secrets" },
    status: { ...readyStatus, local: { ...readyStatus.local, lastScanMs: 148 } },
    findings: [loadedFindings[2]],
    all: [loadedFindings[0], loadedFindings[2]],
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
  });

  const els2 = walkElements(app);
  assert.ok(collectTexts(app).some((t) => t.includes("148 ms")), "expected sub-second scan duration '148 ms'");
  const z2 = els2.filter((e) => e.className.includes("tab-count") && e.className.includes("zero"));
  const nz2 = els2.filter((e) => e.className.includes("tab-count") && !e.className.includes("zero"));
  assert.equal(z2.length, 1, "expected 1 zero-count tab badge (IaC)");
  assert.equal(nz2.length, 3, "expected 3 non-zero tab badges");

  const iacTab = els2.find((e) => e.attrs.role === "tab" && collectTexts(e).some((t) => t === "IaC"));
  assert.ok(iacTab && iacTab.listeners.click?.length);
  iacTab.listeners.click[0]({});
  const lastMsg = JSON.parse(JSON.stringify(posted[posted.length - 1]));
  assert.deepEqual(lastMsg, { type: "setView", patch: { tab: "iac" } });

  // Verify Auto / Manual rescan toggle, clickable Rescan CTA, compact inline Outdated label, and Scanning state.
  const autoBtn = els2.find((e) => e.className.includes("rescan-seg") && e.textContent === "Auto");
  const manualBtn = els2.find((e) => e.className.includes("rescan-seg") && e.textContent === "Manual");
  const rescanBtn = els2.find((e) => e.className.includes("rescan-now"));
  const staleInlineAuto = els2.find((e) => e.className.includes("stale-inline"));
  assert.ok(autoBtn?.className.includes("active"), "Auto should be active by default");
  assert.ok(manualBtn && !manualBtn.className.includes("active"), "Manual should be inactive by default");
  assert.ok(rescanBtn && rescanBtn.textContent.trim() === "Rescan", "labeled Rescan button should render");
  assert.ok(!rescanBtn.className.includes("primary"), "Rescan button should be secondary when not stale");
  assert.equal(staleInlineAuto, undefined, "stale indicator must not render in Auto mode");

  manualBtn.listeners.click[0]({});
  assert.deepEqual(JSON.parse(JSON.stringify(posted[posted.length - 1])), { type: "setRescanMode", mode: "manual" });

  rescanBtn.listeners.click[0]({});
  assert.deepEqual(JSON.parse(JSON.stringify(posted[posted.length - 1])), { type: "refresh" });

  dispatchMessage({
    type: "update",
    mode: "local",
    rescanMode: "manual",
    rescanStale: true,
    rescanning: false,
    state: { ...baseState, tab: "secrets" },
    status: { ...readyStatus, local: { ...readyStatus.local, lastScanMs: 148 } },
    findings: [loadedFindings[2]],
    all: [loadedFindings[0], loadedFindings[2]],
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
  });

  const elsManual = walkElements(app);
  const autoAfter = elsManual.find((e) => e.className.includes("rescan-seg") && e.textContent === "Auto");
  const manualAfter = elsManual.find((e) => e.className.includes("rescan-seg") && e.textContent === "Manual");
  const primaryRescanBtn = elsManual.find((e) => e.className.includes("rescan-now"));
  const staleInline = elsManual.find((e) => e.className.includes("stale-inline"));
  assert.ok(autoAfter && !autoAfter.className.includes("active"));
  assert.ok(manualAfter?.className.includes("active"), "Manual should be active when rescanMode is manual");
  assert.ok(primaryRescanBtn?.className.includes("primary"), "expected primary button styling when stale");
  assert.equal(primaryRescanBtn?.textContent.trim(), "Rescan", "button text stays clear Rescan CTA");
  assert.equal(staleInline?.textContent.trim(), "Outdated", "expected compact inline Outdated label");
  primaryRescanBtn!.listeners.click[0]({});
  assert.deepEqual(JSON.parse(JSON.stringify(posted[posted.length - 1])), { type: "refresh" });

  dispatchMessage({
    type: "update",
    mode: "local",
    rescanMode: "manual",
    rescanStale: true,
    rescanning: true,
    state: { ...baseState, tab: "secrets" },
    status: { ...readyStatus, local: { ...readyStatus.local, lastScanMs: 148 } },
    findings: [loadedFindings[2]],
    all: [loadedFindings[0], loadedFindings[2]],
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
  });

  const elsScanning = walkElements(app);
  const scanningBtn = elsScanning.find((e) => e.className.includes("rescan-now"));
  const staleDuringScan = elsScanning.find((e) => e.className.includes("stale-inline"));
  assert.ok(scanningBtn?.textContent.includes("Scanning"), "expected Scanning label while rescanning");
  assert.equal(staleDuringScan, undefined, "stale indicator should hide while scanning");
  assert.ok(
    walkElements(scanningBtn!).some((e) => e.className.includes("codicon-modifier-spin")),
    "expected spinning icon while rescanning",
  );

  // Verify ARIA combobox/tablist, concern/tag badges, hiddenBlockerCount disclosure, and keyboard tab navigation.
  dispatchMessage({
    type: "update",
    mode: "local",
    state: { ...baseState, tab: "iac", query: "concern:security" },
    status: readyStatus,
    findings: [
      { ...loadedFindings[1], concern: "security", tags: ["cis", "k8s"] },
    ],
    all: loadedFindings,
    totalCount: 3,
    hiddenBlockerCount: 2,
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
  });

  const elsA11y = walkElements(app);
  const combo = elsA11y.find((e) => e.id === "q");
  assert.equal(combo?.attrs.role, "combobox");
  assert.equal(combo?.attrs["aria-label"], "Filter findings");
  assert.equal(combo?.attrs["aria-controls"], "suggest");
  const tablist = elsA11y.find((e) => e.attrs.role === "tablist");
  assert.equal(tablist?.attrs["aria-label"], "Finding categories");
  const disclosure = elsA11y.find((e) => e.className.includes("filter-disclosure"));
  assert.equal(disclosure?.attrs.role, "status");
  assert.ok(disclosure?.textContent.includes("Showing 1 of 3"), "disclosure must include totalCount");
  assert.ok(disclosure?.textContent.includes("2 blocking findings hidden"), "disclosure must include hiddenBlockerCount");
  const a11yTexts = collectTexts(app);
  assert.ok(a11yTexts.includes("Security"), "expected plain concern badge");
  assert.ok(a11yTexts.includes("cis"), "expected secondary tag badge");
  const activeTabEl = elsA11y.find((e) => e.attrs.role === "tab" && e.attrs["aria-selected"] === "true");
  assert.ok(activeTabEl?.listeners.keydown?.length, "tabs must handle arrow key navigation");
  activeTabEl!.listeners.keydown[0]({ key: "ArrowRight", preventDefault: () => undefined });
  const navMsg = JSON.parse(JSON.stringify(posted[posted.length - 1]));
  assert.deepEqual(navMsg, { type: "setView", patch: { tab: "secrets" } });

  // Offline local setupNeeded state and staged empty changes state.
  dispatchMessage({
    type: "update",
    mode: "local",
    state: baseState,
    status: { root: "/workspaces/hibou", mode: "local", state: "setupNeeded", message: "Install fouine binary" },
    findings: [],
    all: [],
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
  });
  assert.ok(collectTexts(app).includes("Local analyzer setup needed"));

  dispatchMessage({
    type: "update",
    mode: "local",
    state: { ...baseState, viewScope: "changes" },
    status: readyStatus,
    findings: [],
    all: [],
    error: "",
    presets: [],
    canWriteUser: false,
    canWriteOrg: false,
    presetsError: "",
    repos: [],
    followsEditor: true,
    allRepos: false,
    loading: false,
    activeUri: "",
    diffScope: "staged",
    changesStatus: "ready",
    changesResult: { scope: "staged", baseRef: "HEAD", changedFiles: 0, unstagedFiles: 3, domains: [], added: [], fixed: [], unverified: [] },
  });
  assert.ok(collectTexts(app).some((t) => t.includes("Nothing staged yet (3 unstaged files)")));
});
