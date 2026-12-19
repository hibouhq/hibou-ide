// hibou side panel (webview). Plain DOM, no framework. Every server-provided
// string goes through textContent, never innerHTML.
(function () {
  const vscode = acquireVsCodeApi();
  const app = document.getElementById("app");
  const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
  const PAGE = 200;

  const FIELDS = [
    { key: "type", label: "Type", options: ["dependency", "sast", "iac", "secret", "malware", "dast", "container", "fuzzing", "manual", "generic"] },
    { key: "category", label: "Category", options: ["sast", "iac", "dependency", "secret"] },
    { key: "concern", label: "Concern", options: ["security", "reliability", "performance", "maintainability"], description: "Primary finding concern" },
    { key: "tag", label: "Tag", dynamic: (f) => Array.isArray(f.tags) ? f.tags : [], description: "Secondary rule tags", freeform: true },
    { key: "severity", label: "Severity", options: ["critical", "high", "medium", "unknown", "low", "info"] },
    { key: "status", label: "Status", options: ["detected", "resolved", "suppressed"] },
    { key: "acceptance", label: "Triage", options: ["open", "accepted", "risk_accepted", "false_positive", "disputed"] },
    { key: "presence", label: "Presence", options: ["reported", "not-rechecked", "unconfirmed"], description: "Whether the latest scan re-confirmed the finding" },
    { key: "tool", label: "Sources", dynamic: (f) => f.scanner },
    { key: "file", label: "File", dynamic: (f) => f.path, freeform: true },
    { key: "exploited", label: "Exploited", options: ["true", "false"], description: "Known-exploited dependency findings (CISA KEV / ENISA EUVD)" },
    { key: "cvss", label: "CVSS", description: "The CVSS score a finding uses: cvss:>=7, cvss:<4, cvss:none", suggestions: [[">=9", "critical"], [">=7", "high and above"], [">=4", "medium and above"], ["none", "unscored"]] },
    { key: "epss", label: "EPSS", description: "Probability of exploitation in the next 30 days (FIRST): epss:>=10%", suggestions: [[">=10%", "top exploitation risk"], [">=1%", "elevated"], ["none", "unscored"]] },
    { key: "epss-percentile", label: "EPSS percentile", description: "Rank among all scored CVEs: epss-percentile:>=95", suggestions: [[">=99", "top 1%"], [">=95", "top 5%"]] },
    { key: "cwe", label: "CWE", description: "Findings carrying a CWE: cwe:79, cwe:CWE-89, cwe:none", freeform: true },
    { key: "cwe-tree", label: "CWE + sub-types", description: "A CWE and its sub-types: cwe-tree:74 (Injection)", freeform: true },
    { key: "cwe-set", label: "CWE list", description: "Named CWE lists: CWE Top 25, OWASP Top 10", freeform: true },
    { key: "cwe-category", label: "CWE category", description: "MITRE View 1400 categories (Injection, Encryption, …)", freeform: true },
  ];
  const CONNECTIVES = [["AND", "both conditions"], ["OR", "either condition"], ["NOT", "exclude what follows"]];

  let data = null;
  let suggest = { items: [], index: 0, start: 0, end: 0 };
  const shown = {}; // group key -> rows shown
  const expandedFlows = new Set(); // finding key -> flow expanded
  let draftQuery = null; // text typed but not applied yet
  let presetsOpen = false;
  let changesData = null;
  let changesScope = "uncommitted";
  let changesManualDirty = false;
  let changesStatus = "idle";
  let changesError = "";

  let cweSets = null;
  const cweSearches = new Map();
  let cweRequest = 0;

  window.addEventListener("message", (event) => {
    const msg = event.data;
    if (!msg) return;
    if (msg.type === "update") {
      data = msg;
      if (msg.changesResult !== undefined) changesData = msg.changesResult;
      if (msg.diffScope) changesScope = msg.diffScope;
      if (msg.changesStatus) changesStatus = msg.changesStatus;
      else if (changesData) changesStatus = "ready";
      if (msg.changesError !== undefined) changesError = msg.changesError || "";
      changesManualDirty = msg.rescanMode === "manual" && Boolean(msg.rescanStale);
      render();
    } else if (msg.type === "changes") {
      changesData = msg.result || null;
      if (msg.scope) changesScope = msg.scope;
      changesStatus = msg.status || (changesData ? "ready" : "loading");
      changesError = msg.error || "";
      changesManualDirty = Boolean(msg.manualDirty);
      render();
    } else if (msg.type === "cwe") {
      if (msg.kind === "cweSets") cweSets = msg.data;
      else cweSearches.set(msg.query, (msg.data && msg.data.entries) || []);
      const input = document.getElementById("q");
      if (input && document.activeElement === input) {
        computeSuggestions(input);
        renderSuggestions();
      }
    }
  });
  window.addEventListener("click", (e) => {
    if (presetsOpen && !e.target.closest(".presets-wrap")) {
      presetsOpen = false;
      render();
    }
  });
  vscode.postMessage({ type: "ready" });

  function send(msg) {
    vscode.postMessage(msg);
  }
  function setView(patch) {
    send({ type: "setView", patch });
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k.startsWith("aria-") && typeof v === "boolean") {
        node.setAttribute(k, String(v));
        continue;
      }
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "style") Object.assign(node.style, v);
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }
  const icon = (name, cls) => el("span", { class: `codicon codicon-${name}${cls ? " " + cls : ""}`, "aria-hidden": "true" });

  function compactCount(n) {
    if (n < 1000) return String(n);
    if (n < 10000) return `${(n / 1000).toFixed(1)}k`;
    return `${Math.round(n / 1000)}k`;
  }

  function normUri(u) {
    if (!u) return "";
    try {
      return decodeURIComponent(u).replace(/^file:\/\/\/([A-Za-z]):/, (_, d) => `file:///${d.toLowerCase()}:`);
    } catch {
      return u;
    }
  }
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const isRawUuid = (v) => typeof v === "string" && UUID_RE.test(v.trim());

  const CONCERN_LABELS = {
    security: "Security",
    reliability: "Reliability",
    performance: "Performance",
    maintainability: "Maintainability",
  };
  const concernLabel = (c) => (c && CONCERN_LABELS[String(c).toLowerCase()]) || "";

  function tabOf(f) {
    if (f.category === "iac") return "iac";
    if (f.type === "dependency" || f.type === "container" || f.type === "malware" || f.category === "dependency") return "dependencies";
    if (f.type === "secret" || f.category === "secret") return "secrets";
    return "code";
  }
  const carried = (f) => f.presence && f.presence !== "reported";
  const muted = (f) => f.status === "suppressed" || f.accepted;

  const TAB_TERMS = {
    all: "",
    code: "-type:dependency,container,malware,secret",
    iac: "category:iac",
    dependencies: "type:dependency,container,malware",
    secrets: "type:secret",
  };
  const TYPE_TERM = /(^|\s)(?:-?type:\S+|category:\S+)/g;

  function activeTab(query) {
    if (!query || !query.trim()) return "all";
    const terms = (query.match(TYPE_TERM) || []).map((t) => t.trim());
    if (terms.length !== 1) return "all";
    if (terms[0] === "category:sast") return "code";
    if (terms[0] === "category:secret") return "secrets";
    if (terms[0] === "category:dependency") return "dependencies";
    return Object.keys(TAB_TERMS).find((k) => k !== "all" && TAB_TERMS[k] === terms[0]) || "all";
  }

  function currentTab() {
    const q = (data.state && data.state.query) || "";
    if (/(^|\s)(?:-?type:\S+|category:\S+)/.test(q)) return activeTab(q);
    return (data.state && data.state.tab) || "all";
  }

  function withTab(query, tab) {
    const rest = (query || "").replace(TYPE_TERM, " ").replace(/\s+/g, " ").trim();
    const term = TAB_TERMS[tab] || "";
    return term ? `${term}${rest ? " " + rest : ""}` : rest;
  }

  function formatScanMs(ms) {
    if (typeof ms !== "number" || !isFinite(ms)) return "";
    return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`;
  }

  function visibleFindings() {
    const st = data.state;
    const active = normUri(data.activeUri);
    return data.findings.filter((f) => (!st.thisFile || (f.uri && normUri(f.uri) === active)) && (!st.hideUnconfirmed || !carried(f)));
  }

  function counts(list) {
    const c = {};
    for (const f of list) if (!muted(f)) c[f.severity] = (c[f.severity] || 0) + 1;
    return c;
  }

  function sevBadges(list) {
    const c = counts(list);
    return el(
      "span",
      { class: "badges" },
      SEVERITIES.filter((s) => c[s]).map((s) => el("span", { class: `badge sev-${s}`, title: `${c[s]} ${s}`, text: compactCount(c[s]) })),
    );
  }

  const hasLocalFallback = (st) => !!st && st.mode === "connected" && st.state !== "ready" && st.local && st.local.state === "ready";
  const isShowingFindings = (st) => !!st && (st.state === "ready" || hasLocalFallback(st) || (multiRepo() && readyRepos().length > 0));

  function currentViewScope() {
    const st = (data && data.state) || {};
    if (st.viewScope === "changes" || st.viewScope === "workspace" || st.viewScope === "file") return st.viewScope;
    return st.thisFile ? "file" : "workspace";
  }

  function render() {
    if (!data) return;
    const focused = document.activeElement;
    const active = focused && focused.id;
    const caret = active === "q" ? [focused.selectionStart, focused.selectionEnd] : null;
    if (isShowingFindings(data.status) && currentViewScope() === "changes") {
      app.replaceChildren(fallbackBanner(), overview(), scopeBar(), changesBody());
    } else {
      app.replaceChildren(fallbackBanner(), overview(), scopeBar(), tabs(), toolbar(), body());
    }
    if (active) {
      const again = document.getElementById(active);
      if (again) {
        again.focus();
        if (caret) {
          again.setSelectionRange(caret[0], caret[1]);
          renderSuggestions();
        }
      }
    }
  }

  // ---- calm local fallback banner -----------------------------------------
  function fallbackBanner() {
    const st = data.status;
    if (!hasLocalFallback(st)) return el("span");
    const btn = (label, command) => el("button", { class: "banner-btn", onclick: () => send({ type: "command", command }) }, label);
    let text = "Local Fouine analysis active";
    const actions = [];
    switch (st.state) {
      case "signedOut":
        text = "Local analysis active · Sign in to sync dependencies, secrets & triage";
        actions.push(btn("Sign in", "hibou.signIn"), btn("Set server", "hibou.setServer"), btn("Local Mode", "hibou.scanLocally"));
        break;
      case "untracked":
        text = "Local analysis active · Repository not tracked by Hibou";
        actions.push(btn("Refresh", "hibou.refresh"), btn("Local Mode", "hibou.scanLocally"));
        break;
      case "noSnapshot":
        text = "Local analysis active · No Hibou scan for this commit yet";
        actions.push(btn("Open in hibou", "hibou.openRepo"), btn("Refresh", "hibou.refresh"));
        break;
      case "error":
        text = "Local analysis active · Hibou server unreachable";
        actions.push(btn("Retry", "hibou.refresh"), btn("Set server", "hibou.setServer"), btn("Logs", "hibou.showLogs"));
        break;
    }
    return el("div", { class: "fallback-banner" }, icon("info"), el("span", { class: "banner-text", text }), el("div", { class: "banner-actions" }, actions));
  }

  // ---- overview -----------------------------------------------------------
  function overview() {
    const st = data.status;
    if (!isShowingFindings(st)) return emptyState(st);
    const all = (data.all || data.findings).filter((f) => !muted(f));
    const c = counts(all);
    const total = Object.values(c).reduce((a, b) => a + b, 0);
    const repo = st.repo ? `${st.repo.org}/${st.repo.repo}` : st.root ? st.root.split(/[\\/]/).pop() : "";
    let scan = "";
    if (data.mode === "local" || hasLocalFallback(st)) {
      const l = st.local || {};
      const parts = ["Fouine" + (l.version ? ` v${l.version}` : "")];
      if (l.ruleCount) parts.push(`${l.ruleCount} rules`);
      if (l.indexedFiles !== undefined) parts.push(`${Number(l.indexedFiles).toLocaleString()} files`);
      if (l.lastScanMs !== undefined) parts.push(formatScanMs(l.lastScanMs));
      scan = parts.filter(Boolean).join(" · ");
    } else if (multiRepo()) {
      scan = `Findings across ${readyRepos().length} repositories`;
    } else if (st.snapshot) {
      scan = st.snapshot.atHead ? "scan of this commit" : `scan of ${st.snapshot.commit.slice(0, 7)} on ${st.snapshot.ref}`;
      scan += " · " + ago(st.snapshot.createdAt);
    }

    const gate = st.gate && !multiRepo() && st.state === "ready"
      ? el(
          "button",
          {
            class: `gate gate-${st.gate.state === "pending" ? "pending" : st.gate.passed ? "pass" : "fail"}`,
            title: (st.gate.reasons || []).join("\n") || "Open the gate in hibou",
            onclick: () => st.gate.url && send({ type: "openWeb", url: st.gate.url }),
          },
          icon(st.gate.state === "pending" ? "sync" : st.gate.passed ? "pass" : "error"),
          ` PR #${st.gate.pr} gate ${st.gate.state === "pending" ? "pending" : st.gate.passed ? "passed" : "failed"}`,
        )
      : null;

    const modeAction =
      data.mode === "local"
        ? el("button", { class: "mode-pill", title: "Connect to a Hibou server", onclick: () => send({ type: "command", command: "hibou.connect" }) }, icon("plug"), " Connect")
        : null;

    const isManual = data.rescanMode === "manual";
    const isStale = isManual && Boolean(data.rescanStale);
    const isRescanning = Boolean(data.rescanning);
    const rescanAction = isRescanning
      ? el(
          "button",
          {
            class: "rescan-now",
            disabled: true,
            title: "Rescanning workspace…",
          },
          icon("refresh", "codicon-modifier-spin"),
          " Scanning…",
        )
      : el(
          "button",
          {
            class: `rescan-now${isStale ? " primary" : ""}`,
            title: isStale
              ? "Files changed while in Manual mode. Click to rescan now."
              : data.mode === "local"
                ? "Rescan workspace now"
                : "Refresh findings & rescan",
            onclick: () => send({ type: "refresh" }),
          },
          icon("refresh"),
          " Rescan",
        );

    const staleNotice =
      isStale && !isRescanning
        ? el(
            "span",
            {
              class: "stale-inline",
              role: "status",
              title: "Files changed since last scan",
            },
            icon("warning"),
            " Outdated",
          )
        : null;

    const rescanBar = el(
      "div",
      { class: "rescan-bar" },
      el(
        "div",
        { class: "rescan-toggle", role: "group", "aria-label": "Rescan mode" },
        el(
          "button",
          {
            class: `rescan-seg${isManual ? "" : " active"}`,
            "aria-pressed": !isManual,
            title: "Auto: rescan automatically on edits and saves",
            onclick: () => isManual && send({ type: "setRescanMode", mode: "auto" }),
          },
          "Auto",
        ),
        el(
          "button",
          {
            class: `rescan-seg${isManual ? " active" : ""}`,
            "aria-pressed": isManual,
            title: "Manual: pause continuous detection and rescan only when requested",
            onclick: () => !isManual && send({ type: "setRescanMode", mode: "manual" }),
          },
          "Manual",
        ),
      ),
      staleNotice,
      rescanAction,
    );

    return el(
      "section",
      { class: "overview" },
      el(
        "div",
        { class: "repo-line" },
        icon(data.mode === "local" ? "shield" : "repo"),
        repoPicker(repo),
        st.branch && !multiRepo() ? el("span", { class: "branch" }, icon("git-branch"), st.branch) : null,
        el("span", { class: "spacer" }),
        modeAction,
      ),
      el("div", { class: "scan", text: scan, title: scan || undefined }),
      rescanBar,
      gate,
      el(
        "div",
        { class: "sevbar", title: total ? "" : "No open findings" },
        total
          ? SEVERITIES.filter((s) => c[s]).map((s) => el("span", { class: `seg sev-${s}`, style: { flexGrow: String(c[s]) }, title: `${c[s]} ${s}` }))
          : el("span", { class: "seg seg-empty" }),
      ),
      malwareCount(all)
        ? el(
            "button",
            {
              class: "malware-line",
              title: "Show only malicious packages (adds type:malware to the filter)",
              onclick: () => {
                draftQuery = null;
                setView({ query: withTab(data.state.query, "all").concat(" type:malware").trim() });
              },
            },
            biohazard(),
            ` ${malwareCount(all)} malicious package${malwareCount(all) > 1 ? "s" : ""}`,
          )
        : null,
      kevCount(all)
        ? el(
            "button",
            {
              class: "kev-line",
              title: "Toggle known-exploited findings filter (exploited:true)",
              onclick: () => {
                draftQuery = null;
                const q = data.state.query;
                const hasKev = /(^|\s)exploited:true\b/.test(q);
                setView({ query: hasKev ? q.replace(/(^|\s)exploited:true\b/g, " ").trim() : q ? `${q} exploited:true` : "exploited:true" });
              },
            },
            flame(),
            ` ${kevCount(all)} known exploited`,
          )
        : null,
      total || !data.loading
        ? el(
            "div",
            { class: "legend" },
            total
              ? SEVERITIES.filter((s) => c[s]).map((s) => el("span", { class: "legend-item" }, el("span", { class: `dot sev-${s}` }), `${c[s]} ${s}`))
              : el("span", { class: "muted", text: "No open findings" }),
          )
        : null,
    );
  }

  const kevCount = (list) => list.filter((f) => f.kev).length;
  const readyRepos = () => (data.repos || []).filter((r) => r.state === "ready" || r.localReady);
  const multiRepo = () => data.allRepos && readyRepos().length > 1;
  const malwareCount = (list) => list.filter(isMalware).length;

  function repoPicker(label) {
    const repos = readyRepos();
    if (repos.length < 2) return el("span", { class: "repo", text: label, title: (data.status && data.status.root) || label });
    const FOLLOW = "\u0000follow";
    return el(
      "select",
      {
        class: "repo-select",
        "aria-label": "Repository",
        title: data.allRepos ? "Every repository of the workspace" : data.followsEditor ? "Following the active editor's repository" : "Repository shown (pinned)",
        onchange: (e) => setView({ root: e.target.value === FOLLOW ? "" : e.target.value }),
      },
      repos.map((r) => el("option", { value: r.root, selected: !data.allRepos && data.status && r.root === data.status.root, text: r.badge ? `${r.label} [${r.badge}]` : r.label, title: r.detail || r.root })),
      el("option", { value: "*", selected: data.allRepos, text: `All repositories (${repos.length})` }),
      el("option", { value: FOLLOW, text: data.followsEditor ? "✓ Follow active editor" : "Follow active editor" }),
    );
  }

  function emptyState(st) {
    const state = st ? st.state : "unset";
    const box = (iconName, title, detail, ...actions) =>
      el("section", { class: "empty" }, icon(iconName, "big"), el("div", { class: "empty-title", text: title }), detail ? el("div", { class: "muted", text: detail }) : null, el("div", { class: "actions" }, actions));
    const btn = (label, command, primary) => el("button", { class: primary ? "btn primary" : "btn", onclick: () => send({ type: "command", command }) }, label);
    switch (state) {
      case "unset":
      case "unconfigured":
        return el(
          "section",
          { class: "empty welcome" },
          icon("shield", "big"),
          el("div", { class: "empty-title", text: "hibou" }),
          el("div", { class: "muted", text: "Live SAST & IaC analysis powered by Fouine, plus dependency, secret, and PR gate insights from Hibou." }),
          el("div", { class: "actions" }, btn("Connect to Hibou", "hibou.connect", true), btn("Scan Locally", "hibou.scanLocally", false)),
          el("div", { class: "muted tiny", text: "Local mode runs 100% offline with zero account needed." }),
        );
      case "setupNeeded":
        return box("tools", "Local analyzer setup needed", st && st.message, btn("Set Fouine Path", "hibou.setFouinePath", true), btn("Connect to Hibou", "hibou.connect", false), btn("Retry", "hibou.restart", false));
      case "noWorkspace":
        return box("folder-opened", "No folder open", st && st.message, btn("Open Folder", "workbench.action.files.openFolder", true));
      case "signedOut":
        return box("account", "Sign in to hibou", st && st.message, btn("Sign in", "hibou.signIn", true), btn("Set server", "hibou.setServer"), btn("Scan Locally", "hibou.scanLocally"));
      case "untracked":
        return box("circle-slash", "Not tracked by hibou", st && st.message, btn("Refresh", "hibou.refresh"), btn("Scan Locally", "hibou.scanLocally"));
      case "noSnapshot":
        return box("history", "No scan yet", st && st.message, btn("Open in hibou", "hibou.openRepo", true), btn("Refresh", "hibou.refresh"), btn("Scan Locally", "hibou.scanLocally"));
      case "error":
        return box("warning", "hibou is unavailable", st && st.message, btn("Retry", "hibou.restart", true), btn("Show Logs", "hibou.showLogs"), btn("Set server", "hibou.setServer"), btn("Scan Locally", "hibou.scanLocally"));
      default:
        return box("loading codicon-modifier-spin", "Starting…", "");
    }
  }

  // ---- tabs and toolbar ---------------------------------------------------
  function scopeBar() {
    if (!isShowingFindings(data.status)) return el("span");
    const activeScope = currentViewScope();
    const addedCount = changesData && Array.isArray(changesData.added) ? changesData.added.length : 0;
    const seg = (id, label, iconName, count) =>
      el(
        "button",
        {
          class: `scope-seg${activeScope === id ? " active" : ""}`,
          "aria-pressed": activeScope === id,
          onclick: () => send({ type: "setViewScope", viewScope: id }),
        },
        icon(iconName),
        el("span", { text: label }),
        count > 0 ? el("span", { class: "tab-count", text: compactCount(count) }) : null,
      );
    return el(
      "nav",
      { class: "scope-bar", role: "group", "aria-label": "View scope" },
      seg("changes", "Changes", "git-compare", addedCount),
      seg("workspace", "Workspace", "folder-library", 0),
      seg("file", "Current File", "file", 0),
    );
  }

  function tabs() {
    if (!isShowingFindings(data.status)) return el("span");
    const current = currentTab();
    const explicitType = /(^|\s)(?:-?type:\S+|category:\S+)/.test(data.state.query || "");
    const list = (data.all || data.findings).filter((f) => !muted(f));
    const countFor = (id) => (id === "all" ? list.length : list.filter((f) => tabOf(f) === id).length);
    const tabIds = data.mode === "local" ? ["all", "code", "iac", "secrets"] : ["all", "code", "dependencies", "secrets"];
    const onTabKey = (id, e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      e.preventDefault();
      const idx = tabIds.indexOf(id);
      if (idx < 0) return;
      const next = tabIds[(idx + (e.key === "ArrowRight" ? 1 : tabIds.length - 1)) % tabIds.length];
      if (explicitType) {
        draftQuery = null;
        setView({ tab: next, query: withTab(data.state.query, "all") });
      } else {
        setView({ tab: next });
      }
    };
    const tab = (id, label, iconName) => {
      const n = countFor(id);
      const on = current === id;
      return el(
        "button",
        {
          class: `tab${on ? " active" : ""}`,
          role: "tab",
          tabindex: on ? "0" : "-1",
          "aria-selected": on,
          title: id === "all" ? "Show all findings" : `Filter to ${label}`,
          onkeydown: (e) => onTabKey(id, e),
          onclick: () => {
            if (explicitType) {
              draftQuery = null;
              setView({ tab: id, query: withTab(data.state.query, "all") });
            } else {
              setView({ tab: id });
            }
          },
        },
        icon(iconName),
        el("span", { class: "tab-label", text: label }),
        el("span", { class: `tab-count${n === 0 ? " zero" : ""}`, text: compactCount(n) }),
      );
    };
    if (data.mode === "local") {
      return el("nav", { class: "tabs", role: "tablist", "aria-label": "Finding categories" }, tab("all", "All", "list-flat"), tab("code", "SAST", "code"), tab("iac", "IaC", "server-environment"), tab("secrets", "Secrets", "key"));
    }
    return el("nav", { class: "tabs", role: "tablist", "aria-label": "Finding categories" }, tab("all", "All", "list-flat"), tab("code", "Code", "code"), tab("dependencies", "Deps", "package"), tab("secrets", "Secrets", "key"));
  }

  function toolbar() {
    if (!isShowingFindings(data.status)) return el("span");
    const st = data.state;
    const value = draftQuery !== null ? draftQuery : st.query;
    const input = el("input", {
      id: "q",
      type: "text",
      spellcheck: "false",
      autocomplete: "off",
      role: "combobox",
      "aria-label": "Filter findings",
      "aria-autocomplete": "list",
      "aria-controls": "suggest",
      "aria-expanded": suggest.items.length > 0,
      "aria-activedescendant": suggest.items.length > 0 ? `sg-opt-${suggest.index}` : undefined,
      placeholder: "Filter: concern:security AND file:cmd/",
      value,
      title: "Enter to apply, Tab to complete.",
      oninput: (e) => {
        draftQuery = e.target.value;
        computeSuggestions(e.target);
        renderSuggestions();
      },
      onfocus: (e) => {
        computeSuggestions(e.target);
        renderSuggestions();
      },
      onblur: () => setTimeout(() => ((suggest.items = []), renderSuggestions()), 120),
      onkeydown: (e) => {
        const open = suggest.items.some(selectable);
        if (open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
          e.preventDefault();
          const step = e.key === "ArrowDown" ? 1 : suggest.items.length - 1;
          let next = suggest.index;
          for (let i = 0; i < suggest.items.length; i++) {
            next = (next + step) % suggest.items.length;
            if (selectable(suggest.items[next])) break;
          }
          suggest.index = next;
          renderSuggestions();
        } else if (open && (e.key === "Tab" || (e.key === "Enter" && suggest.picked))) {
          e.preventDefault();
          accept(e.target, suggest.items[suggest.index]);
        } else if (e.key === "Enter") {
          suggest.items = [];
          setView({ query: e.target.value.trim() });
          draftQuery = null;
        } else if (e.key === "Escape") {
          if (open) {
            suggest.items = [];
            renderSuggestions();
          } else {
            draftQuery = null;
            setView({ query: "" });
          }
        }
        if (e.key === "ArrowDown" || e.key === "ArrowUp") suggest.picked = true;
      },
    });

    const chip = (label, on, iconName, patch, title) =>
      el("button", { class: `chip${on ? " on" : ""}`, title, "aria-pressed": on, onclick: () => setView(patch) }, icon(iconName), ` ${label}`);
    const group = el(
      "select",
      { class: "group", "aria-label": "Group findings by", title: "Group by (dependencies always group by package)", onchange: (e) => setView({ groupBy: e.target.value }) },
      [
        ["file", "By file"],
        ["severity", "By severity"],
        ["rule", "By rule"],
      ].map(([v, label]) => el("option", { value: v, selected: st.groupBy === v, text: label })),
    );
    return el(
      "section",
      { class: "toolbar" },
      el(
        "div",
        { class: "search" },
        icon("filter"),
        input,
        el("div", { id: "suggest", class: "suggest", role: "listbox", "aria-label": "Filter suggestions" }),
        st.query ? el("button", { class: "icon-btn", "aria-label": "Clear filter", title: "Clear filter", onclick: () => ((draftQuery = null), setView({ query: "" })) }, icon("close")) : null,
      ),
      data.error ? el("div", { class: "error" }, icon("error"), " ", data.error) : null,
      el(
        "div",
        { class: "row" },
        presetsControl(st.query),
        group,
        data.mode === "connected" ? chip("Re-confirmed only", st.hideUnconfirmed, "eye-closed", { hideUnconfirmed: !st.hideUnconfirmed }, "Hide findings the latest scan did not re-confirm") : null,
        collapseAllButton(),
      ),
    );
  }

  // ---- multi-tier presets popover -----------------------------------------
  function presetsControl(currentQuery) {
    const all = data.presets || [];
    const active = all.find((p) => p.query === currentQuery);
    const activeLabel = active ? (active.scope === "org" ? `Team · ${active.name}` : active.name) : "Presets";

    const section = (title, items) => {
      if (!items.length) return null;
      return el(
        "div",
        { class: "preset-sec" },
        el("div", { class: "preset-sec-title", text: title }),
        items.map((p) =>
          el(
            "div",
            { class: `preset-row${active && active.id === p.id ? " active" : ""}` },
            el(
              "button",
              {
                class: "preset-pick",
                title: p.query,
                onclick: () => {
                  presetsOpen = false;
                  draftQuery = null;
                  setView({ query: p.query });
                },
              },
              icon(active && active.id === p.id ? "check" : "bookmark"),
              el("span", { class: "preset-name", text: p.name }),
            ),
            p.editable
              ? el(
                  "button",
                  {
                    class: "icon-btn preset-del",
                    title: `Delete "${p.name}"`,
                    onclick: (e) => {
                      e.stopPropagation();
                      presetsOpen = false;
                      send({ type: "deletePreset", id: p.id, name: p.name, scope: p.scope });
                    },
                  },
                  icon("trash"),
                )
              : null,
          ),
        ),
      );
    };

    const queryToSave = (draftQuery !== null ? draftQuery : currentQuery).trim();
    const canSave = queryToSave.length > 0 && !data.error;

    return el(
      "div",
      { class: "presets-wrap" },
      el(
        "button",
        {
          class: `chip presets-btn${active ? " on" : ""}`,
          "aria-expanded": presetsOpen,
          title: data.presetsError || "Filter presets (Built-in, Team, Mine, Local)",
          onclick: (e) => {
            e.stopPropagation();
            presetsOpen = !presetsOpen;
            render();
          },
        },
        icon("bookmark"),
        el("span", { class: "preset-btn-text", text: activeLabel }),
        icon("chevron-down"),
      ),
      presetsOpen
        ? el(
            "div",
            { class: "presets-pop", onclick: (e) => e.stopPropagation() },
            currentQuery
              ? el(
                  "button",
                  {
                    class: "preset-action",
                    onclick: () => {
                      presetsOpen = false;
                      draftQuery = null;
                      setView({ query: "" });
                    },
                  },
                  icon("clear-all"),
                  " Reset active filter",
                )
              : null,
            section("Built-in", all.filter((p) => p.scope === "builtin")),
            section("Team", all.filter((p) => p.scope === "org")),
            section("Mine", all.filter((p) => p.scope === "user")),
            section("Local", all.filter((p) => p.scope === "local")),
            el("div", { class: "preset-sep" }),
            el(
              "button",
              {
                class: "preset-action",
                disabled: !canSave,
                title: canSave ? `Save "${queryToSave}" as a preset` : "Type and apply a valid filter query first",
                onclick: () => {
                  presetsOpen = false;
                  send({ type: "savePreset", query: queryToSave });
                },
              },
              icon("add"),
              " Save current filter…",
            ),
          )
        : null,
    );
  }

  function collapseAllButton() {
    const by = currentTab() === "dependencies" ? "package" : data.state.groupBy;
    const list = visibleFindings();
    let keys;
    if (multiRepo()) {
      const byRoot = new Map();
      for (const f of list) byRoot.set(f.root || "", [...(byRoot.get(f.root || "") || []), f]);
      keys = [...byRoot.entries()].flatMap(([root, items]) => [`repo:${root}`, ...groupFindings(items, by).map((g) => `${root}|${g.by}:${g.key}`)]);
    } else {
      keys = groupFindings(list, by).map((g) => `${g.by}:${g.key}`);
    }
    const allCollapsed = keys.length > 0 && keys.every((k) => data.state.collapsed.includes(k));
    return el(
      "button",
      {
        class: "icon-btn",
        title: allCollapsed ? "Expand all" : "Collapse all",
        "aria-label": allCollapsed ? "Expand all" : "Collapse all",
        disabled: !keys.length,
        onclick: () => {
          const current = data.state.collapsed;
          setView({ collapsed: allCollapsed ? current.filter((k) => !keys.includes(k)) : [...new Set([...current, ...keys])] });
        },
      },
      icon(allCollapsed ? "expand-all" : "collapse-all"),
    );
  }

  // ---- filter completion ----------------------------------------------------
  function wordAt(text, cursor) {
    let start = cursor;
    while (start > 0 && !/[\s()]/.test(text[start - 1])) start--;
    let end = cursor;
    while (end < text.length && !/[\s()]/.test(text[end])) end++;
    return { start, end, word: text.slice(start, cursor) };
  }

  function valueCounts(field) {
    const counts = new Map();
    for (const f of data.all || data.findings) {
      for (const v of field.dynamic(f)) if (v) counts.set(v, (counts.get(v) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }

  function makeSuggestItem(kind, label, insert, sub, count, exclude) {
    return { kind, label, insert, sub, count, exclude };
  }

  function computeSuggestions(input) {
    const cursor = input.selectionStart ?? input.value.length;
    const { start, end, word } = wordAt(input.value, cursor);
    suggest = { items: [], index: 0, start, end, picked: false };
    const neg = word.startsWith("-");
    const clean = neg ? word.slice(1) : word;
    const colon = clean.indexOf(":");
    if (colon >= 0) {
      const key = clean.slice(0, colon).toLowerCase();
      const val = clean.slice(colon + 1);
      const field = FIELDS.find((f) => f.key === key);
      if (!field) return;
      const prefix = (neg ? "-" : "") + key + ":";
      if (field.options) {
        const q = val.toLowerCase();
        suggest.items = field.options
          .filter((o) => o.startsWith(q))
          .map((o) => makeSuggestItem("value", o, prefix + o));
      } else if (field.suggestions) {
        const q = val.toLowerCase();
        suggest.items = field.suggestions
          .filter(([v]) => v.toLowerCase().startsWith(q))
          .map(([v, d]) => makeSuggestItem("value", v, prefix + v, d));
      } else if (field.dynamic) {
        const q = val.toLowerCase();
        suggest.items = valueCounts(field)
          .filter(([v]) => v.toLowerCase().includes(q))
          .slice(0, 12)
          .map(([v, n]) => makeSuggestItem("value", v, prefix + v, undefined, n));
      } else if (key === "cwe-set" && cweSets) {
        const q = val.toLowerCase();
        suggest.items = (cweSets.sets || [])
          .filter((s) => s.name.toLowerCase().includes(q) || s.slug.toLowerCase().includes(q))
          .slice(0, 10)
          .map((s) => makeSuggestItem("value", s.name, prefix + (/\s/.test(s.slug) ? `"${s.slug}"` : s.slug), s.kind, s.member_count));
      } else if (key === "cwe-category" && cweSets) {
        const q = val.toLowerCase();
        suggest.items = (cweSets.categories || [])
          .filter((c) => c.name.toLowerCase().includes(q))
          .slice(0, 10)
          .map((c) => makeSuggestItem("value", c.name, prefix + `"${c.name}"`));
      } else if ((key === "cwe" || key === "cwe-tree") && data.mode === "connected") {
        const q = val.trim();
        if (!cweSets) send({ type: "cweSets" });
        const entries = cweSearches.get(q);
        if (!entries) {
          send({ type: "cweSearch", id: ++cweRequest, query: q, roots: !q });
        } else {
          suggest.items = entries.slice(0, 12).map((c) => makeSuggestItem("value", `CWE-${c.id} ${c.name}`, prefix + c.id, c.abstraction));
        }
      }
      return;
    }

    const q = clean.toLowerCase();
    for (const f of FIELDS) {
      if (f.key.startsWith(q) || f.label.toLowerCase().startsWith(q)) {
        suggest.items.push(makeSuggestItem("key", `${neg ? "-" : ""}${f.key}:`, `${neg ? "-" : ""}${f.key}:`, f.description || f.label, undefined, neg));
      }
    }
    if (!neg && q) {
      for (const [op, desc] of CONNECTIVES) {
        if (op.toLowerCase().startsWith(q)) suggest.items.push(makeSuggestItem("op", op, op + " ", desc));
      }
    }
    suggest.items = suggest.items.slice(0, 12);
  }

  const selectable = (it) => it && it.kind !== "header";

  function accept(input, item) {
    if (!item || !selectable(item)) return;
    const before = input.value.slice(0, suggest.start);
    const after = input.value.slice(suggest.end);
    const tail = item.insert.endsWith(":") ? "" : after.startsWith(" ") ? "" : " ";
    const next = before + item.insert + tail + after;
    const pos = before.length + item.insert.length + tail.length;
    input.value = next;
    draftQuery = next;
    input.setSelectionRange(pos, pos);
    computeSuggestions(input);
    renderSuggestions();
  }

  function renderSuggestions() {
    const box = document.getElementById("suggest");
    if (!box) return;
    const input = document.getElementById("q");
    if (input) {
      input.setAttribute("aria-expanded", String(suggest.items.length > 0));
      if (suggest.items.length > 0) input.setAttribute("aria-activedescendant", `sg-opt-${suggest.index}`);
      else if (typeof input.removeAttribute === "function") input.removeAttribute("aria-activedescendant");
    }
    if (!suggest.items.length) {
      box.classList.remove("open");
      box.replaceChildren();
      return;
    }
    box.classList.add("open");
    box.replaceChildren(
      ...suggest.items.map((it, i) =>
        el(
          "div",
          {
            id: `sg-opt-${i}`,
            class: `sg sg-${it.kind}${i === suggest.index ? " active" : ""}${it.exclude ? " sg-exclude" : ""}`,
            role: "option",
            "aria-selected": i === suggest.index,
            onmousedown: (e) => {
              e.preventDefault();
              const inp = document.getElementById("q");
              if (inp) accept(inp, it);
            },
          },
          icon(it.kind === "op" ? "symbol-operator" : it.kind === "key" ? "symbol-field" : "symbol-constant"),
          el("span", { class: "sg-text" }, el("span", { class: "sg-label", text: it.label }), it.sub ? el("span", { class: "sg-sub", text: it.sub }) : null),
          it.count !== undefined ? el("span", { class: "sg-count", text: String(it.count) }) : null,
        ),
      ),
    );
    const active = box.querySelector(".sg.active");
    if (active) active.scrollIntoView({ block: "nearest" });
  }

  function disclosureBanner(list) {
    const total = typeof data.totalCount === "number" && data.totalCount > 0 ? data.totalCount : (data.all || data.findings).length;
    const hiddenBlockers = typeof data.hiddenBlockerCount === "number" ? data.hiddenBlockerCount : 0;
    const isFiltered = list.length < total || hiddenBlockers > 0;
    if (!isFiltered) return null;
    const parts = [`Showing ${list.length} of ${total}`];
    if (hiddenBlockers > 0) {
      parts.push(`${hiddenBlockers} blocking finding${hiddenBlockers === 1 ? "" : "s"} hidden`);
    }
    return el(
      "div",
      { class: `filter-disclosure${hiddenBlockers > 0 ? " has-blockers" : ""}`, role: "status", "aria-live": "polite" },
      el("span", { text: parts.join(" · ") }),
      el(
        "button",
        {
          class: "banner-btn",
          onclick: () => ((draftQuery = null), setView({ tab: "all", query: "", thisFile: false, hideUnconfirmed: false })),
        },
        "Show all",
      ),
    );
  }

  // ---- list -----------------------------------------------------------------
  function body() {
    if (!isShowingFindings(data.status)) return el("span");
    const st = data.state;
    const list = visibleFindings();
    const disclosure = disclosureBanner(list);
    if (!list.length) {
      if (data.loading) {
        return el(
          "section",
          { class: "empty small" },
          icon("loading", "big codicon-modifier-spin"),
          el("div", { class: "muted", text: "Loading findings…" }),
        );
      }
      const tabFiltered = !!(st.tab && st.tab !== "all");
      const queryFiltered = !!(st.query || st.thisFile || st.hideUnconfirmed);
      const hasFilter = queryFiltered || tabFiltered;
      return el(
        "section",
        { class: "empty small" },
        disclosure,
        icon(hasFilter ? "filter" : "check", hasFilter ? "big" : "big ok"),
        el("div", { class: "muted", text: hasFilter ? "Nothing matches the filter." : "No open findings." }),
        queryFiltered
          ? el("button", { class: "btn", onclick: () => ((draftQuery = null), setView({ tab: "all", query: "", thisFile: false, hideUnconfirmed: false })) }, "Clear filter")
          : tabFiltered
            ? el("button", { class: "btn", onclick: () => setView({ tab: "all" }) }, "Show all")
            : null,
      );
    }
    const by = currentTab() === "dependencies" ? "package" : st.groupBy;

    // Only show CVSS | EPSS column header when at least one expanded row actually displays risk metrics.
    const anyExpandedRisk = list.some((f) => {
      if (!hasRisk(f)) return false;
      const gKey = expandedGroupKey(f, by);
      return !st.collapsed.includes(gKey) && (!multiRepo() || !st.collapsed.includes(`repo:${f.root || ""}`));
    });
    const header = anyExpandedRisk
      ? el("div", { class: "list-head" }, el("span", { class: "spacer" }), el("span", { class: "risk" }, el("span", { title: "CVSS base score", text: "CVSS" }), el("span", { title: "Probability of exploitation in the next 30 days (FIRST EPSS)", text: "EPSS" })))
      : null;

    if (multiRepo()) {
      const byRoot = new Map();
      for (const f of list) byRoot.set(f.root || "", [...(byRoot.get(f.root || "") || []), f]);
      const repoInfo = (root) => (data.repos || []).find((r) => r.root === root) || {};
      const label = (root) => repoInfo(root).label || root.split(/[\\/]/).pop() || "repository";
      const repoSections = [...byRoot.entries()].sort((a, b) => label(a[0]).localeCompare(label(b[0])));
      return el("section", { class: "list" }, disclosure, header, repoSections.map(([root, items]) => repoSection(root, repoInfo(root), items, by)));
    }
    return el("section", { class: "list" }, disclosure, header, groupFindings(list, by).map((g) => groupNode(g)));
  }

  function expandedGroupKey(f, by) {
    let key;
    if (by === "package" || (!f.path && f.package)) key = `${f.package || f.component || "?"}@${f.version || ""}`;
    else if (by === "severity") key = f.severity;
    else if (by === "rule") key = `${f.scanner || ""}|${f.rule || f.advisoryId || f.title}`;
    else key = f.path || "(no file)";
    return `${multiRepo() && f.root ? f.root + "|" : ""}${by}:${key}`;
  }

  function packageLabel(f) {
    const name = f.package || f.component || "Unknown package";
    const artifact = name.includes(":") ? name.slice(name.lastIndexOf(":") + 1) : name;
    return [artifact, f.version || ""];
  }

  function groupFindings(list, by) {
    const map = new Map();
    for (const f of list) {
      let key, label, iconName, sub;
      switch (by) {
        case "package":
          key = `${f.package || f.component || "?"}@${f.version || ""}`;
          [label, sub] = packageLabel(f);
          iconName = "package";
          break;
        case "severity":
          key = f.severity;
          label = f.severity;
          iconName = "circle-filled";
          break;
        case "rule":
          key = `${f.scanner || ""}|${f.rule || (!isRawUuid(f.advisoryId) ? f.advisoryId : "") || f.title}`;
          label = f.rule || (!isRawUuid(f.advisoryId) ? f.advisoryId : "") || f.title;
          sub = f.scanner || "";
          iconName = "symbol-ruler";
          break;
        default:
          if (!f.path && f.package) {
            key = `${f.package}@${f.version || ""}`;
            [label, sub] = packageLabel(f);
            iconName = "package";
            break;
          }
          key = f.path || "(no file)";
          label = (f.path || "(no file)").split("/").pop();
          sub = f.path && f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "";
          iconName = "file";
      }
      if (!map.has(key)) map.set(key, { key, label, sub, iconName, by, items: [] });
      map.get(key).items.push(f);
    }
    const rank = (g) => Math.min(...g.items.map((f) => (muted(f) ? 99 : SEVERITIES.indexOf(f.severity))));
    const exploited = (g) => (g.items.some((f) => isMalware(f) && !muted(f)) ? -1 : g.items.some((f) => f.kev && !muted(f)) ? 0 : 1);
    return [...map.values()].sort((a, b) => (by === "severity" ? SEVERITIES.indexOf(a.key) - SEVERITIES.indexOf(b.key) : exploited(a) - exploited(b) || rank(a) - rank(b) || b.items.length - a.items.length || a.label.localeCompare(b.label)));
  }

  // ---- risk icons -----------------------------------------------------------
  const SVG = "http://www.w3.org/2000/svg";
  const FLAME = "M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z";
  const KEV_TITLE = "Listed on a known-exploited catalog (CISA KEV / ENISA EUVD) — exploitation in the wild is documented";
  const BIOHAZARD = [
    ["circle", { cx: "12", cy: "11.9", r: "2" }],
    ["path", { d: "M6.7 3.4c-.9 2.5 0 5.2 2.2 6.7C6.5 9 3.7 9.6 2 11.6" }],
    ["path", { d: "m8.9 10.1 1.4.8" }],
    ["path", { d: "M17.3 3.4c.9 2.5 0 5.2-2.2 6.7 2.4-1.2 5.2-.6 6.9 1.5" }],
    ["path", { d: "m15.1 10.1-1.4.8" }],
    ["path", { d: "M16.7 20.8c-2.6-.4-4.6-2.6-4.7-5.3-.2 2.6-2.1 4.8-4.7 5.2" }],
    ["path", { d: "M12 13.9v1.6" }],
    ["path", { d: "M13.5 5.4c-1-.2-2-.2-3 0" }],
    ["path", { d: "M17 16.4c.7-.7 1.2-1.6 1.5-2.5" }],
    ["path", { d: "M5.5 13.9c.3.9.8 1.8 1.5 2.5" }],
  ];
  const MALWARE_TITLE = "Malicious package — remove it, do not upgrade";
  const isMalware = (f) => f.type === "malware";

  function biohazard() {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    for (const [tag, attrs] of BIOHAZARD) {
      const node = document.createElementNS(SVG, tag);
      for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
      svg.append(node);
    }
    return el("span", { class: "malware", role: "img", "aria-label": MALWARE_TITLE, title: MALWARE_TITLE }, svg);
  }

  function flame() {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", FLAME);
    svg.append(path);
    return el("span", { class: "kev", role: "img", "aria-label": "Known exploited vulnerability", title: KEV_TITLE }, svg);
  }

  function cvssBand(score) {
    if (score >= 9) return "critical";
    if (score >= 7) return "high";
    if (score >= 4) return "medium";
    if (score > 0) return "low";
    return "none";
  }
  function formatEPSS(score) {
    const percent = score * 100;
    return percent >= 1 ? `${percent.toFixed(1)}%` : `${percent.toPrecision(2)}%`;
  }
  function formatPercentile(p) {
    const v = Math.floor(p * 1000) / 10;
    const text = Number.isInteger(v) ? v.toFixed(0) : v.toFixed(1);
    const last = Math.floor(v) % 10;
    const teen = Math.floor(v) % 100 >= 11 && Math.floor(v) % 100 <= 13;
    return text + (!Number.isInteger(v) || teen ? "th" : last === 1 ? "st" : last === 2 ? "nd" : last === 3 ? "rd" : "th");
  }
  const hasRisk = (f) => f.cvss !== undefined || f.epss !== undefined;

  function riskCells(f) {
    const cvss =
      f.cvss !== undefined
        ? el("span", { class: `cvss band-${cvssBand(f.cvss)}`, title: `CVSS ${f.cvssVersion || ""} ${f.cvss.toFixed(1)}`.replace(/\s+/g, " "), text: f.cvss.toFixed(1) })
        : el("span", { class: "cvss" });
    const epss =
      f.epss !== undefined
        ? el("span", {
            class: `epss${f.epssPercentile >= 0.95 ? " hot" : ""}`,
            title: `${formatEPSS(f.epss)} chance of exploitation in the next 30 days\n${formatPercentile(f.epssPercentile || 0)} percentile of all scored CVEs`,
            text: formatEPSS(f.epss),
          })
        : el("span", { class: "epss" });
    return el("span", { class: "risk" }, cvss, epss);
  }

  function priority(a, b) {
    return (
      muted(a) - muted(b) ||
      (isMalware(b) ? 1 : 0) - (isMalware(a) ? 1 : 0) ||
      (b.kev ? 1 : 0) - (a.kev ? 1 : 0) ||
      (b.epss ?? -1) - (a.epss ?? -1) ||
      (b.cvss ?? -1) - (a.cvss ?? -1) ||
      SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
      a.range.start.line - b.range.start.line
    );
  }

  function repoSection(root, info, items, by) {
    const st = data.state;
    const key = `repo:${root}`;
    const collapsed = st.collapsed.includes(key);
    const toggle = () => setView({ collapsed: collapsed ? st.collapsed.filter((k) => k !== key) : [...st.collapsed, key] });
    const label = info.label || root.split(/[\\/]/).pop() || "repository";
    return el(
      "div",
      { class: "repo-section" },
      el(
        "button",
        { class: "group-head repo-head", "aria-expanded": !collapsed, onclick: toggle, title: info.detail || root },
        icon(collapsed ? "chevron-right" : "chevron-down", "chev"),
        icon("repo"),
        el("span", { class: "group-label", text: label }),
        info.badge ? el("span", { class: `tag tag-${info.badge}`, text: info.badge }) : null,
        el("span", { class: "spacer" }),
        items.some((f) => isMalware(f) && !muted(f)) ? biohazard() : null,
        items.some((f) => f.kev && !muted(f)) ? flame() : null,
        sevBadges(items),
      ),
      collapsed ? null : el("div", { class: "repo-groups" }, groupFindings(items, by).map((g) => groupNode(g, root))),
    );
  }

  function groupNode(g, scope) {
    const st = data.state;
    const key = `${scope ? scope + "|" : ""}${g.by}:${g.key}`;
    const collapsed = st.collapsed.includes(key);
    const toggle = () => setView({ collapsed: collapsed ? st.collapsed.filter((k) => k !== key) : [...st.collapsed, key] });
    const limit = shown[key] || PAGE;
    const items = g.items.slice().sort(g.by === "file" || g.by === "rule" ? (a, b) => muted(a) - muted(b) || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.range.start.line - b.range.start.line : priority);
    const kev = g.items.some((f) => f.kev && !muted(f));
    const malware = g.items.some((f) => isMalware(f) && !muted(f));
    const risky = g.items.some(hasRisk);
    return el(
      "div",
      { class: `group${risky ? " with-risk" : ""}` },
      el(
        "button",
        { class: "group-head", "aria-expanded": !collapsed, onclick: toggle, title: g.by === "file" || g.by === "package" ? g.key.replace(/@$/, "") : g.label },
        icon(collapsed ? "chevron-right" : "chevron-down", "chev"),
        g.by === "severity" ? el("span", { class: `dot sev-${g.key}` }) : icon(g.iconName),
        el("span", { class: "group-label", text: g.label }),
        g.sub ? el("span", { class: "group-sub", text: g.sub }) : null,
        el("span", { class: "spacer" }),
        malware ? biohazard() : null,
        kev ? flame() : null,
        sevBadges(g.items),
      ),
      collapsed
        ? null
        : el(
            "div",
            { class: "rows" },
            items.slice(0, limit).map((f) => row(f, g.by, risky)),
            items.length > limit
              ? el("button", { class: "more", onclick: () => ((shown[key] = limit + PAGE), render()) }, `Show ${Math.min(PAGE, items.length - limit)} more of ${items.length - limit}`)
              : null,
          ),
    );
  }

  function row(f, by, risky) {
    const line = f.range.start.line + 1;
    const advId = isRawUuid(f.advisoryId) ? undefined : f.advisoryId;
    const showRulePill = !!(f.rule && !f.history && !advId && !f.package && !f.component);
    let sub;
    if (f.history) sub = `in git history · ${(f.commit || "").slice(0, 7)}`;
    else if (advId || f.package || f.component) sub = [advId, by !== "package" && (f.component || f.package), f.version && !advId ? f.version : ""].filter(Boolean).join(" · ");
    else if (by === "file") sub = f.uri ? `L${line}` : "";
    else sub = f.path ? `${f.path.split("/").pop()}${f.uri ? ":" + line : ""}` : "";

    const marks = [];
    if (f.history) marks.push(["history", "mark-warn", `No longer in the code, still in git history (commit ${(f.commit || "").slice(0, 7)}): rotate the secret`]);
    if (f.status === "suppressed") marks.push(["eye-closed", "", "Suppressed in source"]);
    if (f.accepted) marks.push(["pass", "", "Accepted in hibou"]);
    if (carried(f)) marks.push(["unverified", "", "Not re-confirmed by the latest scan"]);
    if (f.edited && !f.history) marks.push(["diff-modified", "", "Code changed since the scan; may already be fixed"]);

    const flowKey = f.fingerprint || `${f.path}:${line}:${f.rule}`;
    const hasFlow = Array.isArray(f.codeFlow) && f.codeFlow.length > 0;
    const flowOpen = hasFlow && expandedFlows.has(flowKey);

    const open = () => (f.uri ? send({ type: "open", uri: f.uri, line: f.range.start.line, column: f.range.start.character }) : f.webUrl && send({ type: "openWeb", url: f.webUrl }));
    const tooltip = [
      f.title,
      isMalware(f) && MALWARE_TITLE,
      f.kev && "Known exploited (CISA KEV / ENISA EUVD)",
      f.cvss !== undefined && `CVSS ${f.cvssVersion || ""} ${f.cvss.toFixed(1)}`.replace(/\s+/g, " "),
      f.epss !== undefined && `EPSS ${formatEPSS(f.epss)} (${formatPercentile(f.epssPercentile || 0)} percentile)`,
      advId && `Advisory: ${advId}`,
      f.component && `Package: ${f.component}`,
      f.scanner && `Scanner: ${f.scanner}`,
      f.rule && `Rule: ${f.rule}`,
      f.path && `${f.path}${f.uri ? ":" + line : ""}`,
      ...marks.map((m) => m[2]),
    ]
      .filter(Boolean)
      .join("\n");

    const cLabel = concernLabel(f.concern);
    const concernBadge = cLabel ? el("span", { class: `tag tag-concern tag-concern-${String(f.concern).toLowerCase()}`, text: cLabel }) : null;
    const tagBadges = Array.isArray(f.tags) ? f.tags.slice(0, 3).map((t) => el("span", { class: "tag tag-meta", text: t })) : [];
    const originBadge =
      data.mode === "connected" && f.origin === "local"
        ? el("span", { class: "tag tag-local", text: "local" })
        : null;

    return el(
      "div",
      { class: "item-wrap" },
      el(
        "div",
        {
          class: `item${muted(f) ? " muted" : ""}${carried(f) ? " carried" : ""}`,
          tabindex: "0",
          role: "button",
          title: tooltip,
          onclick: open,
          onkeydown: (e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), open()),
        },
        el("span", { class: "lead" }, el("span", { class: `dot sev-${f.severity}`, title: f.severity, role: "img", "aria-label": f.severity }), isMalware(f) ? biohazard() : f.kev ? flame() : null),
        el(
          "span",
          { class: "body" },
          el("span", { class: "title", text: f.title || f.rule || advId || "finding" }),
          sub || showRulePill || marks.length || originBadge || concernBadge || tagBadges.length || hasFlow
            ? el(
                "span",
                { class: "sub" },
                showRulePill ? el("span", { class: "rule-pill", text: f.rule }) : null,
                concernBadge,
                ...tagBadges,
                sub ? el("span", { class: "sub-text", text: sub }) : null,
                originBadge,
                hasFlow
                  ? el(
                      "button",
                      {
                        class: "flow-toggle",
                        title: flowOpen ? "Hide taint/provenance trace" : `Show ${f.codeFlow.length}-step trace`,
                        onclick: (e) => {
                          e.stopPropagation();
                          if (flowOpen) expandedFlows.delete(flowKey);
                          else expandedFlows.add(flowKey);
                          render();
                        },
                      },
                      icon(flowOpen ? "chevron-down" : "git-commit"),
                      ` ${f.codeFlow.length} hops`,
                    )
                  : null,
                marks.map(([name, cls, title]) => el("span", { class: `codicon codicon-${name} mark ${cls}`, title, "aria-label": title, role: "img" })),
              )
            : null,
        ),
        risky ? riskCells(f) : null,
        f.webUrl
          ? el(
              "button",
              { class: "icon-btn row-action", title: "Open in hibou", onclick: (e) => (e.stopPropagation(), send({ type: "openWeb", url: f.webUrl })) },
              icon("link-external"),
            )
          : null,
      ),
      flowOpen
        ? el(
            "div",
            { class: "flow-steps" },
            f.codeFlow.map((hop, idx) =>
              el(
                "button",
                {
                  class: "flow-step",
                  title: `${hop.path}:${hop.line + 1}`,
                  onclick: () => hop.uri && send({ type: "open", uri: hop.uri, line: hop.line, column: hop.column || 0 }),
                },
                el("span", { class: "flow-idx", text: `${idx + 1}.` }),
                el("span", { class: "flow-loc", text: `${(hop.path || "").split("/").pop()}:${hop.line + 1}` }),
                el("span", { class: "flow-msg", text: hop.message }),
              ),
            ),
          )
        : null,
    );
  }

  function changesBody() {
    const scope = (changesData && changesData.scope) || changesScope || "uncommitted";
    const subPill = (id, label, title) =>
      el(
        "button",
        {
          class: `chip${scope === id ? " on" : ""}`,
          "aria-pressed": scope === id,
          title,
          onclick: () => send({ type: "setDiffScope", scope: id }),
        },
        label,
      );
    const header = el(
      "div",
      { class: "changes-head" },
      el(
        "div",
        { class: "changes-scopes", role: "group", "aria-label": "Diff scope" },
        subPill("uncommitted", "Uncommitted", "Staged + unstaged + untracked vs HEAD"),
        subPill("staged", "Staged", "Staged index (:0) vs HEAD"),
        subPill("branch", "Branch", "Working tree vs branch merge-base"),
      ),
      el(
        "button",
        { class: "icon-btn", title: "Refresh pre-commit changes", onclick: () => send({ type: "refreshChanges" }) },
        icon("refresh"),
      ),
    );

    if (changesManualDirty) {
      return el(
        "section",
        { class: "changes-panel" },
        header,
        el("section", { class: "empty small" }, icon("warning", "big"), el("div", { class: "muted", text: "Outdated in Manual mode — click Rescan to refresh changes." })),
      );
    }

    if (changesStatus === "unsupported") {
      return el(
        "section",
        { class: "changes-panel" },
        header,
        el(
          "section",
          { class: "empty small" },
          icon("warning", "big"),
          el("div", { class: "muted", text: changesError || "Your running fouine / hibou binary predates pre-commit diff. Rebuild or upgrade it, then restart the language server." }),
          el("div", { class: "actions" }, el("button", { class: "btn primary", onclick: () => send({ type: "command", command: "hibou.restart" }) }, "Restart Server")),
        ),
      );
    }

    if (changesStatus === "error") {
      return el(
        "section",
        { class: "changes-panel" },
        header,
        el(
          "section",
          { class: "empty small" },
          icon("error", "big"),
          el("div", { class: "muted", text: changesError || "Pre-commit check failed." }),
          el("div", { class: "actions" }, el("button", { class: "btn", onclick: () => send({ type: "refreshChanges" }) }, "Retry")),
        ),
      );
    }

    if (!changesData) {
      return el(
        "section",
        { class: "changes-panel" },
        header,
        el("section", { class: "empty small" }, icon("loading", "big codicon-modifier-spin"), el("div", { class: "muted", text: "Checking changes…" })),
      );
    }

    const shortBase = changesData.baseCommit ? changesData.baseCommit.slice(0, 7) : "";
    const baseLabel = changesData.baseRef
      ? shortBase && shortBase !== changesData.baseRef
        ? `${changesData.baseRef} (${shortBase})`
        : changesData.baseRef
      : shortBase || "HEAD";
    const metaLine = el("div", {
      class: "changes-meta muted",
      text: `vs ${baseLabel} · ${changesData.changedFiles || 0} changed file${changesData.changedFiles === 1 ? "" : "s"}`,
    });

    const domainLabels = { code: "Code", iac: "IaC", secrets: "Secrets", dependencies: "Dependencies", licenses: "Licenses" };
    const domainList = (changesData.domains || []).filter((d) => d.domain !== "licenses" || d.state !== "not_evaluated");
    const scorecard = domainList.length
      ? el(
          "div",
          { class: "domain-grid" },
          domainList.map((d) => {
            let badge = "✓ Clean";
            let cls = "dom-clean";
            if (d.state === "added") {
              badge = `+${d.added}`;
              cls = "dom-added";
            } else if (d.state === "fixed") {
              badge = `✓${d.fixed}`;
              cls = "dom-fixed";
            } else if (d.state === "unverified") {
              badge = "~ Unverified";
              cls = "dom-warn";
            } else if (d.state === "not_evaluated") {
              badge = "Not evaluated";
              cls = "dom-muted";
            } else if (d.state === "stale") {
              badge = "Outdated";
              cls = "dom-warn";
            }
            return el(
              "div",
              { class: `domain-card ${cls}`, title: d.note || undefined },
              el("span", { class: "domain-name", text: domainLabels[d.domain] || d.domain }),
              el("span", { class: "domain-val", text: badge }),
            );
          }),
        )
      : null;

    const notices = [];
    if (changesData.configModified) {
      notices.push(el("div", { class: "changes-notice warn" }, icon("warning"), " Security config (.fouineignore / .hibou.yaml) modified — excluded baseline findings marked unverified."));
    }
    if (changesData.truncated) {
      notices.push(el("div", { class: "changes-notice" }, icon("info"), " Diff exceeds 200 files / 8 MiB limit — run `hibou diff --all-files` for complete analysis."));
    }

    const renderGroup = (title, kind, items) => {
      if (!items || !items.length) return null;
      return el(
        "div",
        { class: `changes-group changes-group-${kind}` },
        el("div", { class: "changes-group-head", text: `${title} (${items.length})` }),
        items.map((f) => {
          const startLine =
            f.range && f.range.start && typeof f.range.start.line === "number"
              ? f.range.start.line
              : f.baselineRange && f.baselineRange.start && typeof f.baselineRange.start.line === "number"
                ? f.baselineRange.start.line
                : 0;
          const line = startLine + 1;
          const rel = f.path || f.baselinePath || "";
          const loc = rel ? `${rel}:${line}` : `L${line}`;
          const openTarget = () => {
            const payload = {
              finding: f,
              scope: changesData.scope || changesScope,
              baseCommit: changesData.baseCommit || changesData.baseRef,
              root: changesData.root,
            };
            if (kind === "fixed") {
              send({ type: "openChangeDiff", ...payload });
            } else {
              send({ type: "openChangeItem", ...payload });
            }
          };
          return el(
            "div",
            {
              class: "item changes-item",
              tabindex: "0",
              role: "button",
              onclick: openTarget,
              onkeydown: (e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), openTarget()),
            },
            el("span", { class: "lead" }, el("span", { class: `dot sev-${f.severity || "unknown"}` })),
            el(
              "span",
              { class: "body" },
              el("span", { class: "title", text: f.title || f.ruleId || f.rule || "Finding" }),
              el(
                "span",
                { class: "sub" },
                f.ruleId || f.rule ? el("span", { class: "rule-pill", text: f.ruleId || f.rule }) : null,
                el("span", { class: "sub-text", text: loc }),
              ),
            ),
            el(
              "button",
              {
                class: "icon-btn row-action",
                title: "Open diff",
                onclick: (e) => {
                  e.stopPropagation();
                  send({
                    type: "openChangeDiff",
                    finding: f,
                    scope: changesData.scope || changesScope,
                    baseCommit: changesData.baseCommit || changesData.baseRef,
                    root: changesData.root,
                  });
                },
              },
              icon("diff"),
            ),
          );
        }),
      );
    };

    const emptyStaged =
      scope === "staged" && changesData.changedFiles === 0
        ? changesData.unstagedFiles > 0
          ? `Nothing staged yet (${changesData.unstagedFiles} unstaged ${changesData.unstagedFiles === 1 ? "file" : "files"})`
          : "Nothing staged yet"
        : null;

    const added = changesData.added || [];
    const fixed = changesData.fixed || [];
    const unverified = changesData.unverified || [];
    const listContent =
      emptyStaged
        ? el("section", { class: "empty small" }, icon("git-commit", "big"), el("div", { class: "muted", text: emptyStaged }))
        : !added.length && !fixed.length && !unverified.length
          ? el("section", { class: "empty small" }, icon("check", "big ok"), el("div", { class: "muted", text: `✓ Clean (${changesData.changedFiles || 0} changed file${changesData.changedFiles === 1 ? "" : "s"} vs ${changesData.baseRef || "HEAD"})` }))
          : el("div", { class: "list" }, renderGroup("Added", "added", added), renderGroup("Fixed locally", "fixed", fixed), renderGroup("Changed, unverified", "unverified", unverified));

    return el("section", { class: "changes-panel" }, header, metaLine, scorecard, notices, listContent);
  }

  function ago(iso) {
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (!isFinite(s)) return "";
    if (s < 90) return "just now";
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    if (s < 129600) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  }
})();
