(() => {
  const vscode = acquireVsCodeApi();
  const $ = (id) => document.getElementById(id);
  let prepared;
  let stateKey = "";
  let managedAvailable = false;
  let busy = false;
  let completed = false;
  let needsRevision = false;
  let managedState = null;
  let publishedPR = null;
  let page = 0;
  const pageSize = 40;
  const choices = new Map();
  const selected = new Set();
  const keyOf = (unit, pkg) => `${unit.id}\0${pkg.name}`;
  const save = () => {
    if (!stateKey) return;
    vscode.setState({ key: stateKey, choices: [...choices] });
  };
  const clearError = () => { $("error").hidden = true; $("error").textContent = ""; };
  const setError = (text) => { $("error").textContent = text; $("error").hidden = false; $("error").focus(); };

  function validChoice(pkg, raw) {
    const fallback = { mode: "automatic", version: "", allow_prerelease: false };
    if (!raw || typeof raw !== "object") return fallback;
    if (pkg.can_select_version === false) return fallback;
    const mode = raw.mode;
    if (mode === "gossip") {
      if (!pkg.recommended_version) return fallback;
      return { mode: "gossip", version: pkg.recommended_version, allow_prerelease: Boolean(raw.allow_prerelease) };
    }
    if (mode === "exact") {
      return { mode: "exact", version: typeof raw.version === "string" ? raw.version : "", allow_prerelease: Boolean(raw.allow_prerelease) };
    }
    return fallback;
  }

  function restoreChoices(data) {
    stateKey = `${data.root}\0${data.base_sha}`;
    choices.clear();
    const saved = vscode.getState();
    if (!saved || saved.key !== stateKey || !Array.isArray(saved.choices)) return;
    const savedMap = new Map(saved.choices);
    for (const unit of data.units || []) {
      for (const pkg of unit.direct_packages || []) {
        const key = keyOf(unit, pkg);
        if (!savedMap.has(key)) continue;
        const validated = validChoice(pkg, savedMap.get(key));
        if (validated.mode !== "automatic") choices.set(key, validated);
      }
    }
    save();
  }

  function helpTextFor(pkg, modeValue) {
    if (pkg.can_select_version === false) {
      return "This declaration uses a complex range. Only Automatic is supported for this dependency.";
    }
    let text = modeValue === "automatic"
      ? "Resolved during generation; not necessarily the smallest or latest version."
      : modeValue === "gossip"
        ? "Suggestion only. Project compatibility and policy are checked during generation."
        : "One published version. No silent substitution; range/tag inputs are not supported.";
    if (modeValue === "gossip" && pkg.recommendation_fetched_at) {
      text += ` Fetched ${new Date(pkg.recommendation_fetched_at).toLocaleString()}.`;
    }
    return text;
  }

  function formatToolchain(data) {
    const parts = [];
    if (data.manager_version) parts.push(`npm ${data.manager_version}`);
    if (data.runtime_version) parts.push(`Node ${data.runtime_version}`);
    parts.push("local tooling");
    return parts.join(" · ");
  }

  function controls() {
    const locked = busy || completed || needsRevision;
    $("generate").disabled = locked || selected.size === 0;
    $("revise").hidden = !(completed || needsRevision);
    $("revise").disabled = busy;
    $("local-actions").hidden = !completed;
    $("open-diff").disabled = busy;
    $("apply").disabled = busy;
    $("export-patch").disabled = busy;
    $("export-artifact").disabled = busy;
    $("managed-generate").hidden = !managedAvailable;
    $("managed-generate").disabled = busy || Boolean(managedState);
    const hasManaged = Boolean(managedState || publishedPR);
    $("managed-card").hidden = !hasManaged;
    $("managed-diff").hidden = !managedState;
    $("managed-diff").disabled = busy;
    $("managed-publish").hidden = !managedState || Boolean(publishedPR);
    $("managed-publish").disabled = busy;
    $("managed-cancel").hidden = !managedState || Boolean(publishedPR);
    $("managed-cancel").disabled = busy;
    $("open-pr").hidden = !publishedPR;
    $("open-pr").disabled = busy;
    $("upgrade-level").disabled = locked;
    $("allow-major").disabled = locked;
    $("reset").disabled = locked;
    $("major-warning").hidden = $("upgrade-level").value !== "major";
    document.querySelectorAll(".module input").forEach((input) => { input.disabled = locked; });
  }

  function renderRows() {
    if (!prepared) return;
    const locked = busy || completed || needsRevision;
    const filter = $("filter").value.trim().toLowerCase();
    const rows = prepared.units.flatMap((unit) => (unit.direct_packages || []).map((pkg) => ({ unit, pkg })))
      .filter(({ unit, pkg }) => selected.has(unit.id) && `${pkg.name} ${unit.manifest}`.toLowerCase().includes(filter));
    const pages = Math.max(1, Math.ceil(rows.length / pageSize));
    page = Math.max(0, Math.min(page, pages - 1));
    const body = $("versions");
    body.replaceChildren();
    for (const { unit, pkg } of rows.slice(page * pageSize, (page + 1) * pageSize)) {
      const key = keyOf(unit, pkg);
      const choice = validChoice(pkg, choices.get(key));
      const tr = document.createElement("tr");
      const identity = document.createElement("td");
      const name = document.createElement("code"); name.textContent = pkg.name;
      const module = document.createElement("small"); module.textContent = unit.manifest;
      identity.append(name, module);
      const current = document.createElement("td"); current.textContent = pkg.version;
      if (pkg.declared) { const declaration = document.createElement("small"); declaration.className = "row-help"; declaration.textContent = `Declared: ${pkg.declared}`; current.append(declaration); }
      const modeCell = document.createElement("td");
      const mode = document.createElement("select");
      mode.setAttribute("aria-label", `Version selection for ${pkg.name} in ${unit.manifest}`);
      for (const [value, label] of [["automatic", "Automatic"], ["gossip", "Suggested by deps.dev"], ["exact", "Exact version"]]) {
        const option = document.createElement("option"); option.value = value; option.textContent = label;
        option.disabled = (value !== "automatic" && pkg.can_select_version === false) || (value === "gossip" && !pkg.recommended_version);
        mode.append(option);
      }
      mode.value = choice.mode; mode.disabled = locked;
      modeCell.append(mode);
      const target = document.createElement("td");
      const input = document.createElement("input"); input.type = "text";
      input.setAttribute("aria-label", `Exact target version for ${pkg.name} in ${unit.manifest}`);
      input.placeholder = "e.g. 1.2.3";
      input.disabled = locked;
      const help = document.createElement("small"); help.className = "row-help";
      const preLabel = document.createElement("label"); preLabel.className = "prerelease";
      const pre = document.createElement("input"); pre.type = "checkbox"; pre.checked = choice.allow_prerelease;
      pre.disabled = locked;
      preLabel.append(pre, document.createTextNode(" Allow a prerelease target"));
      const syncRow = (modeValue, versionValue) => {
        input.value = modeValue === "gossip" ? pkg.recommended_version || "" : versionValue;
        input.hidden = modeValue === "automatic";
        input.readOnly = modeValue === "gossip";
        help.textContent = helpTextFor(pkg, modeValue);
        preLabel.hidden = modeValue === "automatic";
      };
      syncRow(choice.mode, choice.version);
      target.append(input, help, preLabel);
      const persist = () => {
        if (mode.value === "automatic") {
          choices.delete(key);
        } else {
          choices.set(key, {
            mode: mode.value,
            version: mode.value === "gossip" ? pkg.recommended_version : input.value,
            allow_prerelease: pre.checked,
          });
        }
        save();
      };
      mode.addEventListener("change", () => {
        const prev = choices.get(key);
        const exactVal = mode.value === "exact" ? (prev && prev.mode === "exact" ? prev.version : "") : "";
        syncRow(mode.value, exactVal);
        persist();
      });
      input.addEventListener("input", persist);
      pre.addEventListener("change", persist);
      tr.append(identity, current, modeCell, target);
      body.append(tr);
    }
    if (rows.length === 0) {
      const tr = document.createElement("tr"); const td = document.createElement("td"); td.colSpan = 4;
      td.textContent = "No matching direct dependencies. Automatic transitive remediation still applies to selected modules."; tr.append(td); body.append(tr);
    }
    $("page-label").textContent = `${rows.length} direct dependencies · page ${page + 1} of ${pages}`;
    $("previous").disabled = page === 0; $("next").disabled = page + 1 >= pages;
  }

  function renderPrepared(data, resetSelection) {
    prepared = data;
    if (resetSelection) restoreChoices(data);
    $("root").textContent = data.root; $("commit").textContent = data.base_sha;
    $("toolchain").textContent = formatToolchain(data);
    $("tool-path").textContent = data.manager_path || "";
    $("tool-path").hidden = !data.manager_path;
    if (resetSelection) { selected.clear(); data.units.forEach((unit) => selected.add(unit.id)); }
    const modules = $("modules"); modules.replaceChildren();
    for (const unit of data.units) {
      const label = document.createElement("label"); label.className = "module";
      const input = document.createElement("input"); input.type = "checkbox"; input.checked = selected.has(unit.id);
      const detail = document.createElement("span"); const code = document.createElement("code"); code.textContent = unit.manifest;
      const advisory = document.createElement("small"); advisory.textContent = `${unit.vulns.length} advisory ID(s): ${unit.vulns.join(", ")}`;
      detail.append(code, advisory); label.append(input, detail);
      input.addEventListener("change", () => { if (input.checked) selected.add(unit.id); else selected.delete(unit.id); controls(); renderRows(); });
      modules.append(label);
    }
    const unavailable = $("unavailable"); unavailable.replaceChildren();
    for (const explanation of data.unavailable) { const li = document.createElement("li"); li.textContent = explanation; unavailable.append(li); }
    $("unavailable-block").hidden = data.unavailable.length === 0;
    controls(); renderRows();
  }

  $("filter").addEventListener("input", () => { page = 0; renderRows(); });
  $("previous").addEventListener("click", () => { page--; renderRows(); });
  $("next").addEventListener("click", () => { page++; renderRows(); });
  $("upgrade-level").addEventListener("change", controls);
  $("reset").addEventListener("click", () => { choices.clear(); save(); renderRows(); });
  $("revise").addEventListener("click", () => vscode.postMessage({ type: "revise" }));
  $("open-diff").addEventListener("click", () => vscode.postMessage({ type: "openDiff" }));
  $("apply").addEventListener("click", () => vscode.postMessage({ type: "apply" }));
  $("export-patch").addEventListener("click", () => vscode.postMessage({ type: "exportPatch" }));
  $("export-artifact").addEventListener("click", () => vscode.postMessage({ type: "exportArtifact" }));
  $("managed-generate").addEventListener("click", () => vscode.postMessage({ type: "managedGenerate" }));
  $("managed-diff").addEventListener("click", () => vscode.postMessage({ type: "managedDiff" }));
  $("managed-publish").addEventListener("click", () => vscode.postMessage({ type: "managedPublish" }));
  $("managed-cancel").addEventListener("click", () => vscode.postMessage({ type: "managedCancel" }));
  $("open-pr").addEventListener("click", () => vscode.postMessage({ type: "openPR" }));
  $("generate").addEventListener("click", () => {
    clearError();
    if ($("upgrade-level").value === "major" && !$("allow-major").checked) { setError("Acknowledge major upgrades before generating."); return; }
    const version_targets = Object.create(null);
    for (const unit of prepared.units) {
      if (!selected.has(unit.id)) continue;
      for (const pkg of unit.direct_packages || []) {
        const choice = validChoice(pkg, choices.get(keyOf(unit, pkg)));
        if (choice.mode === "automatic") continue;
        const version = (choice.mode === "gossip" ? pkg.recommended_version : choice.version || "").trim();
        if (!version) { setError(`Enter a target version for ${pkg.name}.`); return; }
        (version_targets[unit.id] ||= []).push({ name: pkg.name, mode: choice.mode, version, allow_prerelease: choice.allow_prerelease });
      }
    }
    vscode.postMessage({ type: "generate", selection: { unit_ids: [...selected], version_targets, upgrade_level: $("upgrade-level").value, allow_major: $("allow-major").checked } });
  });
  window.addEventListener("message", ({ data }) => {
    if (data.type === "prepared") {
      managedAvailable = Boolean(data.managedAvailable);
      renderPrepared(data.prepared, true);
      return;
    }
    if (data.type === "busy") { busy = true; clearError(); $("status").textContent = data.message; }
    if (data.type === "idle") { busy = false; }
    if (data.type === "error") {
      busy = false; needsRevision = true;
      setError(`${data.message}\nRevise choices to create a new draft. Close and prepare again to refresh source or suggestions.`);
      $("status").textContent = "No patch is ready from this generation.";
    }
    if (data.type === "readyArtifact") {
      busy = false; completed = true;
      $("status").textContent = "Patch generated. Review the diff before applying; nothing has been applied automatically.";
      if (data.summary) {
        $("artifact-summary").textContent = `${data.summary.changes} file(s) · ${data.summary.units} resolution unit(s) · sha256 ${data.summary.sha256.slice(0, 12)}`;
        $("artifact-summary").hidden = false;
      }
    }
    if (data.type === "reviewError") {
      busy = false; completed = true;
      setError(data.message);
      $("status").textContent = "Patch is still ready. Review the local state before retrying apply/export.";
    }
    if (data.type === "applied") {
      busy = false; clearError();
      $("status").textContent = data.alreadyApplied
        ? "This dependency patch is already applied."
        : "Dependency patch applied locally. Review changes in Source Control; build/tests were not run.";
    }
    if (data.type === "exported") {
      busy = false; clearError();
      $("status").textContent = data.kind === "artifact"
        ? "Dependency artifact exported; nothing was applied."
        : "Git patch exported; nothing was applied.";
    }
    if (data.type === "managedReady") {
      busy = false; clearError();
      managedState = data.managed;
      publishedPR = null;
      $("managed-summary").textContent = `${data.managed.repository} → ${data.managed.target_branch} (proposal ${data.managed.proposal_branch}, ${data.managed.changes} file(s), sha256 ${data.managed.sha256.slice(0, 12)})`;
      $("managed-note").textContent = "Review the managed diff independently before publishing; it may differ from the local patch.";
      $("status").textContent = "Managed patch ready. Review the managed diff, then create the PR or cancel.";
    }
    if (data.type === "managedPublished") {
      busy = false; clearError();
      publishedPR = data.pr;
      $("managed-note").textContent = `Pull request #${data.pr.number} created${data.pr.title ? `: ${data.pr.title}` : ""}.`;
      $("status").textContent = `Pull request #${data.pr.number} created.`;
    }
    if (data.type === "managedCancelled") {
      busy = false; clearError();
      managedState = null;
      publishedPR = null;
      $("status").textContent = "Managed draft cancelled. Your local patch is still ready.";
    }
    if (data.type === "revised") {
      busy = false; completed = false; needsRevision = false;
      managedState = null; publishedPR = null;
      $("artifact-summary").hidden = true;
      clearError();
      renderPrepared(data.prepared, false);
      $("status").textContent = "New draft at the same committed base. Choices will be revalidated during generation.";
      return;
    }
    controls(); renderRows();
  });
  vscode.postMessage({ type: "ready" });
})();
