import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

class Element {
  children: Element[] = [];
  textContent = "";
  className = "";
  value = "";
  checked = false;
  disabled = false;
  hidden = false;
  focused = false;
  readonly events = new Map<string, () => void>();
  constructor(readonly tag: string) {}
  append(...children: Element[]): void { this.children.push(...children); }
  replaceChildren(...children: Element[]): void { this.children = children; }
  addEventListener(event: string, handler: () => void): void { this.events.set(event, handler); }
  setAttribute(): void {}
  focus(): void { this.focused = true; }
  fire(event: string): void { this.events.get(event)?.(); }
}

function harness(initialState?: unknown) {
  const ids = new Map<string, Element>();
  const get = (id: string) => {
    let node = ids.get(id);
    if (!node) { node = new Element(id); ids.set(id, node); }
    return node;
  };
  get("upgrade-level").value = "minor";
  let state: unknown = initialState;
  const messages: unknown[] = [];
  let receive: (event: { data: unknown }) => void = () => {};
  const moduleInputs = () => get("modules").children.flatMap((module) => module.children.filter((node) => node.tag === "input"));
  runInNewContext(readFileSync(path.join(__dirname, "../../media/remediation-plan.js"), "utf8"), {
    acquireVsCodeApi: () => ({
      getState: () => state,
      setState: (next: unknown) => { state = next; },
      postMessage: (message: unknown) => messages.push(message),
    }),
    document: {
      getElementById: get, createElement: (tag: string) => new Element(tag),
      createTextNode: (text: string) => { const node = new Element("text"); node.textContent = text; return node; },
      querySelectorAll: moduleInputs,
    },
    window: { addEventListener: (_event: string, handler: (event: { data: unknown }) => void) => { receive = handler; } },
  });
  return {
    get, messages, moduleInputs,
    getState: () => state,
    send: (data: unknown) => receive({ data }),
    last: () => JSON.parse(JSON.stringify(messages[messages.length - 1])),
  };
}

function prepared(count = 1) {
  return {
    id: "draft", root: "/repo", base_sha: "a".repeat(40), manager_version: "11.0.0",
    manager_path: "/usr/bin/npm", runtime_version: "v22.0.0", unavailable: [],
    units: [{
      id: "web", manifest: "web/package.json", vulns: ["TEST-1"],
      direct_packages: Array.from({ length: count }, (_, i) => ({
        name: `package-${i}`, version: "1.0.0", recommended_version: "1.0.1", can_select_version: true, declared: "^1.0.0",
      })),
    }],
  };
}

test("plan defaults to automatic without claiming resolved targets", () => {
  const h = harness();
  assert.equal(h.last().type, "ready");
  h.send({ type: "prepared", prepared: prepared() });
  assert.equal(h.get("generate").disabled, false);
  assert.match(h.get("versions").children[0].children[3].children[1].textContent, /Resolved during generation/);
  h.get("generate").fire("click");
  assert.deepEqual(h.last().selection, { unit_ids: ["web"], version_targets: {}, upgrade_level: "minor", allow_major: false });
});

test("exact version choices survive pagination and revising a failed draft", () => {
  const h = harness();
  h.send({ type: "prepared", prepared: prepared(41) });
  assert.equal(h.get("versions").children.length, 40);
  const mode = h.get("versions").children[0].children[2].children[0];
  mode.value = "exact"; mode.fire("change");
  const input = h.get("versions").children[0].children[3].children[0];
  input.value = "1.0.5"; input.fire("input");
  h.get("next").fire("click");
  assert.equal(h.get("versions").children.length, 1);
  h.get("previous").fire("click");
  assert.equal(h.get("versions").children[0].children[3].children[0].value, "1.0.5");
  h.send({ type: "error", message: "constraint conflict" });
  assert.equal(h.get("generate").disabled, true);
  h.send({ type: "revised", prepared: { ...prepared(41), id: "new-draft" } });
  h.get("generate").fire("click");
  assert.deepEqual(h.last().selection.version_targets.web, [{ name: "package-0", mode: "exact", version: "1.0.5", allow_prerelease: false }]);
});

test("major upgrades need explicit acknowledgment and excluded modules stay excluded", () => {
  const h = harness();
  const data = prepared();
  data.units.push({ ...data.units[0], id: "other", manifest: "other/package.json" });
  h.send({ type: "prepared", prepared: data });
  h.moduleInputs()[1].checked = false; h.moduleInputs()[1].fire("change");
  h.get("upgrade-level").value = "major"; h.get("upgrade-level").fire("change");
  const before = h.messages.length;
  h.get("generate").fire("click");
  assert.equal(h.messages.length, before);
  assert.equal(h.get("error").hidden, false);
  h.get("allow-major").checked = true;
  h.get("generate").fire("click");
  assert.deepEqual(h.last().selection.unit_ids, ["web"]);
  assert.equal(h.last().selection.allow_major, true);
});

test("apply or export failure does not invalidate a generated patch", () => {
  const h = harness();
  h.send({ type: "prepared", prepared: prepared(), managedAvailable: true });
  h.send({ type: "readyArtifact", summary: { changes: 2, units: 1, sha256: "a".repeat(64) } });
  h.send({ type: "reviewError", message: "affected file has local changes" });
  assert.equal(h.get("local-actions").hidden, false);
  assert.equal(h.get("open-diff").disabled, false);
  assert.equal(h.get("apply").disabled, false);
  assert.equal(h.get("managed-generate").hidden, false);
  assert.equal(h.get("generate").disabled, true);
  assert.match(h.get("status").textContent, /still ready/);
});

test("persistent managed PR lifecycle works inside the webview", () => {
  const h = harness();
  h.send({ type: "prepared", prepared: prepared(), managedAvailable: true });
  h.send({ type: "readyArtifact", summary: { changes: 1, units: 1, sha256: "b".repeat(64) } });
  h.get("managed-generate").fire("click");
  assert.equal(h.last().type, "managedGenerate");
  h.send({
    type: "managedReady",
    managed: {
      job_id: "job-1", revision: 2, repository: "github/acme/app", target_branch: "main",
      proposal_branch: "hibou/remediation-main-abc", base_sha: "a".repeat(40), changes: 2, sha256: "c".repeat(64),
    },
  });
  assert.equal(h.get("managed-card").hidden, false);
  assert.equal(h.get("managed-publish").hidden, false);
  assert.equal(h.get("managed-cancel").hidden, false);
  assert.equal(h.get("open-pr").hidden, true);
  h.get("managed-publish").fire("click");
  assert.equal(h.last().type, "managedPublish");
  h.send({ type: "managedPublished", pr: { number: 42, title: "Fix deps", html_url: "https://github.com/acme/app/pull/42" } });
  assert.equal(h.get("managed-publish").hidden, true);
  assert.equal(h.get("managed-cancel").hidden, true);
  assert.equal(h.get("open-pr").hidden, false);
  h.get("open-pr").fire("click");
  assert.equal(h.last().type, "openPR");
});

test("mode change updates row in place without rebuilding tbody", () => {
  const h = harness();
  h.send({ type: "prepared", prepared: prepared() });
  const rowBefore = h.get("versions").children[0];
  const selectBefore = rowBefore.children[2].children[0];
  selectBefore.value = "exact";
  selectBefore.fire("change");
  assert.equal(h.get("versions").children[0], rowBefore);
  assert.equal(h.get("versions").children[0].children[2].children[0], selectBefore);
  assert.equal(rowBefore.children[3].children[0].hidden, false);
});

test("saved choices are keyed by root and base_sha and revalidated against capabilities", () => {
  const stale = harness({ key: "/other\0" + "b".repeat(40), choices: [["web\0package-0", { mode: "exact", version: "9.9.9", allow_prerelease: false }]] });
  stale.send({ type: "prepared", prepared: prepared() });
  assert.equal(stale.get("versions").children[0].children[2].children[0].value, "automatic");

  const data = prepared(2);
  data.units[0].direct_packages[0].can_select_version = false;
  data.units[0].direct_packages[1].recommended_version = "";
  const matching = harness({
    key: `${data.root}\0${data.base_sha}`,
    choices: [
      ["web\0package-0", { mode: "exact", version: "1.2.3", allow_prerelease: false }],
      ["web\0package-1", { mode: "gossip", version: "1.0.1", allow_prerelease: false }],
    ],
  });
  matching.send({ type: "prepared", prepared: data });
  assert.equal(matching.get("versions").children[0].children[2].children[0].value, "automatic");
  assert.equal(matching.get("versions").children[1].children[2].children[0].value, "automatic");
});

test("non-npm prepared drafts render clean toolchain header without empty npm/Node labels", () => {
  const h = harness();
  h.send({
    type: "prepared",
    prepared: { ...prepared(), manager_version: "", runtime_version: "", manager_path: "" },
  });
  assert.equal(h.get("toolchain").textContent, "local tooling");
  assert.equal(h.get("tool-path").hidden, true);
});

test("unavailable-only plans cannot generate an empty batch", () => {
  const h = harness();
  h.send({ type: "prepared", prepared: { ...prepared(), units: [], unavailable: ["uv.lock: unsupported adapter"] } });
  assert.equal(h.get("generate").disabled, true);
  assert.equal(h.get("unavailable-block").hidden, false);
  assert.equal(h.get("unavailable").children[0].textContent, "uv.lock: unsupported adapter");
});
