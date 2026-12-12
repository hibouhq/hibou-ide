import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { promisify } from "node:util";
import * as vscode from "vscode";
import { binaryName, fouineBinaryName, fouineReleaseAsset, parseBinVersion, parseSha256Sums, platformKey, safeVersionDir, sha256Hex } from "./platform";

const execFileAsync = promisify(execFile);

const maxBinaryBytes = 200 * 1024 * 1024;
const fouineReleasesApi = "https://api.github.com/repos/hibouhq/fouine/releases/latest";

export class FouineSetupNeededError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FouineSetupNeededError";
  }
}

/**
 * Returns the hibou binary to run as the language server (ADR-042 §2, ADR-062 §4):
 * the hibou.path setting when set, else the binary the configured server serves,
 * falling back to the most recently verified cached binary when offline.
 */
export async function resolveBinary(context: vscode.ExtensionContext, server: string | undefined, log: vscode.OutputChannel): Promise<string> {
  const configured = userLevelStringSetting("path");
  if (configured) return configured;
  if (!server) {
    throw new Error("Set the hibou server URL (or hibou.path) first.");
  }

  const key = platformKey(process.platform, process.arch);
  if (!key) throw new Error(`hibou does not ship a binary for ${process.platform}/${process.arch}; set hibou.path.`);

  const binRoot = vscode.Uri.joinPath(context.globalStorageUri, "bin").fsPath;
  let info;
  try {
    const versionResp = await fetchWithTimeout(`${server}/api/v1/bin/version`, 15_000);
    if (!versionResp.ok) throw new Error(`${server}/api/v1/bin/version returned HTTP ${versionResp.status}`);
    info = parseBinVersion(await versionResp.json());
  } catch (err) {
    const cached = await latestCachedBinary(binRoot, binaryName(process.platform), new Set(["fouine"]));
    if (cached) {
      log.appendLine(`Server version check failed (${err instanceof Error ? err.message : String(err)}); using offline cached binary ${cached}`);
      return cached;
    }
    throw err;
  }

  const expected = info.sha256[key]?.toLowerCase();
  if (!expected) throw new Error(`The hibou server serves no binary for ${key}; set hibou.path.`);

  const dir = path.join(binRoot, safeVersionDir(info.version));
  const target = path.join(dir, binaryName(process.platform));
  try {
    const existing = await fs.readFile(target);
    if (sha256Hex(existing) === expected) return target;
    log.appendLine(`Cached binary ${target} does not match the server checksum; downloading again.`);
  } catch {
    // not cached yet
  }

  const [os, arch] = key.split("/");
  log.appendLine(`Downloading hibou ${info.version} for ${key} from ${server}`);
  const data = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Window, title: `hibou: downloading language server ${info.version}` },
    async () => {
      const resp = await fetchWithTimeout(`${server}/api/v1/bin/${os}/${arch}`, 300_000);
      if (!resp.ok) throw new Error(`binary download returned HTTP ${resp.status}`);
      const declared = Number(resp.headers.get("content-length") ?? "0");
      if (declared > maxBinaryBytes) throw new Error("binary download is larger than expected");
      const buf = new Uint8Array(await resp.arrayBuffer());
      if (buf.byteLength > maxBinaryBytes) throw new Error("binary download is larger than expected");
      return buf;
    },
  );
  const actual = sha256Hex(data);
  if (actual !== expected) {
    throw new Error(`Downloaded binary checksum ${actual} does not match the server's ${expected}; not running it.`);
  }

  await fs.mkdir(dir, { recursive: true });
  const tmp = `${target}.${process.pid}.tmp`;
  await fs.writeFile(tmp, data, { mode: 0o755 });
  await fs.rename(tmp, target);
  void pruneOldVersions(binRoot, path.basename(dir), new Set(["fouine"]));
  return target;
}

/**
 * Resolves `fouine` for Local Mode (`ADR-062 §4`):
 *   1. `hibou.fouine.path` (machine/user setting only)
 *   2. `$PATH` (skipping relative/`.` entries, verified via `fouine lsp --help`)
 *   3. Cached binary in `<globalStorage>/bin/fouine/<version>/fouine[.exe]`
 *   4. SHA-256 verified GitHub Release ONLY when `hibou.fouine.autoDownload` is `true`
 */
export async function resolveFouineBinary(context: vscode.ExtensionContext, log: vscode.OutputChannel): Promise<string> {
  const configured = userLevelStringSetting("fouine.path");
  if (configured) {
    if (!(await verifyFouineLsp(configured))) {
      throw new FouineSetupNeededError(`Configured hibou.fouine.path (${configured}) is missing or does not support 'lsp'.`);
    }
    return configured;
  }

  const fromPath = await findOnPath(fouineBinaryName(process.platform));
  if (fromPath && (await verifyFouineLsp(fromPath))) {
    return fromPath;
  }

  const fouineRoot = vscode.Uri.joinPath(context.globalStorageUri, "bin", "fouine").fsPath;
  const cached = await latestCachedBinary(fouineRoot, fouineBinaryName(process.platform));
  if (cached && (await verifyFouineLsp(cached))) {
    return cached;
  }

  const autoDownload = userLevelSetting<boolean>("fouine.autoDownload") !== false;
  if (!autoDownload) {
    throw new FouineSetupNeededError("No fouine binary found on PATH or in cache, and hibou.fouine.autoDownload is disabled. Set hibou.fouine.path or Connect to Hibou.");
  }

  const spec = fouineReleaseAsset(process.platform, process.arch);
  if (!spec) {
    throw new FouineSetupNeededError(`fouine does not ship a prebuilt release for ${process.platform}/${process.arch}; set hibou.fouine.path.`);
  }

  return await downloadVerifiedFouineRelease(fouineRoot, spec, log);
}

async function downloadVerifiedFouineRelease(
  fouineRoot: string,
  spec: NonNullable<ReturnType<typeof fouineReleaseAsset>>,
  log: vscode.OutputChannel,
): Promise<string> {
  return await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Window, title: "hibou: downloading Fouine local analyzer" },
    async () => {
      const metaResp = await fetchWithTimeout(fouineReleasesApi, 15_000, { Accept: "application/vnd.github+json" });
      if (!metaResp.ok) {
        throw new FouineSetupNeededError(`Could not query fouine releases (HTTP ${metaResp.status}). Check your network or set hibou.fouine.path.`);
      }
      const meta = (await metaResp.json()) as { tag_name?: string; assets?: { name: string; browser_download_url: string }[] };
      const version = meta.tag_name?.trim() || "latest";
      const assets = meta.assets ?? [];
      const sumsAsset = assets.find((a) => a.name === "SHA256SUMS" || a.name === "SHA256SUMS.txt");
      const binAsset = assets.find((a) => a.name === spec.archiveName) ?? assets.find((a) => a.name.includes(spec.targetTriple));
      if (!sumsAsset || !binAsset) {
        throw new FouineSetupNeededError(`Latest fouine release (${version}) is missing ${spec.archiveName} or SHA256SUMS; set hibou.fouine.path.`);
      }

      const sumsResp = await fetchWithTimeout(sumsAsset.browser_download_url, 15_000);
      if (!sumsResp.ok) throw new FouineSetupNeededError(`Failed to download fouine SHA256SUMS (HTTP ${sumsResp.status}).`);
      const expected = parseSha256Sums(await sumsResp.text(), binAsset.name);
      if (!expected) throw new FouineSetupNeededError(`SHA256SUMS has no entry for ${binAsset.name}.`);

      log.appendLine(`Downloading fouine ${version} (${binAsset.name})`);
      const resp = await fetchWithTimeout(binAsset.browser_download_url, 300_000);
      if (!resp.ok) throw new FouineSetupNeededError(`fouine download returned HTTP ${resp.status}.`);
      const declared = Number(resp.headers.get("content-length") ?? "0");
      if (declared > maxBinaryBytes) throw new FouineSetupNeededError("fouine archive is larger than expected.");
      const data = new Uint8Array(await resp.arrayBuffer());
      if (data.byteLength > maxBinaryBytes) throw new FouineSetupNeededError("fouine archive is larger than expected.");

      const actual = sha256Hex(data);
      if (actual !== expected) {
        throw new FouineSetupNeededError(`Downloaded fouine checksum ${actual} does not match ${expected}; not running it.`);
      }

      const dir = path.join(fouineRoot, safeVersionDir(version));
      const extractDir = path.join(fouineRoot, `.tmp-${process.pid}`);
      await fs.rm(extractDir, { recursive: true, force: true });
      await fs.mkdir(extractDir, { recursive: true });
      await fs.mkdir(dir, { recursive: true });

      const archiveFile = path.join(extractDir, binAsset.name);
      await fs.writeFile(archiveFile, data);
      if (binAsset.name.endsWith(".tar.gz") || binAsset.name.endsWith(".tgz")) {
        try {
          await execFileAsync("tar", ["-xzf", archiveFile, "-C", extractDir], { timeout: 30_000 });
        } catch (err) {
          throw new FouineSetupNeededError(`Failed to extract ${binAsset.name}: ${err instanceof Error ? err.message : "tar error"}`);
        }
      } else if (binAsset.name.endsWith(".zip")) {
        try {
          if (process.platform === "win32") {
            await execFileAsync("powershell", ["-NoProfile", "-Command", `Expand-Archive -Path '${archiveFile}' -DestinationPath '${extractDir}' -Force`], { timeout: 30_000 });
          } else {
            await execFileAsync("unzip", ["-o", archiveFile, "-d", extractDir], { timeout: 30_000 });
          }
        } catch {
          throw new FouineSetupNeededError(`Failed to extract ${binAsset.name}`);
        }
      }

      const extracted = await findBinaryRecursive(extractDir, spec.binaryName);
      if (!extracted) {
        await fs.rm(extractDir, { recursive: true, force: true });
        throw new FouineSetupNeededError(`${binAsset.name} did not contain ${spec.binaryName}`);
      }
      const target = path.join(dir, spec.binaryName);
      const tmp = `${target}.${process.pid}.tmp`;
      await fs.copyFile(extracted, tmp);
      await fs.chmod(tmp, 0o755);
      await fs.rename(tmp, target);
      await fs.rm(extractDir, { recursive: true, force: true });
      void pruneOldVersions(fouineRoot, path.basename(dir));
      return target;
    },
  );
}

async function verifyFouineLsp(binPath: string): Promise<boolean> {
  try {
    await execFileAsync(binPath, ["lsp", "--help"], { timeout: 10_000 });
    return true;
  } catch {
    return false;
  }
}

async function findOnPath(exeName: string): Promise<string | undefined> {
  const pathEnv = process.env.PATH ?? "";
  for (const rawDir of pathEnv.split(path.delimiter)) {
    const dir = rawDir.trim();
    // Skip empty or relative PATH entries for security.
    if (!dir || dir === "." || !path.isAbsolute(dir)) continue;
    const cand = path.join(dir, exeName);
    try {
      const st = await fs.stat(cand);
      if (st.isFile()) return cand;
    } catch {
      // not in this entry
    }
  }
  return undefined;
}

async function findBinaryRecursive(dir: string, filename: string): Promise<string | undefined> {
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isFile() && entry.name === filename) return full;
    if (entry.isDirectory()) {
      const nested = await findBinaryRecursive(full, filename);
      if (nested) return nested;
    }
  }
  return undefined;
}

async function latestCachedBinary(binRoot: string, exeName: string, excludeDirs = new Set<string>()): Promise<string | undefined> {
  try {
    const entries = await fs.readdir(binRoot, { withFileTypes: true });
    const candidates: { file: string; mtime: number }[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.name.startsWith(".") || excludeDirs.has(entry.name)) continue;
      const cand = path.join(binRoot, entry.name, exeName);
      try {
        const st = await fs.stat(cand);
        if (st.isFile()) candidates.push({ file: cand, mtime: st.mtimeMs });
      } catch {
        // missing in this version dir
      }
    }
    candidates.sort((a, b) => b.mtime - a.mtime);
    return candidates[0]?.file;
  } catch {
    return undefined;
  }
}

/** Machine/user-scoped setting only (including Remote Machine settings), never workspace folders. */
export function userLevelSetting<T>(key: string): T | undefined {
  const inspected = vscode.workspace.getConfiguration("hibou").inspect<T>(key) as
    | { globalValue?: T; globalRemoteValue?: T }
    | undefined;
  return inspected?.globalRemoteValue !== undefined ? inspected.globalRemoteValue : inspected?.globalValue;
}

export function userLevelStringSetting(key: string): string | undefined {
  const raw = userLevelSetting<string>(key);
  const value = typeof raw === "string" ? raw.trim() : "";
  return value ? value : undefined;
}

async function fetchWithTimeout(url: string, ms: number, headers?: Record<string, string>): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  try {
    return await fetch(url, { signal: ctl.signal, headers });
  } finally {
    clearTimeout(timer);
  }
}

async function pruneOldVersions(binRoot: string, keep: string, preserveDirs = new Set<string>()): Promise<void> {
  try {
    for (const entry of await fs.readdir(binRoot)) {
      if (entry !== keep && !preserveDirs.has(entry)) {
        await fs.rm(path.join(binRoot, entry), { recursive: true, force: true });
      }
    }
  } catch {
    // best effort
  }
}
