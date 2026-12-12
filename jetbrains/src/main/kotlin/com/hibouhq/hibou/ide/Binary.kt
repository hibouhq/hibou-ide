package com.hibouhq.hibou.ide

import com.google.gson.JsonParser
import com.intellij.openapi.application.PathManager
import com.intellij.openapi.progress.ProgressManager
import com.intellij.util.io.Decompressor
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.TimeUnit

class FouineSetupNeededException(message: String) : RuntimeException(message)

data class FouineAssetSpec(
    val targetTriple: String,
    val archiveName: String,
    val binaryName: String,
    val archiveType: String, // "tar.gz" or "zip"
)

/**
 * Fetches the language-server binary the configured hibou server serves,
 * verified against the sha256 from /api/v1/bin/version (ADR-042 §2), with
 * offline-first cache fallback (ADR-062 §4).
 */
object HibouBinary {
    private const val MAX_BYTES = 200L * 1024 * 1024

    internal val http: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(15))
        .followRedirects(HttpClient.Redirect.NORMAL)
        .build()

    fun resolve(server: String): Path {
        HibouSettings.get().state.binaryPath?.trim()?.takeIf { it.isNotEmpty() }?.let { return Path.of(it) }

        val osName = System.getProperty("os.name")
        val osArch = System.getProperty("os.arch")
        val key = platformKey(osName, osArch)
            ?: error("hibou ships no binary for this platform; set the binary path in Settings › Tools › hibou.")

        val binRoot = Path.of(PathManager.getSystemPath(), "hibou", "bin")
        val binName = binaryName(osName)
        val cached = findLatestCached(binRoot, binName, skipDirs = setOf("fouine"))

        val (version, expected) = try {
            val versionBody = get("$server/api/v1/bin/version", Duration.ofSeconds(15)).toString(Charsets.UTF_8)
            val (ver, sums) = parseBinVersion(versionBody)
            val exp = sums[key]?.lowercase()
                ?: error("The hibou server serves no binary for $key; set the binary path in Settings › Tools › hibou.")
            ver to exp
        } catch (t: Throwable) {
            if (cached != null) return cached
            throw t
        }

        val dir = binRoot.resolve(safeVersionDir(version))
        val target = dir.resolve(binName)
        if (Files.isRegularFile(target) && sha256Hex(Files.readAllBytes(target)) == expected) {
            return target
        }

        val (os, arch) = key.split("/")
        val data = try {
            get("$server/api/v1/bin/$os/$arch", Duration.ofMinutes(5))
        } catch (t: Throwable) {
            if (cached != null) return cached
            throw t
        }
        val actual = sha256Hex(data)
        check(actual == expected) { "Downloaded binary checksum $actual does not match the server's $expected; not running it." }

        Files.createDirectories(dir)
        val tmp = Files.createTempFile(dir, "hibou", ".tmp")
        Files.write(tmp, data)
        tmp.toFile().setExecutable(true, true)
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        pruneOtherVersions(dir, skipDirs = setOf("fouine"))
        return target
    }

    internal fun findLatestCached(binRoot: Path, binName: String, skipDirs: Set<String> = emptySet()): Path? {
        if (!Files.isDirectory(binRoot)) return null
        return runCatching {
            Files.list(binRoot).use { entries ->
                entries
                    .filter { Files.isDirectory(it) && it.fileName.toString() !in skipDirs }
                    .map { it.resolve(binName) }
                    .filter { Files.isRegularFile(it) }
                    .sorted(Comparator.comparingLong<Path> { Files.getLastModifiedTime(it).toMillis() }.reversed())
                    .findFirst()
                    .orElse(null)
            }
        }.getOrNull()
    }

    internal fun get(url: String, timeout: Duration): ByteArray {
        ProgressManager.checkCanceled()
        val req = HttpRequest.newBuilder(URI(url))
            .header("User-Agent", "hibou-intellij")
            .timeout(timeout)
            .GET()
            .build()
        val resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream())
        check(resp.statusCode() in 200..299) { "$url returned HTTP ${resp.statusCode()}" }
        resp.body().use { input ->
            val bytes = input.readNBytes((MAX_BYTES + 1).toInt())
            check(bytes.size <= MAX_BYTES) { "$url is larger than expected" }
            return bytes
        }
    }

    internal fun pruneOtherVersions(keep: Path, skipDirs: Set<String> = emptySet()) {
        runCatching {
            Files.list(keep.parent).use { entries ->
                entries
                    .filter { it != keep && it.fileName.toString() !in skipDirs }
                    .forEach { it.toFile().deleteRecursively() }
            }
        }
    }

    // Pure helpers, unit-tested.

    fun platformKey(osName: String, osArch: String): String? {
        val os = osName.lowercase()
        val goos = when {
            os.contains("linux") -> "linux"
            os.contains("mac") || os.contains("darwin") -> "darwin"
            os.contains("win") -> "windows"
            else -> return null
        }
        val goarch = when (osArch.lowercase()) {
            "amd64", "x86_64" -> "amd64"
            "aarch64", "arm64" -> "arm64"
            else -> return null
        }
        return "$goos/$goarch"
    }

    fun binaryName(osName: String): String = if (osName.lowercase().contains("win")) "hibou.exe" else "hibou"

    fun fouineBinaryName(osName: String): String = if (osName.lowercase().contains("win")) "fouine.exe" else "fouine"

    fun fouineReleaseAsset(osName: String, osArch: String): FouineAssetSpec? {
        return when (platformKey(osName, osArch)) {
            "linux/amd64" -> FouineAssetSpec(
                targetTriple = "x86_64-unknown-linux-musl",
                archiveName = "fouine-x86_64-unknown-linux-musl.tar.gz",
                binaryName = "fouine",
                archiveType = "tar.gz",
            )
            "linux/arm64" -> FouineAssetSpec(
                targetTriple = "aarch64-unknown-linux-musl",
                archiveName = "fouine-aarch64-unknown-linux-musl.tar.gz",
                binaryName = "fouine",
                archiveType = "tar.gz",
            )
            "darwin/amd64" -> FouineAssetSpec(
                targetTriple = "x86_64-apple-darwin",
                archiveName = "fouine-x86_64-apple-darwin.tar.gz",
                binaryName = "fouine",
                archiveType = "tar.gz",
            )
            "darwin/arm64" -> FouineAssetSpec(
                targetTriple = "aarch64-apple-darwin",
                archiveName = "fouine-aarch64-apple-darwin.tar.gz",
                binaryName = "fouine",
                archiveType = "tar.gz",
            )
            "windows/amd64" -> FouineAssetSpec(
                targetTriple = "x86_64-pc-windows-msvc",
                archiveName = "fouine-x86_64-pc-windows-msvc.zip",
                binaryName = "fouine.exe",
                archiveType = "zip",
            )
            else -> null
        }
    }

    fun parseSha256Sums(text: String, filename: String): String? {
        val regex = Regex("""^([a-fA-F0-9]{64})\s+\*?(.+)$""")
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val m = regex.matchEntire(line) ?: continue
            val entry = m.groupValues[2].trim().removePrefix("./")
            val base = entry.split('/', '\\').lastOrNull()
            if (entry == filename || base == filename) return m.groupValues[1].lowercase()
        }
        return null
    }

    fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    fun safeVersionDir(version: String): String =
        version.replace(Regex("[^A-Za-z0-9._-]"), "_").take(64).ifEmpty { "unknown" }

    fun parseBinVersion(body: String): Pair<String, Map<String, String>> {
        val data = JsonParser.parseString(body).asJsonObject.getAsJsonObject("data")
            ?: error("unexpected /api/v1/bin/version response")
        val version = data.get("version")?.asString ?: error("unexpected /api/v1/bin/version response")
        val sums = data.getAsJsonObject("sha256") ?: error("unexpected /api/v1/bin/version response")
        return version to sums.entrySet().associate { it.key to it.value.asString }
    }
}

/**
 * Resolves `fouine` for Local Mode (`ADR-062 §4`):
 *   1. Configured `fouinePath` setting
 *   2. `$PATH` (absolute entries only, verified with `fouine lsp --help`)
 *   3. Cached binary under `<system>/hibou/bin/fouine/<tag>/fouine[.exe]`
 *   4. SHA-256 verified GitHub Release from `hibouhq/fouine` ONLY when `fouineAutoDownload` is true.
 */
object FouineBinary {
    private const val RELEASES_API = "https://api.github.com/repos/hibouhq/fouine/releases/latest"

    fun resolve(): Path {
        val settings = HibouSettings.get().state
        settings.fouinePath?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            val p = Path.of(raw)
            if (verifyFouineLsp(p)) return p
            throw FouineSetupNeededException("Configured Fouine binary ($raw) is missing or does not support `lsp`.")
        }

        val osName = System.getProperty("os.name")
        val osArch = System.getProperty("os.arch")
        val binName = HibouBinary.fouineBinaryName(osName)

        findOnPath(binName)?.let { p ->
            if (verifyFouineLsp(p)) return p
        }

        val cacheRoot = Path.of(PathManager.getSystemPath(), "hibou", "bin", "fouine")
        HibouBinary.findLatestCached(cacheRoot, binName)?.let { cached ->
            if (verifyFouineLsp(cached)) return cached
        }

        if (!settings.fouineAutoDownload) {
            throw FouineSetupNeededException("Fouine binary not found in settings, PATH, or cache, and automatic download is disabled.")
        }

        val spec = HibouBinary.fouineReleaseAsset(osName, osArch)
            ?: throw FouineSetupNeededException("No prebuilt Fouine binary is available for $osName/$osArch; set the Fouine binary path in Settings › Tools › hibou.")

        return downloadFromGitHub(spec, cacheRoot)
    }

    private fun downloadFromGitHub(spec: FouineAssetSpec, cacheRoot: Path): Path {
        val releaseJson = try {
            HibouBinary.get(RELEASES_API, Duration.ofSeconds(15)).toString(Charsets.UTF_8)
        } catch (t: Throwable) {
            throw FouineSetupNeededException("Could not reach GitHub Releases for Fouine (${t.message}). Set the binary path manually or check network access.")
        }
        val root = JsonParser.parseString(releaseJson).asJsonObject
        val tag = root.str("tag_name").ifEmpty {
            throw FouineSetupNeededException("Unexpected GitHub release response (missing tag_name).")
        }
        val assets = root.getAsJsonArray("assets") ?: throw FouineSetupNeededException("No release assets published for Fouine $tag.")
        var archiveUrl: String? = null
        var sumsUrl: String? = null
        for (el in assets) {
            val obj = el.asJsonObject
            when (obj.str("name")) {
                spec.archiveName -> archiveUrl = obj.str("browser_download_url")
                "SHA256SUMS", "sha256sums.txt" -> sumsUrl = obj.str("browser_download_url")
            }
        }
        if (archiveUrl.isNullOrEmpty() || sumsUrl.isNullOrEmpty()) {
            throw FouineSetupNeededException("Fouine release $tag does not include ${spec.archiveName} and SHA256SUMS.")
        }

        val sumsBody = HibouBinary.get(sumsUrl, Duration.ofSeconds(15)).toString(Charsets.UTF_8)
        val expectedHash = HibouBinary.parseSha256Sums(sumsBody, spec.archiveName)
            ?: throw FouineSetupNeededException("SHA256SUMS in Fouine $tag has no entry for ${spec.archiveName}.")

        val archiveBytes = HibouBinary.get(archiveUrl, Duration.ofMinutes(3))
        val actualHash = HibouBinary.sha256Hex(archiveBytes)
        if (actualHash != expectedHash) {
            throw FouineSetupNeededException("Downloaded Fouine archive checksum $actualHash did not match SHA256SUMS ($expectedHash); not running it.")
        }

        val destDir = cacheRoot.resolve(HibouBinary.safeVersionDir(tag))
        val target = destDir.resolve(spec.binaryName)
        val staging = Files.createTempDirectory("fouine-extract-")
        try {
            val archiveFile = staging.resolve(spec.archiveName)
            Files.write(archiveFile, archiveBytes)
            val extractDir = staging.resolve("out")
            Files.createDirectories(extractDir)
            if (spec.archiveType == "tar.gz") {
                Decompressor.Tar(archiveFile).extract(extractDir)
            } else {
                Decompressor.Zip(archiveFile).extract(extractDir)
            }
            val extractedBin = Files.walk(extractDir).use { stream ->
                stream.filter { Files.isRegularFile(it) && it.fileName.toString() == spec.binaryName }
                    .findFirst()
                    .orElse(null)
            } ?: throw FouineSetupNeededException("Extracted archive ${spec.archiveName} did not contain ${spec.binaryName}.")

            Files.createDirectories(destDir)
            val tmp = Files.createTempFile(destDir, "fouine", ".tmp")
            Files.copy(extractedBin, tmp, StandardCopyOption.REPLACE_EXISTING)
            tmp.toFile().setExecutable(true, true)
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            HibouBinary.pruneOtherVersions(destDir)
            if (!verifyFouineLsp(target)) {
                Files.deleteIfExists(target)
                throw FouineSetupNeededException("Downloaded Fouine binary failed `fouine lsp --help` verification.")
            }
            return target
        } finally {
            staging.toFile().deleteRecursively()
        }
    }

    private fun findOnPath(binName: String): Path? {
        val pathEnv = System.getenv("PATH") ?: return null
        for (dir in pathEnv.split(File.pathSeparatorChar)) {
            if (dir.isBlank() || dir == ".") continue
            val dirPath = runCatching { Path.of(dir) }.getOrNull() ?: continue
            if (!dirPath.isAbsolute) continue
            val candidate = dirPath.resolve(binName)
            if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) return candidate
        }
        return null
    }

    private fun verifyFouineLsp(path: Path): Boolean {
        if (!Files.isRegularFile(path)) return false
        return runCatching {
            val proc = ProcessBuilder(path.toString(), "lsp", "--help")
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(5, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return false
            }
            proc.exitValue() == 0
        }.getOrDefault(false)
    }
}
