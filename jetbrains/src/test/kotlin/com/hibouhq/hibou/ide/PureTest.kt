package com.hibouhq.hibou.ide

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class PureTest {
    @Test
    fun platformKeys() {
        assertEquals("linux/amd64", HibouBinary.platformKey("Linux", "amd64"))
        assertEquals("darwin/arm64", HibouBinary.platformKey("Mac OS X", "aarch64"))
        assertEquals("windows/amd64", HibouBinary.platformKey("Windows 11", "x86_64"))
        assertNull(HibouBinary.platformKey("FreeBSD", "amd64"))
        assertNull(HibouBinary.platformKey("Linux", "x86"))
        assertEquals("hibou.exe", HibouBinary.binaryName("Windows 11"))
        assertEquals("fouine.exe", HibouBinary.fouineBinaryName("Windows 11"))
        assertEquals("fouine", HibouBinary.fouineBinaryName("Linux"))
    }

    @Test
    fun fouineReleaseAssetsAndChecksums() {
        val linux = HibouBinary.fouineReleaseAsset("Linux", "amd64")
        assertEquals("fouine-linux-amd64", linux?.assetName)
        assertEquals("fouine", linux?.binaryName)
        val win = HibouBinary.fouineReleaseAsset("Windows 11", "x86_64")
        assertEquals("fouine-windows-amd64.exe", win?.assetName)
        assertEquals("fouine.exe", win?.binaryName)
        assertNull(HibouBinary.fouineReleaseAsset("Windows 11", "arm64"))

        val sums = """
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  fouine-linux-amd64
            fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *./fouine-windows-amd64.exe
        """.trimIndent()
        assertEquals(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            HibouBinary.parseSha256Sums(sums, "fouine-linux-amd64"),
        )
        assertEquals(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            HibouBinary.parseSha256Sums(sums, "fouine-windows-amd64.exe"),
        )
        assertNull(HibouBinary.parseSha256Sums(sums, "fouine-darwin-arm64"))
    }

    @Test
    fun checksumAndVersion() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", HibouBinary.sha256Hex("abc".toByteArray()))
        val (version, sums) = HibouBinary.parseBinVersion("""{"data":{"version":"v1.2.3","sha256":{"linux/amd64":"ab"}}}""")
        assertEquals("v1.2.3", version)
        assertEquals(mapOf("linux/amd64" to "ab"), sums)
        assertEquals(".._.._etc", HibouBinary.safeVersionDir("../../etc"))
    }

    @Test
    fun serverUrls() {
        assertEquals("https://hibou.example.com", ServerUrl.normalize("hibou.example.com"))
        assertEquals("https://h.example.com/sub", ServerUrl.normalize(" https://h.example.com/sub/ "))
        assertNull(ServerUrl.normalize("ftp://x"))
        assertFalse(ServerUrl.isInsecureRemote("http://localhost:8080"))
        assertFalse(ServerUrl.isInsecureRemote("http://127.0.0.1"))
        assertTrue(ServerUrl.isInsecureRemote("http://hibou.example.com"))
    }

    @Test
    fun statusTexts() {
        val st = JsonParser.parseString("""{"state":"ready","counts":{"high":2,"critical":1,"low":3},"gate":{"pr":"7","state":"failure","passed":false}}""").asJsonObject
        assertEquals("hibou: 1 critical · 2 high … · gate ✗", statusText(st))
        assertEquals("hibou: sign in", statusText(JsonParser.parseString("""{"state":"signedOut"}""").asJsonObject))
        assertEquals("no open findings", countsLabel(JsonParser.parseString("{}").asJsonObject))
        assertEquals(
            "hibou (local): 2 high",
            statusText(JsonParser.parseString("""{"mode":"local","state":"ready","counts":{"high":2},"local":{"scanning":false}}""").asJsonObject),
        )
        assertEquals(
            "hibou: sign in (local: 1 high)",
            statusText(JsonParser.parseString("""{"mode":"connected","state":"signedOut","counts":{"high":1},"local":{"scanning":false}}""").asJsonObject),
        )
        assertEquals("hibou: choose mode", statusText(JsonParser.parseString("""{"state":"unset"}""").asJsonObject))
    }

    @Test
    fun worktreeAndFormattingHelpers() {
        assertTrue(isEphemeralWorktreePath("/repo/.claude/worktrees/feat-a"))
        assertTrue(isEphemeralWorktreePath("/repo/.worktrees/agent-1"))
        assertFalse(isEphemeralWorktreePath("/repo/services/api"))
        assertTrue(isRawUuid("550e8400-e29b-41d4-a716-446655440000"))
        assertFalse(isRawUuid("CVE-2025-1234"))
        assertEquals("999", formatCompactCount(999))
        assertEquals("1.2k", formatCompactCount(1240))
        assertEquals("1.0k", formatCompactCount(1000))
        assertEquals("13k", formatCompactCount(12500))
    }

    @Test
    fun scanTimingAndLocalMeta() {
        assertEquals("", formatScanMs(null))
        assertEquals("", formatScanMs(-1L))
        assertEquals("0 ms", formatScanMs(0L))
        assertEquals("42 ms", formatScanMs(42L))
        assertEquals("987 ms", formatScanMs(987L))
        assertEquals("1.0 s", formatScanMs(1000L))
        assertEquals("2.3 s", formatScanMs(2340L))

        val modern = JsonParser.parseString(
            """{"root":"/repo","state":"ready","engineVersion":"0.2.0","ruleCount":762,"indexedFiles":1587,"lastScanMs":980,"counts":{"high":2}}""",
        ).asJsonObject
        val normalized = normalizeFouineStatus(modern)
        assertEquals("ready", normalized.str("state"))
        assertEquals("local", normalized.str("mode"))
        assertEquals("/repo", normalized.str("root"))
        assertEquals(1587, normalized.obj("local")?.get("indexedFiles")?.asInt)
        assertEquals(980L, normalized.obj("local")?.get("lastScanMs")?.asLong)
        assertEquals("Fouine v0.2.0 · 762 rules · 1,587 files · 980 ms", localMetaLabel(normalized))

        val indexing = normalizeFouineStatus(
            JsonParser.parseString("""{"workspaceRoot":"/repo","state":"indexing"}""").asJsonObject,
        )
        assertEquals(true, indexing.obj("local")?.get("scanning")?.asBoolean)
        assertEquals("hibou (local): scanning…", statusText(indexing))

        val errored = normalizeFouineStatus(
            JsonParser.parseString("""{"state":"error","message":"boom"}""").asJsonObject,
            fallbackRoot = "/fallback",
        )
        assertEquals("error", errored.str("state"))
        assertEquals("boom", errored.str("message"))
        assertEquals("/fallback", errored.str("root"))

        val legacy = normalizeFouineStatus(
            JsonParser.parseString("""{"filesScanned":12,"ruleCount":10}""").asJsonObject,
            fallbackRoot = "/legacy",
        )
        assertEquals("Fouine · 10 rules · 12 files", localMetaLabel(legacy))
    }

    @Test
    fun manualModeGatingOutputStream() {
        fun lspFrame(json: String): ByteArray {
            val body = json.toByteArray(StandardCharsets.UTF_8)
            val header = "Content-Length: ${body.size}\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
            return header + body
        }

        val downstream = ByteArrayOutputStream()
        var manual = false
        var dirtyCount = 0
        val gate = ManualModeGatingOutputStream(
            delegate = downstream,
            isManual = { manual },
            onManualDirty = { dirtyCount++ },
        )

        val didOpen = """{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"uri":"file:///a.go"}}"""
        val didChange = """{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"text":"café 🔒"}}"""
        val didSave = """{"jsonrpc":"2.0","method":"textDocument/didSave","params":{"uri":"file:///a.go"}}"""
        val didClose = """{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"uri":"file:///a.go"}}"""
        val watched = """{"jsonrpc":"2.0","method":"workspace/didChangeWatchedFiles","params":{"changes":[]}}"""
        val rescanReq = """{"jsonrpc":"2.0","id":7,"method":"fouine/rescan"}"""
        val hoverReq = """{"jsonrpc":"2.0","id":8,"method":"textDocument/hover"}"""

        // Auto mode: everything passes through untouched, even when concatenated in one write.
        gate.write(lspFrame(didOpen) + lspFrame(didChange))
        assertEquals(0, dirtyCount)
        assertEquals(
            String(lspFrame(didOpen) + lspFrame(didChange), StandardCharsets.UTF_8),
            downstream.toString(StandardCharsets.UTF_8),
        )

        // Manual mode: didOpen/didClose/didChangeWatchedFiles are dropped silently;
        // didChange/didSave are dropped and fire onManualDirty; requests with id always pass.
        downstream.reset()
        manual = true
        val combinedManual = lspFrame(didOpen) +
            lspFrame(watched) +
            lspFrame(didClose) +
            lspFrame(rescanReq) +
            lspFrame(didChange) +
            lspFrame(hoverReq) +
            lspFrame(didSave)
        for (byteVal in combinedManual) {
            gate.write(byteVal.toInt() and 0xFF)
        }
        gate.flush()

        assertEquals(2, dirtyCount)
        assertEquals(
            String(lspFrame(rescanReq) + lspFrame(hoverReq), StandardCharsets.UTF_8),
            downstream.toString(StandardCharsets.UTF_8),
        )
    }

    @Test
    fun concernLabelsAndFilterCounts() {
        assertEquals("Security", concernLabel("security"))
        assertEquals("Reliability", concernLabel("RELIABILITY"))
        assertEquals("Performance", concernLabel("performance"))
        assertEquals("Maintainability", concernLabel("maintainability"))
        assertEquals("", concernLabel("other"))
        assertEquals("concern:security severity:high", migrateLegacyFilterQuery("category:security severity:high"))

        val f1 = JsonParser.parseString(
            """{"title":"SQLi","severity":"high","status":"detected","category":"sast","type":"sast","concern":"security","tags":["owasp","sql"]}""",
        ).asJsonObject
        val f2 = JsonParser.parseString(
            """{"title":"Timeout missing","severity":"medium","status":"detected","category":"sast","type":"sast","concern":"reliability","tags":["net"]}""",
        ).asJsonObject
        val summary = filterFindingsWithCounts(
            allFindings = listOf(f1, f2),
            activeTab = "all",
            showSuppressed = false,
            query = "concern:reliability tag:net",
        )
        assertEquals(1, summary.findings.size)
        assertEquals(2, summary.totalCount)
        assertEquals(1, summary.hiddenBlockerCount)
        assertEquals(1, summary.concernCounts["security"])
        assertEquals(1, summary.concernCounts["reliability"])
    }
}
