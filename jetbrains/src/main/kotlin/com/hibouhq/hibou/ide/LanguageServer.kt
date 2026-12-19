package com.hibouhq.hibou.ide

import com.google.gson.Gson
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.ide.trustedProjects.TrustedProjects
import com.intellij.openapi.Disposable
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.PathManager
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.diagnostic.logger
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.util.messages.Topic
import com.redhat.devtools.lsp4ij.LanguageServerFactory
import com.redhat.devtools.lsp4ij.LanguageServerManager
import com.redhat.devtools.lsp4ij.client.LanguageClientImpl
import com.redhat.devtools.lsp4ij.server.OSProcessStreamConnectionProvider
import com.redhat.devtools.lsp4ij.server.StreamConnectionProvider
import org.eclipse.lsp4j.WorkspaceEdit
import org.eclipse.lsp4j.jsonrpc.services.JsonNotification
import org.eclipse.lsp4j.jsonrpc.services.JsonRequest
import org.eclipse.lsp4j.services.LanguageServer
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicLong

const val SERVER_ID = "hibou"

/** Highest hibou/… protocol version this plugin understands (PROTOCOL.md). */
const val SUPPORTED_PROTOCOL = 1

/** Supported `hibou/…` and `fouine/…` requests. */
interface HibouServerApi : LanguageServer {
    @JsonRequest("hibou/status") fun status(): CompletableFuture<JsonArray>
    @JsonRequest("hibou/findings") fun findings(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/repositories") fun repositories(): CompletableFuture<JsonObject>
    @JsonRequest("hibou/refresh") fun refresh(): CompletableFuture<JsonArray>
    @JsonRequest("hibou/rescanLocal") fun rescanLocal(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/login/start") fun loginStart(): CompletableFuture<JsonObject>
    @JsonRequest("hibou/login/wait") fun loginWait(): CompletableFuture<JsonObject>
    @JsonRequest("hibou/login/cancel") fun loginCancel(): CompletableFuture<Any?>
    @JsonRequest("hibou/logout") fun logout(): CompletableFuture<Any?>
    @JsonRequest("hibou/setToken") fun setToken(params: JsonObject): CompletableFuture<Any?>
    @JsonRequest("hibou/suppressionEdit") fun suppressionEdit(params: JsonObject): CompletableFuture<WorkspaceEdit>
    @JsonRequest("hibou/triage") fun triage(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/coverage") fun coverage(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/presets") fun presets(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/presetSave") fun presetSave(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/presetDelete") fun presetDelete(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("hibou/changes") fun changes(params: JsonObject): CompletableFuture<JsonObject>

    @JsonRequest("fouine/status") fun fouineStatus(): CompletableFuture<JsonObject>
    @JsonRequest("fouine/findings") fun fouineFindings(params: JsonObject): CompletableFuture<JsonObject>
    @JsonRequest("fouine/rescan") fun fouineRescan(): CompletableFuture<JsonObject>
    @JsonRequest("fouine/changes") fun fouineChanges(params: JsonObject): CompletableFuture<JsonObject>
}

/** Agent worktree directories excluded from local analysis unless `includeWorktrees` is on. */
private val EPHEMERAL_WORKTREE_DIRS = listOf(
    ".claude/worktrees",
    ".worktrees",
    ".kilo/worktrees",
    ".cursor/worktrees",
).map { "$it/**" }

class HibouServerFactory : LanguageServerFactory {
    override fun createConnectionProvider(project: Project): StreamConnectionProvider = HibouConnectionProvider(project)

    override fun createLanguageClient(project: Project): LanguageClientImpl = HibouLanguageClient(project)

    override fun getServerInterface(): Class<out LanguageServer> = HibouServerApi::class.java
}

/** Starts either `hibou lsp` (Connected Mode) or `fouine lsp --stdio` (Local Mode). */
class HibouConnectionProvider(private val project: Project) : OSProcessStreamConnectionProvider() {
    private var resolvedMode: String = ""
    private var resolvedServer: String? = null

    @Volatile
    private var lastRawOutput: OutputStream? = null

    @Volatile
    private var gatedOutput: OutputStream? = null

    override fun getOutputStream(): OutputStream {
        val raw = super.getOutputStream()
        if (raw === lastRawOutput) {
            gatedOutput?.let { return it }
        }
        val wrapped = ManualModeGatingOutputStream(
            delegate = raw,
            isManual = { HibouSettings.get().effectiveRescanMode() == "manual" },
            onManualDirty = { HibouProjectService.get(project).markManualDirty() },
        )
        lastRawOutput = raw
        gatedOutput = wrapped
        return wrapped
    }

    override fun start() {
        val svc = HibouProjectService.get(project)
        val root = project.basePath.orEmpty()

        if (!TrustedProjects.isProjectTrusted(project)) {
            svc.setSyntheticStatus(
                root = root,
                mode = "",
                state = "untrusted",
                message = "Trust this project to enable hibou security scanning.",
            )
            error("Trust this project to enable hibou security scanning.")
        }

        val mode = HibouSettings.get().effectiveMode()
        resolvedMode = mode
        if (mode.isEmpty()) {
            svc.setSyntheticStatus(
                root = root,
                mode = "unset",
                state = "unset",
                message = "Connect to a Hibou server or scan locally with Fouine.",
            )
            error("hibou mode is not chosen yet.")
        }

        val settings = HibouSettings.get().state
        if (mode == "local") {
            if (root.isEmpty()) {
                svc.setSyntheticStatus(
                    root = "",
                    mode = "local",
                    state = "noWorkspace",
                    message = "Open a folder or repository to run local Fouine analysis.",
                )
                error("Open a project directory to run local Fouine analysis.")
            }
            val binary = try {
                FouineBinary.resolve()
            } catch (e: FouineSetupNeededException) {
                svc.setSyntheticStatus(
                    root = root,
                    mode = "local",
                    state = "setupNeeded",
                    message = e.message.orEmpty(),
                )
                throw e
            } catch (t: Throwable) {
                svc.setSyntheticStatus(
                    root = root,
                    mode = "local",
                    state = "error",
                    message = t.message ?: t.toString(),
                )
                throw t
            }

            val cacheDir = Path.of(PathManager.getSystemPath(), "hibou", "fouine-cache").toString()
            val cmd = GeneralCommandLine(binary.toString(), "lsp", "--stdio", "--workspace", root, "--cache-dir", cacheDir)
                .withParentEnvironmentType(GeneralCommandLine.ParentEnvironmentType.CONSOLE)
            if (!settings.includeWorktrees) {
                for (pattern in EPHEMERAL_WORKTREE_DIRS) {
                    cmd.addParameters("--exclude", pattern)
                }
            }
            commandLine = cmd
            super.start()
            return
        }

        // Connected Mode: requires server URL; downloads only from the configured Hibou server.
        val server = ServerUrl.resolve() ?: run {
            svc.setSyntheticStatus(
                root = root,
                mode = "connected",
                state = "unconfigured",
                message = "Set the hibou server URL in Settings › Tools › hibou.",
            )
            error("Set the hibou server URL in Settings › Tools › hibou.")
        }
        check(!ServerUrl.isInsecureRemote(server)) {
            svc.setSyntheticStatus(
                root = root,
                mode = "connected",
                state = "error",
                message = "Refusing plain http to $server: use https.",
            )
            "Refusing plain http to $server: use https."
        }
        resolvedServer = server
        val binary = try {
            HibouBinary.resolve(server)
        } catch (t: Throwable) {
            svc.setSyntheticStatus(
                root = root,
                mode = "connected",
                state = "error",
                message = t.message ?: t.toString(),
            )
            throw t
        }
        val cmd = GeneralCommandLine(binary.toString(), "lsp")
            .withParentEnvironmentType(GeneralCommandLine.ParentEnvironmentType.CONSOLE)
            .withEnvironment("HIBOU_SERVER", server)
        // The token travels in the environment, never on the command line (ADR-042 §3).
        HibouCredentials.token(server)?.let { cmd.withEnvironment("HIBOU_TOKEN", it) }
        commandLine = cmd
        super.start()
    }

    override fun getInitializationOptions(rootUri: VirtualFile?): Any {
        val s = HibouSettings.get().state
        if (resolvedMode == "local") {
            return mapOf(
                "mode" to "local",
                "clientId" to "hibou-intellij",
                "includeWorktrees" to s.includeWorktrees,
            )
        }
        val p = HibouProjectSettings.get(project).state
        return mapOf(
            "mode" to "connected",
            "server" to (resolvedServer ?: ServerUrl.resolve().orEmpty()),
            "clientId" to "hibou-intellij",
            "clientName" to runCatching { InetAddress.getLocalHost().hostName }.getOrDefault("IntelliJ"),
            "org" to p.org.orEmpty(),
            "repo" to p.repo.orEmpty(),
            "notifyPush" to s.notifyPush,
            "pollSeconds" to s.pollSeconds,
            "showSuppressed" to s.showSuppressed,
            "localAnalysis" to s.localAnalysisEnabled,
            "fouinePath" to s.fouinePath.orEmpty(),
            "includeWorktrees" to s.includeWorktrees,
        )
    }
}

class HibouLanguageClient(project: Project) : LanguageClientImpl(project) {
    @JsonNotification("hibou/statusChanged")
    fun statusChanged(status: JsonObject) {
        project.service<HibouProjectService>().onStatus(status)
    }

    @JsonNotification("fouine/statusChanged")
    fun fouineStatusChanged(status: JsonObject) {
        project.service<HibouProjectService>().onFouineStatus(status)
    }
}

fun interface HibouStatusListener {
    fun statusChanged()

    companion object {
        val TOPIC = Topic.create("hibou status", HibouStatusListener::class.java)
    }
}

/** The project's view of the language server: latest statuses, capabilities, and local presets. */
@Service(Service.Level.PROJECT)
class HibouProjectService(private val project: Project) : Disposable {
    @Volatile
    var statuses: List<JsonObject> = emptyList()
        private set

    @Volatile
    var activeMode: String = HibouSettings.get().effectiveMode()
        private set

    @Volatile
    var serverRequests: Set<String> = emptySet()
        private set

    @Volatile
    var activeFindings: List<JsonObject> = emptyList()

    @Volatile
    private var protocolChecked = false

    private val statusVersionCounter = AtomicLong(0)
    val statusVersion: Long
        get() = statusVersionCounter.get()

    @Volatile
    var manualDirty: Boolean = false
        private set

    @Volatile
    var rescanning: Boolean = false
        private set

    @Volatile
    private var requestedChangesScope: String? = null

    fun isLocalMode(): Boolean = activeMode == "local"

    fun fetchChanges(scope: String, paths: List<String>? = null, root: String? = null): CompletableFuture<JsonObject?> {
        if (activeMode !in setOf("local", "connected")) {
            return CompletableFuture.completedFuture(null)
        }
        val method = if (isLocalMode()) "fouine/changes" else "hibou/changes"
        if (!supports(method)) {
            return CompletableFuture.completedFuture(null)
        }
        val targetRoot = root?.takeIf { it.isNotEmpty() } ?: statuses.firstOrNull()?.str("root").orEmpty().ifEmpty { project.basePath.orEmpty() }
        val params = JsonObject().apply {
            if (targetRoot.isNotEmpty()) addProperty("root", targetRoot)
            addProperty("scope", scope)
            addProperty("includeUnchangedCount", true)
            if (!paths.isNullOrEmpty()) {
                add("paths", JsonArray().apply { paths.forEach(::add) })
            }
        }
        return server().thenCompose { api ->
            if (api == null) CompletableFuture.completedFuture(null)
            else if (isLocalMode()) api.fouineChanges(params)
            else api.changes(params)
        }.exceptionally { ex ->
            logger<HibouProjectService>().info("$method failed: ${ex.message}")
            null
        }
    }

    fun openChangesInToolWindow(scope: String? = null) {
        requestedChangesScope = scope ?: HibouSettings.get().effectivePreCommitScope()
        ApplicationManager.getApplication().invokeLater {
            if (project.isDisposed) return@invokeLater
            ToolWindowManager.getInstance(project).getToolWindow("hibou")?.show()
            project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
        }
    }

    internal fun consumeRequestedChangesScope(): String? {
        val s = requestedChangesScope
        requestedChangesScope = null
        return s
    }

    fun rescanMode(): String = HibouSettings.get().effectiveRescanMode()

    fun markManualDirty() {
        if (manualDirty || rescanMode() != "manual") return
        manualDirty = true
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
    }

    fun setRescanMode(mode: String) {
        val next = if (mode.trim().lowercase() == "manual") "manual" else "auto"
        if (rescanMode() == next) return
        HibouSettings.get().state.rescanMode = next
        onRescanModeChanged()
    }

    fun toggleRescanMode() {
        setRescanMode(if (rescanMode() == "manual") "auto" else "manual")
    }

    fun onRescanModeChanged() {
        if (rescanMode() == "auto") {
            manualDirty = false
        }
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
        if (rescanMode() == "auto" && activeMode in setOf("local", "connected")) {
            rescan()
        }
    }

    fun rescan() {
        if (rescanning) return
        rescanning = true
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
        fun finish(clearDirty: Boolean) {
            if (clearDirty) manualDirty = false
            rescanning = false
            project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
        }
        ApplicationManager.getApplication().invokeLater {
            if (project.isDisposed) {
                finish(false)
                return@invokeLater
            }
            runCatching { FileDocumentManager.getInstance().saveAllDocuments() }
            if (isLocalMode()) {
                server()
                    .thenCompose { it?.fouineRescan() ?: CompletableFuture.completedFuture(null) }
                    .whenComplete { res, err ->
                        if (err == null && res != null) {
                            manualDirty = false
                            rescanning = false
                            onFouineStatus(res)
                        } else {
                            if (err != null) logger<HibouProjectService>().info("fouine rescan failed: ${err.message}")
                            finish(false)
                        }
                    }
            } else {
                server()
                    .thenCompose { it?.refresh() ?: CompletableFuture.completedFuture(null) }
                    .whenComplete { list, err ->
                        if (err == null && list != null) {
                            manualDirty = false
                            rescanning = false
                            setStatuses(list)
                        } else {
                            if (err != null) logger<HibouProjectService>().info("hibou refresh failed: ${err.message}")
                            finish(false)
                        }
                    }
            }
        }
    }

    fun supports(method: String): Boolean {
        if (serverRequests.isEmpty()) {
            // Backward compat with older connected servers that did not emit requests[] yet.
            return !isLocalMode() && method in LEGACY_CONNECTED_REQUESTS
        }
        return serverRequests.contains(method)
    }

    internal fun setSyntheticStatus(root: String, mode: String, state: String, message: String = "") {
        activeMode = mode
        val st = JsonObject().apply {
            addProperty("root", root)
            if (mode.isNotEmpty()) addProperty("mode", mode)
            addProperty("state", state)
            if (message.isNotEmpty()) addProperty("message", message)
        }
        statuses = listOf(st)
        activeFindings = emptyList()
        statusVersionCounter.incrementAndGet()
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
    }

    fun onStatus(status: JsonObject) {
        activeMode = status.str("mode").ifEmpty { HibouSettings.get().effectiveMode() }
        val root = status.str("root")
        val updated = statuses.filter {
            val r = it.str("root")
            r.isNotEmpty() && r != root
        } + status
        statuses = filterAndSortStatuses(updated)
        statusVersionCounter.incrementAndGet()
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
    }

    fun onFouineStatus(raw: JsonObject) {
        activeMode = "local"
        val normalized = normalizeFouineStatus(raw, project.basePath.orEmpty())
        statuses = filterAndSortStatuses(listOf(normalized))
        statusVersionCounter.incrementAndGet()
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
    }

    fun setStatuses(list: JsonArray) {
        val rawList = list.map { it.asJsonObject }
        statuses = filterAndSortStatuses(rawList)
        statusVersionCounter.incrementAndGet()
        project.messageBus.syncPublisher(HibouStatusListener.TOPIC).statusChanged()
    }

    private fun filterAndSortStatuses(list: List<JsonObject>): List<JsonObject> {
        val includeWorktrees = HibouSettings.get().state.includeWorktrees
        val filtered = if (includeWorktrees) {
            list
        } else {
            val nonEphemeral = list.filter { st ->
                val r = st.str("root")
                r.isEmpty() || !isEphemeralWorktreePath(r)
            }
            nonEphemeral.ifEmpty { list }
        }
        return sortStatuses(filtered, project.basePath.orEmpty())
    }

    /** The status of the workspace containing path, else the first one. */
    fun statusFor(path: String?): JsonObject? {
        if (path != null) {
            val norm = path.replace('\\', '/').lowercase()
            statuses.filter { s ->
                val root = s.str("root").replace('\\', '/').lowercase()
                root.isNotEmpty() && (norm == root || norm.startsWith("$root/"))
            }.maxByOrNull { it.str("root").length }?.let { return it }
        }
        return statuses.firstOrNull()
    }

    fun server(): CompletableFuture<HibouServerApi?> =
        LanguageServerManager.getInstance(project).getLanguageServer(SERVER_ID).thenApply { it?.server as? HibouServerApi }

    fun restart() {
        protocolChecked = false
        serverRequests = emptySet()
        manualDirty = false
        rescanning = false
        activeMode = HibouSettings.get().effectiveMode()
        val manager = LanguageServerManager.getInstance(project)
        manager.stop(SERVER_ID)
        if (!TrustedProjects.isProjectTrusted(project)) {
            setSyntheticStatus(project.basePath.orEmpty(), "", "untrusted", "Trust this project to enable hibou security scanning.")
            return
        }
        if (activeMode.isEmpty()) {
            setSyntheticStatus(project.basePath.orEmpty(), "unset", "unset", "Connect to a Hibou server or scan locally with Fouine.")
            return
        }
        manager.start(SERVER_ID)
        reloadStatus()
    }

    private fun checkProtocol() {
        if (protocolChecked) return
        LanguageServerManager.getInstance(project).getLanguageServer(SERVER_ID).thenAccept { item ->
            if (item == null) return@thenAccept
            protocolChecked = true
            val experimental = item.serverCapabilities?.experimental
            val json = experimental as? JsonObject
                ?: experimental?.let { runCatching { Gson().toJsonTree(it).asJsonObject }.getOrNull() }

            val key = if (HibouSettings.get().effectiveMode() == "local") "fouine" else "hibou"
            val cap = json?.obj(key)
            val protocol = cap?.get("protocol")?.takeIf { it.isJsonPrimitive }?.asInt
            val reqs = cap?.getAsJsonArray("requests")?.mapNotNull { it.takeIf { p -> p.isJsonPrimitive }?.asString }?.toSet().orEmpty()
            if (reqs.isNotEmpty()) serverRequests = reqs

            when {
                protocol == null -> notify(
                    project,
                    "The $key language server is not compatible with this plugin. Upgrade or fix the binary path.",
                    com.intellij.notification.NotificationType.ERROR,
                )
                protocol > SUPPORTED_PROTOCOL -> notify(
                    project,
                    "Your $key server speaks a newer IDE protocol ($protocol) than this plugin ($SUPPORTED_PROTOCOL). Update the hibou plugin.",
                    com.intellij.notification.NotificationType.WARNING,
                )
            }
        }
    }

    /** Refreshes statuses once the server answers; used after (re)start. */
    fun reloadStatus() {
        if (!TrustedProjects.isProjectTrusted(project)) {
            setSyntheticStatus(project.basePath.orEmpty(), "", "untrusted", "Trust this project to enable hibou security scanning.")
            return
        }
        val mode = HibouSettings.get().effectiveMode()
        activeMode = mode
        if (mode.isEmpty()) {
            setSyntheticStatus(project.basePath.orEmpty(), "unset", "unset", "Connect to a Hibou server or scan locally with Fouine.")
            return
        }
        checkProtocol()
        if (mode == "local") {
            server()
                .thenCompose { it?.fouineStatus() ?: CompletableFuture.completedFuture(null) }
                .thenAccept { obj -> obj?.let(::onFouineStatus) }
                .exceptionally { logger<HibouProjectService>().info("fouine status unavailable: ${it.message}"); null }
        } else {
            server()
                .thenCompose { it?.status() ?: CompletableFuture.completedFuture(null) }
                .thenAccept { list -> list?.let(::setStatuses) }
                .exceptionally { logger<HibouProjectService>().info("hibou status unavailable: ${it.message}"); null }
        }
    }

    fun localPresets(): List<JsonObject> {
        val raw = HibouSettings.get().state.localPresetsJson?.takeIf { it.isNotBlank() } ?: "[]"
        return runCatching {
            JsonParser.parseString(raw).asJsonArray.mapNotNull { el ->
                el.takeIf { it.isJsonObject }?.asJsonObject
            }
        }.getOrDefault(emptyList())
    }

    fun saveLocalPreset(name: String, query: JsonObject, id: String? = null): JsonObject {
        val current = localPresets().toMutableList()
        val presetId = id?.takeIf { it.isNotBlank() } ?: ("local-" + UUID.randomUUID().toString())
        val entry = JsonObject().apply {
            addProperty("id", presetId)
            addProperty("name", name)
            addProperty("scope", "local")
            add("query", query)
        }
        val idx = current.indexOfFirst { it.str("id") == presetId }
        if (idx >= 0) current[idx] = entry else current.add(entry)
        val arr = JsonArray().apply { current.forEach(::add) }
        HibouSettings.get().state.localPresetsJson = arr.toString()
        return entry
    }

    fun deleteLocalPreset(id: String): Boolean {
        val current = localPresets()
        val next = current.filter { it.str("id") != id }
        if (next.size == current.size) return false
        val arr = JsonArray().apply { next.forEach(::add) }
        HibouSettings.get().state.localPresetsJson = arr.toString()
        return true
    }

    override fun dispose() {}

    companion object {
        private val LEGACY_CONNECTED_REQUESTS = setOf(
            "hibou/status",
            "hibou/findings",
            "hibou/refresh",
            "hibou/login/start",
            "hibou/login/wait",
            "hibou/login/cancel",
            "hibou/logout",
            "hibou/setToken",
            "hibou/suppressionEdit",
            "hibou/triage",
            "hibou/coverage",
        )

        fun get(project: Project): HibouProjectService = project.service()
    }
}

internal fun isEphemeralWorktreePath(path: String): Boolean {
    val norm = path.replace('\\', '/').lowercase()
    return norm.contains("/.claude/worktrees/") ||
        norm.contains("/.worktrees/") ||
        norm.contains("/.kilo/worktrees/") ||
        norm.contains("/.cursor/worktrees/")
}

internal fun isRawUuid(value: String): Boolean =
    Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").matches(value.trim())

internal fun formatScanMs(ms: Long?): String {
    if (ms == null || ms < 0) return ""
    return if (ms < 1000) "$ms ms" else "%.1f s".format(Locale.ROOT, ms / 1000.0)
}

internal fun normalizeFouineStatus(raw: JsonObject, fallbackRoot: String = ""): JsonObject {
    val root = raw.str("root").ifEmpty { raw.str("workspaceRoot").ifEmpty { fallbackRoot } }
    val counts = raw.obj("counts") ?: JsonObject()
    val rawState = raw.str("state")
    val scanning = raw.get("scanning")?.takeIf { it.isJsonPrimitive }?.asBoolean == true ||
        rawState == "starting" ||
        rawState == "indexing"
    val rulesLoaded = raw.get("rulesLoaded")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }?.asBoolean ?: true
    val version = raw.str("engineVersion").ifEmpty { raw.str("version") }
    val ruleCount = raw.get("ruleCount")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt ?: 0
    val indexedFiles = raw.get("indexedFiles")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
        ?: raw.get("filesScanned")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
        ?: 0
    val lastScanMs = raw.get("lastScanMs")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asLong
    val msg = raw.str("message").ifEmpty { raw.str("error") }
    val isError = rawState == "error" || raw.str("error").isNotEmpty()
    val localInfo = JsonObject().apply {
        addProperty("state", rawState.ifEmpty { if (isError) "error" else if (scanning) "starting" else "ready" })
        addProperty("scanning", scanning)
        addProperty("rulesLoaded", rulesLoaded)
        if (version.isNotEmpty()) addProperty("version", version)
        addProperty("ruleCount", ruleCount)
        addProperty("indexedFiles", indexedFiles)
        addProperty("filesScanned", indexedFiles)
        if (lastScanMs != null) addProperty("lastScanMs", lastScanMs)
        if (msg.isNotEmpty()) addProperty("message", msg)
        addProperty("engine", "fouine")
    }
    return JsonObject().apply {
        addProperty("root", root)
        addProperty("mode", "local")
        addProperty("state", if (isError) "error" else "ready")
        if (msg.isNotEmpty()) addProperty("message", msg)
        add("counts", counts)
        add("local", localInfo)
    }
}

internal fun localMetaLabel(st: JsonObject?): String {
    val local = st?.obj("local") ?: return ""
    val parts = mutableListOf<String>()
    val version = local.str("version")
    parts += "Fouine" + version.takeIf { it.isNotEmpty() }?.let { " v$it" }.orEmpty()
    val ruleCount = local.get("ruleCount")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt ?: 0
    if (ruleCount > 0) parts += "$ruleCount rules"
    val filesEl = local.get("indexedFiles") ?: local.get("filesScanned")
    val files = filesEl?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
    if (files != null) parts += "%,d files".format(Locale.ROOT, files)
    val lastScanMs = local.get("lastScanMs")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asLong
    val timing = formatScanMs(lastScanMs)
    if (timing.isNotEmpty()) parts += timing
    return parts.joinToString(" · ")
}

/** Filters LSP document-sync notifications when Manual rescan mode is active. */
internal class ManualModeGatingOutputStream(
    private val delegate: OutputStream,
    private val isManual: () -> Boolean,
    private val onManualDirty: () -> Unit,
) : OutputStream() {
    private val buf = ByteArrayOutputStream()

    @Synchronized
    override fun write(b: Int) {
        buf.write(b)
        drainFrames()
    }

    @Synchronized
    override fun write(b: ByteArray, off: Int, len: Int) {
        if (off < 0 || len < 0 || off > b.size - len) {
            throw IndexOutOfBoundsException()
        }
        if (len == 0) return
        buf.write(b, off, len)
        drainFrames()
    }

    @Synchronized
    override fun flush() {
        delegate.flush()
    }

    @Synchronized
    override fun close() {
        delegate.close()
    }

    private fun drainFrames() {
        while (true) {
            val bytes = buf.toByteArray()
            if (bytes.isEmpty()) return
            val sepIdx = findHeaderSeparator(bytes)
            if (sepIdx < 0) {
                if (bytes.size > 16384) {
                    delegate.write(bytes)
                    delegate.flush()
                    buf.reset()
                }
                return
            }
            val header = String(bytes, 0, sepIdx, StandardCharsets.US_ASCII)
            val contentLength = parseContentLength(header)
            if (contentLength == null || contentLength < 0) {
                delegate.write(bytes)
                delegate.flush()
                buf.reset()
                return
            }
            val bodyStart = sepIdx + 4
            val frameEnd = bodyStart + contentLength
            if (bytes.size < frameEnd) return
            val body = String(bytes, bodyStart, contentLength, StandardCharsets.UTF_8)
            buf.reset()
            if (bytes.size > frameEnd) {
                buf.write(bytes, frameEnd, bytes.size - frameEnd)
            }
            if (isManual()) {
                val obj = runCatching { JsonParser.parseString(body).asJsonObject }.getOrNull()
                if (obj != null && !obj.has("id")) {
                    val method = obj.str("method")
                    if (method in GATED_MANUAL_METHODS) {
                        if (method in DIRTY_MANUAL_METHODS) {
                            runCatching { onManualDirty() }
                        }
                        continue
                    }
                }
            }
            delegate.write(bytes, 0, frameEnd)
            delegate.flush()
        }
    }

    private fun findHeaderSeparator(bytes: ByteArray): Int {
        for (i in 0..bytes.size - 4) {
            if (bytes[i] == 0x0D.toByte() &&
                bytes[i + 1] == 0x0A.toByte() &&
                bytes[i + 2] == 0x0D.toByte() &&
                bytes[i + 3] == 0x0A.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun parseContentLength(header: String): Int? {
        for (line in header.split("\r\n", "\n")) {
            val colon = line.indexOf(':')
            if (colon > 0 && line.substring(0, colon).trim().equals("Content-Length", ignoreCase = true)) {
                return line.substring(colon + 1).trim().toIntOrNull()
            }
        }
        return null
    }

    companion object {
        private val GATED_MANUAL_METHODS = setOf(
            "textDocument/didOpen",
            "textDocument/didChange",
            "textDocument/didSave",
            "textDocument/didClose",
            "workspace/didChangeWatchedFiles",
        )
        private val DIRTY_MANUAL_METHODS = setOf(
            "textDocument/didChange",
            "textDocument/didSave",
        )
    }
}

internal fun formatCompactCount(n: Int): String = when {
    n >= 10_000 -> "${Math.round(n / 1000.0)}k"
    n >= 1_000 -> "%.1fk".format(java.util.Locale.ROOT, n / 1000.0)
    else -> n.toString()
}

internal fun sortStatuses(list: List<JsonObject>, workspaceRoot: String = ""): List<JsonObject> {
    val normWs = workspaceRoot.replace('\\', '/').trimEnd('/').lowercase()
    fun rank(st: JsonObject): Int {
        val root = st.str("root").replace('\\', '/').trimEnd('/').lowercase()
        val isPrimary = normWs.isNotEmpty() && root == normWs
        val worktree = st.get("isWorktree")?.asBoolean == true || isEphemeralWorktreePath(root)
        return when {
            isPrimary -> 0
            !worktree -> 1
            else -> 2
        }
    }
    return list.sortedWith(compareBy<JsonObject> { rank(it) }.thenBy { it.str("root").lowercase() })
}

internal fun formatRepoLabels(statuses: List<JsonObject>): Map<String, String> {
    if (statuses.isEmpty()) return emptyMap()
    val orgs = statuses.mapNotNull { it.obj("repo")?.str("org")?.takeIf(String::isNotEmpty) }.toSet()
    val sharedOrg = orgs.size == 1
    val slugCounts = statuses.groupingBy { st ->
        val repo = st.obj("repo")
        val org = repo?.str("org").orEmpty()
        val name = repo?.str("repo").orEmpty()
        if (sharedOrg && name.isNotEmpty()) name
        else if (org.isNotEmpty() && name.isNotEmpty()) "$org/$name"
        else st.str("root").split('/', '\\').lastOrNull { it.isNotEmpty() }.orEmpty()
    }.eachCount()

    return statuses.associate { st ->
        val root = st.str("root")
        val repo = st.obj("repo")
        val org = repo?.str("org").orEmpty()
        val name = repo?.str("repo").orEmpty()
        val base = if (sharedOrg && name.isNotEmpty()) name
        else if (org.isNotEmpty() && name.isNotEmpty()) "$org/$name"
        else root.split('/', '\\').lastOrNull { it.isNotEmpty() } ?: root
        val duplicate = (slugCounts[base] ?: 0) > 1
        val branch = st.obj("snapshot")?.str("ref")?.takeIf { it.isNotEmpty() }
            ?: st.obj("gate")?.str("branch")?.takeIf { it.isNotEmpty() }
        val suffix = root.split('/', '\\').lastOrNull { it.isNotEmpty() }.orEmpty()
        val label = if (duplicate) {
            listOfNotNull(branch, suffix.takeIf { it != name }).joinToString(" · ").let {
                if (it.isNotEmpty()) "$base ($it)" else base
            }
        } else {
            base
        }
        root to label
    }
}

fun JsonObject.str(key: String): String = get(key)?.takeIf { it.isJsonPrimitive }?.asString.orEmpty()

fun JsonObject.obj(key: String): JsonObject? = get(key)?.takeIf { it.isJsonObject }?.asJsonObject

internal fun concernLabel(raw: String): String = when (raw.trim().lowercase(Locale.ROOT)) {
    "security" -> "Security"
    "reliability" -> "Reliability"
    "performance" -> "Performance"
    "maintainability" -> "Maintainability"
    else -> ""
}

internal fun migrateLegacyFilterQuery(query: String): String =
    query.trim()
        .split(Regex("\\s+"))
        .filter { it.isNotEmpty() }
        .joinToString(" ") { tok ->
            if (tok.equals("category:security", ignoreCase = true)) "concern:security" else tok
        }

internal data class FilteredFindingsSummary(
    val findings: List<JsonObject>,
    val totalCount: Int,
    val hiddenBlockerCount: Int,
    val concernCounts: Map<String, Int>,
)

internal fun filterFindingsWithCounts(
    allFindings: List<JsonObject>,
    activeTab: String,
    showSuppressed: Boolean,
    query: String,
    activeFile: String? = null,
    presetQuery: JsonObject? = null,
): FilteredFindingsSummary {
    val concernCounts = linkedMapOf<String, Int>()
    for (f in allFindings) {
        val c = f.str("concern").lowercase(Locale.ROOT)
        if (c.isNotEmpty()) {
            concernCounts[c] = (concernCounts[c] ?: 0) + 1
        }
    }

    val normalized = migrateLegacyFilterQuery(query)
    val tokens = if (normalized.isEmpty()) emptyList() else normalized.split(Regex("\\s+"))
    val freeText = mutableListOf<String>()
    val requiredConcerns = mutableSetOf<String>()
    val requiredTags = mutableSetOf<String>()
    val requiredCategories = mutableSetOf<String>()
    val requiredTypes = mutableSetOf<String>()
    val requiredSeverities = mutableSetOf<String>()

    for (tok in tokens) {
        val colon = tok.indexOf(':')
        if (colon > 0) {
            val k = tok.substring(0, colon).lowercase(Locale.ROOT)
            val v = tok.substring(colon + 1).lowercase(Locale.ROOT)
            when (k) {
                "concern" -> requiredConcerns += v
                "tag" -> requiredTags += v
                "category" -> requiredCategories += v
                "type" -> requiredTypes += v
                "severity" -> requiredSeverities += v
                else -> freeText += tok.lowercase(Locale.ROOT)
            }
        } else {
            freeText += tok.lowercase(Locale.ROOT)
        }
    }

    val presetSev = presetQuery?.getAsJsonArray("severity")?.map { it.asString.lowercase(Locale.ROOT) }?.toSet().orEmpty()
    val presetCat = presetQuery?.getAsJsonArray("category")?.map { it.asString.lowercase(Locale.ROOT) }?.toSet().orEmpty()
    val presetKev = presetQuery?.get("kev")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
    val presetFix = presetQuery?.get("fixAvailable")?.takeIf { it.isJsonPrimitive }?.asBoolean == true

    val kept = mutableListOf<JsonObject>()
    var hiddenBlockers = 0

    for (f in allFindings) {
        val sev = f.str("severity").lowercase(Locale.ROOT)
        val cat = f.str("category").lowercase(Locale.ROOT)
        val typ = f.str("type").lowercase(Locale.ROOT)
        val concern = f.str("concern").lowercase(Locale.ROOT)
        val tags = f.getAsJsonArray("tags")?.mapNotNull { it.takeIf { p -> p.isJsonPrimitive }?.asString?.lowercase(Locale.ROOT) }?.toSet().orEmpty()
        val suppressed = f.str("status") == "suppressed" || f.get("accepted")?.asBoolean == true

        var match = when (activeTab) {
            "high" -> !suppressed && sev in setOf("critical", "high")
            "secrets" -> !suppressed && cat == "secret"
            "suppressed" -> suppressed
            else -> showSuppressed || !suppressed
        }
        if (match && activeFile != null) {
            val uriPath = runCatching { java.net.URI(f.str("uri")).path }.getOrDefault(f.str("path")).replace('\\', '/').lowercase(Locale.ROOT)
            match = uriPath == activeFile || (f.str("path").isNotEmpty() && activeFile.endsWith("/" + f.str("path").replace('\\', '/').lowercase(Locale.ROOT)))
        }
        if (match && presetKev) match = f.get("kev")?.asBoolean == true
        if (match && presetFix) match = f.get("fixAvailable")?.asBoolean == true
        if (match && presetSev.isNotEmpty()) match = sev in presetSev
        if (match && presetCat.isNotEmpty()) match = cat in presetCat
        if (match && requiredConcerns.isNotEmpty()) match = concern in requiredConcerns
        if (match && requiredTags.isNotEmpty()) match = requiredTags.all { it in tags }
        if (match && requiredCategories.isNotEmpty()) match = cat in requiredCategories
        if (match && requiredTypes.isNotEmpty()) match = typ in requiredTypes
        if (match && requiredSeverities.isNotEmpty()) match = sev in requiredSeverities
        if (match && freeText.isNotEmpty()) {
            val hay = listOf(f.str("title"), f.str("rule"), f.str("ruleId"), f.str("path"), f.str("component"), concern, tags.joinToString(" ")).joinToString(" ").lowercase(Locale.ROOT)
            match = freeText.all { hay.contains(it) }
        }

        if (match) {
            kept += f
        } else if (!suppressed && sev in setOf("critical", "high", "error")) {
            hiddenBlockers++
        }
    }

    return FilteredFindingsSummary(
        findings = kept,
        totalCount = allFindings.size,
        hiddenBlockerCount = hiddenBlockers,
        concernCounts = concernCounts,
    )
}
