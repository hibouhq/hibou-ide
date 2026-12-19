package com.hibouhq.hibou.ide

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.intellij.icons.AllIcons
import com.intellij.ide.BrowserUtil
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.actionSystem.impl.SimpleDataContext
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.editor.EditorFactory
import com.intellij.openapi.editor.event.DocumentEvent
import com.intellij.openapi.editor.event.DocumentListener
import com.intellij.openapi.editor.markup.HighlighterLayer
import com.intellij.openapi.editor.markup.HighlighterTargetArea
import com.intellij.openapi.editor.markup.LineMarkerRendererEx
import com.intellij.openapi.editor.markup.RangeHighlighter
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.fileEditor.FileEditorManagerEvent
import com.intellij.openapi.fileEditor.FileEditorManagerListener
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.ui.popup.JBPopupFactory
import com.intellij.openapi.util.Key
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.wm.StatusBar
import com.intellij.openapi.wm.StatusBarWidget
import com.intellij.openapi.wm.StatusBarWidgetFactory
import com.intellij.openapi.wm.ToolWindow
import com.intellij.openapi.wm.ToolWindowFactory
import com.intellij.ui.ColoredListCellRenderer
import com.intellij.ui.JBColor
import com.intellij.ui.SearchTextField
import com.intellij.ui.SimpleTextAttributes
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBList
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.content.ContentFactory
import com.intellij.util.Consumer
import com.intellij.util.ui.JBUI
import com.redhat.devtools.lsp4ij.LSPIJUtils
import java.awt.BorderLayout
import java.awt.CardLayout
import java.awt.Color
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Graphics
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Rectangle
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.BoxLayout
import javax.swing.ButtonGroup
import javax.swing.DefaultComboBoxModel
import javax.swing.DefaultListModel
import javax.swing.JButton
import javax.swing.JList
import javax.swing.JPanel
import javax.swing.JToggleButton
import javax.swing.ListSelectionModel
import javax.swing.SwingConstants
import javax.swing.Timer
import javax.swing.event.DocumentEvent as SwingDocumentEvent
import javax.swing.event.DocumentListener as SwingDocumentListener

private val severityOrder = listOf("critical", "high", "medium", "low", "info", "unknown")

private val builtinPresets = listOf(
    PresetItem("builtin:all", "All Open Findings", "builtin", JsonObject()),
    PresetItem("builtin:crit-high", "Critical & High", "builtin", JsonObject().apply {
        add("severity", JsonArray().apply { add("critical"); add("high") })
    }),
    PresetItem("builtin:secrets", "Secrets", "builtin", JsonObject().apply {
        add("category", JsonArray().apply { add("secret") })
    }),
    PresetItem("builtin:kev", "KEV Exploitable", "builtin", JsonObject().apply {
        addProperty("kev", true)
    }),
    PresetItem("builtin:fix", "Fix Available", "builtin", JsonObject().apply {
        addProperty("fixAvailable", true)
    }),
    PresetItem("builtin:sast", "SAST", "builtin", JsonObject().apply {
        add("category", JsonArray().apply { add("sast") })
    }),
    PresetItem("builtin:sca", "Dependencies", "builtin", JsonObject().apply {
        add("category", JsonArray().apply { add("sca") })
    }),
    PresetItem("builtin:iac", "IaC", "builtin", JsonObject().apply {
        add("category", JsonArray().apply { add("iac") })
    }),
)

private data class PresetItem(
    val id: String,
    val name: String,
    val scope: String, // builtin | org | user | local
    val query: JsonObject,
) {
    override fun toString(): String = when (scope) {
        "org" -> "$name [Team]"
        "user" -> "$name [Personal]"
        "local" -> "$name [Local]"
        else -> name
    }
}

private data class RepoChoice(val root: String, val label: String) {
    override fun toString(): String = label
}

private data class FindingRow(
    val header: String? = null,
    val count: Int = 0,
    val finding: JsonObject? = null,
)

/** "1 critical · 2 high" for the severities present. */
internal fun countsLabel(counts: JsonObject?): String {
    if (counts == null) return ""
    val parts = severityOrder.mapNotNull { s -> counts.get(s)?.asInt?.takeIf { it > 0 }?.let { "${formatCompactCount(it)} $s" } }
    return if (parts.isEmpty()) "no open findings" else parts.take(2).joinToString(" · ") + if (parts.size > 2) " …" else ""
}

internal fun statusText(st: JsonObject?): String {
    if (st == null) return "hibou"
    val state = st.str("state")
    val mode = st.str("mode")
    val hasLocal = st.obj("local") != null
    val localSuffix = if (hasLocal && mode != "local") " (local: ${countsLabel(st.obj("counts"))})" else ""
    return when (state) {
        "" -> "hibou"
        "unset" -> "hibou: choose mode"
        "setupNeeded" -> "hibou: setup fouine"
        "noWorkspace" -> "hibou: open folder"
        "untrusted" -> "hibou: trust project"
        "unconfigured" -> "hibou: set server"
        "signedOut" -> "hibou: sign in$localSuffix"
        "untracked" -> "hibou: not tracked$localSuffix"
        "noSnapshot" -> "hibou: no scan$localSuffix"
        "error" -> "hibou: error$localSuffix"
        else -> buildString {
            append(if (mode == "local") "hibou (local): " else "hibou: ")
            if (mode == "local" && st.obj("local")?.get("scanning")?.asBoolean == true) {
                append("scanning…")
            } else {
                append(countsLabel(st.obj("counts")))
            }
            st.obj("gate")?.let { g ->
                append(" · gate ")
                append(if (g.str("state") == "pending") "pending" else if (g.get("passed")?.asBoolean == true) "✓" else "✗")
            }
        }
    }
}

class HibouStatusWidgetFactory : StatusBarWidgetFactory {
    override fun getId() = "hibou.status"
    override fun getDisplayName() = "hibou"
    override fun createWidget(project: Project): StatusBarWidget = HibouStatusWidget(project)
}

class HibouStatusWidget(private val project: Project) : StatusBarWidget, StatusBarWidget.TextPresentation {
    private var bar: StatusBar? = null

    override fun ID() = "hibou.status"

    override fun install(statusBar: StatusBar) {
        bar = statusBar
        project.messageBus.connect(this).subscribe(HibouStatusListener.TOPIC, HibouStatusListener { update() })
        project.messageBus.connect(this).subscribe(FileEditorManagerListener.FILE_EDITOR_MANAGER, object : FileEditorManagerListener {
            override fun selectionChanged(event: FileEditorManagerEvent) = update()
        })
        HibouProjectService.get(project).reloadStatus()
    }

    private fun current(): JsonObject? =
        HibouProjectService.get(project).statusFor(FileEditorManager.getInstance(project).selectedFiles.firstOrNull()?.path)

    private fun update() = ApplicationManager.getApplication().invokeLater { bar?.updateWidget(ID()) }

    override fun getPresentation(): StatusBarWidget.WidgetPresentation = this
    override fun getText(): String = statusText(current())
    override fun getAlignment(): Float = 0f
    override fun getTooltipText(): String = current()?.let { st ->
        val svc = HibouProjectService.get(project)
        listOfNotNull(
            st.str("message").takeIf { it.isNotEmpty() },
            st.obj("repo")?.let { "Repository: ${it.str("org")}/${it.str("repo")}" },
            localMetaLabel(st).takeIf { it.isNotEmpty() },
            if (svc.rescanMode() == "manual" && svc.manualDirty) "Manual mode: files changed since last scan (rescan needed)" else null,
            st.obj("snapshot")?.let {
                if (it.get("atHead")?.asBoolean == true) "Scan of this commit"
                else "Scan of ancestor ${it.str("commit").take(8)} on ${it.str("ref")}"
            },
            st.obj("gate")?.let { "PR #${it.str("pr")}: gate ${it.str("state")}" },
            st.str("user").takeIf { it.isNotEmpty() }?.let { "Signed in as $it" },
        ).joinToString("\n")
    } ?: "hibou"

    override fun getClickConsumer(): Consumer<MouseEvent> = Consumer { e ->
        val group = ActionManager.getInstance().getAction("hibou.Menu") as DefaultActionGroup
        val dataContext = SimpleDataContext.getProjectContext(project)
        JBPopupFactory.getInstance()
            .createActionGroupPopup("hibou", group, dataContext, JBPopupFactory.ActionSelectionAid.SPEEDSEARCH, true)
            .showUnderneathOf(e.component)
    }

    override fun dispose() {
        bar = null
    }
}

/** The Findings tool window: Welcome onboarding, Local/Connected overview, presets, filters, and grouped findings. */
class HibouToolWindowFactory : ToolWindowFactory, DumbAware {
    override fun createToolWindowContent(project: Project, toolWindow: ToolWindow) {
        val service = HibouProjectService.get(project)
        val cards = CardLayout()
        val rootPanel = JPanel(cards)

        // 1. Welcome card (first-run / unset mode)
        val welcomeCard = JPanel(GridBagLayout()).apply {
            val inner = JPanel().apply {
                layout = BoxLayout(this, BoxLayout.Y_AXIS)
                border = JBUI.Borders.empty(16)
                val title = JBLabel("hibou Security", SwingConstants.LEFT).apply {
                    font = font.deriveFont(Font.BOLD, font.size2D + 3f)
                }
                val subtitle = JBLabel("<html>Choose how to scan this workspace:<br/>• <b>Connect to Hibou</b> for central SCA/SAST/secrets snapshots, PR gates, and triage.<br/>• <b>Scan Locally</b> with Fouine right away — zero server required, nothing leaves your machine.</html>").apply {
                    border = JBUI.Borders.empty(8, 0, 12, 0)
                }
                val buttons = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0)).apply {
                    add(JButton("Connect to Hibou").apply { addActionListener { ConnectAction.run(project) } })
                    add(JButton("Scan Locally").apply { addActionListener { ScanLocallyAction.run(project) } })
                }
                add(title)
                add(subtitle)
                add(buttons)
            }
            add(inner, GridBagConstraints())
        }

        // 2. State / Setup / Untrusted / Error card
        val stateTitle = JBLabel().apply { font = font.deriveFont(Font.BOLD) }
        val stateMessage = JBLabel()
        val stateButtons = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        val stateCard = JPanel(GridBagLayout()).apply {
            val box = JPanel().apply {
                layout = BoxLayout(this, BoxLayout.Y_AXIS)
                border = JBUI.Borders.empty(16)
                add(stateTitle)
                add(stateMessage.apply { border = JBUI.Borders.empty(6, 0, 10, 0) })
                add(stateButtons)
            }
            add(box, GridBagConstraints())
        }

        // 3. Findings card
        var selectedRoot: String = ""
        var activeTab: String = "all" // all | high | secrets | suppressed
        var groupBy: String = "file" // file | severity | rule
        var viewScope: String = "workspace" // changes | workspace | file
        var diffScope: String = HibouSettings.get().effectivePreCommitScope()
        var remoteFindings: List<JsonObject> = emptyList()
        var reportedTotalCount: Int? = null
        var reportedHiddenBlockers: Int? = null
        var changesResult: JsonObject? = null
        var changesRequestSeq = 0L
        var teamUserPresets: List<PresetItem> = emptyList()
        var currentPresetQuery: JsonObject = JsonObject()
        var renderedStatusVersion = -1L

        val bannerPanel = JPanel(BorderLayout(8, 0)).apply {
            border = JBUI.Borders.empty(6, 10)
            background = JBColor(Color(235, 243, 255), Color(38, 50, 68))
            isVisible = false
        }
        val bannerText = JBLabel()
        val bannerActionBtn = JButton("Sign In")
        bannerPanel.add(bannerText, BorderLayout.CENTER)
        bannerPanel.add(bannerActionBtn, BorderLayout.EAST)

        val repoModel = DefaultComboBoxModel<RepoChoice>()
        val repoCombo = ComboBox(repoModel).apply {
            maximumSize = Dimension(260, 28)
            accessibleContext.accessibleName = "Repository selector"
        }
        val summaryLabel = JBLabel("hibou")
        val metaLabel = JBLabel().apply {
            foreground = JBColor.GRAY
            font = font.deriveFont((font.size2D - 1f).coerceAtLeast(10f))
            isVisible = false
        }
        val autoBtn = JToggleButton("Auto").apply {
            toolTipText = "Automatically rescan on edits and saves"
        }
        val manualBtn = JToggleButton("Manual").apply {
            toolTipText = "Only rescan when you click Rescan"
        }
        ButtonGroup().apply {
            add(autoBtn)
            add(manualBtn)
        }
        val staleLabel = JBLabel("Outdated", AllIcons.General.Warning, SwingConstants.LEFT).apply {
            foreground = JBColor(Color(154, 103, 0), Color(224, 175, 74))
            toolTipText = "Files changed since last scan"
            isVisible = false
        }
        val rescanBtn = JButton("Rescan", AllIcons.Actions.Refresh).apply {
            toolTipText = "Rescan workspace now"
        }
        val rescanBaseFont = rescanBtn.font

        val searchField = SearchTextField(false).apply {
            textEditor.accessibleContext.accessibleName = "Filter findings"
            textEditor.accessibleContext.accessibleDescription = "Supports concern:, tag:, category:, type:, severity:, and free-text search"
        }
        val tabCombo = ComboBox(arrayOf("All", "Critical & High", "Secrets", "Suppressed")).apply {
            accessibleContext.accessibleName = "Finding category filter"
        }
        val groupCombo = ComboBox(arrayOf("Group: File", "Group: Severity", "Group: Rule")).apply {
            accessibleContext.accessibleName = "Group findings by"
        }
        val presetsBtn = JButton("Presets ▾").apply {
            accessibleContext.accessibleName = "Filter presets"
        }
        val disclosurePanel = JPanel(FlowLayout(FlowLayout.LEFT, 8, 2)).apply {
            border = JBUI.Borders.empty(2, 8)
            isVisible = false
        }
        val disclosureLabel = JBLabel()
        val clearFilterBtn = JButton("Show all").apply {
            accessibleContext.accessibleName = "Clear active filters and show all findings"
        }
        disclosurePanel.add(disclosureLabel)
        disclosurePanel.add(clearFilterBtn)
        val changesScopeBtn = JToggleButton("Changes")
        val workspaceScopeBtn = JToggleButton("Workspace", true)
        val currentFileScopeBtn = JToggleButton("Current File")
        ButtonGroup().apply {
            add(changesScopeBtn)
            add(workspaceScopeBtn)
            add(currentFileScopeBtn)
        }
        val diffScopeCombo = ComboBox(arrayOf("Uncommitted", "Staged", "Branch")).apply {
            selectedIndex = when (diffScope) {
                "staged" -> 1
                "branch" -> 2
                else -> 0
            }
            isVisible = false
        }
        val refreshChangesBtn = JButton(AllIcons.Actions.Refresh).apply {
            toolTipText = "Refresh pre-commit changes"
            isVisible = false
        }

        val listModel = DefaultListModel<FindingRow>()
        val list = JBList(listModel).apply {
            selectionMode = ListSelectionModel.SINGLE_SELECTION
            accessibleContext.accessibleName = "Hibou security findings"
            emptyText.text = "No open findings."
            cellRenderer = object : ColoredListCellRenderer<FindingRow>() {
                override fun customizeCellRenderer(
                    list: JList<out FindingRow>,
                    row: FindingRow,
                    index: Int,
                    selected: Boolean,
                    focus: Boolean,
                ) {
                    val header = row.header
                    if (header != null) {
                        icon = AllIcons.Nodes.Folder
                        append(header, SimpleTextAttributes.REGULAR_BOLD_ATTRIBUTES)
                        append("  (${formatCompactCount(row.count)})", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                        return
                    }
                    val f = row.finding ?: return
                    val suppressed = f.str("status") == "suppressed" || f.get("accepted")?.asBoolean == true
                    icon = when {
                        suppressed -> AllIcons.RunConfigurations.TestIgnored
                        f.str("severity") in setOf("critical", "high") -> AllIcons.General.Error
                        f.str("severity") == "medium" -> AllIcons.General.Warning
                        else -> AllIcons.General.Information
                    }
                    append(f.str("title").ifEmpty { f.str("rule").ifEmpty { f.str("ruleId") } })
                    val where = f.str("path").ifEmpty { f.str("baselinePath").ifEmpty { f.str("component") } }
                    val line = f.obj("range")?.obj("start")?.get("line")?.asInt
                        ?: f.obj("baselineRange")?.obj("start")?.get("line")?.asInt
                    if (where.isNotEmpty()) {
                        append("  $where${if (line != null && (f.str("uri").isNotEmpty() || viewScope == "changes")) ":${line + 1}" else ""}", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                    }
                    if (f.str("provenance") == "local") {
                        append("  [Local]", SimpleTextAttributes.REGULAR_ITALIC_ATTRIBUTES)
                    }
                    val cLabel = concernLabel(f.str("concern"))
                    if (cLabel.isNotEmpty()) {
                        append("  [$cLabel]", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                    }
                    val tags = f.getAsJsonArray("tags")?.mapNotNull { it.takeIf { p -> p.isJsonPrimitive }?.asString }?.take(2).orEmpty()
                    if (tags.isNotEmpty()) {
                        append("  ${tags.joinToString(" ") { "#$it" }}", SimpleTextAttributes.GRAYED_ITALIC_ATTRIBUTES)
                    }
                    if (f.get("verified")?.asBoolean == true) {
                        append("  [Verified Live]", SimpleTextAttributes.ERROR_ATTRIBUTES)
                    }
                    if (f.get("edited")?.asBoolean == true) {
                        append("  changed since scan", SimpleTextAttributes.GRAYED_ITALIC_ATTRIBUTES)
                    }
                    val hops = f.getAsJsonArray("codeFlow")?.size() ?: 0
                    if (hops > 0) {
                        append("  [$hops flow step${if (hops == 1) "" else "s"}]", SimpleTextAttributes.GRAYED_ATTRIBUTES)
                    }
                }
            }
        }

        val detailBanner = JPanel(FlowLayout(FlowLayout.LEFT, 8, 2)).apply {
            isVisible = false
        }

        fun updateDetail(finding: JsonObject?) {
            detailBanner.removeAll()
            if (finding == null) {
                detailBanner.isVisible = false
                detailBanner.revalidate()
                return
            }
            val metaParts = mutableListOf<String>()
            finding.get("cvss")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { it.isNotEmpty() }?.let { metaParts += "CVSS $it" }
            finding.get("epss")?.takeIf { it.isJsonPrimitive }?.asDouble?.let { metaParts += "EPSS ${(it * 100).let { p -> "%.1f%%".format(java.util.Locale.ROOT, p) }}" }
            val advisory = finding.str("advisoryId")
            if (advisory.isNotEmpty() && !isRawUuid(advisory)) metaParts += advisory
            if (metaParts.isNotEmpty()) {
                detailBanner.add(JBLabel(metaParts.joinToString(" · ")))
            }
            val flow = finding.getAsJsonArray("codeFlow")
            if (flow != null && flow.size() > 0) {
                flow.forEachIndexed { idx, el ->
                    val step = el.asJsonObject
                    val uri = step.str("uri")
                    val path = step.str("path").ifEmpty { uri.substringAfterLast('/') }
                    val line = step.obj("range")?.obj("start")?.get("line")?.asInt ?: 0
                    val btn = JButton("${idx + 1}. $path:${line + 1}").apply {
                        isBorderPainted = false
                        isContentAreaFilled = false
                        addActionListener {
                            val file = LSPIJUtils.findResourceFor(uri) ?: return@addActionListener
                            OpenFileDescriptor(project, file, line, 0).navigate(true)
                        }
                    }
                    detailBanner.add(btn)
                }
            }
            detailBanner.isVisible = detailBanner.componentCount > 0
            detailBanner.revalidate()
            detailBanner.repaint()
        }

        fun updateScopeControls() {
            val isChanges = viewScope == "changes"
            searchField.isVisible = !isChanges
            tabCombo.isVisible = !isChanges
            groupCombo.isVisible = !isChanges
            presetsBtn.isVisible = !isChanges
            diffScopeCombo.isVisible = isChanges
            refreshChangesBtn.isVisible = isChanges
        }

        fun rebuildChangesList() {
            listModel.clear()
            detailBanner.removeAll()
            val res = changesResult
            if (res == null) {
                list.emptyText.text = "Checking local changes…"
                detailBanner.isVisible = false
                detailBanner.revalidate()
                return
            }

            val domains = res.getAsJsonArray("domains")?.mapNotNull { el ->
                val o = el.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
                val dom = o.str("domain")
                val state = o.str("state")
                if (dom == "licenses" && state == "not_evaluated") return@mapNotNull null
                val label = when (dom) {
                    "code" -> "Code"
                    "iac" -> "IaC"
                    "secrets" -> "Secrets"
                    "dependencies" -> "Deps"
                    "licenses" -> "Licenses"
                    else -> dom
                }
                val badge = when (state) {
                    "added" -> "+${o.get("added")?.asInt ?: 0}"
                    "fixed" -> "✓${o.get("fixed")?.asInt ?: 0}"
                    "unverified" -> "~unverified"
                    "not_evaluated" -> "n/a"
                    "stale" -> "outdated"
                    else -> "✓"
                }
                "$label: $badge"
            }.orEmpty()
            val baseRef = res.str("baseRef").ifEmpty { "HEAD" }
            val baseCommit = res.str("baseCommit").take(7)
            val baseLabel = if (baseCommit.isNotEmpty() && baseCommit != baseRef) "$baseRef ($baseCommit)" else baseRef
            detailBanner.add(JBLabel("vs $baseLabel"))
            if (domains.isNotEmpty()) {
                detailBanner.add(JBLabel(domains.joinToString("  ·  ")))
            }
            if (res.get("configModified")?.takeIf { it.isJsonPrimitive }?.asBoolean == true) {
                detailBanner.add(JBLabel("⚠ Security config modified — excluded findings marked unverified", AllIcons.General.Warning, SwingConstants.LEFT))
            }
            if (res.get("truncated")?.takeIf { it.isJsonPrimitive }?.asBoolean == true) {
                detailBanner.add(JBLabel("Diff exceeds 200 files / 8 MiB — showing prioritized subset"))
            }
            detailBanner.isVisible = detailBanner.componentCount > 0
            detailBanner.revalidate()
            detailBanner.repaint()

            val added = res.getAsJsonArray("added")?.mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject }.orEmpty()
            val fixed = res.getAsJsonArray("fixed")?.mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject }.orEmpty()
            val unverified = res.getAsJsonArray("unverified")?.mapNotNull { it.takeIf { e -> e.isJsonObject }?.asJsonObject }.orEmpty()

            if (added.isEmpty() && fixed.isEmpty() && unverified.isEmpty()) {
                val resScope = res.str("scope").ifEmpty { diffScope }
                val changedFiles = res.get("changedFiles")?.takeIf { it.isJsonPrimitive }?.asInt ?: 0
                val unstagedFiles = res.get("unstagedFiles")?.takeIf { it.isJsonPrimitive }?.asInt ?: 0
                list.emptyText.text = when {
                    resScope == "staged" && changedFiles == 0 && unstagedFiles > 0 ->
                        "Nothing staged yet ($unstagedFiles unstaged ${if (unstagedFiles == 1) "file" else "files"})"
                    resScope == "staged" && changedFiles == 0 ->
                        "Nothing staged yet"
                    else ->
                        "✓ Clean ($changedFiles changed ${if (changedFiles == 1) "file" else "files"})"
                }
                return
            }

            if (added.isNotEmpty()) {
                listModel.addElement(FindingRow(header = "Added", count = added.size))
                added.forEach { listModel.addElement(FindingRow(finding = it)) }
            }
            if (fixed.isNotEmpty()) {
                listModel.addElement(FindingRow(header = "Fixed locally", count = fixed.size))
                fixed.forEach { listModel.addElement(FindingRow(finding = it)) }
            }
            if (unverified.isNotEmpty()) {
                listModel.addElement(FindingRow(header = "Changed, unverified", count = unverified.size))
                unverified.forEach { listModel.addElement(FindingRow(finding = it)) }
            }
        }

        fun fetchChanges() {
            if (viewScope != "changes") return
            val reqSeq = ++changesRequestSeq
            service.fetchChanges(diffScope, root = selectedRoot.ifEmpty { null }).thenAccept { res ->
                ApplicationManager.getApplication().invokeLater {
                    if (project.isDisposed || reqSeq != changesRequestSeq) return@invokeLater
                    changesResult = res
                    if (viewScope == "changes") {
                        rebuildChangesList()
                    }
                }
            }
        }

        fun rebuildList() {
            if (viewScope == "changes") {
                rebuildChangesList()
                return
            }
            val activeFile = if (viewScope == "file") {
                FileEditorManager.getInstance(project).selectedFiles.firstOrNull()?.path?.replace('\\', '/')?.lowercase()
            } else null
            val summary = filterFindingsWithCounts(
                allFindings = remoteFindings,
                activeTab = activeTab,
                showSuppressed = HibouSettings.get().state.showSuppressed,
                query = searchField.text,
                activeFile = activeFile,
                presetQuery = currentPresetQuery,
            )
            val filtered = summary.findings
            val totalCount = reportedTotalCount ?: summary.totalCount
            val hiddenBlockers = reportedHiddenBlockers ?: summary.hiddenBlockerCount
            if (filtered.size < totalCount || hiddenBlockers > 0) {
                val msg = buildString {
                    append("Showing ${filtered.size} of $totalCount")
                    if (hiddenBlockers > 0) {
                        append(" · $hiddenBlockers blocking finding${if (hiddenBlockers == 1) "" else "s"} hidden")
                    }
                }
                disclosureLabel.text = msg
                disclosureLabel.accessibleContext.accessibleName = msg
                disclosurePanel.isVisible = true
            } else {
                disclosurePanel.isVisible = false
            }

            service.activeFindings = remoteFindings
            listModel.clear()
            if (filtered.isEmpty()) {
                val scanning = service.statuses.firstOrNull()?.obj("local")?.get("scanning")?.asBoolean == true
                list.emptyText.text = when {
                    scanning -> "Scanning workspace…"
                    remoteFindings.isEmpty() -> "No open findings."
                    else -> "Nothing matches the filter."
                }
                updateDetail(null)
                return
            }

            val grouped: Map<String, List<JsonObject>> = when (groupBy) {
                "severity" -> filtered.groupBy { it.str("severity").ifEmpty { "unknown" }.replaceFirstChar(Char::uppercase) }
                "rule" -> filtered.groupBy { it.str("rule").ifEmpty { it.str("ruleId").ifEmpty { it.str("title") } } }
                else -> filtered.groupBy { it.str("path").ifEmpty { it.str("component").ifEmpty { "Repository" } } }
            }
            for ((groupKey, items) in grouped) {
                listModel.addElement(FindingRow(header = groupKey, count = items.size))
                for (item in items) {
                    listModel.addElement(FindingRow(finding = item))
                }
            }
        }

        fun fetchFindings() {
            val mode = service.activeMode
            if (mode == "local") {
                val params = JsonObject().apply {
                    if (selectedRoot.isNotEmpty()) addProperty("root", selectedRoot)
                }
                service.server()
                    .thenCompose { it?.fouineFindings(params) ?: java.util.concurrent.CompletableFuture.completedFuture(null) }
                    .thenAccept { res ->
                        ApplicationManager.getApplication().invokeLater {
                            remoteFindings = res?.getAsJsonArray("findings")?.map { it.asJsonObject }.orEmpty()
                            reportedTotalCount = res?.get("totalCount")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
                            reportedHiddenBlockers = res?.get("hiddenBlockerCount")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asInt
                            rebuildList()
                        }
                    }
                return
            }
            val params = JsonObject().apply {
                if (selectedRoot.isNotEmpty()) addProperty("root", selectedRoot)
            }
            service.server()
                .thenCompose { it?.findings(params) ?: java.util.concurrent.CompletableFuture.completedFuture(null) }
                .thenAccept { res ->
                    ApplicationManager.getApplication().invokeLater {
                        remoteFindings = res?.getAsJsonArray("findings")?.map { it.asJsonObject }.orEmpty()
                        rebuildList()
                    }
                }
        }

        fun refreshPresetsMenu() {
            if (!service.isLocalMode() && service.supports("hibou/presets")) {
                val params = JsonObject().apply {
                    if (selectedRoot.isNotEmpty()) addProperty("root", selectedRoot)
                }
                service.server()
                    .thenCompose { it?.presets(params) ?: java.util.concurrent.CompletableFuture.completedFuture(null) }
                    .thenAccept { res ->
                        val items = res?.getAsJsonArray("presets")?.mapNotNull { el ->
                            val o = el.asJsonObject
                            val id = o.str("id")
                            val name = o.str("name")
                            val scope = o.str("scope").ifEmpty { "user" }
                            val q = o.obj("query") ?: JsonObject()
                            if (name.isNotEmpty()) PresetItem(id, name, scope, q) else null
                        }.orEmpty()
                        teamUserPresets = items
                    }
            } else {
                teamUserPresets = emptyList()
            }
        }

        presetsBtn.addActionListener {
            val localPresets = service.localPresets().map { o ->
                PresetItem(o.str("id"), o.str("name"), "local", o.obj("query") ?: JsonObject())
            }
            val allPresets = builtinPresets + teamUserPresets + localPresets
            val options = allPresets.map { it.toString() } + listOf("Save Current Filter as Preset…", "Delete a Saved Preset…")
            JBPopupFactory.getInstance()
                .createPopupChooserBuilder(options)
                .setTitle("Filter Presets")
                .setItemChosenCallback { chosen ->
                    when (chosen) {
                        "Save Current Filter as Preset…" -> {
                            val name = Messages.showInputDialog(project, "Preset name:", "Save Filter Preset", null)?.trim()
                            if (!name.isNullOrEmpty()) {
                                val queryToSave = JsonObject().apply {
                                    when (activeTab) {
                                        "high" -> add("severity", JsonArray().apply { add("critical"); add("high") })
                                        "secrets" -> add("category", JsonArray().apply { add("secret") })
                                    }
                                    if (searchField.text.trim().isNotEmpty()) addProperty("search", searchField.text.trim())
                                }
                                val canRemote = !service.isLocalMode() && service.supports("hibou/presetSave")
                                val scopeChoice = if (canRemote) {
                                    val idx = Messages.showDialog(project, "Where should this preset be saved?", "Save Preset Scope", arrayOf("Local IDE", "Personal (Hibou)", "Team (Org)"), 0, null)
                                    when (idx) {
                                        1 -> "user"
                                        2 -> "org"
                                        0 -> "local"
                                        else -> null
                                    }
                                } else "local"
                                if (scopeChoice == "local") {
                                    service.saveLocalPreset(name, queryToSave)
                                } else if (scopeChoice != null) {
                                    val req = JsonObject().apply {
                                        addProperty("name", name)
                                        addProperty("scope", scopeChoice)
                                        if (selectedRoot.isNotEmpty()) addProperty("root", selectedRoot)
                                        add("query", queryToSave)
                                    }
                                    service.server()
                                        .thenCompose { it?.presetSave(req) ?: java.util.concurrent.CompletableFuture.completedFuture(null) }
                                        .thenAccept { refreshPresetsMenu() }
                                }
                            }
                        }
                        "Delete a Saved Preset…" -> {
                            val deletable = (teamUserPresets + localPresets)
                            if (deletable.isEmpty()) {
                                Messages.showInfoMessage(project, "No saved local or server presets to delete.", "Delete Preset")
                            } else {
                                JBPopupFactory.getInstance()
                                    .createPopupChooserBuilder(deletable)
                                    .setTitle("Select Preset to Delete")
                                    .setItemChosenCallback { target ->
                                        if (target.scope == "local") {
                                            service.deleteLocalPreset(target.id)
                                        } else if (service.supports("hibou/presetDelete")) {
                                            val req = JsonObject().apply {
                                                addProperty("id", target.id)
                                                if (selectedRoot.isNotEmpty()) addProperty("root", selectedRoot)
                                            }
                                            service.server()
                                                .thenCompose { it?.presetDelete(req) ?: java.util.concurrent.CompletableFuture.completedFuture(null) }
                                                .thenAccept { refreshPresetsMenu() }
                                        }
                                    }
                                    .createPopup()
                                    .showUnderneathOf(presetsBtn)
                            }
                        }
                        else -> {
                            val picked = allPresets.firstOrNull { it.toString() == chosen } ?: return@setItemChosenCallback
                            currentPresetQuery = picked.query
                            if (picked.id == "builtin:all") {
                                activeTab = "all"
                                tabCombo.selectedIndex = 0
                                searchField.text = ""
                            } else {
                                val s = picked.query.str("search")
                                if (s.isNotEmpty()) searchField.text = s
                            }
                            rebuildList()
                        }
                    }
                }
                .createPopup()
                .showUnderneathOf(presetsBtn)
        }

        repoCombo.addActionListener {
            val sel = repoCombo.selectedItem as? RepoChoice ?: return@addActionListener
            if (sel.root != selectedRoot) {
                selectedRoot = sel.root
                fetchFindings()
                fetchChanges()
                refreshPresetsMenu()
            }
        }
        tabCombo.addActionListener {
            activeTab = when (tabCombo.selectedIndex) {
                1 -> "high"
                2 -> "secrets"
                3 -> "suppressed"
                else -> "all"
            }
            rebuildList()
        }
        groupCombo.addActionListener {
            groupBy = when (groupCombo.selectedIndex) {
                1 -> "severity"
                2 -> "rule"
                else -> "file"
            }
            rebuildList()
        }
        changesScopeBtn.addActionListener {
            viewScope = "changes"
            updateScopeControls()
            rebuildChangesList()
            fetchChanges()
        }
        workspaceScopeBtn.addActionListener {
            viewScope = "workspace"
            updateScopeControls()
            rebuildList()
        }
        currentFileScopeBtn.addActionListener {
            viewScope = "file"
            updateScopeControls()
            rebuildList()
        }
        diffScopeCombo.addActionListener {
            diffScope = when (diffScopeCombo.selectedIndex) {
                1 -> "staged"
                2 -> "branch"
                else -> "uncommitted"
            }
            fetchChanges()
        }
        refreshChangesBtn.addActionListener { fetchChanges() }
        searchField.addDocumentListener(object : SwingDocumentListener {
            override fun insertUpdate(e: SwingDocumentEvent?) = rebuildList()
            override fun removeUpdate(e: SwingDocumentEvent?) = rebuildList()
            override fun changedUpdate(e: SwingDocumentEvent?) = rebuildList()
        })
        autoBtn.addActionListener { service.setRescanMode("auto") }
        manualBtn.addActionListener { service.setRescanMode("manual") }
        rescanBtn.addActionListener { service.rescan() }
        list.addListSelectionListener {
            if (!it.valueIsAdjusting && viewScope != "changes") {
                updateDetail(list.selectedValue?.finding)
            }
        }
        clearFilterBtn.addActionListener {
            activeTab = "all"
            tabCombo.selectedIndex = 0
            searchField.text = ""
            currentPresetQuery = JsonObject()
            reportedTotalCount = null
            reportedHiddenBlockers = null
            rebuildList()
        }
        list.addKeyListener(object : java.awt.event.KeyAdapter() {
            override fun keyPressed(e: java.awt.event.KeyEvent) {
                if (e.keyCode == java.awt.event.KeyEvent.VK_ENTER || e.keyCode == java.awt.event.KeyEvent.VK_SPACE) {
                    list.selectedValue?.finding?.let {
                        e.consume()
                        openFinding(project, it)
                    }
                }
            }
        })
        list.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                if (e.clickCount == 2) list.selectedValue?.finding?.let { openFinding(project, it) }
            }
        })

        val headerRow = JPanel(BorderLayout(8, 2)).apply {
            border = JBUI.Borders.empty(4, 8)
            val left = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0)).apply {
                add(repoCombo)
                add(summaryLabel)
                add(metaLabel)
            }
            val modeToggle = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0)).apply {
                add(autoBtn)
                add(manualBtn)
            }
            val right = JPanel(FlowLayout(FlowLayout.RIGHT, 6, 0)).apply {
                add(modeToggle)
                add(staleLabel)
                add(rescanBtn)
            }
            add(left, BorderLayout.CENTER)
            add(right, BorderLayout.EAST)
        }
        val scopeToggle = JPanel(FlowLayout(FlowLayout.LEFT, 0, 0)).apply {
            add(changesScopeBtn)
            add(workspaceScopeBtn)
            add(currentFileScopeBtn)
        }
        val filterRow = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2)).apply {
            border = JBUI.Borders.empty(0, 6, 4, 6)
            searchField.preferredSize = Dimension(180, 26)
            add(scopeToggle)
            add(diffScopeCombo)
            add(refreshChangesBtn)
            add(searchField)
            add(tabCombo)
            add(groupCombo)
            add(presetsBtn)
        }
        val topBox = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            add(bannerPanel)
            add(headerRow)
            add(filterRow)
            add(disclosurePanel)
        }
        val findingsCard = JPanel(BorderLayout()).apply {
            add(topBox, BorderLayout.NORTH)
            add(JBScrollPane(list), BorderLayout.CENTER)
            add(detailBanner, BorderLayout.SOUTH)
        }

        rootPanel.add(welcomeCard, "welcome")
        rootPanel.add(stateCard, "state")
        rootPanel.add(findingsCard, "findings")

        val content = ContentFactory.getInstance().createContent(rootPanel, "Findings", false)
        toolWindow.contentManager.addContent(content)

        fun renderStatus() {
            service.consumeRequestedChangesScope()?.let { reqScope ->
                viewScope = "changes"
                diffScope = when (reqScope) {
                    "staged", "branch" -> reqScope
                    else -> "uncommitted"
                }
                changesScopeBtn.isSelected = true
                diffScopeCombo.selectedIndex = when (diffScope) {
                    "staged" -> 1
                    "branch" -> 2
                    else -> 0
                }
                updateScopeControls()
                fetchChanges()
            }

            val isManual = service.rescanMode() == "manual"
            val isStale = isManual && service.manualDirty
            val isRescanning = service.rescanning
            autoBtn.isSelected = !isManual
            manualBtn.isSelected = isManual
            staleLabel.isVisible = isStale && !isRescanning
            if (isRescanning) {
                rescanBtn.text = "Scanning…"
                rescanBtn.isEnabled = false
                rescanBtn.font = rescanBaseFont
                rescanBtn.toolTipText = "Rescanning workspace…"
            } else {
                rescanBtn.text = "Rescan"
                rescanBtn.isEnabled = true
                rescanBtn.font = if (isStale) rescanBaseFont.deriveFont(Font.BOLD) else rescanBaseFont
                rescanBtn.toolTipText = when {
                    isStale -> "Files changed while in Manual mode. Click to rescan now."
                    service.isLocalMode() -> "Rescan workspace now"
                    else -> "Refresh findings & rescan"
                }
            }

            val currentVersion = service.statusVersion
            if (renderedStatusVersion == currentVersion) {
                return
            }
            renderedStatusVersion = currentVersion

            val allStatuses = service.statuses
            val primary = allStatuses.firstOrNull()
            val mode = service.activeMode
            val stState = primary?.str("state").orEmpty()

            if (mode == "unset" || (mode.isEmpty() && stState.isEmpty())) {
                cards.show(rootPanel, "welcome")
                return
            }

            if (stState in setOf("setupNeeded", "untrusted", "noWorkspace", "unconfigured") || (stState == "error" && primary?.obj("local") == null)) {
                stateTitle.text = when (stState) {
                    "setupNeeded" -> "Fouine Setup Required"
                    "untrusted" -> "Project Not Trusted"
                    "unconfigured" -> "Server URL Needed"
                    "noWorkspace" -> "No Project Open"
                    else -> "hibou Language Server Error"
                }
                stateMessage.text = primary?.str("message")?.ifEmpty { "Check settings or logs for details." } ?: ""
                stateButtons.removeAll()
                when (stState) {
                    "setupNeeded" -> {
                        stateButtons.add(JButton("Set Fouine Path…").apply { addActionListener { SetFouinePathAction.ask(project) } })
                        stateButtons.add(JButton("Connect to Hibou").apply { addActionListener { ConnectAction.run(project) } })
                    }
                    "unconfigured" -> {
                        stateButtons.add(JButton("Set Server URL…").apply { addActionListener { SetServerAction.ask(project) } })
                        stateButtons.add(JButton("Scan Locally Instead").apply { addActionListener { ScanLocallyAction.run(project) } })
                    }
                    else -> {
                        stateButtons.add(JButton("Restart Language Server").apply { addActionListener { service.restart() } })
                    }
                }
                stateButtons.revalidate()
                stateButtons.repaint()
                cards.show(rootPanel, "state")
                return
            }

            // Show Findings card (with calm local fallback banner if Connected Mode has local analysis)
            val labels = formatRepoLabels(allStatuses)
            val choices = allStatuses.map { s ->
                val r = s.str("root")
                RepoChoice(r, labels[r] ?: r)
            }
            repoModel.removeAllElements()
            choices.forEach(repoModel::addElement)
            if (choices.isNotEmpty()) {
                val match = choices.firstOrNull { it.root == selectedRoot } ?: choices.first()
                selectedRoot = match.root
                repoCombo.selectedItem = match
            }
            repoCombo.isVisible = choices.isNotEmpty()

            val activeStatus = allStatuses.firstOrNull { it.str("root") == selectedRoot } ?: primary
            val hasLocalFallback = activeStatus?.obj("local") != null && activeStatus.str("mode") != "local" && activeStatus.str("state") in setOf("signedOut", "untracked", "noSnapshot", "error")
            if (hasLocalFallback) {
                bannerPanel.isVisible = true
                when (activeStatus?.str("state")) {
                    "signedOut" -> {
                        bannerText.text = "Showing local Fouine findings — sign in to view central scans & PR gates."
                        bannerActionBtn.isVisible = true
                        bannerActionBtn.text = "Sign In"
                        bannerActionBtn.actionListeners.forEach(bannerActionBtn::removeActionListener)
                        bannerActionBtn.addActionListener {
                            ServerUrl.resolve()?.let { srv -> ApplicationManager.getApplication().executeOnPooledThread { SignInAction.signIn(project, srv) } }
                        }
                    }
                    "untracked" -> {
                        bannerText.text = "Showing local Fouine findings — repository is not onboarded on Hibou."
                        bannerActionBtn.isVisible = false
                    }
                    "noSnapshot" -> {
                        bannerText.text = "Showing local Fouine findings — waiting for first server scan."
                        bannerActionBtn.isVisible = false
                    }
                    else -> {
                        bannerText.text = "Showing local Fouine findings (offline / server unreachable)."
                        bannerActionBtn.isVisible = false
                    }
                }
            } else {
                bannerPanel.isVisible = false
            }

            summaryLabel.text = statusText(activeStatus)
            val meta = localMetaLabel(activeStatus)
            metaLabel.text = meta
            metaLabel.isVisible = meta.isNotEmpty()
            cards.show(rootPanel, "findings")
            fetchFindings()
            fetchChanges()
            refreshPresetsMenu()
        }

        project.messageBus.connect(content).subscribe(HibouStatusListener.TOPIC, HibouStatusListener {
            ApplicationManager.getApplication().invokeLater { renderStatus() }
        })
        project.messageBus.connect(content).subscribe(FileEditorManagerListener.FILE_EDITOR_MANAGER, object : FileEditorManagerListener {
            override fun selectionChanged(event: FileEditorManagerEvent) {
                if (viewScope == "file") rebuildList()
            }
        })
        renderStatus()
    }

    private fun openFinding(project: Project, f: JsonObject) {
        val uri = f.str("uri")
        if (uri.isEmpty()) {
            f.str("webUrl").takeIf { it.isNotEmpty() }?.let(BrowserUtil::browse)
            return
        }
        val file = LSPIJUtils.findResourceFor(uri) ?: return
        val line = f.obj("range")?.obj("start")?.get("line")?.asInt
            ?: f.obj("baselineRange")?.obj("start")?.get("line")?.asInt
            ?: 0
        OpenFileDescriptor(project, file, line, 0).navigate(true)
    }
}

/** Line coverage of the last scan as a thin gutter strip (ADR-018 hits). */
object HibouCoverage {
    private val KEY = Key.create<List<RangeHighlighter>>("hibou.coverage")
    private val covered = JBColor(Color(46, 160, 67), Color(46, 160, 67))
    private val uncovered = JBColor(Color(248, 81, 73), Color(248, 81, 73))
    private val partial = JBColor(Color(210, 153, 34), Color(210, 153, 34))

    fun refreshAll(project: Project) {
        for (editor in FileEditorManager.getInstance(project).allEditors.filterIsInstance<com.intellij.openapi.fileEditor.TextEditor>().map { it.editor }) {
            render(project, editor)
        }
    }

    fun render(project: Project, editor: Editor) {
        clear(editor)
        val settings = HibouSettings.get().state
        if (!settings.coverageEnabled) return
        val svc = HibouProjectService.get(project)
        if (svc.isLocalMode() || !svc.supports("hibou/coverage")) return
        val file: VirtualFile = editor.virtualFile ?: return
        val params = JsonObject().apply { addProperty("uri", LSPIJUtils.toUriAsString(file)) }
        svc.server()
            .thenCompose { it?.coverage(params) ?: java.util.concurrent.CompletableFuture.completedFuture(null) }
            .thenAccept { res ->
                if (res == null) return@thenAccept
                ApplicationManager.getApplication().invokeLater {
                    if (editor.isDisposed) return@invokeLater
                    clear(editor)
                    val doc = editor.document
                    val highlighters = mutableListOf<RangeHighlighter>()
                    fun add(key: String, color: Color) {
                        res.getAsJsonArray(key)?.forEach { el ->
                            val line = el.asInt
                            if (line < 0 || line >= doc.lineCount) return@forEach
                            val h = editor.markupModel.addRangeHighlighter(
                                doc.getLineStartOffset(line), doc.getLineEndOffset(line),
                                HighlighterLayer.FIRST, null, HighlighterTargetArea.LINES_IN_RANGE,
                            )
                            h.lineMarkerRenderer = Strip(color)
                            highlighters += h
                        }
                    }
                    add("covered", covered)
                    add("uncovered", uncovered)
                    add("partial", partial)
                    editor.putUserData(KEY, highlighters)
                }
            }
    }

    private fun clear(editor: Editor) {
        editor.getUserData(KEY)?.forEach { editor.markupModel.removeHighlighter(it) }
        editor.putUserData(KEY, null)
    }

    private class Strip(private val color: Color) : LineMarkerRendererEx {
        override fun paint(editor: Editor, g: Graphics, r: Rectangle) {
            g.color = color
            g.fillRect(r.x, r.y, 3, r.height)
        }

        override fun getPosition() = LineMarkerRendererEx.Position.LEFT
    }
}

class HibouCoverageEditorListener(private val project: Project) : FileEditorManagerListener {
    @Volatile
    private var subscribed = false

    private val debounce = Timer(600) {
        if (!project.isDisposed && HibouSettings.get().state.coverageEnabled) {
            HibouCoverage.refreshAll(project)
        }
    }.apply { isRepeats = false }

    private fun ensureSubscribed() {
        if (subscribed) return
        subscribed = true
        val parent = HibouProjectService.get(project)
        project.messageBus.connect(parent).subscribe(HibouStatusListener.TOPIC, HibouStatusListener {
            ApplicationManager.getApplication().invokeLater {
                if (!project.isDisposed && HibouSettings.get().state.coverageEnabled) {
                    HibouCoverage.refreshAll(project)
                }
            }
        })
        EditorFactory.getInstance().eventMulticaster.addDocumentListener(object : DocumentListener {
            override fun documentChanged(event: DocumentEvent) {
                if (HibouSettings.get().state.coverageEnabled) debounce.restart()
            }
        }, parent)
    }

    override fun fileOpened(source: FileEditorManager, file: VirtualFile) {
        ensureSubscribed()
        source.getAllEditors(file).filterIsInstance<com.intellij.openapi.fileEditor.TextEditor>().forEach { HibouCoverage.render(project, it.editor) }
    }
}
