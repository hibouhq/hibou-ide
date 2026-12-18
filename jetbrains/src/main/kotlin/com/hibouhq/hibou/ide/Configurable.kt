package com.hibouhq.hibou.ide

import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.options.BoundConfigurable
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.ProjectManager
import com.intellij.openapi.ui.DialogPanel
import com.intellij.openapi.ui.ValidationInfo
import com.intellij.ui.dsl.builder.bindIntText
import com.intellij.ui.dsl.builder.bindItem
import com.intellij.ui.dsl.builder.bindSelected
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.columns
import com.intellij.ui.dsl.builder.panel
import javax.swing.DefaultListCellRenderer
import javax.swing.JList

/** Settings › Tools › hibou. */
class HibouConfigurable(private val project: Project) : BoundConfigurable("hibou") {
    private val app = HibouSettings.get().state
    private val proj = HibouProjectSettings.get(project).state

    override fun createPanel(): DialogPanel = panel {
        group("Mode") {
            row("Analysis mode:") {
                comboBox(
                    listOf("", "local", "connected"),
                    renderer = object : DefaultListCellRenderer() {
                        override fun getListCellRendererComponent(
                            list: JList<*>?,
                            value: Any?,
                            index: Int,
                            isSelected: Boolean,
                            cellHasFocus: Boolean,
                        ) = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus).apply {
                            text = when (value) {
                                "local" -> "Local (Fouine only)"
                                "connected" -> "Connected (Hibou server + local fallback)"
                                else -> "Ask on welcome screen"
                            }
                        }
                    },
                ).bindItem({ app.mode.orEmpty() }, { app.mode = it.orEmpty() })
            }
            row("Rescan mode:") {
                comboBox(
                    listOf("auto", "manual"),
                    renderer = object : DefaultListCellRenderer() {
                        override fun getListCellRendererComponent(
                            list: JList<*>?,
                            value: Any?,
                            index: Int,
                            isSelected: Boolean,
                            cellHasFocus: Boolean,
                        ) = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus).apply {
                            text = when (value) {
                                "manual" -> "Manual (rescan only when triggered)"
                                else -> "Auto (update on edits & saves)"
                            }
                        }
                    },
                ).bindItem(
                    { if (app.rescanMode == "manual") "manual" else "auto" },
                    { app.rescanMode = it ?: "auto" },
                ).comment("In Manual mode, edits mark findings Outdated until you click Rescan.")
            }
            row {
                checkBox("Keep local analysis active in Connected Mode").bindSelected(
                    { app.localAnalysisEnabled },
                    { app.localAnalysisEnabled = it },
                ).comment("Runs local Fouine diagnostics offline or before a server snapshot exists (uses the server-distributed Fouine binary).")
            }
            row {
                checkBox("Include agent and linked git worktrees").bindSelected(
                    { app.includeWorktrees },
                    { app.includeWorktrees = it },
                ).comment("When unchecked, ephemeral agent worktrees (.claude/worktrees, .worktrees, etc.) are hidden.")
            }
        }
        group("Connected Server") {
            row("Server URL:") {
                textField().columns(40)
                    .bindText({ app.server.orEmpty() }, { app.server = ServerUrl.normalize(it).orEmpty() })
                    .comment("Empty uses HIBOU_SERVER or the server from <code>hibou login</code>. The plugin runs binaries served by this server.")
                    .validationOnApply {
                        val v = it.text.trim()
                        when {
                            v.isEmpty() -> null
                            ServerUrl.normalize(v) == null -> ValidationInfo("Enter the URL of your hibou server.")
                            ServerUrl.isInsecureRemote(ServerUrl.normalize(v)!!) -> ValidationInfo("Use https:// (plain http is only allowed to localhost).")
                            else -> null
                        }
                    }
            }
            row("hibou binary path:") {
                textFieldWithBrowseButton(
                    FileChooserDescriptorFactory.createSingleFileNoJarsDescriptor().withTitle("Select hibou Binary"),
                    project,
                ).columns(40)
                    .bindText({ app.binaryPath.orEmpty() }, { app.binaryPath = it.trim() })
                    .comment("Optional: local <code>hibou</code> binary override instead of downloading from the server.")
            }
        }
        group("Local Engine (Fouine)") {
            row("fouine binary path:") {
                textFieldWithBrowseButton(
                    FileChooserDescriptorFactory.createSingleFileNoJarsDescriptor().withTitle("Select fouine Binary"),
                    project,
                ).columns(40)
                    .bindText({ app.fouinePath.orEmpty() }, { app.fouinePath = it.trim() })
                    .comment("Optional override. Local Mode checks this path, PATH, local cache, then GitHub Releases (if enabled below).")
            }
            row {
                checkBox("Automatically download Fouine from GitHub Releases in Local Mode").bindSelected(
                    { app.fouineAutoDownload },
                    { app.fouineAutoDownload = it },
                ).comment("Only applies in Local Mode. Connected Mode always downloads binaries from your Hibou server.")
            }
        }
        group("Findings") {
            row {
                checkBox("Notify Hibou after pushes in Connected Mode")
                    .bindSelected({ app.notifyPush }, { app.notifyPush = it })
                    .comment("Sends pushed branch names and commit IDs so Hibou can check the forge sooner.")
            }
            row("Check for new scans every (seconds):") {
                intTextField(30..86_400).bindIntText({ app.pollSeconds }, { app.pollSeconds = it })
            }
            row {
                checkBox("Show suppressed and accepted findings").bindSelected({ app.showSuppressed }, { app.showSuppressed = it })
            }
            row {
                checkBox("Show line coverage in the gutter").bindSelected({ app.coverageEnabled }, { app.coverageEnabled = it })
                    .comment("The hibou server reads the file from your forge to answer.")
            }
        }
        group("Pre-Commit Check") {
            row {
                checkBox("Enable pre-commit delta check before Git commits").bindSelected(
                    { app.preCommitEnabled },
                    { app.preCommitEnabled = it },
                ).comment("Runs local Fouine delta analysis (plus server triage in Connected Mode) during commit.")
            }
            row("Default diff scope:") {
                comboBox(
                    listOf("uncommitted", "staged", "branch"),
                    renderer = object : DefaultListCellRenderer() {
                        override fun getListCellRendererComponent(
                            list: JList<*>?,
                            value: Any?,
                            index: Int,
                            isSelected: Boolean,
                            cellHasFocus: Boolean,
                        ) = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus).apply {
                            text = when (value) {
                                "staged" -> "Staged (index vs HEAD)"
                                "branch" -> "Branch (vs merge-base)"
                                else -> "Uncommitted (working tree vs HEAD)"
                            }
                        }
                    },
                ).bindItem(
                    { HibouSettings.get().effectivePreCommitScope() },
                    { app.preCommitDefaultScope = it ?: "uncommitted" },
                )
            }
            row("Block commit on:") {
                comboBox(
                    listOf("secrets", "secrets-and-critical", "off"),
                    renderer = object : DefaultListCellRenderer() {
                        override fun getListCellRendererComponent(
                            list: JList<*>?,
                            value: Any?,
                            index: Int,
                            isSelected: Boolean,
                            cellHasFocus: Boolean,
                        ) = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus).apply {
                            text = when (value) {
                                "secrets-and-critical" -> "Secrets & Critical findings"
                                "off" -> "Off (advisory only)"
                                else -> "Secrets (recommended)"
                            }
                        }
                    },
                ).bindItem(
                    { HibouSettings.get().effectivePreCommitBlockOn() },
                    { app.preCommitBlockOn = it ?: "secrets" },
                )
            }
            row {
                checkBox("Check dependency manifest changes in Connected Mode").bindSelected(
                    { app.preCommitCheckDependencies },
                    { app.preCommitCheckDependencies = it },
                )
            }
        }
        group("This Project") {
            row("Org (provider/slug):") {
                textField().bindText({ proj.org.orEmpty() }, { proj.org = it.trim() })
                    .comment("Leave empty to detect it from the git remote.")
            }
            row("Repository:") {
                textField().bindText({ proj.repo.orEmpty() }, { proj.repo = it.trim() })
            }
        }
    }

    override fun apply() {
        val prevMode = app.mode.orEmpty()
        val prevServer = app.server.orEmpty()
        val prevBinary = app.binaryPath.orEmpty()
        val prevFouinePath = app.fouinePath.orEmpty()
        val prevFouineAuto = app.fouineAutoDownload
        val prevLocalAnalysis = app.localAnalysisEnabled
        val prevWorktrees = app.includeWorktrees
        val prevNotifyPush = app.notifyPush
        val prevPoll = app.pollSeconds
        val prevSuppressed = app.showSuppressed
        val prevRescanMode = HibouSettings.get().effectiveRescanMode()
        val prevOrg = proj.org.orEmpty()
        val prevRepo = proj.repo.orEmpty()

        super.apply()

        val rescanModeChanged = prevRescanMode != HibouSettings.get().effectiveRescanMode()
        val restartNeeded =
            prevMode != app.mode.orEmpty() ||
                prevServer != app.server.orEmpty() ||
                prevBinary != app.binaryPath.orEmpty() ||
                prevFouinePath != app.fouinePath.orEmpty() ||
                prevFouineAuto != app.fouineAutoDownload ||
                prevLocalAnalysis != app.localAnalysisEnabled ||
                prevWorktrees != app.includeWorktrees ||
                prevNotifyPush != app.notifyPush ||
                prevPoll != app.pollSeconds ||
                prevSuppressed != app.showSuppressed ||
                prevOrg != proj.org.orEmpty() ||
                prevRepo != proj.repo.orEmpty()

        for (p in ProjectManager.getInstance().openProjects) {
            if (restartNeeded) {
                HibouProjectService.get(p).restart()
            } else {
                if (rescanModeChanged) {
                    HibouProjectService.get(p).onRescanModeChanged()
                }
                HibouCoverage.refreshAll(p)
            }
        }
    }
}
