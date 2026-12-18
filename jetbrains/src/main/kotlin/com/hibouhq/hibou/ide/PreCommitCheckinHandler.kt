package com.hibouhq.hibou.ide

import com.google.gson.JsonObject
import com.intellij.notification.NotificationType
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.vcs.CheckinProjectPanel
import com.intellij.openapi.vcs.changes.CommitContext
import com.intellij.openapi.vcs.checkin.CheckinHandler
import com.intellij.openapi.vcs.checkin.CheckinHandlerFactory
import com.intellij.openapi.vcs.ui.RefreshableOnComponent
import com.intellij.ui.JBColor
import com.intellij.ui.components.ActionLink
import com.intellij.ui.components.JBLabel
import java.awt.Color
import java.awt.FlowLayout
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.swing.JCheckBox
import javax.swing.JComponent
import javax.swing.JPanel

/**
 * Native JetBrains Commit Check powered by ADR-069 (`hibou/changes` / `fouine/changes`).
 * Surfaces added/fixed summary inline in the Commit tool window and gates commits
 * according to `HibouSettings.effectivePreCommitBlockOn()` without modifying `.git/hooks/`.
 */
class HibouPreCommitCheckinHandlerFactory : CheckinHandlerFactory() {
    override fun createHandler(panel: CheckinProjectPanel, commitContext: CommitContext): CheckinHandler {
        return HibouPreCommitCheckinHandler(panel)
    }
}

private class HibouPreCommitCheckinHandler(private val panel: CheckinProjectPanel) : CheckinHandler() {
    private var checkEnabled = HibouSettings.get().state.preCommitEnabled

    override fun getBeforeCheckinConfigurationPanel(): RefreshableOnComponent {
        val row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 0))
        val box = JCheckBox("Check changes with hibou", checkEnabled)
        val summaryLabel = JBLabel("Checking…").apply {
            foreground = JBColor.GRAY
        }
        val reviewLink = ActionLink("Review") {
            HibouProjectService.get(panel.project).openChangesInToolWindow(resolveQueryArgs().first)
        }
        row.add(box)
        row.add(summaryLabel)
        row.add(reviewLink)

        fun refreshSummaryAsync() {
            if (!box.isSelected) {
                summaryLabel.text = "Disabled"
                summaryLabel.foreground = JBColor.GRAY
                return
            }
            val project = panel.project
            val service = HibouProjectService.get(project)
            if (service.activeMode !in setOf("local", "connected")) {
                summaryLabel.text = ""
                return
            }
            val (scope, paths) = resolveQueryArgs()
            service.fetchChanges(scope, paths).thenAccept { res ->
                ApplicationManager.getApplication().invokeLater {
                    if (project.isDisposed) return@invokeLater
                    if (res == null) {
                        summaryLabel.text = ""
                        return@invokeLater
                    }
                    val added = res.getAsJsonArray("added")?.size() ?: 0
                    val fixed = res.getAsJsonArray("fixed")?.size() ?: 0
                    val unverified = res.getAsJsonArray("unverified")?.size() ?: 0
                    when {
                        added > 0 -> {
                            summaryLabel.text = "⚠ $added added" + if (fixed > 0) " · ✓ $fixed fixed" else ""
                            summaryLabel.foreground = JBColor(Color(196, 43, 28), Color(244, 135, 113))
                        }
                        fixed > 0 -> {
                            summaryLabel.text = "✓ 0 new · $fixed fixed"
                            summaryLabel.foreground = JBColor(Color(26, 127, 55), Color(63, 185, 80))
                        }
                        unverified > 0 -> {
                            summaryLabel.text = "~ $unverified unverified"
                            summaryLabel.foreground = JBColor(Color(154, 103, 0), Color(224, 175, 74))
                        }
                        else -> {
                            summaryLabel.text = "✓ Clean"
                            summaryLabel.foreground = JBColor(Color(26, 127, 55), Color(63, 185, 80))
                        }
                    }
                }
            }
        }

        box.addActionListener { refreshSummaryAsync() }
        return object : RefreshableOnComponent {
            override fun getComponent(): JComponent = row
            override fun refresh() {
                box.isSelected = checkEnabled
                refreshSummaryAsync()
            }
            override fun saveState() {
                checkEnabled = box.isSelected
                HibouSettings.get().state.preCommitEnabled = checkEnabled
            }
            override fun restoreState() {
                checkEnabled = HibouSettings.get().state.preCommitEnabled
                box.isSelected = checkEnabled
                refreshSummaryAsync()
            }
        }
    }

    override fun beforeCheckin(): ReturnResult {
        if (!checkEnabled || !HibouSettings.get().state.preCommitEnabled) return ReturnResult.COMMIT
        val project = panel.project
        val service = HibouProjectService.get(project)
        if (service.activeMode !in setOf("local", "connected")) {
            return ReturnResult.COMMIT
        }

        val app = ApplicationManager.getApplication()
        if (app.isDispatchThread) {
            runCatching { FileDocumentManager.getInstance().saveAllDocuments() }
        } else {
            runCatching {
                app.invokeAndWait { FileDocumentManager.getInstance().saveAllDocuments() }
            }
        }

        val (scope, paths) = resolveQueryArgs()
        val resRef = AtomicReference<JsonObject?>(null)
        val fetchErrRef = AtomicReference<Throwable?>(null)
        val fetchTask = {
            runCatching {
                service.fetchChanges(scope, paths).get(3, TimeUnit.SECONDS)
            }.onSuccess { resRef.set(it) }.onFailure { fetchErrRef.set(it) }
        }
        if (app.isDispatchThread) {
            ProgressManager.getInstance().runProcessWithProgressSynchronously(
                { fetchTask() },
                "Checking Changes with hibou…",
                true,
                project,
            )
        } else {
            fetchTask()
        }
        if (fetchErrRef.get() != null) {
            notify(
                project,
                "hibou pre-commit check timed out or could not complete; proceeding without blocking.",
                NotificationType.WARNING,
            )
        }
        val res = resRef.get() ?: return ReturnResult.COMMIT

        val blockOn = HibouSettings.get().effectivePreCommitBlockOn()
        val added = res.getAsJsonArray("added")?.map { it.asJsonObject }.orEmpty()
        val blocking = added.filter { isBlockingPreCommitFinding(it, blockOn) }
        if (blocking.isEmpty()) return ReturnResult.COMMIT

        val preview = blocking.take(6).joinToString("\n") { f ->
            val where = f.str("path").ifEmpty { f.str("uri").substringAfterLast('/') }
            val line = f.obj("range")?.obj("start")?.get("line")?.asInt?.plus(1)
            val loc = if (line != null && where.isNotEmpty()) "$where:$line" else where
            val what = f.str("title").ifEmpty { f.str("ruleId").ifEmpty { f.str("rule") } }
            "• $loc — $what"
        }
        val extra = if (blocking.size > 6) "\n…and ${blocking.size - 6} more." else ""

        val choice = AtomicInteger(Messages.CANCEL)
        val show = {
            choice.set(
                Messages.showDialog(
                    project,
                    "hibou detected ${blocking.size} blocking finding(s) in these changes:\n\n$preview$extra",
                    "Hibou Pre-Commit Check",
                    arrayOf("Review in hibou", "Cancel", "Commit Anyway"),
                    0,
                    Messages.getWarningIcon(),
                ),
            )
        }
        if (app.isDispatchThread) show() else app.invokeAndWait(show)

        return when (choice.get()) {
            2 -> ReturnResult.COMMIT
            0 -> {
                service.openChangesInToolWindow(scope)
                ReturnResult.CANCEL
            }
            else -> ReturnResult.CANCEL
        }
    }

    private fun resolveQueryArgs(): Pair<String, List<String>?> {
        val selectedFiles = panel.virtualFiles
        val basePath = panel.project.basePath
        val rels = if (selectedFiles.isNotEmpty() && !basePath.isNullOrEmpty()) {
            val rootPath = Path.of(basePath).toAbsolutePath().normalize()
            selectedFiles.mapNotNull { vf ->
                runCatching {
                    val filePath = Path.of(vf.path).toAbsolutePath().normalize()
                    if (filePath.startsWith(rootPath)) rootPath.relativize(filePath).toString().replace('\\', '/')
                    else null
                }.getOrNull()
            }
        } else {
            emptyList()
        }
        return if (rels.isNotEmpty()) {
            "uncommitted" to rels
        } else {
            "staged" to null
        }
    }
}

internal fun isBlockingPreCommitFinding(f: JsonObject, blockOn: String): Boolean {
    if (blockOn == "off") return false
    val cat = f.str("category").ifEmpty { f.str("type") }.lowercase()
    val sev = f.str("severity").lowercase()
    val blockingFlag = f.get("blocking")?.takeIf { it.isJsonPrimitive }?.asBoolean == true
    val isSecret = cat == "secret" || cat == "secrets"
    val isPolicyRefusal = (cat == "dependency" || cat == "dependencies" || cat == "license" || cat == "licenses") && blockingFlag
    return when (blockOn) {
        "secrets" -> isSecret || isPolicyRefusal
        "secrets-and-critical" -> isSecret || sev == "critical" || isPolicyRefusal
        else -> isSecret || isPolicyRefusal
    }
}
