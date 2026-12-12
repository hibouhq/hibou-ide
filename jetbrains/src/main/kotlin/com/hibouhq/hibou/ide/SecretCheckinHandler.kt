package com.hibouhq.hibou.ide

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.vcs.CheckinProjectPanel
import com.intellij.openapi.vcs.changes.CommitContext
import com.intellij.openapi.vcs.checkin.CheckinHandler
import com.intellij.openapi.vcs.checkin.CheckinHandlerFactory
import com.intellij.openapi.vcs.ui.RefreshableOnComponent
import com.redhat.devtools.lsp4ij.LSPIJUtils
import java.util.concurrent.TimeUnit
import javax.swing.JCheckBox
import javax.swing.JComponent

/**
 * Preventative pre-commit secret check via JetBrains' native CheckinHandlerFactory (ADR-062 §6).
 * Reads only local Fouine/cached secret findings from the running LSP without mutating `.git/hooks/`.
 */
class HibouSecretCheckinHandlerFactory : CheckinHandlerFactory() {
    override fun createHandler(panel: CheckinProjectPanel, commitContext: CommitContext): CheckinHandler {
        return HibouSecretCheckinHandler(panel)
    }
}

private class HibouSecretCheckinHandler(private val panel: CheckinProjectPanel) : CheckinHandler() {
    private var checkEnabled = true

    override fun getBeforeCheckinConfigurationPanel(): RefreshableOnComponent {
        val box = JCheckBox("Check for secrets with hibou", checkEnabled)
        return object : RefreshableOnComponent {
            override fun getComponent(): JComponent = box
            override fun refresh() {
                box.isSelected = checkEnabled
            }
            override fun saveState() {
                checkEnabled = box.isSelected
            }
            override fun restoreState() {
                box.isSelected = checkEnabled
            }
        }
    }

    override fun beforeCheckin(): ReturnResult {
        if (!checkEnabled) return ReturnResult.COMMIT
        val project = panel.project
        val service = HibouProjectService.get(project)
        if (service.activeMode == "unset" || service.activeMode == "untrusted" || service.activeMode.isEmpty()) {
            return ReturnResult.COMMIT
        }

        val targetPaths = panel.virtualFiles
            .map { it.path.replace('\\', '/').lowercase() }
            .toSet()
        if (targetPaths.isEmpty()) return ReturnResult.COMMIT

        val findings = queryLocalSecrets(service).ifEmpty { service.activeFindings }
        val secretHits = findings.filter { f ->
            if (f.str("category").lowercase() != "secret") return@filter false
            if (f.str("status") == "suppressed" || f.get("accepted")?.asBoolean == true) return@filter false
            val uri = f.str("uri")
            val resolvedPath = uri.takeIf { it.isNotEmpty() }
                ?.let { runCatching { LSPIJUtils.findResourceFor(it)?.path }.getOrNull() }
                ?: f.str("path")
            val norm = resolvedPath.replace('\\', '/').lowercase()
            norm.isNotEmpty() && (norm in targetPaths || targetPaths.any { it.endsWith("/$norm") })
        }

        if (secretHits.isEmpty()) return ReturnResult.COMMIT

        val preview = secretHits.take(6).joinToString("\n") { f ->
            val where = f.str("path").ifEmpty { f.str("uri").substringAfterLast('/') }
            val line = f.obj("range")?.obj("start")?.get("line")?.asInt?.plus(1)
            val loc = if (line != null) "$where:$line" else where
            val what = f.str("title").ifEmpty { f.str("ruleId").ifEmpty { f.str("rule") } }
            "• $loc — $what"
        }
        val extra = if (secretHits.size > 6) "\n…and ${secretHits.size - 6} more." else ""

        val choice = Messages.showYesNoDialog(
            project,
            "hibou detected ${secretHits.size} potential secret(s) in files included in this commit:\n\n$preview$extra\n\nCommit anyway?",
            "Potential Secrets Detected",
            "Cancel Commit",
            "Commit Anyway",
            Messages.getWarningIcon(),
        )
        return if (choice == Messages.YES) ReturnResult.CANCEL else ReturnResult.COMMIT
    }

    private fun queryLocalSecrets(service: HibouProjectService): List<JsonObject> = runCatching {
        val api = service.server().get(2, TimeUnit.SECONDS) ?: return emptyList()
        val filter = JsonObject().apply {
            add("category", JsonArray().apply { add("secret") })
        }
        val res = if (service.isLocalMode()) {
            api.fouineFindings(filter).get(3, TimeUnit.SECONDS)
        } else {
            api.findings(filter).get(3, TimeUnit.SECONDS)
        }
        res?.getAsJsonArray("findings")?.map { it.asJsonObject }.orEmpty()
    }.getOrDefault(emptyList())
}
