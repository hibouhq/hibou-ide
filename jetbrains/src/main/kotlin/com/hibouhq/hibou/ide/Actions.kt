package com.hibouhq.hibou.ide

import com.google.gson.JsonObject
import com.intellij.ide.BrowserUtil
import com.intellij.ide.actions.RevealFileAction
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.PathManager
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.fileChooser.FileChooser
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.ide.CopyPasteManager
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.util.text.StringUtil
import com.intellij.openapi.wm.ToolWindowManager
import com.redhat.devtools.lsp4ij.LSPIJUtils
import com.redhat.devtools.lsp4ij.commands.LSPCommand
import com.redhat.devtools.lsp4ij.commands.LSPCommandAction
import org.eclipse.lsp4j.Command
import org.eclipse.lsp4j.jsonrpc.ResponseErrorException
import java.awt.datatransfer.StringSelection
import java.nio.file.Path
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/** JSON-RPC error `hibou lsp` returns when the server predates device login. */
private const val LOGIN_UNSUPPORTED = -32901

/** Notifications render HTML: text is escaped unless html is set, because it
 * often carries server or scanner messages. */
internal fun notify(project: Project?, text: String, type: NotificationType = NotificationType.INFORMATION, link: String? = null, html: Boolean = false) {
    val content = if (html) text else StringUtil.escapeXmlEntities(text)
    val n = NotificationGroupManager.getInstance().getNotificationGroup("hibou").createNotification(content, type)
    if (link != null) {
        n.addAction(object : AnAction("Open in Browser") {
            override fun actionPerformed(e: AnActionEvent) = BrowserUtil.browse(link)
        })
    }
    n.notify(project)
}

private fun rpcCode(t: Throwable): Int? {
    var c: Throwable? = t
    while (c != null) {
        if (c is ResponseErrorException) return c.responseError.code
        c = c.cause
    }
    return null
}

internal fun message(t: Throwable): String {
    if (rpcCode(t) == -32601) return "your hibou server is too old for this feature; upgrade hibou to use it"
    var c: Throwable = t
    while ((c is ExecutionException || c is java.util.concurrent.CompletionException) && c.cause != null) c = c.cause!!
    return c.message ?: c.toString()
}

private fun <T> onEdt(block: () -> T): T {
    var result: Result<T>? = null
    ApplicationManager.getApplication().invokeAndWait { result = runCatching(block) }
    return result!!.getOrThrow()
}

private fun background(block: () -> Unit) {
    ApplicationManager.getApplication().executeOnPooledThread(block)
}

abstract class HibouAction : AnAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT
}

class ConnectAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        run(project)
    }

    companion object {
        fun run(project: Project) {
            val server = ServerUrl.resolve() ?: SetServerAction.askServerOnly(project) ?: return
            HibouSettings.get().state.mode = "connected"
            HibouProjectService.get(project).restart()
            if (HibouCredentials.token(server) == null) {
                background { SignInAction.signIn(project, server) }
            }
        }
    }
}

class ScanLocallyAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        run(project)
    }

    companion object {
        fun run(project: Project) {
            HibouSettings.get().state.mode = "local"
            HibouProjectService.get(project).restart()
        }
    }
}

class SetFouinePathAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        ask(project)
    }

    companion object {
        fun ask(project: Project) {
            val descriptor = FileChooserDescriptorFactory.createSingleFileNoJarsDescriptor()
                .withTitle("Select Fouine Binary")
                .withDescription("Choose the local fouine executable (`fouine` or `fouine.exe`).")
            val chosen = FileChooser.chooseFile(descriptor, project, null) ?: return
            HibouSettings.get().state.fouinePath = chosen.path
            HibouProjectService.get(project).restart()
        }
    }
}

class ShowLogsAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val console = ToolWindowManager.getInstance(project).getToolWindow("LSP Console")
        if (console != null) {
            console.show()
            return
        }
        RevealFileAction.openFile(Path.of(PathManager.getLogPath(), "idea.log"))
    }
}

class SignInAction : HibouAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = HibouSettings.get().effectiveMode() != "local"
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val server = ServerUrl.resolve() ?: SetServerAction.ask(project) ?: return
        background { signIn(project, server) }
    }

    companion object {
        /** Runs the device flow (ADR-043). Call from a background thread. */
        fun signIn(project: Project, server: String) {
            val service = HibouProjectService.get(project)
            var api: HibouServerApi? = null
            repeat(20) {
                if (api == null) {
                    api = runCatching { service.server().get(2, TimeUnit.SECONDS) }.getOrNull()
                    if (api == null) Thread.sleep(250)
                }
            }
            val serverApi = api ?: run {
                notify(project, "The hibou language server is not running yet. Try again in a moment.", NotificationType.WARNING)
                return
            }
            val start = try {
                serverApi.loginStart().get(30, TimeUnit.SECONDS)
            } catch (t: Throwable) {
                if (rpcCode(t) == LOGIN_UNSUPPORTED) return pasteToken(project, server, serverApi)
                notify(project, "hibou sign-in failed: ${message(t)}", NotificationType.ERROR)
                return
            }
            val code = start.str("userCode")
            val target = sameOrigin(start.str("verificationUriComplete"), server)
                ?: sameOrigin(start.str("verificationUri"), server)
                ?: "$server/device"
            val choice = onEdt {
                Messages.showOkCancelDialog(
                    project,
                    "Approve this request in your browser and check that it shows the same code:\n\n    $code\n\nThe code expires in ${start.get("expiresIn")?.asInt?.div(60) ?: 10} minutes.",
                    "Sign In to hibou",
                    "Copy Code and Open Browser",
                    Messages.getCancelButton(),
                    Messages.getInformationIcon(),
                )
            }
            if (choice != Messages.OK) {
                serverApi.loginCancel()
                return
            }
            onEdt {
                CopyPasteManager.getInstance().setContents(StringSelection(code))
                BrowserUtil.browse(target)
            }

            ProgressManager.getInstance().run(object : Task.Backgroundable(project, "hibou: waiting for approval of $code in the browser", true) {
                override fun run(indicator: ProgressIndicator) {
                    val wait = serverApi.loginWait()
                    while (!wait.isDone) {
                        if (indicator.isCanceled) {
                            wait.cancel(true)
                            serverApi.loginCancel()
                            return
                        }
                        Thread.sleep(250)
                    }
                    try {
                        val res = wait.get()
                        HibouCredentials.store(server, res.str("token"))
                        val user = res.str("user").takeIf { it.isNotEmpty() }?.let { " as $it" }.orEmpty()
                        val access = if (res.str("preset") == "triage") "read-only + triage" else "read-only"
                        notify(project, "Signed in to hibou$user ($access token).")
                        service.reloadStatus()
                    } catch (_: CancellationException) {
                    } catch (t: Throwable) {
                        notify(project, "hibou: ${message(t)}", NotificationType.ERROR)
                    }
                }
            })
        }

        private fun pasteToken(project: Project, server: String, api: HibouServerApi) {
            val token = onEdt {
                Messages.showPasswordDialog(
                    project,
                    "This hibou server predates browser sign-in. Create a read-only API key in $server/settings (API Keys) and paste it here.",
                    "Sign In to hibou",
                    null,
                )
            }?.trim()
            if (token.isNullOrEmpty()) return
            try {
                api.setToken(JsonObject().apply { addProperty("token", token) }).get(30, TimeUnit.SECONDS)
                HibouCredentials.store(server, token)
                notify(project, "Signed in to hibou.")
                HibouProjectService.get(project).reloadStatus()
            } catch (t: Throwable) {
                notify(project, "hibou: ${message(t)}", NotificationType.ERROR)
            }
        }

        private fun sameOrigin(url: String, server: String): String? = runCatching {
            val a = java.net.URI(url)
            val b = java.net.URI(server)
            url.takeIf { a.scheme == b.scheme && a.host == b.host && a.port == b.port }
        }.getOrNull()
    }
}

class SignOutAction : HibouAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = HibouSettings.get().effectiveMode() != "local"
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val server = ServerUrl.resolve() ?: return
        background {
            val service = HibouProjectService.get(project)
            runCatching { service.server().get(10, TimeUnit.SECONDS)?.logout()?.get(15, TimeUnit.SECONDS) }
            HibouCredentials.clear(server)
            notify(project, "Signed out of hibou. A token borrowed from `hibou login` stays valid for the CLI.")
            service.reloadStatus()
        }
    }
}

class SetServerAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        ask(project)
    }

    companion object {
        fun askServerOnly(project: Project): String? {
            val input = Messages.showInputDialog(project, "URL of your hibou server", "hibou Server", null, ServerUrl.resolve().orEmpty(), null) ?: return null
            val server = ServerUrl.normalize(input)
            if (server == null || ServerUrl.isInsecureRemote(server)) {
                Messages.showErrorDialog(project, "Enter an https:// URL (plain http is only allowed to localhost).", "hibou Server")
                return null
            }
            HibouSettings.get().state.server = server
            return server
        }

        fun ask(project: Project): String? {
            val server = askServerOnly(project) ?: return null
            HibouSettings.get().state.mode = "connected"
            HibouProjectService.get(project).restart()
            return server
        }
    }
}

class RefreshAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val service = HibouProjectService.get(project)
        if (service.isLocalMode()) {
            service.server()
                .thenCompose { it?.fouineRescan() ?: CompletableFuture.completedFuture(null) }
                .thenCompose { service.server().thenCompose { s -> s?.fouineStatus() ?: CompletableFuture.completedFuture(null) } }
                .thenAccept { st -> st?.let(service::onFouineStatus) }
        } else {
            service.server()
                .thenCompose { it?.refresh() ?: CompletableFuture.completedFuture(null) }
                .thenAccept { list -> list?.let(service::setStatuses) }
        }
    }
}

class OpenRepoAction : HibouAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = HibouSettings.get().effectiveMode() != "local"
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val file = FileEditorManager.getInstance(project).selectedFiles.firstOrNull()?.path
        val url = HibouProjectService.get(project).statusFor(file)?.str("webUrl")?.takeIf { it.isNotEmpty() } ?: ServerUrl.resolve()
        url?.let(BrowserUtil::browse)
    }
}

class RestartAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        e.project?.let { HibouProjectService.get(it).restart() }
    }
}

class ToggleCoverageAction : HibouAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val s = HibouSettings.get().state
        s.coverageEnabled = !s.coverageEnabled
        e.project?.let { HibouCoverage.refreshAll(it) }
    }
}

private fun argsOf(command: Command): JsonObject? =
    command.arguments?.firstOrNull()?.let { arg ->
        when (arg) {
            is JsonObject -> arg
            else -> runCatching { com.google.gson.JsonParser.parseString(com.google.gson.Gson().toJson(arg)).asJsonObject }.getOrNull()
        }
    }

/** Client-side command "hibou.suppress": asks for non-empty justification, then applies the edit LSP computes. */
class SuppressCommandAction : LSPCommandAction() {
    override fun commandPerformed(command: LSPCommand, e: AnActionEvent) {
        val project = e.project ?: return
        val args = argsOf(command) ?: return
        val reason = Messages.showInputDialog(
            project,
            "Why is this safe? The scanner records it as the suppression's justification.",
            "Suppress with a Native Directive",
            null,
        )?.trim()
        if (reason.isNullOrBlank()) return
        args.addProperty("reason", reason)
        HibouProjectService.get(project).server()
            .thenCompose { it?.suppressionEdit(args) ?: CompletableFuture.completedFuture(null) }
            .whenComplete { edit, err ->
                if (err != null) return@whenComplete notify(project, "hibou: ${message(err)}", NotificationType.ERROR)
                if (edit == null) return@whenComplete
                ApplicationManager.getApplication().invokeLater {
                    WriteCommandAction.runWriteCommandAction(project, "Suppress hibou Finding", null, { LSPIJUtils.applyWorkspaceEdit(edit) })
                }
            }
    }

    override fun getCommandPerformedThread() = ActionUpdateThread.EDT

    override fun getActionUpdateThread() = ActionUpdateThread.BGT
}

/** Client-side command "hibou.triage" (ADR-042 phase 2). */
class TriageCommandAction : LSPCommandAction() {
    override fun commandPerformed(command: LSPCommand, e: AnActionEvent) {
        val project = e.project ?: return
        val args = argsOf(command) ?: return
        val action = args.str("action")
        val prompt = when (action) {
            "accept" -> "Why is the risk acceptable?"
            "false_positive" -> "Why is this not a real issue?"
            "dispute" -> "Why should this suppressed finding count again?"
            else -> null
        }
        if (prompt != null) {
            val reason = Messages.showInputDialog(project, prompt, "hibou Triage", null)?.trim()
            if (reason.isNullOrBlank()) return
            args.addProperty("reason", reason)
            if (action == "accept") {
                val options = arrayOf("30 days", "90 days", "180 days", "No expiry")
                val pick = Messages.showDialog(project, "Re-review the acceptance after:", "hibou Triage", options, 1, null)
                if (pick < 0) return
                args.addProperty("expiresInDays", intArrayOf(30, 90, 180, 0)[pick])
            }
        } else {
            val text = if (action == "reopen") "Remove the acceptance and reopen this finding?" else "Withdraw the dispute?"
            if (Messages.showYesNoDialog(project, text, "hibou Triage", null) != Messages.YES) return
        }
        HibouProjectService.get(project).server()
            .thenCompose { it?.triage(args) ?: CompletableFuture.completedFuture(null) }
            .whenComplete { res, err ->
                when {
                    err != null -> notify(project, "hibou: ${message(err)}", NotificationType.ERROR)
                    res == null -> Unit
                    res.get("ok")?.asBoolean == true -> notify(project, "hibou: ${res.str("message")}")
                    else -> notify(project, "hibou: ${res.str("message")}", NotificationType.WARNING, res.str("webUrl").takeIf { it.isNotEmpty() })
                }
            }
    }

    override fun getCommandPerformedThread() = ActionUpdateThread.EDT

    override fun getActionUpdateThread() = ActionUpdateThread.BGT
}
