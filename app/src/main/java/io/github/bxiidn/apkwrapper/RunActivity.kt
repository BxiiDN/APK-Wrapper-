package io.github.bxiidn.apkwrapper

import android.os.Bundle
import android.os.Process
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Hosts one guest process. Runs in the separate ":game" Android process; the
 * process is ended when the user leaves so all native state is released.
 */
class RunActivity : ComponentActivity() {
    private var console by mutableStateOf("")
    private var status by mutableStateOf("Starting…")
    private var finished by mutableStateOf(false)
    private val log = StringBuilder()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = GameStore(this)
        val id = intent.getStringExtra("gameId")
        val game = id?.let { store.load(it) }
        if (game?.exe == null) { finish(); return }
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                BackHandler { leave() }
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(12.dp)) {
                        Row { Text("${game.name} — $status", style = MaterialTheme.typography.titleSmall) }
                        Text(console, fontFamily = FontFamily.Monospace,
                            modifier = Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()))
                        if (finished) Button(onClick = { leave() }) { Text("Close") }
                    }
                }
            }
        }
        val exe = File(store.filesDir(game.id), game.exe!!).absolutePath
        // Large stack: guest->host->guest callbacks nest on this thread.
        Thread(null, {
            val started = System.currentTimeMillis()
            val result = runCatching {
                NativeRuntime.runGame(exe, store.filesDir(game.id).absolutePath, store.dataDir(game.id).absolutePath,
                    emptyArray(), object : RunListener {
                        override fun onConsole(fd: Int, text: String) {
                            synchronized(log) { log.append(text) }
                            runOnUiThread { console += text }
                        }
                        override fun onLog(level: Int, text: String) {
                            synchronized(log) { log.append("[runtime] ").append(text).append('\n') }
                            if (level >= 3) runOnUiThread { console += "[runtime] $text\n" }
                        }
                    })
            }.getOrElse { "{\"loaded\":false,\"error\":\"${it.message}\"}" }
            val o = JSONObject(result)
            val secs = (System.currentTimeMillis() - started) / 1000.0
            val summary: String
            val latest = store.load(game.id) ?: game
            if (!o.optBoolean("loaded")) {
                summary = "Load failed: ${o.optString("error")}"
                latest.status = GameStatus.STOPPED
            } else if (o.has("crash")) {
                val c = o.getJSONObject("crash")
                summary = "Stopped: ${c.optString("kind")} — ${c.optString("message")} at ${c.optString("location")} [${c.optString("disasm")}]"
                latest.status = GameStatus.STOPPED
            } else {
                summary = "Exited with code ${o.optLong("exitCode")} after ${"%.1f".format(Locale.US, secs)} s, ${o.optLong("instructions")} guest instructions"
                if (latest.status.ordinal < GameStatus.RAN_TO_EXIT.ordinal || latest.status == GameStatus.STOPPED)
                    latest.status = GameStatus.RAN_TO_EXIT
            }
            latest.lastResult = summary
            store.save(latest)
            val logs = File(store.dataDir(game.id), "logs").apply { mkdirs() }
            val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
            File(logs, "last_run.txt").writeText("run at $stamp\nexe ${game.exe} sha256 ${game.exeSha256}\n$summary\n\n" +
                synchronized(log) { log.toString() } + "\n" + result + "\n")
            runOnUiThread {
                status = summary
                console += "\n$summary\n"
                finished = true
            }
        }, "guest-main", 64L shl 20).apply { start() }
    }

    private fun leave() {
        finish()
        // The guest thread cannot be interrupted safely mid-instruction; ending
        // this dedicated process releases the guest address space.
        Process.killProcess(Process.myPid())
    }
}
