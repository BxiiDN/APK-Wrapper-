package io.github.bxiidn.apkwrapper

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

class MainActivity : ComponentActivity() {
    private lateinit var store: GameStore

    // UI state
    private var games by mutableStateOf(listOf<GameManifest>())
    private var selected by mutableStateOf<String?>(null)
    private var screen by mutableStateOf("library")
    private var importProgress by mutableStateOf<String?>(null)
    private var busy by mutableStateOf<String?>(null)
    private var deviceJson by mutableStateOf<String?>(null)
    private var error by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = GameStore(this)
        refresh()
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                App()
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        games = store.list()
    }

    private fun importFolder(uri: Uri) {
        importProgress = "Preparing…"
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                var last = 0L
                val m = store.import(uri) { copied, total, name ->
                    val now = System.currentTimeMillis()
                    if (now - last > 200) {
                        last = now
                        val pct = if (total > 0) copied * 100 / total else 0
                        importProgress = "Copying $pct% — $name"
                    }
                }
                withContext(Dispatchers.Main) {
                    importProgress = null
                    refresh()
                    selected = m.id
                    screen = "detail"
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    importProgress = null
                    error = "Import failed: ${e.message}"
                }
            }
        }
    }

    private fun selectExe(m: GameManifest, exe: String) {
        busy = "Auditing $exe…"
        lifecycleScope.launch(Dispatchers.IO) {
            val json = runCatching {
                NativeRuntime.auditExe(
                    File(store.filesDir(m.id), exe).absolutePath,
                    store.filesDir(m.id).absolutePath,
                    store.dataDir(m.id).absolutePath,
                )
            }.getOrElse { "{\"valid\":false,\"error\":\"${it.message}\"}" }
            val o = JSONObject(json)
            m.exe = exe
            m.exeSha256 = o.optString("sha256", null)
            if (o.optBoolean("valid")) {
                m.arch = o.optString("arch")
                val mi = o.optJSONArray("missingImports")
                m.missingImports = if (mi == null) emptyList() else (0 until mi.length()).map { mi.getString(it) }
                val dl = o.optJSONArray("importDlls")
                m.importDlls = if (dl == null) emptyList() else (0 until dl.length()).map { dl.getString(it) }
                m.status = GameStatus.AUDITED
                m.lastResult = if (o.optBoolean("linkOk")) "Linked: ${m.missingImports.size} imports not implemented yet"
                else "Link failed: ${o.optString("linkError")}"
            } else {
                m.status = GameStatus.STOPPED
                m.lastResult = "Not a supported executable: ${o.optString("error")}"
            }
            store.save(m)
            withContext(Dispatchers.Main) { busy = null; refresh() }
        }
    }

    private fun launch(m: GameManifest) {
        startActivity(Intent(this, RunActivity::class.java).putExtra("gameId", m.id))
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun App() {
        val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            if (uri != null) importFolder(uri)
        }
        BackHandler(enabled = screen != "library") { screen = "library" }
        Scaffold(topBar = {
            TopAppBar(title = {
                Text(
                    when (screen) {
                        "detail" -> games.find { it.id == selected }?.name ?: "Game"
                        "device" -> "Device & drivers"
                        else -> "APK-Wrapper"
                    }
                )
            }, actions = {
                if (screen == "library") TextButton(onClick = { screen = "device" }) { Text("Device") }
                else TextButton(onClick = { screen = "library" }) { Text("Back") }
            })
        }) { pad ->
            Column(Modifier.padding(pad).fillMaxSize().padding(12.dp)) {
                importProgress?.let {
                    Text(it); LinearProgressIndicator(Modifier.fillMaxWidth()); Spacer(Modifier.height(8.dp))
                }
                busy?.let { Text(it); LinearProgressIndicator(Modifier.fillMaxWidth()) }
                when (screen) {
                    "detail" -> games.find { it.id == selected }?.let { Detail(it) } ?: run { screen = "library" }
                    "device" -> Device()
                    else -> Library { picker.launch(null) }
                }
            }
        }
        error?.let { msg ->
            AlertDialog(onDismissRequest = { error = null }, confirmButton = {
                TextButton(onClick = { error = null }) { Text("OK") }
            }, text = { Text(msg) })
        }
    }

    @Composable
    private fun Library(onImport: () -> Unit) {
        Button(onClick = onImport, enabled = importProgress == null) { Text("Import a PC game folder") }
        Text(
            "Pick the folder of a game you own. It is copied into this app's private storage; " +
                "the original folder is never modified.",
            style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(vertical = 8.dp),
        )
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(games, key = { it.id }) { g ->
                Card(Modifier.fillMaxWidth().clickable { selected = g.id; screen = "detail" }) {
                    Column(Modifier.padding(12.dp)) {
                        Text(g.name, style = MaterialTheme.typography.titleMedium)
                        Text((g.exe ?: "no EXE selected") + (g.arch?.let { " · $it" } ?: ""), style = MaterialTheme.typography.bodySmall)
                        Text(g.status.label, style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }
    }

    @Composable
    private fun Detail(g: GameManifest) {
        var confirmDelete by remember { mutableStateOf(false) }
        val exes = remember(g.id) { store.findExes(g.id) }
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Text("Status: ${g.status.label}", style = MaterialTheme.typography.titleSmall)
            g.lastResult?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            Spacer(Modifier.height(8.dp))
            Text("Executable", style = MaterialTheme.typography.titleSmall)
            if (exes.isEmpty()) Text("No .exe files found in this folder.")
            exes.forEach { e ->
                Row(Modifier.fillMaxWidth().clickable(enabled = busy == null) { selectExe(g, e) }.padding(vertical = 6.dp)) {
                    Text((if (e == g.exe) "● " else "○ ") + e, fontFamily = FontFamily.Monospace)
                }
            }
            if (g.exe != null) {
                Spacer(Modifier.height(8.dp))
                Text("SHA-256: ${g.exeSha256 ?: "?"}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                Text("Imports from: ${g.importDlls.joinToString()}", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                Button(onClick = { launch(g) }, enabled = busy == null && g.status != GameStatus.IMPORTED) { Text("Launch") }
            }
            Spacer(Modifier.height(12.dp))
            Settings(g)
            Spacer(Modifier.height(12.dp))
            Text("Compatibility report", style = MaterialTheme.typography.titleSmall)
            if (g.missingImports.isEmpty()) Text(if (g.exe == null) "Select an EXE first." else "All imports resolve to implemented functions.")
            else {
                Text("${g.missingImports.size} imported functions are not implemented yet. The game stops with a report if it calls one:",
                    style = MaterialTheme.typography.bodySmall)
                Text(g.missingImports.take(200).joinToString("\n"), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
            val log = File(store.dataDir(g.id), "logs/last_run.txt")
            if (log.exists()) {
                Spacer(Modifier.height(12.dp))
                Text("Last run log", style = MaterialTheme.typography.titleSmall)
                Text(log.readText().takeLast(6000), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(16.dp))
            OutlinedButton(onClick = { confirmDelete = true }) { Text("Delete game copy, saves and cache") }
        }
        if (confirmDelete) {
            AlertDialog(
                onDismissRequest = { confirmDelete = false },
                confirmButton = { TextButton(onClick = { store.delete(g.id); confirmDelete = false; screen = "library"; refresh() }) { Text("Delete") } },
                dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
                text = { Text("Delete the imported copy of \"${g.name}\" together with its saves and translation cache? This cannot be undone. Your original folder is not touched.") },
            )
        }
    }

    @Composable
    private fun Settings(g: GameManifest) {
        fun update(f: (GameManifest) -> Unit) { f(g); store.save(g); refresh() }
        Text("Settings", style = MaterialTheme.typography.titleSmall)
        Text("Renderer", style = MaterialTheme.typography.labelLarge)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("vulkan-system" to "Vulkan (system driver)", "vulkan-turnip" to "Vulkan (Turnip)", "gles" to "OpenGL ES").forEach { (k, v) ->
                FilterChip(selected = g.renderer == k, onClick = { update { it.renderer = k } }, label = { Text(v) })
            }
        }
        Text("The Direct3D bridge is not implemented in this build; graphics settings are stored but not applied yet. " +
            "Turnip is not bundled yet.", style = MaterialTheme.typography.bodySmall)
        Text("Resolution", style = MaterialTheme.typography.labelLarge)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("native", "1280x720", "1600x900", "1920x1080").forEach { r ->
                FilterChip(selected = g.resolution == r, onClick = { update { it.resolution = r } }, label = { Text(r) })
            }
        }
        Text("FPS cap", style = MaterialTheme.typography.labelLarge)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf(30, 45, 60, 0).forEach { f ->
                FilterChip(selected = g.fpsCap == f, onClick = { update { it.fpsCap = f } }, label = { Text(if (f == 0) "off" else "$f") })
            }
        }
        Text("Translation", style = MaterialTheme.typography.labelLarge)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            FilterChip(selected = g.translationMode == "hybrid", onClick = { update { it.translationMode = "hybrid" } }, label = { Text("Hybrid") })
            FilterChip(selected = g.translationMode == "aot-only", onClick = { update { it.translationMode = "aot-only" } }, label = { Text("AOT only") })
        }
        Text("This build executes with the reference interpreter. The ARM64 AOT translator and its cache are not built yet.",
            style = MaterialTheme.typography.bodySmall)
        Text("Controls", style = MaterialTheme.typography.labelLarge)
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("auto", "touch", "gamepad").forEach { c ->
                FilterChip(selected = g.controls == c, onClick = { update { it.controls = c } }, label = { Text(c) })
            }
        }
        Text("Touch overlay and gamepad input bridges are not implemented yet.", style = MaterialTheme.typography.bodySmall)
    }

    @Composable
    private fun Device() {
        LaunchedEffect(Unit) {
            if (deviceJson == null) deviceJson = withContext(Dispatchers.IO) { runCatching { NativeRuntime.deviceInfo() }.getOrElse { it.toString() } }
        }
        val text = deviceJson?.let { runCatching { JSONObject(it).toString(2) }.getOrDefault(it) } ?: "Probing…"
        Text(text, fontFamily = FontFamily.Monospace, modifier = Modifier.verticalScroll(rememberScrollState()))
    }
}
