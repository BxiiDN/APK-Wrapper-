package io.github.bxiidn.apkwrapper

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * Evidence-based status. A game is never shown as playable before a test
 * on the device has shown it.
 */
enum class GameStatus(val label: String) {
    IMPORTED("Imported, not tested"),
    AUDITED("Audited (PE parsed and linked)"),
    RAN_TO_EXIT("Ran to exit (console program)"),
    STOPPED("Stopped with an error"),
    MENU_REACHED("Menu reached"),
    GAMEPLAY_VERIFIED("Gameplay verified"),
}

data class GameManifest(
    val id: String,
    var name: String,
    var exe: String? = null,
    var exeSha256: String? = null,
    var arch: String? = null,
    var renderer: String = "vulkan-system",
    var resolution: String = "native",
    var fpsCap: Int = 60,
    var translationMode: String = "hybrid",
    var controls: String = "auto",
    var status: GameStatus = GameStatus.IMPORTED,
    var lastResult: String? = null,
    var missingImports: List<String> = emptyList(),
    var importDlls: List<String> = emptyList(),
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id); put("name", name); put("exe", exe); put("exeSha256", exeSha256); put("arch", arch)
        put("renderer", renderer); put("resolution", resolution); put("fpsCap", fpsCap)
        put("translationMode", translationMode); put("controls", controls); put("status", status.name)
        put("lastResult", lastResult)
        put("missingImports", JSONArray(missingImports)); put("importDlls", JSONArray(importDlls))
    }

    companion object {
        fun fromJson(o: JSONObject): GameManifest {
            fun list(key: String): List<String> {
                val a = o.optJSONArray(key) ?: return emptyList()
                return (0 until a.length()).map { a.getString(it) }
            }
            return GameManifest(
                id = o.getString("id"),
                name = o.optString("name", "Game"),
                exe = if (o.isNull("exe")) null else o.optString("exe"),
                exeSha256 = if (o.isNull("exeSha256")) null else o.optString("exeSha256"),
                arch = if (o.isNull("arch")) null else o.optString("arch"),
                renderer = o.optString("renderer", "vulkan-system"),
                resolution = o.optString("resolution", "native"),
                fpsCap = o.optInt("fpsCap", 60),
                translationMode = o.optString("translationMode", "hybrid"),
                controls = o.optString("controls", "auto"),
                status = runCatching { GameStatus.valueOf(o.optString("status")) }.getOrDefault(GameStatus.IMPORTED),
                lastResult = if (o.isNull("lastResult")) null else o.optString("lastResult"),
                missingImports = list("missingImports"),
                importDlls = list("importDlls"),
            )
        }
    }
}

class GameStore(private val context: Context) {
    val root: File = File(context.filesDir, "games").apply { mkdirs() }

    fun gameDir(id: String) = File(root, id)
    fun filesDir(id: String) = File(gameDir(id), "files")   // imported copy, treated as read-only
    fun dataDir(id: String) = File(gameDir(id), "data")     // saves, overlay, logs
    private fun manifestFile(id: String) = File(gameDir(id), "manifest.json")

    fun list(): List<GameManifest> =
        root.listFiles()?.filter { it.isDirectory }?.mapNotNull { load(it.name) }?.sortedBy { it.name.lowercase() } ?: emptyList()

    fun load(id: String): GameManifest? = runCatching {
        GameManifest.fromJson(JSONObject(manifestFile(id).readText()))
    }.getOrNull()

    fun save(m: GameManifest) {
        val f = manifestFile(m.id)
        val tmp = File(f.parentFile, "manifest.json.tmp")
        tmp.writeText(m.toJson().toString(2))
        tmp.renameTo(f)  // atomic replace
    }

    /** Deletes the imported copy, saves and caches of one game (explicit user action only). */
    fun delete(id: String) {
        gameDir(id).deleteRecursively()
    }

    /** Copies a folder chosen with the system picker into app-private storage. */
    fun import(tree: Uri, progress: (copied: Long, total: Long, current: String) -> Unit): GameManifest {
        val doc = DocumentFile.fromTreeUri(context, tree) ?: error("cannot open the selected folder")
        val id = UUID.randomUUID().toString().substring(0, 8)
        val dest = filesDir(id)
        dest.mkdirs()
        dataDir(id).mkdirs()
        val total = sizeOf(doc)
        var copied = 0L
        fun copyDir(src: DocumentFile, dst: File) {
            for (child in src.listFiles()) {
                val name = child.name ?: continue
                if (name == "." || name == ".." || name.contains('/')) continue
                val target = File(dst, name)
                if (child.isDirectory) {
                    target.mkdirs()
                    copyDir(child, target)
                } else {
                    context.contentResolver.openInputStream(child.uri)?.use { input ->
                        target.outputStream().use { out ->
                            val buf = ByteArray(1 shl 20)
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                out.write(buf, 0, n)
                                copied += n
                                progress(copied, total, name)
                            }
                        }
                    }
                }
            }
        }
        try {
            copyDir(doc, dest)
        } catch (e: Exception) {
            gameDir(id).deleteRecursively()
            throw e
        }
        val m = GameManifest(id = id, name = doc.name ?: "Game")
        save(m)
        return m
    }

    private fun sizeOf(d: DocumentFile): Long =
        if (d.isDirectory) d.listFiles().sumOf { sizeOf(it) } else d.length()

    /** Relative paths of all .exe files in the imported copy. */
    fun findExes(id: String): List<String> {
        val base = filesDir(id)
        return base.walkTopDown().filter { it.isFile && it.name.endsWith(".exe", ignoreCase = true) }
            .map { it.relativeTo(base).path }.sortedBy { it.lowercase() }.toList()
    }
}
