package io.github.bxiidn.apkwrapper

/** Callbacks from the native runtime while a game runs (called on the runner thread). */
interface RunListener {
    fun onConsole(fd: Int, text: String)
    fun onLog(level: Int, text: String)
}

object NativeRuntime {
    init {
        System.loadLibrary("awjni")
    }

    /** Parses and links an EXE without executing it. Returns JSON. */
    @JvmStatic external fun auditExe(exePath: String, gameRoot: String, dataRoot: String): String

    @JvmStatic external fun fileSha256(path: String): String

    /** Runs the EXE to completion on the calling thread. Returns JSON with exit code or crash report. */
    @JvmStatic external fun runGame(
        exePath: String,
        gameRoot: String,
        dataRoot: String,
        args: Array<String>,
        listener: RunListener,
    ): String

    /** Page size, ABI, Android version and Vulkan driver information. */
    @JvmStatic external fun deviceInfo(): String
}
