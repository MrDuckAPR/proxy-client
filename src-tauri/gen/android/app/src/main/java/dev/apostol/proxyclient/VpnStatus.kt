package dev.apostol.proxyclient

import android.content.Context
import org.json.JSONObject
import java.io.File

/**
 * Общий файл состояния для UI-процесса и процесса VPN.
 *
 * Android не даёт делить статику между процессами, поэтому сервис пишет
 * компактный JSON в filesDir, а UI читает его и обновляет экран. Запись
 * атомарная: временный файл + rename.
 */
object VpnStatus {
    private const val FILE = "vpn-status.json"

    @Synchronized
    fun write(
        context: Context,
        state: String,
        server: String = "",
        message: String = "",
        up: Long = 0,
        down: Long = 0,
    ) {
        val json = JSONObject()
            .put("state", state)
            .put("server", server)
            .put("message", message)
            .put("up", up)
            .put("down", down)
            .put("ts", System.currentTimeMillis())
            .toString()
        val target = File(context.filesDir, FILE)
        val tmp = File(context.filesDir, "$FILE.tmp")
        try {
            tmp.writeText(json)
            if (!tmp.renameTo(target)) {
                target.writeText(json)
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    fun read(context: Context): String? = try {
        File(context.filesDir, FILE).takeIf { it.exists() }?.readText()
    } catch (_: Exception) {
        null
    }

    fun clear(context: Context) {
        try {
            File(context.filesDir, FILE).delete()
        } catch (_: Exception) {
        }
    }
}
