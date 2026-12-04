package dev.apostol.proxyclient

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import java.io.File
import java.lang.ref.WeakReference

/**
 * Мост UI ↔ VPN-сервис.
 *
 * Сам сервис живёт в отдельном процессе `:vpn`. Здесь — только разрешение
 * VPN, запуск/остановка сервиса, чтение общего статуса и установка обновлений.
 */
object VpnBridge {
    private const val REQUEST_VPN = 0x5601
    private var pendingConfig: String? = null
    private var activityRef: WeakReference<Activity>? = null

    /** ndk-context отдаёт application context, поэтому активность держим сами. */
    @JvmStatic
    fun attach(activity: Activity) {
        activityRef = WeakReference(activity)
    }

    @JvmStatic
    fun detach(activity: Activity) {
        if (activityRef?.get() === activity) activityRef = null
    }

    @JvmStatic
    fun start(context: Context, configJson: String) {
        val activity = activityRef?.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            // Без Activity системный диалог показать некому. Если разрешение
            // уже выдано — можно стартовать из application context.
            if (VpnService.prepare(context) == null) {
                launch(context, configJson)
            } else {
                VpnStatus.write(context, "error", message = "Откройте Vela и разрешите VPN")
            }
            return
        }

        activity.runOnUiThread {
            val permission = try {
                VpnService.prepare(activity)
            } catch (e: Exception) {
                VpnStatus.write(activity, "error", message = "VPN: ${e.message ?: "ошибка"}")
                return@runOnUiThread
            }
            if (permission != null) {
                pendingConfig = configJson
                try {
                    activity.startActivityForResult(permission, REQUEST_VPN)
                } catch (e: Exception) {
                    pendingConfig = null
                    VpnStatus.write(activity, "error", message = "VPN: ${e.message ?: "ошибка"}")
                }
            } else {
                launch(activity, configJson)
            }
        }
    }

    @JvmStatic
    fun stop(context: Context) {
        pendingConfig = null
        val intent = Intent(context, ProxyVpnService::class.java)
            .setAction(ProxyVpnService.ACTION_STOP)
        try {
            // Не просто stopService: пройти через onStartCommand(ACTION_STOP),
            // остановить stats-поток, закрыть TUN и снять foreground-уведомление.
            context.startService(intent)
        } catch (_: Exception) {
            // Android O+ может запретить старт из фона; stopService всё равно убирает сервис.
            try {
                context.stopService(Intent(context, ProxyVpnService::class.java))
            } catch (_: Exception) {
            }
        }
    }

    /** Результат системного диалога разрешения VPN. */
    @JvmStatic
    fun onActivityResult(activity: Activity, requestCode: Int, resultCode: Int) {
        if (requestCode != REQUEST_VPN) return
        val config = pendingConfig ?: return
        pendingConfig = null
        if (resultCode == Activity.RESULT_OK) {
            launch(activity, config)
        } else {
            VpnStatus.write(activity, "error", message = "Разрешение VPN не выдано")
        }
    }

    /** Страховка для случая, когда диалог вернул управление без result. */
    @JvmStatic
    fun onResume(activity: Activity) {
        attach(activity)
        val config = pendingConfig ?: return
        if (VpnService.prepare(activity) != null) return
        pendingConfig = null
        launch(activity, config)
    }

    /** После пересоздания Activity вернуть в UI состояние VPN из сервиса. */
    @JvmStatic
    fun syncStatus(context: Context) {
        val json = VpnStatus.read(context) ?: return
        try {
            VpnNative.setServiceStatus(json)
        } catch (_: Throwable) {
        }
    }

    /** Текущее состояние для Rust-поллера. */
    @JvmStatic
    fun status(context: Context): String? = VpnStatus.read(context)

    /** Android per-app split tunneling: список установленных приложений для UI. */
    @JvmStatic
    fun installedApps(context: Context): String {
        return try {
            val pm = context.packageManager
            val own = context.packageName
            val apps = pm.getInstalledApplications(0)
                .asSequence()
                .filter { it.packageName != own }
                .map {
                    val label = try { it.loadLabel(pm).toString() } catch (_: Exception) { it.packageName }
                    org.json.JSONObject()
                        .put("name", label)
                        .put("package", it.packageName)
                }
                .sortedBy { it.optString("name").lowercase() }
                .toList()
            org.json.JSONArray(apps).toString()
        } catch (_: Exception) {
            "[]"
        }
    }

    /** Когда APK был установлен: нужно для проверки обновлений. */
    @JvmStatic
    fun installedAt(context: Context): Long = try {
        @Suppress("DEPRECATION")
        context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime
    } catch (_: Exception) {
        0L
    }

    /** Открыть системный установщик APK. */
    @JvmStatic
    fun installApk(context: Context, path: String) {
        val file = File(path)
        if (!file.exists()) {
            VpnStatus.write(context, "error", message = "Файл обновления не найден")
            return
        }
        try {
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                file,
            )
            val intent = Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            val activity = activityRef?.get()
            if (activity != null && !activity.isFinishing) {
                activity.runOnUiThread { activity.startActivity(intent) }
            } else {
                context.startActivity(intent)
            }
        } catch (e: Exception) {
            VpnStatus.write(context, "error", message = "Установщик: ${e.message ?: "ошибка"}")
        }
    }

    private fun launch(context: Context, config: String) {
        val intent = Intent(context, ProxyVpnService::class.java)
            .setAction(ProxyVpnService.ACTION_START)
            .putExtra(ProxyVpnService.EXTRA_CONFIG, config)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ContextCompat.startForegroundService(context, intent)
            } else {
                context.startService(intent)
            }
        } catch (e: Exception) {
            VpnStatus.write(context, "error", message = "Запуск VPN: ${e.message ?: "ошибка"}")
        }
    }
}
