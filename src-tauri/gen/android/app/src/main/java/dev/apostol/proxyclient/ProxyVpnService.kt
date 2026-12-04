package dev.apostol.proxyclient

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import org.json.JSONObject

/**
 * Настоящий Android VPN: поднимает TUN, отдаёт fd в Rust netstack и держит
 * foreground-уведомление, пока идёт трафик.
 *
 * Сервис живёт в отдельном процессе `:vpn` (см. AndroidManifest.xml), поэтому
 * закрытие UI не ломает VPN и не мешает открыть приложение заново. Состояние
 * для UI пишется в общий файл VpnStatus.
 */
class ProxyVpnService : VpnService() {
    companion object {
        const val ACTION_START = "dev.apostol.proxyclient.VPN_START"
        const val ACTION_STOP = "dev.apostol.proxyclient.VPN_STOP"
        const val EXTRA_CONFIG = "config"
        private const val CHANNEL_ID = "vpn"
        private const val NOTIFICATION_ID = 41
    }

    private var tun: ParcelFileDescriptor? = null
    @Volatile
    private var running: Boolean = false
    private var statsThread: Thread? = null
    private var failed: Boolean = false
    private var lastUp: Long = 0L
    private var lastDown: Long = 0L
    private var lastStatsAt: Long = 0L
    /** Защищает `running` и запись статуса от гонки stats-потока и stop. */
    private val stateLock = Any()

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopVpn()
            ACTION_START -> {
                val config = intent.getStringExtra(EXTRA_CONFIG)
                if (config.isNullOrBlank()) {
                    stopVpn()
                } else {
                    startVpn(config)
                }
            }
            else -> if (tun == null) stopSelf()
        }
        // Не используем START_REDELIVER_INTENT: явно выключенный VPN не должен
        // возвращаться через секунду с перезапуском последнего ACTION_START.
        // Закрытие UI/свайп из недавних не убивает foreground-сервис сам по себе.
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Свайп приложения из недавних не должен выключать VPN.
        // Сервис живёт отдельно от Activity и остаётся foreground.
        super.onTaskRemoved(rootIntent)
    }

    private fun startVpn(config: String) {
        val name = serverName(config)
        failed = false
        if (tun != null) {
            synchronized(stateLock) { running = true }
            VpnStatus.write(this, "connected", name)
            return
        }

        VpnStatus.write(this, "connecting", name)
        startForegroundCompat(buildNotification("Подключение…", name))

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress("10.111.0.2", 32)
            .addRoute("0.0.0.0", 0)
            // Публичный адрес выбран намеренно: UDP-запросы перехватывает
            // наш DNS-мост, а TCP-фолбэк на 53 порт штатно уйдёт через прокси.
            .addDnsServer("1.1.1.1")
            .setBlocking(false)

        // IPv6 тоже заворачиваем, иначе часть приложений утечёт мимо VPN.
        try {
            builder.addAddress("fd00:111::2", 128)
            builder.addRoute("::", 0)
            builder.addDnsServer("2606:4700:4700::1111")
        } catch (_: Exception) {
        }

        // Собственные соединения приложения (включая Rust-клиент) не должны
        // попадать в собственный TUN — иначе бесконечная петля.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        val fd = try {
            builder.establish()
        } catch (e: Exception) {
            fail("Не удалось создать TUN: ${e.message ?: "ошибка"}")
            return
        }
        if (fd == null) {
            fail("Android не разрешил создать VPN-интерфейс")
            return
        }

        val result = try {
            VpnNative.startTun(fd.fd, config)
        } catch (e: Throwable) {
            fd.close()
            fail("VPN-ядро: ${e.message ?: "не удалось запустить"}")
            return
        }

        if (result == null || result.startsWith("ERR:")) {
            fd.close()
            fail(result?.removePrefix("ERR:") ?: "VPN-ядро не ответило")
            return
        }

        synchronized(stateLock) {
            tun = fd
            running = true
            VpnStatus.write(this, "connected", name)
        }
        notify(buildNotification("Подключено", name))
        startStats(name)
    }

    private fun startStats(server: String) {
        stopStats()
        val thread = Thread {
            while (true) {
                val raw = try {
                    VpnNative.stats()
                } catch (_: Throwable) {
                    null
                }
                var up = 0L
                var down = 0L
                if (raw != null) {
                    try {
                        val o = JSONObject(raw)
                        up = o.optLong("up")
                        down = o.optLong("down")
                    } catch (_: Exception) {
                    }
                }
                // Атомарно со stopVpn: после disconnected нельзя писать connected-heartbeat.
                val keepGoing = synchronized(stateLock) {
                    if (!running) {
                        false
                    } else {
                        VpnStatus.write(this, "connected", server, up = up, down = down)
                        true
                    }
                }
                if (!keepGoing) break
                notify(buildNotification("Подключено", speedText(server, up, down)))
                try {
                    Thread.sleep(1000)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
        thread.isDaemon = true
        synchronized(stateLock) { statsThread = thread }
        thread.start()
    }

    private fun stopStats() {
        val t = synchronized(stateLock) { statsThread.also { statsThread = null } }
        t?.interrupt()
        if (t != null && t !== Thread.currentThread()) {
            try { t.join(2000) } catch (_: InterruptedException) {}
        }
    }

    /** Снять stats-поток и закрыть TUN. Пишет disconnected только если не было ошибки. */
    private fun shutdown(writeDisconnected: Boolean) {
        synchronized(stateLock) {
            running = false
            if (writeDisconnected) VpnStatus.write(this, "disconnected")
        }
        stopStats()
        try { tun?.close() } catch (_: Throwable) {}
        tun = null
        try { VpnNative.stopTun() } catch (_: Throwable) {}
    }

    private fun stopVpn() {
        shutdown(writeDisconnected = true)
        try { stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        // Не перезаписывать error после fail(): onDestroy вызывается и после него.
        shutdown(writeDisconnected = !failed)
        try { stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
        super.onDestroy()
    }

    private fun fail(message: String) {
        failed = true
        synchronized(stateLock) {
            running = false
            VpnStatus.write(this, "error", message = message)
        }
        stopStats()
        try { tun?.close() } catch (_: Throwable) {}
        tun = null
        VpnNative.nativeError(message)
        try { VpnNative.stopTun() } catch (_: Throwable) {}
        try { stopForeground(android.app.Service.STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
        stopSelf()
    }

    private fun speedText(server: String, up: Long, down: Long): String {
        val now = System.currentTimeMillis()
        val dt = if (lastStatsAt > 0) ((now - lastStatsAt).coerceAtLeast(1)) / 1000.0 else 1.0
        val downSpeed = ((down - lastDown).coerceAtLeast(0) / dt).toLong()
        val upSpeed = ((up - lastUp).coerceAtLeast(0) / dt).toLong()
        lastUp = up
        lastDown = down
        lastStatsAt = now
        return "$server · ↓ ${formatSpeed(downSpeed)} · ↑ ${formatSpeed(upSpeed)}"
    }

    private fun formatSpeed(bytesPerSec: Long): String {
        val u = arrayOf("Б/с", "КБ/с", "МБ/с", "ГБ/с")
        var v = bytesPerSec.toDouble()
        var i = 0
        while (v >= 1024.0 && i < u.size - 1) { v /= 1024.0; i++ }
        return if (i == 0) "${v.toLong()} ${u[i]}" else String.format("%.1f ${u[i]}", v)
    }

    private fun serverName(config: String): String = try {
        JSONObject(config).getJSONObject("server").optString("name", "VPN")
    } catch (_: Exception) {
        "VPN"
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        )
        channel.description = getString(R.string.vpn_channel_desc)
        channel.setShowBadge(false)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun buildNotification(title: String, text: String): Notification {
        val open = Intent(this, MainActivity::class.java)
            .setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        val openPending = PendingIntent.getActivity(this, 1, open, PendingIntent.FLAG_IMMUTABLE)
        val stop = Intent(this, ProxyVpnService::class.java).setAction(ACTION_STOP)
        val stopPending = PendingIntent.getService(this, 2, stop, PendingIntent.FLAG_IMMUTABLE)

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openPending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(0, getString(R.string.vpn_stop), stopPending)
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        val type = if (Build.VERSION.SDK_INT >= 34) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    private fun notify(notification: Notification) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, notification)
    }
}
