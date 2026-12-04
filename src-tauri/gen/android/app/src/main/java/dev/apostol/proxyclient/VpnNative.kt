package dev.apostol.proxyclient

/**
 * JNI-точка входа в Rust TUN-движок.
 *
 * В процессе `:vpn` вызываются `startTun`, `stopTun`, `stats`; в UI-процессе —
 * `setServiceStatus` для мгновенной синхронизации после возврата в приложение.
 */
object VpnNative {
    init {
        System.loadLibrary("proxy_client")
    }

    external fun startTun(fd: Int, configJson: String): String?
    external fun stopTun()
    external fun stats(): String?
    external fun setServiceStatus(json: String)
    external fun nativeError(message: String)
}
