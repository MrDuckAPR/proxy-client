package dev.apostol.proxyclient

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.enableEdgeToEdge
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
    VpnBridge.attach(this)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
        ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
      ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1001)
    }
  }

  override fun onResume() {
    super.onResume()
    // Диалог разрешения VPN мог вернуть управление без ActivityResult.
    VpnBridge.onResume(this)
    // VPN живёт в отдельном процессе: подтягиваем его статус в UI.
    VpnBridge.syncStatus(this)
  }

  override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
    super.onActivityResult(requestCode, resultCode, data)
    VpnBridge.onActivityResult(this, requestCode, resultCode)
  }

  override fun onDestroy() {
    VpnBridge.detach(this)
    super.onDestroy()
  }
}
