package com.ligend.vpn.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.ligend.core.mobile.Mobile
import com.ligend.vpn.model.Profiles
import com.ligend.vpn.ui.ConnectionState
import com.ligend.vpn.ui.MainActivity
import com.ligend.vpn.ui.VpnStats
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject

/**
 * VPN service. The protocol itself lives in the Go core (libs/ligend.aar):
 * this class only creates the TUN interface, hands its descriptor to the
 * core and reports status. The app excludes itself from the VPN so the
 * core's own connections go straight to the network.
 */
class LigendVpnService : VpnService() {
    companion object {
        private const val TAG = "LigendVpnService"
        private const val MTU = 1500
        val connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
        val vpnStats = MutableStateFlow(VpnStats())

        const val ACTION_CONNECT = "com.ligend.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.ligend.vpn.DISCONNECT"
    }

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var statsJob: Job? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> connect()
            ACTION_DISCONNECT -> {
                disconnect()
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    private fun connect() {
        startForegroundNotification("Подключение…")
        if (Mobile.running()) return
        val links = Profiles.linksForConnect(this)
        if (links.isBlank()) {
            fail("Добавьте ключ или подписку")
            return
        }
        connectionState.value = ConnectionState.Connecting
        scope.launch {
            val tun = try {
                val settingsJson = Profiles.settings(this@LigendVpnService)
                val b = Builder()
                    .setSession("Ligend")
                    .setMtu(MTU)
                    .addAddress("172.19.0.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addAddress("fdfe:dcba:9876::1", 126)
                    .addRoute("::", 0)
                    .addDisallowedApplication(packageName)
                val dns = JSONObject(settingsJson).optJSONArray("dns")
                for (i in 0 until (dns?.length() ?: 0)) b.addDnsServer(dns!!.getString(i))
                b.establish()
            } catch (e: Exception) {
                null
            }
            if (tun == null) {
                fail("Нет разрешения на VPN")
                return@launch
            }
            val fd = tun.detachFd()
            try {
                Mobile.setSettings(Profiles.settings(this@LigendVpnService))
                Mobile.start(links, fd.toLong(), MTU.toLong())
            } catch (e: Exception) {
                ParcelFileDescriptor.adoptFd(fd).close()
                Log.w(TAG, "start failed: ${e.message}\n${Mobile.logs()}")
                fail(e.message ?: "Не удалось подключиться")
                return@launch
            }
            val st = JSONObject(Mobile.status())
            connectionState.value = ConnectionState.Connected(
                server = st.optString("server"),
                addr = st.optString("addr"),
                mode = st.optString("mode"),
                connectedAt = System.currentTimeMillis()
            )
            startForegroundNotification("Защита активна · ${st.optString("server")}")
            watchNetwork()
            pollStats()
        }
    }

    private fun pollStats() {
        statsJob?.cancel()
        statsJob = scope.launch {
            val since = System.currentTimeMillis()
            while (isActive && Mobile.running()) {
                val st = JSONObject(Mobile.status())
                vpnStats.value = VpnStats(
                    downloadBytes = st.optLong("down"),
                    uploadBytes = st.optLong("up"),
                    connectedAt = since,
                    pingMs = st.optLong("rtt_ms")
                )
                val cur = connectionState.value
                if (cur is ConnectionState.Connected && cur.server != st.optString("server")) {
                    connectionState.value = cur.copy(
                        server = st.optString("server"), addr = st.optString("addr"), mode = st.optString("mode")
                    )
                }
                delay(1000)
            }
        }
    }

    /** Re-test servers when the device switches networks (Wi-Fi ↔ mobile). */
    private fun watchNetwork() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            private var first = true
            override fun onAvailable(network: Network) {
                if (first) { first = false; return }
                Mobile.reselect()
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(cb) }.onSuccess { netCallback = cb }
    }

    private fun fail(msg: String) {
        connectionState.value = ConnectionState.Error(msg)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun disconnect() {
        statsJob?.cancel()
        netCallback?.let { cb ->
            runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        netCallback = null
        Mobile.stop()
        connectionState.value = ConnectionState.Disconnected
        vpnStats.value = VpnStats()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        disconnect()
        stopSelf()
    }

    override fun onDestroy() {
        if (Mobile.running()) disconnect()
        scope.cancel()
        super.onDestroy()
    }

    private fun startForegroundNotification(text: String) {
        val channelId = "ligend_vpn"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(
                NotificationChannel(channelId, "Ligend VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, LigendVpnService::class.java).setAction(ACTION_DISCONNECT), PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, channelId)
            .setContentTitle("Ligend")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_secure)
            .setContentIntent(open)
            .addAction(0, "Отключить", stop)
            .setOngoing(true)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, 1, n, type)
    }
}
