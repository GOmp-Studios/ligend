package com.ligend.vpn.tunnel

import android.net.VpnService
import com.ligend.vpn.model.ConnectionConfig
import com.ligend.vpn.protocol.LigendFrame
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow

class ConnectionPool(
    private val vpnService: VpnService,
    private val config: ConnectionConfig,
    private val scope: CoroutineScope
) {
    private val tunnels = mutableListOf<WebSocketTunnel>()
    private var nextTunnelIdx = 0
    
    private val _frames = MutableSharedFlow<LigendFrame>(replay = 100)
    val frames: SharedFlow<LigendFrame> = _frames
    
    fun start() {
        for (i in 0 until config.connectionCount) {
            val tunnel = WebSocketTunnel(vpnService, config, scope)
            tunnels.add(tunnel)
            
            scope.launch {
                tunnel.frames.collect { frame ->
                    _frames.emit(frame)
                }
            }
            
            tunnel.connect()
        }
    }
    
    fun sendFrame(frame: LigendFrame) {
        val activeTunnels = tunnels.filter { it.isConnected }
        if (activeTunnels.isNotEmpty()) {
            val tunnel = activeTunnels[nextTunnelIdx % activeTunnels.size]
            nextTunnelIdx++
            tunnel.sendFrame(frame)
        }
    }
    
    fun stop() {
        tunnels.forEach { it.disconnect() }
        tunnels.clear()
    }
}
