package com.ligend.vpn.ui

data class VpnStats(
    val downloadBytes: Long = 0L,
    val uploadBytes: Long = 0L,
    val connectedAt: Long = 0L,
    val pingMs: Long = 0L
)

sealed class ConnectionState {
    object Disconnected : ConnectionState()
    object Connecting : ConnectionState()
    data class Connected(
        val server: String,
        val addr: String,
        val mode: String,
        val connectedAt: Long
    ) : ConnectionState()
    data class Error(val message: String) : ConnectionState()
}
