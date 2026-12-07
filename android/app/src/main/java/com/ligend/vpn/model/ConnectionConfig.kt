package com.ligend.vpn.model

import android.content.Context
import android.content.SharedPreferences

data class ConnectionConfig(
    val serverAddress: String,
    val serverPort: Int = 443,
    val secretPath: String,
    val secretKey: String,
    val useCDN: Boolean = false,
    val connectionCount: Int = 1,
    val gameMode: Boolean = true
) {
    companion object {
        private const val PREFS_NAME = "ligend_config"
        
        fun load(context: Context): ConnectionConfig {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return ConnectionConfig(
                serverAddress = prefs.getString("serverAddress", "") ?: "",
                serverPort = prefs.getInt("serverPort", 443),
                secretPath = prefs.getString("secretPath", "") ?: "",
                secretKey = prefs.getString("secretKey", "") ?: "",
                useCDN = prefs.getBoolean("useCDN", false),
                connectionCount = prefs.getInt("connectionCount", 1),
                gameMode = prefs.getBoolean("gameMode", true)
            )
        }
        
        fun save(context: Context, config: ConnectionConfig) {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().apply {
                putString("serverAddress", config.serverAddress)
                putInt("serverPort", config.serverPort)
                putString("secretPath", config.secretPath)
                putString("secretKey", config.secretKey)
                putBoolean("useCDN", config.useCDN)
                putInt("connectionCount", config.connectionCount)
                putBoolean("gameMode", config.gameMode)
                apply()
            }
        }
    }
}
