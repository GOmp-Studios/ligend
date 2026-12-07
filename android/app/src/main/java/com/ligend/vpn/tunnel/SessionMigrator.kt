package com.ligend.vpn.tunnel

import com.ligend.vpn.protocol.LigendFrame
import kotlinx.coroutines.*
import java.security.SecureRandom

class SessionMigrator(
    private val pool: ConnectionPool,
    private val onMigrate: (ByteArray) -> Unit
) {
    private var job: Job? = null
    private val random = SecureRandom()
    
    fun start(scope: CoroutineScope) {
        job = scope.launch(Dispatchers.IO) {
            while (isActive) {
                val delayMinutes = random.nextInt(26) + 5 // 5 to 30 mins
                delay(delayMinutes * 60 * 1000L)
                
                val newSessionId = ByteArray(16)
                random.nextBytes(newSessionId)
                
                val migrateFrame = LigendFrame(
                    type = LigendFrame.TYPE_MIGRATE,
                    payload = newSessionId
                )
                pool.sendFrame(migrateFrame)
                onMigrate(newSessionId)
            }
        }
    }
    
    fun stop() {
        job?.cancel()
    }
}
