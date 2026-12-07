package com.ligend.vpn.protocol

import kotlinx.coroutines.*
import java.security.SecureRandom

class TrafficShaper(private val onSendPadding: (LigendFrame) -> Unit) {
    private var job: Job? = null
    private val random = SecureRandom()
    
    fun start(scope: CoroutineScope) {
        job = scope.launch(Dispatchers.IO) {
            while (isActive) {
                // Random padding every 5 to 15 seconds
                val delayMs = (random.nextInt(10) + 5) * 1000L
                delay(delayMs)
                
                val padSize = random.nextInt(64) + 16
                val padding = ByteArray(padSize)
                random.nextBytes(padding)
                
                val frame = LigendFrame(
                    type = LigendFrame.TYPE_PADDING,
                    flags = LigendFrame.FLAG_HAS_PADDING,
                    padding = padding
                )
                onSendPadding(frame)
            }
        }
    }
    
    fun stop() {
        job?.cancel()
    }
}
