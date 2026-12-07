package com.ligend.vpn.crypto

import android.util.Base64
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object HmacAuth {
    private val secureRandom = SecureRandom()

    fun generateAuthHeaders(secretKey: String): Map<String, String> {
        val nonceBytes = ByteArray(8)
        secureRandom.nextBytes(nonceBytes)
        val nonce = nonceBytes.joinToString("") { "%02x".format(it) }
        val timestamp = (System.currentTimeMillis() / 1000).toString()
        
        val decodedKey = Base64.decode(secretKey, Base64.DEFAULT)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(decodedKey, "HmacSHA256"))
        
        val message = (timestamp + nonce).toByteArray()
        val signature = mac.doFinal(message)
        val requestId = Base64.encodeToString(signature, Base64.NO_WRAP)
        
        return mapOf(
            "X-Request-ID" to requestId,
            "X-Timestamp" to timestamp,
            "X-Nonce" to nonce,
            "Sec-WebSocket-Protocol" to "v2.ligend"
        )
    }
}
