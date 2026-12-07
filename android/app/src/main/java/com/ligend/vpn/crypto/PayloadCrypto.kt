package com.ligend.vpn.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object PayloadCrypto {
    private val secureRandom = SecureRandom()
    private const val ALGORITHM = "ChaCha20-Poly1305"
    private const val NONCE_SIZE = 12

    fun encrypt(key: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = ByteArray(NONCE_SIZE)
        secureRandom.nextBytes(nonce)
        
        val cipher = Cipher.getInstance(ALGORITHM)
        val secretKeySpec = SecretKeySpec(key, "ChaCha20")
        val ivSpec = IvParameterSpec(nonce)
        
        cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec, ivSpec)
        val ciphertext = cipher.doFinal(plaintext)
        
        return nonce + ciphertext
    }

    fun decrypt(key: ByteArray, data: ByteArray): ByteArray {
        if (data.size < NONCE_SIZE) throw IllegalArgumentException("Data too short")
        
        val nonce = data.copyOfRange(0, NONCE_SIZE)
        val ciphertext = data.copyOfRange(NONCE_SIZE, data.size)
        
        val cipher = Cipher.getInstance(ALGORITHM)
        val secretKeySpec = SecretKeySpec(key, "ChaCha20")
        val ivSpec = IvParameterSpec(nonce)
        
        cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, ivSpec)
        return cipher.doFinal(ciphertext)
    }
}
