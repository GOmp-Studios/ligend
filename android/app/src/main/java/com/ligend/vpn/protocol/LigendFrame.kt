package com.ligend.vpn.protocol

import java.nio.ByteBuffer

class LigendFrame(
    val version: Int = 0x02,
    val type: Int,
    val flags: Int = 0,
    val sequence: Long = 0,
    val payload: ByteArray = ByteArray(0),
    val padding: ByteArray = ByteArray(0)
) {
    companion object {
        const val TYPE_DATA = 0x01
        const val TYPE_DATA_FRAG = 0x02
        const val TYPE_CONTROL = 0x03
        const val TYPE_PADDING = 0x04
        const val TYPE_KEEPALIVE = 0x05
        const val TYPE_MIGRATE = 0x06

        const val FLAG_HAS_PADDING = 0x01
        const val FLAG_COMPRESSED = 0x02
        const val FLAG_URGENT = 0x04
        const val FLAG_ENCRYPTED = 0x08
        const val FLAG_BATCH_MODE = 0x10

        const val CTRL_SESSION_INIT = 0x01
        const val CTRL_IP_ASSIGN = 0x02
        const val CTRL_DNS_CONFIG = 0x03
        const val CTRL_MTU_UPDATE = 0x04
        const val CTRL_DISCONNECT = 0x05
        const val CTRL_SESSION_KEY = 0x06
        const val CTRL_CONN_ID = 0x07
        const val CTRL_PING = 0x08
        const val CTRL_PONG = 0x09

        const val HEADER_SIZE = 8
        
        fun decode(data: ByteArray): LigendFrame {
            if (data.size < HEADER_SIZE) throw IllegalArgumentException("Frame too short: ${data.size}")
            val buffer = ByteBuffer.wrap(data)
            val byte0 = buffer.get().toInt()
            val version = (byte0 ushr 4) and 0x0F
            val type = byte0 and 0x0F
            val flags = buffer.get().toInt() and 0xFF
            val payloadLen = buffer.getShort().toInt() and 0xFFFF
            val sequence = buffer.getInt().toLong() and 0xFFFFFFFFL
            
            if (data.size < HEADER_SIZE + payloadLen) {
                throw IllegalArgumentException("Frame payload truncated")
            }

            val payload = ByteArray(payloadLen)
            buffer.get(payload)
            
            val hasPadding = (flags and FLAG_HAS_PADDING) != 0
            val padding = if (hasPadding && data.size > HEADER_SIZE + payloadLen) {
                val padLen = data[data.size - 1].toInt() and 0xFF
                if (data.size >= HEADER_SIZE + payloadLen + padLen + 1) {
                    val padBytes = ByteArray(padLen)
                    buffer.get(padBytes)
                    padBytes
                } else {
                    ByteArray(0)
                }
            } else {
                ByteArray(0)
            }
            
            return LigendFrame(version, type, flags, sequence, payload, padding)
        }
            
        fun decodeBatch(payload: ByteArray): List<ByteArray> {
            if (payload.size < 2) return emptyList()
            val buf = ByteBuffer.wrap(payload)
            val count = buf.getShort().toInt() and 0xFFFF
            val packets = mutableListOf<ByteArray>()
            for (i in 0 until count) {
                if (buf.remaining() < 2) break
                val len = buf.getShort().toInt() and 0xFFFF
                if (buf.remaining() < len) break
                val pkt = ByteArray(len)
                buf.get(pkt)
                packets.add(pkt)
            }
            return packets
        }
    }

    fun encode(): ByteArray {
        val hasPadding = padding.isNotEmpty() || ((flags and FLAG_HAS_PADDING) != 0)
        val padLen = padding.size
        val totalSize = HEADER_SIZE + payload.size + (if (hasPadding) padLen + 1 else 0)
        val buffer = ByteBuffer.allocate(totalSize)
        
        val byte0 = ((version and 0x0F) shl 4) or (type and 0x0F)
        val actualFlags = if (hasPadding) (flags or FLAG_HAS_PADDING) else (flags and FLAG_HAS_PADDING.inv())
        
        buffer.put(byte0.toByte())
        buffer.put(actualFlags.toByte())
        buffer.putShort(payload.size.toShort())
        buffer.putInt(sequence.toInt())
        buffer.put(payload)
        
        if (hasPadding) {
            if (padLen > 0) {
                buffer.put(padding)
            }
            buffer.put(padLen.toByte())
        }
        
        return buffer.array()
    }
}
