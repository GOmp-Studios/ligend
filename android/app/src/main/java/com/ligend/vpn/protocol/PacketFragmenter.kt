package com.ligend.vpn.protocol

import java.nio.ByteBuffer

object PacketFragmenter {
    private var nextFragId = 0
    
    fun fragment(packet: ByteArray, maxSize: Int = 800): List<LigendFrame> {
        if (packet.size <= maxSize) {
            return listOf(LigendFrame(type = LigendFrame.TYPE_DATA, payload = packet))
        }
        
        val fragments = mutableListOf<LigendFrame>()
        val fragId = nextFragId++ and 0xFFFF
        var offset = 0
        var seq = 0L
        
        while (offset < packet.size) {
            val chunkLen = minOf(maxSize, packet.size - offset)
            val chunk = packet.copyOfRange(offset, offset + chunkLen)
            
            val payload = ByteBuffer.allocate(2 + chunk.size)
                .putShort(fragId.toShort())
                .put(chunk)
                .array()
                
            fragments.add(LigendFrame(
                type = LigendFrame.TYPE_DATA_FRAG,
                sequence = seq++,
                payload = payload
            ))
            
            offset += chunkLen
        }
        
        return fragments
    }
    
    fun reassemble(fragments: List<LigendFrame>): ByteArray {
        val sorted = fragments.sortedBy { it.sequence }
        var totalSize = 0
        for (f in sorted) {
            totalSize += f.payload.size - 2
        }
        
        val buffer = ByteBuffer.allocate(totalSize)
        for (f in sorted) {
            buffer.put(f.payload, 2, f.payload.size - 2)
        }
        return buffer.array()
    }
}
