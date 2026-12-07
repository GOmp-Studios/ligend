package com.ligend.vpn.tunnel

import android.net.VpnService
import android.util.Log
import com.ligend.vpn.crypto.HmacAuth
import com.ligend.vpn.model.ConnectionConfig
import com.ligend.vpn.protocol.LigendFrame
import com.ligend.vpn.service.LigendVpnService
import com.ligend.vpn.ui.ConnectionState
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import okhttp3.*
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import javax.net.SocketFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class ProtectedSocketFactory(private val vpnService: VpnService) : SocketFactory() {
    private val tag = "LigendSocket"

    private fun applyLowLatencyOptions(socket: Socket) {
        try {
            socket.tcpNoDelay = true
            socket.trafficClass = 0x10 // IPTOS_LOWDELAY (minimum delay for games)
            socket.sendBufferSize = 1024 * 1024
            socket.receiveBufferSize = 1024 * 1024
        } catch (e: Exception) {
            Log.w(tag, "Failed to apply low-latency socket options: ${e.message}")
        }
    }

    override fun createSocket(): Socket {
        val socket = Socket()
        val protected = vpnService.protect(socket)
        applyLowLatencyOptions(socket)
        Log.d(tag, "createSocket() protected: $protected, tcpNoDelay: true")
        return socket
    }

    override fun createSocket(host: String, port: Int): Socket {
        val socket = Socket()
        val protected = vpnService.protect(socket)
        applyLowLatencyOptions(socket)
        Log.d(tag, "createSocket(host, port) protected: $protected")
        socket.connect(InetSocketAddress(host, port), 10000)
        return socket
    }

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket {
        val socket = Socket()
        val protected = vpnService.protect(socket)
        applyLowLatencyOptions(socket)
        Log.d(tag, "createSocket(host, port, local) protected: $protected")
        socket.bind(InetSocketAddress(localHost, localPort))
        socket.connect(InetSocketAddress(host, port), 10000)
        return socket
    }

    override fun createSocket(host: InetAddress, port: Int): Socket {
        val socket = Socket()
        val protected = vpnService.protect(socket)
        applyLowLatencyOptions(socket)
        Log.d(tag, "createSocket(inet, port) protected: $protected")
        socket.connect(InetSocketAddress(host, port), 10000)
        return socket
    }

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket {
        val socket = Socket()
        val protected = vpnService.protect(socket)
        applyLowLatencyOptions(socket)
        Log.d(tag, "createSocket(inet, port, local) protected: $protected")
        socket.bind(InetSocketAddress(localAddress, localPort))
        socket.connect(InetSocketAddress(address, port), 10000)
        return socket
    }
}

class RobustDns(private val vpnService: VpnService) : Dns {
    companion object {
        var lastResolvedIp: String = ""
    }

    override fun lookup(hostname: String): List<InetAddress> {
        // 1. Try system DNS first
        try {
            val addresses = Dns.SYSTEM.lookup(hostname)
            if (addresses.isNotEmpty()) {
                lastResolvedIp = addresses.first().hostAddress ?: ""
                return addresses
            }
        } catch (e: Exception) {
            Log.w("RobustDns", "System DNS failed for $hostname, trying direct DNS query: ${e.message}")
        }

        // 2. Direct DNS resolution over UDP 8.8.8.8 / 1.1.1.1 / 77.88.8.8
        for (dnsServer in listOf("1.1.1.1", "8.8.8.8", "77.88.8.8")) {
            try {
                val ip = queryDnsUdp(hostname, dnsServer)
                if (ip != null) {
                    lastResolvedIp = ip.hostAddress ?: ""
                    Log.i("RobustDns", "Resolved $hostname via $dnsServer -> ${ip.hostAddress}")
                    return listOf(ip)
                }
            } catch (e: Exception) {
                Log.w("RobustDns", "Direct query to $dnsServer failed: ${e.message}")
            }
        }

        throw java.net.UnknownHostException("Unable to resolve host $hostname via any DNS provider")
    }

    private fun queryDnsUdp(hostname: String, dnsServerIp: String): InetAddress? {
        val socket = DatagramSocket()
        try {
            vpnService.protect(socket)
            socket.soTimeout = 3000

            val query = buildDnsQuery(hostname)
            val dnsServer = InetAddress.getByName(dnsServerIp)
            val packet = DatagramPacket(query, query.size, dnsServer, 53)
            socket.send(packet)

            val responseBuf = ByteArray(512)
            val responsePacket = DatagramPacket(responseBuf, responseBuf.size)
            socket.receive(responsePacket)

            return parseDnsResponse(responseBuf, responsePacket.length)
        } finally {
            socket.close()
        }
    }

    private fun buildDnsQuery(hostname: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34))
        out.write(byteArrayOf(0x01, 0x00))
        out.write(byteArrayOf(0x00, 0x01))
        out.write(byteArrayOf(0x00, 0x00))
        out.write(byteArrayOf(0x00, 0x00))
        out.write(byteArrayOf(0x00, 0x00))

        for (part in hostname.split('.')) {
            val bytes = part.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)

        out.write(byteArrayOf(0x00, 0x01))
        out.write(byteArrayOf(0x00, 0x01))

        return out.toByteArray()
    }

    private fun parseDnsResponse(buf: ByteArray, length: Int): InetAddress? {
        if (length < 12) return null
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        if (anCount == 0) return null

        var pos = 12
        while (pos < length && buf[pos].toInt() != 0) {
            val len = buf[pos].toInt() and 0xFF
            if ((len and 0xC0) == 0xC0) {
                pos += 2
                break
            }
            pos += len + 1
        }
        if (pos < length && buf[pos].toInt() == 0) pos++
        pos += 4

        for (i in 0 until anCount) {
            if (pos >= length) break
            if ((buf[pos].toInt() and 0xC0) == 0xC0) {
                pos += 2
            } else {
                while (pos < length && buf[pos].toInt() != 0) pos += (buf[pos].toInt() and 0xFF) + 1
                if (pos < length) pos++
            }

            if (pos + 10 > length) break
            val type = ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
            val rdLength = ((buf[pos + 8].toInt() and 0xFF) shl 8) or (buf[pos + 9].toInt() and 0xFF)
            pos += 10

            if (type == 1 && rdLength == 4 && pos + 4 <= length) {
                val ipBytes = byteArrayOf(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3])
                return InetAddress.getByAddress(ipBytes)
            }
            pos += rdLength
        }
        return null
    }
}

class WebSocketTunnel(
    private val vpnService: VpnService,
    private val config: ConnectionConfig,
    private val scope: CoroutineScope
) {
    private val tag = "WebSocketTunnel"

    private val trustAllCerts = arrayOf<TrustManager>(object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    })

    private val sslContext = SSLContext.getInstance("TLS").apply {
        init(null, trustAllCerts, java.security.SecureRandom())
    }

    private val client: OkHttpClient = OkHttpClient.Builder()
        .dns(RobustDns(vpnService))
        .socketFactory(ProtectedSocketFactory(vpnService))
        .sslSocketFactory(sslContext.socketFactory, trustAllCerts[0] as X509TrustManager)
        .hostnameVerifier { _, _ -> true }
        .pingInterval(30, java.util.concurrent.TimeUnit.SECONDS)
        .build()

    private var webSocket: WebSocket? = null
    
    private val _frames = MutableSharedFlow<LigendFrame>(replay = 100)
    val frames: SharedFlow<LigendFrame> = _frames
    
    var isConnected = false
        private set
        
    fun connect() {
        val cleanHost = config.serverAddress.trim()
        val cleanPath = config.secretPath.trim().trimStart('/')
        val cleanKey = config.secretKey.trim()

        if (cleanHost.isEmpty() || cleanPath.isEmpty() || cleanKey.isEmpty()) {
            LigendVpnService.connectionState.value = ConnectionState.Error("Заполните настройки сервера!")
            return
        }

        val headers = HmacAuth.generateAuthHeaders(cleanKey)
        val url = "wss://${cleanHost}:${config.serverPort}/${cleanPath}"
        Log.d(tag, "Connecting WebSocket to: $url")
        
        val requestBuilder = Request.Builder().url(url)
        headers.forEach { (k, v) -> requestBuilder.addHeader(k, v) }
        requestBuilder.addHeader("Sec-WebSocket-Protocol", "v2.ligend")
        
        val request = requestBuilder.build()
        
        webSocket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                Log.d(tag, "WebSocket onOpen: Connected successfully (HTTP ${response.code})")
                isConnected = true
                retryAttempt = 0
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                try {
                    val frame = LigendFrame.decode(bytes.toByteArray())
                    scope.launch { _frames.emit(frame) }
                } catch (e: Exception) {
                    Log.e(tag, "Decode error: ${e.message}")
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                Log.d(tag, "WebSocket onClosed: $code $reason")
                isConnected = false
                reconnect()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val errorMsg = if (response != null) {
                    "HTTP ${response.code}: ${response.message}"
                } else {
                    t.message ?: "Connection error"
                }
                Log.e(tag, "WebSocket onFailure: $errorMsg", t)
                LigendVpnService.connectionState.value = ConnectionState.Error(errorMsg)
                isConnected = false
                reconnect()
            }
        })
    }
    
    fun sendFrame(frame: LigendFrame) {
        if (isConnected) {
            webSocket?.send(frame.encode().toByteString())
        }
    }
    
    fun disconnect() {
        webSocket?.close(1000, "User disconnected")
        isConnected = false
        retryAttempt = 0
    }
    
    private var retryAttempt = 0

    private fun reconnect() {
        scope.launch {
            val backoffMs = (1000L * (1L shl retryAttempt.coerceAtMost(5))).coerceAtMost(30000L)
            retryAttempt++
            Log.d(tag, "Reconnecting in ${backoffMs}ms (attempt $retryAttempt)...")
            delay(backoffMs)
            if (!isConnected) {
                connect()
            }
        }
    }
}
