package com.ligend.vpn.ui

import android.webkit.JavascriptInterface
import androidx.appcompat.app.AlertDialog
import com.ligend.core.mobile.Mobile
import com.ligend.vpn.BuildConfig
import com.ligend.vpn.model.Profiles
import com.ligend.vpn.service.LigendVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference

/**
 * Answers the calls of ui.html (the same page the Windows app shows) with the
 * state of the Android app. Methods run on a WebView thread; slow work goes to [scope]
 * and shows up in the next getState (testing / loading flags), like on Windows.
 */
class Bridge(private val a: MainActivity) {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val toastMsg = AtomicReference("")
    @Volatile private var pings: Map<String, String> = emptyMap()
    @Volatile private var testing = false
    @Volatile private var loading = false

    private fun toast(m: String) = toastMsg.set(m)

    @JavascriptInterface
    fun call(m: String, args: String): String? = try {
        val ar = JSONArray(args)
        when (m) {
            "getState" -> state()
            "importText" -> { importText(ar.optString(0)); null }
            "updateSub" -> { updateSub(ar.optString(0)); null }
            "selectServer" -> { select(ar.optInt(0, -1)); null }
            "removeServer" -> { Profiles.remove(a, ar.optInt(0, -1)); null }
            "clearAll" -> { Profiles.clear(a); pings = emptyMap(); null }
            "test" -> { test(); null }
            "connect" -> { connect(); null }
            "disconnect" -> { a.runOnUiThread { a.stopVpn() }; null }
            "openLog" -> { a.runOnUiThread { log() }; null }
            "scan" -> { a.runOnUiThread { a.scan() }; null }
            "getSettings" -> Profiles.settings(a)
            "saveSettings" -> { Profiles.setSettings(a, ar.optString(0)); null }
            "resetSettings" -> { Profiles.setSettings(a, "{}"); null }
            "checkRoute" -> JSONObject.quote(Mobile.checkRoute(Profiles.settings(a), ar.optString(0)))
            else -> null // setMode and the rest only matter on Windows
        }
    } catch (e: Exception) {
        toast(e.message ?: "Ошибка")
        null
    }

    @JavascriptInterface
    fun clipboard(): String = a.clipboardText()

    /** Blocking yes/no dialog for the page's confirm(). */
    @JavascriptInterface
    fun confirm(msg: String): Boolean {
        val latch = CountDownLatch(1)
        var ok = false
        a.runOnUiThread {
            AlertDialog.Builder(a)
                .setMessage(msg)
                .setCancelable(false)
                .setPositiveButton("Да") { _, _ -> ok = true; latch.countDown() }
                .setNegativeButton("Отмена") { _, _ -> latch.countDown() }
                .show()
        }
        latch.await()
        return ok
    }

    private fun state(): String {
        val cs = LigendVpnService.connectionState.value
        val stats = LigendVpnService.vpnStats.value
        val servers = Profiles.servers(a)
        val o = JSONObject()
        o.put("phase", when (cs) {
            is ConnectionState.Disconnected -> "idle"
            is ConnectionState.Connecting -> "connecting"
            is ConnectionState.Connected -> "connected"
            is ConnectionState.Error -> "error"
        })
        o.put("error", (cs as? ConnectionState.Error)?.message ?: "")
        o.put("mode", "tun")
        o.put("servers", JSONArray(servers.map { JSONObject().put("name", it.name).put("addr", it.addr).put("mode", it.mode) }))
        o.put("selected", Profiles.selected(a))
        o.put("sub_url", Profiles.subUrl(a))
        o.put("pings", JSONObject(pings))
        o.put("testing", testing)
        o.put("loading", loading)
        if (cs is ConnectionState.Connected) {
            o.put("server", cs.server).put("addr", cs.addr).put("route", cs.mode)
            o.put("rtt", stats.pingMs).put("up", stats.uploadBytes).put("down", stats.downloadBytes)
            o.put("since", (if (stats.connectedAt > 0) stats.connectedAt else cs.connectedAt) / 1000)
        }
        o.put("toast", toastMsg.getAndSet(""))
        o.put("version", BuildConfig.VERSION_NAME)
        o.put("routing", JSONObject(Profiles.settings(a)).optString("route", "smart"))
        o.put("ru_ranges", Mobile.ruRanges())
        return o.toString()
    }

    private fun connect() {
        if (Profiles.servers(a).isEmpty()) { toast("Добавьте ключ или подписку"); return }
        a.runOnUiThread { a.startVpn() }
    }

    private fun select(i: Int) {
        Profiles.setSelected(a, i)
        if (LigendVpnService.connectionState.value is ConnectionState.Connected) toast("Переподключитесь, чтобы применить")
    }

    private fun importText(raw: String) {
        val text = raw.trim()
        if (text.startsWith("http://") || text.startsWith("https://")) { updateSub(text); return }
        runCatching { Profiles.parseStrict(text) }
            .onSuccess { toast(if (Profiles.add(a, it) > 0) "Добавлено серверов: ${it.size}" else "Эти ключи уже есть") }
            .onFailure { toast("Не похоже на ключ: ${it.message}") }
    }

    private fun updateSub(url: String) {
        val u = url.ifBlank { Profiles.subUrl(a) }
        if (u.isBlank() || loading) return
        loading = true
        scope.launch {
            runCatching { Mobile.fetchSubscription(u) }
                .onSuccess { Profiles.setSubscription(a, u, it); toast("Подписка обновлена") }
                .onFailure { toast("Ошибка подписки: ${it.message}") }
            loading = false
        }
    }

    private fun test() {
        val links = Profiles.links(a)
        if (links.isBlank() || testing) return
        testing = true
        scope.launch {
            val best = mutableMapOf<String, Long>()
            runCatching {
                val arr = JSONArray(Mobile.test(links))
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    if (o.has("error")) continue
                    val key = o.optString("name") + "|" + o.optString("addr")
                    best[key] = minOf(best[key] ?: Long.MAX_VALUE, o.optLong("rtt_ms"))
                }
            }
            pings = Profiles.servers(a).associate { s ->
                val k = s.name + "|" + s.addr
                k to (best[k]?.let { "$it мс" } ?: "недоступен")
            }
            testing = false
        }
    }

    private fun log() {
        val tv = android.widget.TextView(a).apply {
            text = Mobile.logs().ifBlank { "Журнал пуст" }
            textSize = 11f
            setPadding(40, 20, 40, 20)
            setTextIsSelectable(true)
        }
        AlertDialog.Builder(a).setTitle("Журнал").setView(android.widget.ScrollView(a).apply { addView(tv) })
            .setPositiveButton("Закрыть", null).show()
    }
}
