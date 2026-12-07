package com.ligend.vpn.model

import android.content.Context
import com.ligend.core.mobile.Mobile
import org.json.JSONArray

/** One server parsed from a ligend2:// link. */
data class Server(val name: String, val addr: String, val mode: String, val link: String)

/**
 * Saved keys and subscription. Links are stored as text (one per line);
 * [selected] is the index of the chosen server or -1 for automatic choice.
 */
object Profiles {
    private const val PREFS = "ligend_profiles"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // Not in PREFS: clear() wipes the server list but must keep the settings.
    private fun settingsPrefs(ctx: Context) = ctx.getSharedPreferences("ligend_settings", Context.MODE_PRIVATE)

    /** App and protocol settings as JSON (the format the settings screen edits); defaults filled in. */
    fun settings(ctx: Context): String =
        runCatching { Mobile.normalizeSettings(settingsPrefs(ctx).getString("json", "") ?: "") }
            .getOrElse { Mobile.normalizeSettings("{}") }

    fun setSettings(ctx: Context, json: String) =
        settingsPrefs(ctx).edit().putString("json", Mobile.normalizeSettings(json)).apply()

    fun links(ctx: Context): String = prefs(ctx).getString("links", "") ?: ""
    fun subUrl(ctx: Context): String = prefs(ctx).getString("sub_url", "") ?: ""
    fun selected(ctx: Context): Int = prefs(ctx).getInt("selected", -1)

    fun setSelected(ctx: Context, i: Int) = prefs(ctx).edit().putInt("selected", i).apply()

    fun servers(ctx: Context): List<Server> = parse(links(ctx))

    /** Parses links or a subscription body; throws on invalid input. */
    fun parseStrict(text: String): List<Server> {
        val arr = JSONArray(Mobile.parseLinks(text))
        return (0 until arr.length()).map {
            val o = arr.getJSONObject(it)
            Server(o.getString("name"), o.getString("addr"), o.getString("mode"), o.getString("link"))
        }
    }

    private fun parse(text: String): List<Server> =
        if (text.isBlank()) emptyList() else runCatching { parseStrict(text) }.getOrDefault(emptyList())

    /** Adds servers, skipping duplicates. Returns how many were new. */
    fun add(ctx: Context, servers: List<Server>): Int {
        val cur = servers(ctx).map { it.link }.toMutableList()
        val fresh = servers.map { it.link }.filter { it !in cur }
        cur += fresh
        prefs(ctx).edit().putString("links", cur.joinToString("\n")).apply()
        return fresh.size
    }

    /** Replaces everything with a subscription's content. */
    fun setSubscription(ctx: Context, url: String, links: String) {
        prefs(ctx).edit().putString("sub_url", url).putString("links", links).putInt("selected", -1).apply()
    }

    fun remove(ctx: Context, index: Int) {
        val cur = servers(ctx).toMutableList()
        if (index !in cur.indices) return
        cur.removeAt(index)
        val sel = selected(ctx)
        prefs(ctx).edit()
            .putString("links", cur.joinToString("\n") { it.link })
            .putInt("selected", if (sel == index) -1 else if (sel > index) sel - 1 else sel)
            .apply()
    }

    fun clear(ctx: Context) = prefs(ctx).edit().clear().apply()

    /** Links passed to the core: the chosen server, or all of them for auto mode. */
    fun linksForConnect(ctx: Context): String {
        val all = servers(ctx)
        val sel = selected(ctx)
        return if (sel in all.indices) all[sel].link else all.joinToString("\n") { it.link }
    }
}
