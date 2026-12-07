package com.ligend.vpn.ui

import android.annotation.SuppressLint
import android.content.ClipboardManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.ligend.vpn.model.Profiles
import com.ligend.vpn.service.LigendVpnService
import org.json.JSONObject

/** Hosts ui.html, the same interface as the Windows app (see Bridge for the calls it makes). */
class MainActivity : AppCompatActivity() {

    private lateinit var web: WebView

    private val scanner = registerForActivityResult(ScanContract()) { res ->
        res.contents?.let { web.evaluateJavascript("window.__qr(${JSONObject.quote(it)})", null) }
    }

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) {
            val i = Intent(this, LigendVpnService::class.java).setAction(LigendVpnService.ACTION_CONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i) else startService(i)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        web = WebView(this).apply {
            setBackgroundColor(0xFF111214.toInt())
            settings.javaScriptEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            isLongClickable = false
            overScrollMode = WebView.OVER_SCROLL_NEVER
            webViewClient = object : WebViewClient() { // the page never leaves the app
                override fun shouldOverrideUrlLoading(v: WebView, r: android.webkit.WebResourceRequest) = true
            }
            addJavascriptInterface(Bridge(this@MainActivity), "Android")
        }
        setContentView(web)
        ViewCompat.setOnApplyWindowInsetsListener(web) { v, ins ->
            val b = ins.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
            v.setPadding(b.left, b.top, b.right, b.bottom)
            ins
        }
        WindowCompat.getInsetsController(window, web).isAppearanceLightStatusBars = false
        WindowCompat.getInsetsController(window, web).isAppearanceLightNavigationBars = false

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                web.evaluateJavascript("goBack()") { handled ->
                    if (handled != "true") { isEnabled = false; onBackPressedDispatcher.onBackPressed() }
                }
            }
        })
        importFromIntent(intent)
        web.loadUrl("file:///android_asset/ui.html")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        importFromIntent(intent)
    }

    /** Handles ligend2://… links opened from a browser or messenger. */
    private fun importFromIntent(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (!data.startsWith("ligend2://")) return
        intent.data = null
        val added = runCatching { Profiles.add(this, Profiles.parseStrict(data)) }
        Toast.makeText(this, added.fold(
            { if (it > 0) "Ключ добавлен" else "Этот ключ уже есть" },
            { "Неверный ключ: ${it.message}" }), Toast.LENGTH_SHORT).show()
    }

    fun clipboardText(): String =
        getSystemService(ClipboardManager::class.java)?.primaryClip
            ?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString() ?: ""

    fun scan() = scanner.launch(
        ScanOptions().setPrompt("Наведите на QR-код ключа или подписки").setBeepEnabled(false).setOrientationLocked(false))

    fun startVpn() {
        val i = VpnService.prepare(this)
        if (i != null) vpnPermission.launch(i)
        else {
            val s = Intent(this, LigendVpnService::class.java).setAction(LigendVpnService.ACTION_CONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(s) else startService(s)
        }
    }

    fun stopVpn() {
        startService(Intent(this, LigendVpnService::class.java).setAction(LigendVpnService.ACTION_DISCONNECT))
    }

    override fun onDestroy() {
        web.removeJavascriptInterface("Android")
        super.onDestroy()
    }
}
