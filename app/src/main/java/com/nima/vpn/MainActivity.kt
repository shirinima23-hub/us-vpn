package com.nima.vpn

import android.app.Activity
import android.content.ClipboardManager
import android.content.Intent
import android.net.VpnService
import android.os.*
import android.widget.*

class MainActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var status: TextView
    private val refresh = object : Runnable {
        override fun run() { status.text = TunService.status; handler.postDelayed(this, 500) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 120, 40, 40) }
        status = TextView(this).apply { textSize = 22f }
        box.addView(status)
        fun button(label: String, action: () -> Unit) =
            box.addView(Button(this).apply { text = label; setOnClickListener { action() } })
        button("اتصال") {
            val ask = VpnService.prepare(this)
            if (ask != null) startActivityForResult(ask, 1) else start()
        }
        button("قطع") { startService(Intent(this, TunService::class.java).setAction("stop")) }
        button("افزودن کانفیگ از کلیپ‌بورد") {
            val clip = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
            val found = links(clip.primaryClip?.getItemAt(0)?.text?.toString() ?: "")
            val prefs = getSharedPreferences("s", MODE_PRIVATE)
            prefs.edit().putString("manual", (found + links(prefs.getString("manual", "")!!))
                .distinct().take(200).joinToString("\n")).apply()
            Toast.makeText(this, "${found.size} کانفیگ ذخیره شد", Toast.LENGTH_SHORT).show()
        }
        setContentView(box)
    }

    private fun start() {
        val i = Intent(this, TunService::class.java)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i) else startService(i)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (resultCode == RESULT_OK) start()
    }

    override fun onResume() { super.onResume(); handler.post(refresh) }
    override fun onPause() { super.onPause(); handler.removeCallbacks(refresh) }
}
