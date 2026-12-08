package com.nima.vpn

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.net.URL
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import kotlin.concurrent.thread

class TunService : VpnService() {
    companion object { @Volatile var status = "قطع" }

    private var tun: ParcelFileDescriptor? = null
    private var core: CoreController? = null
    @Volatile private var run = 0
    private val sources = listOf(
        "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt")

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "stop") { shutdown("قطع"); return START_NOT_STICKY }
        if (Build.VERSION.SDK_INT >= 26) getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "vpn")
            else Notification.Builder(this)
        startForeground(1, builder.setContentTitle("Nima VPN")
            .setSmallIcon(android.R.drawable.ic_lock_lock).build())
        if (core == null) {
            val mine = ++run
            thread { runCatching { connect(mine) }.onFailure { if (mine == run) shutdown("خطا: ${it.message}") } }
        }
        return START_NOT_STICKY
    }

    private fun connect(mine: Int) {
        go.Seq.setContext(applicationContext)
        Libv2ray.initCoreEnv(filesDir.absolutePath, "")
        val prefs = getSharedPreferences("s", MODE_PRIVATE)
        status = "دریافت لیست..."
        val saved = links(prefs.getString("good", "")!!) + links(prefs.getString("manual", "")!!)
        val fresh = sources.flatMap { url ->
            runCatching {
                val c = URL(url).openConnection()
                c.connectTimeout = 15000
                c.readTimeout = 15000
                links(c.getInputStream().bufferedReader().readText())
            }.getOrDefault(emptyList())
        }.shuffled().take(500)
        val all = (saved + fresh).distinct().filter { parse(it) != null }

        val pool = Executors.newFixedThreadPool(8)
        val done = ExecutorCompletionService<Pair<String, Int>?>(pool)
        all.forEach { link -> done.submit {
            val modes = if (parse(link)!!.getJSONObject("streamSettings").getString("security") == "none")
                listOf(0) else listOf(1, 2, 0)
            modes.firstOrNull { m ->
                mine == run && runCatching { Libv2ray.measureOutboundDelay(testConfig(link, m),
                    "https://www.gstatic.com/generate_204") > 0 }.getOrDefault(false)
            }?.let { link to it }
        } }
        val best = mutableListOf<Pair<String, Int>>()
        var i = 0
        while (i < all.size && best.size < 5 && mine == run) {
            done.take().get()?.let { best.add(it) }
            i++
            status = "تست $i از ${all.size} — سالم: ${best.size}"
        }
        pool.shutdownNow()
        if (mine != run) return
        if (best.isEmpty()) { shutdown("سرور سالمی پیدا نشد"); return }
        prefs.edit().putString("good", best.joinToString("\n") { it.first }).apply()

        val b = Builder().setSession("Nima VPN").setMtu(1500)
            .addAddress("10.10.0.2", 30).addRoute("0.0.0.0", 0)
            .addAddress("fd00::2", 126).addRoute("::", 0)
            .addDnsServer("1.1.1.1")
        b.addDisallowedApplication(packageName) // جلوگیری از حلقه
        synchronized(this) {
            if (mine != run) return
            tun = b.establish() ?: error("اجازه VPN داده نشده")
            core = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun startup(): Long = 0
                override fun shutdown(): Long = 0
                override fun onEmitStatus(p0: Long, p1: String?): Long = 0
            })
            core!!.startLoop(vpnConfig(best), tun!!.fd)
            status = "وصل با ${best.size} سرور"
        }
    }

    @Synchronized private fun shutdown(message: String) {
        run++
        runCatching { core?.stopLoop() }
        runCatching { tun?.close() }
        core = null
        tun = null
        status = message
        stopForeground(true)
        stopSelf()
    }

    override fun onRevoke() = shutdown("قطع")
    override fun onDestroy() { if (core != null) shutdown("قطع") }
}
