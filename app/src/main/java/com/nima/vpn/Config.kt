package com.nima.vpn

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

fun obj(vararg p: Pair<String, Any>) = JSONObject().apply { p.forEach { put(it.first, it.second) } }
fun arr(vararg v: Any) = JSONArray().apply { v.forEach { put(it) } }
fun decode(s: String) = String(Base64.decode(s.trim().replace('-', '+').replace('_', '/'), Base64.DEFAULT))

fun links(text: String): List<String> {
    val t = if (text.contains("://")) text else runCatching { decode(text) }.getOrDefault("")
    return t.lines().map { it.trim() }.filter {
        it.startsWith("vless://") || it.startsWith("vmess://") || it.startsWith("trojan://")
    }
}

private fun stream(net0: String, sec: String, host: String, q: (String) -> String): JSONObject {
    val net = if (net0 == "" || net0 == "raw") "tcp" else net0
    require(net in listOf("tcp", "ws", "grpc", "xhttp", "httpupgrade"))
    val s = obj("network" to net, "security" to if (sec == "tls" || sec == "reality") sec else "none")
    val sni = q("sni").ifEmpty { q("host").ifEmpty { host } }
    val fp = q("fp").ifEmpty { "chrome" }
    if (sec == "tls") s.put("tlsSettings", obj("serverName" to sni, "fingerprint" to fp))
    if (sec == "reality") s.put("realitySettings", obj("serverName" to sni, "fingerprint" to fp,
        "publicKey" to q("pbk"), "shortId" to q("sid"), "spiderX" to q("spx")))
    if (net == "ws" || net == "xhttp" || net == "httpupgrade")
        s.put("${net}Settings", obj("path" to q("path").ifEmpty { "/" }, "host" to q("host")))
    if (net == "grpc") s.put("grpcSettings", obj("serviceName" to q("serviceName").ifEmpty { q("path") }))
    return s
}

fun parse(link: String): JSONObject? = runCatching {
    if (link.startsWith("vmess://")) {
        val j = JSONObject(decode(link.substring(8).substringBefore('#')))
        val host = j.getString("add")
        val user = obj("id" to j.getString("id"), "alterId" to j.optInt("aid", 0), "security" to "auto")
        val server = obj("address" to host, "port" to j.getString("port").toInt(), "users" to arr(user))
        obj("protocol" to "vmess", "settings" to obj("vnext" to arr(server)),
            "streamSettings" to stream(j.optString("net"), j.optString("tls"), host) { j.optString(it) })
    } else {
        val u = Uri.parse(link)
        val q = { k: String -> u.getQueryParameter(k) ?: "" }
        val host = u.host!!
        require(u.port > 0 && q("headerType") in listOf("", "none"))
        val id = u.userInfo!!
        val server = obj("address" to host, "port" to u.port)
        val vless = u.scheme == "vless"
        val settings = if (vless) {
            server.put("users", arr(obj("id" to id, "encryption" to q("encryption").ifEmpty { "none" },
                "flow" to q("flow"))))
            obj("vnext" to arr(server))
        } else obj("servers" to arr(server.put("password", id)))
        obj("protocol" to u.scheme!!, "settings" to settings, "streamSettings" to
            stream(q("type"), q("security").ifEmpty { if (vless) "none" else "tls" }, host, q))
    }
}.getOrNull()

val FRAGS = listOf(null, Triple("tlshello", "10-30", "5-15"), Triple("tlshello", "100-200", "10-20"))

private fun addOutbound(list: JSONArray, link: String, frag: Int, i: Int) {
    val o = parse(link)!!.put("tag", "p$i")
    val ss = o.getJSONObject("streamSettings")
    val f = FRAGS[frag]
    list.put(o)
    if (f != null && ss.getString("security") != "none") {
        ss.put("sockopt", obj("dialerProxy" to "f$i"))
        list.put(obj("tag" to "f$i", "protocol" to "freedom", "settings" to obj("fragment" to
            obj("packets" to f.first, "length" to f.second, "interval" to f.third))))
    }
}

fun testConfig(link: String, frag: Int): String {
    val out = JSONArray()
    addOutbound(out, link, frag, 0)
    return obj("outbounds" to out).toString()
}

fun vpnConfig(best: List<Pair<String, Int>>): String {
    val out = JSONArray()
    best.forEachIndexed { i, s -> addOutbound(out, s.first, s.second, i) }
    out.put(obj("tag" to "dns-out", "protocol" to "dns"))
    val tun = obj("tag" to "tun", "protocol" to "tun", "settings" to obj("name" to "xray0", "MTU" to 1500),
        "sniffing" to obj("enabled" to true, "destOverride" to arr("http", "tls", "quic")))
    val dnsRule = obj("type" to "field", "inboundTag" to arr("tun"), "port" to "53", "outboundTag" to "dns-out")
    val all = obj("type" to "field", "network" to "tcp,udp", "balancerTag" to "b")
    return obj("log" to obj("loglevel" to "warning"), "inbounds" to arr(tun), "outbounds" to out,
        "dns" to obj("servers" to arr("https://1.1.1.1/dns-query")),
        "observatory" to obj("subjectSelector" to arr("p"), "probeInterval" to "30s",
            "probeUrl" to "https://www.gstatic.com/generate_204", "enableConcurrency" to true),
        "routing" to obj("rules" to arr(dnsRule, all), "balancers" to arr(obj("tag" to "b",
            "selector" to arr("p"), "fallbackTag" to "p0", "strategy" to obj("type" to "leastPing"))))
    ).toString()
}
