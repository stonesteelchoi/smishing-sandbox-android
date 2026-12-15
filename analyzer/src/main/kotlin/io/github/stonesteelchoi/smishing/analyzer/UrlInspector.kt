package io.github.stonesteelchoi.smishing.analyzer

/**
 * 문자열에서 URL을 "문자열로만" 뽑아 구조를 살핀다.
 * 어떤 경우에도 네트워크에 접속하지 않는다(DNS 조회 포함).
 */
internal data class ParsedUrl(
    val raw: String,
    val scheme: String?,
    val hasUserInfo: Boolean,
    val host: String,
    val port: Int?,
    val path: String,
) {
    val labels: List<String> get() = host.split('.').filter { it.isNotEmpty() }
    val tld: String get() = labels.lastOrNull().orEmpty()

    /** eTLD+1 근사치. (공개 접미사 목록 없이 한국·일반 2단계 도메인만 처리) */
    val registeredDomain: String
        get() {
            val l = labels
            if (l.size <= 2) return l.joinToString(".")
            val second = l[l.size - 2]
            val take = if (tld.length == 2 && second in SECOND_LEVEL) 3 else 2
            return l.takeLast(take).joinToString(".")
        }

    val isIpAddress: Boolean get() = IPV4.matches(host) || host.startsWith("[")

    private companion object {
        val SECOND_LEVEL = setOf("co", "or", "go", "ne", "ac", "re", "pe", "com", "net", "org", "gov", "edu")
        val IPV4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")
    }
}

internal object UrlInspector {

    private const val PATH_CHARS = """[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*"""

    // 스킴이 있는 URL: 호스트에 한글(IDN)도 허용
    private val SCHEME_URL = Regex("""(?i)\b(https?)://([^\s/?#<>"']+)($PATH_CHARS)""")

    // 스킴 없는 도메인: 오탐을 줄이려고 알려진 TLD만 인정
    private val BARE_URL = Regex(
        """(?i)(?<![@\w.\-/])((?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+([a-z]{2,24}))(:\d{2,5})?((?:[/?#]$PATH_CHARS)?)"""
    )

    private val BARE_TLDS = setOf(
        "com", "net", "org", "kr", "io", "me", "ly", "gl", "do", "la", "to", "cc", "co", "biz", "info",
        "xyz", "top", "icu", "club", "vip", "shop", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
        "live", "online", "site", "buzz", "cyou", "sbs", "cfd", "rest", "monster", "app", "dev", "page",
        "im", "ai", "us", "jp", "cn", "ru", "in", "su", "gd", "gy", "ws", "pw", "kim", "lol", "fun",
        "store", "tech", "world", "today", "life", "one", "pro", "mobi", "asia", "tv", "id", "ph", "vn",
        "invalid", "example", "test",
    )

    /** `hxxp`, `[.]`, `(.)` 같은 흔한 난독화를 되돌린다. */
    fun deobfuscate(text: String): String = text
        .replace(Regex("(?i)hxxp"), "http")
        .replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
        .replace("。", ".").replace("．", ".")

    fun extract(text: String): List<ParsedUrl> {
        val src = deobfuscate(text)
        val found = mutableListOf<Pair<Int, ParsedUrl>>()
        val covered = mutableListOf<IntRange>()

        for (m in SCHEME_URL.findAll(src)) {
            val authority = m.groupValues[2]
            val path = trimTail(m.groupValues[3])
            parse(m.groupValues[1].lowercase(), authority, path)?.let {
                found += m.range.first to it
                covered += m.range
            }
        }
        for (m in BARE_URL.findAll(src)) {
            if (covered.any { m.range.first in it }) continue
            if (m.groupValues[2].lowercase() !in BARE_TLDS) continue
            val authority = m.groupValues[1] + m.groupValues[3]
            parse(null, authority, trimTail(m.groupValues[4]))?.let { found += m.range.first to it }
        }
        // 본문에 나온 순서대로, 같은 주소는 한 번만
        return found.sortedBy { it.first }.map { it.second }.distinctBy { it.raw }
    }

    private fun trimTail(s: String) = s.trimEnd('.', ',', ')', ']', '}', '!', '?', ';', ':', '\'', '"')

    private fun parse(scheme: String?, authorityRaw: String, path: String): ParsedUrl? {
        val authority = authorityRaw.trimEnd('.', ',', ')', ']', '!', '?', ';', ':')
        val hasUserInfo = '@' in authority
        var hostPort = authority.substringAfterLast('@')
        var port: Int? = null
        if (!hostPort.startsWith("[")) {
            val idx = hostPort.lastIndexOf(':')
            if (idx > 0) {
                port = hostPort.substring(idx + 1).toIntOrNull()
                hostPort = hostPort.substring(0, idx)
            }
        }
        val host = hostPort.lowercase().trim('.')
        if (host.isEmpty() || (!host.contains('.') && !host.startsWith("["))) return null
        val raw = buildString {
            if (scheme != null) append(scheme).append("://")
            append(authority.lowercase()).append(path)
        }
        return ParsedUrl(raw, scheme, hasUserInfo, host, port, path)
    }
}
