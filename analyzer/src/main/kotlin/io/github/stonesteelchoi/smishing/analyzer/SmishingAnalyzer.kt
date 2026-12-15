package io.github.stonesteelchoi.smishing.analyzer

import java.text.Normalizer

/**
 * 비접속 정적 분석기.
 *
 * 입력된 문자·URL "문자열"만 검사한다. 링크에 접속하거나, 리다이렉트를 따라가거나,
 * 파일을 내려받거나, DNS를 조회하지 않는다. 따라서 결과는 "의심 신호의 유무"이지
 * 링크의 실제 안전성에 대한 보증이 아니다.
 */
object SmishingAnalyzer {

    private class Finding(val kind: EvidenceKind, val weight: Int, val text: String)

    fun analyze(sender: String?, message: String): Report {
        val text = normalize(message)
        val compact = compact(text)
        val findings = mutableListOf<Finding>()

        val urls = UrlInspector.extract(text)
        // 키워드 검사는 URL을 뺀 본문으로 한다(URL 안의 'apk', 'otp' 같은 글자에 걸리지 않도록).
        val stripped = urls.fold(UrlInspector.deobfuscate(text).lowercase()) { acc, u -> acc.replace(u.raw.lowercase(), " ") }
        val body = compact(stripped)
        // "인증번호는 공유하지 마세요" 같은 예방 안내 절은 '요구' 판단에서 뺀다.
        val ask = compact(stripped.split(CLAUSE_BREAK).filterNot { NEGATION.containsMatchIn(it) }.joinToString(""))

        // ── 1. URL 구조 ────────────────────────────────────────────────
        var unverifiedUrl = false
        var urlPrimary = false
        for (u in urls) {
            val before = findings.size
            val official = isOfficial(u)
            inspectUrl(u, official, findings)
            if (findings.subList(before, findings.size).any { it.kind == EvidenceKind.PRIMARY }) urlPrimary = true
            if (!official) unverifiedUrl = true
        }
        if (urls.isEmpty()) {
            findings += Finding(EvidenceKind.INFO, 0, "문자 본문에서 URL 문자열이 발견되지 않았습니다.")
        } else if (unverifiedUrl) {
            findings += Finding(
                EvidenceKind.INFO, 0,
                "링크에 접속하지 않았으므로 최종 목적지(리다이렉트·다운로드 여부)는 확인되지 않았습니다."
            )
        }

        // ── 2. 본문의 요구 사항 ────────────────────────────────────────
        val reply = hits(ask, REPLY).isNotEmpty()
        var sensitive = false
        val textStart = findings.size

        if (hits(ask, AUTH_CODE).isNotEmpty()) {
            val deliversCode = CODE_DIGITS.containsMatchIn(text)
            when {
                reply -> {
                    findings += Finding(EvidenceKind.PRIMARY, 50, "인증번호·보안코드 입력 또는 회신 요구")
                    sensitive = true
                }
                deliversCode && urls.isEmpty() -> findings += Finding(
                    EvidenceKind.INFO, 0,
                    "인증번호를 '안내'하는 문자로 보입니다. 본인이 요청하지 않았다면 누구에게도 알려주지 마세요."
                )
                else -> {
                    findings += Finding(EvidenceKind.PRIMARY, 40, "인증번호·보안코드 입력 요구")
                    sensitive = true
                }
            }
        } else if (hits(body, AUTH_CODE).isNotEmpty()) {
            findings += Finding(
                EvidenceKind.INFO, 0,
                "인증번호를 알려주지 말라는 예방 안내 문구는 요구로 보지 않았습니다."
            )
        }
        hits(ask, PERSONAL_INFO).takeIf { it.isNotEmpty() }?.let {
            findings += Finding(EvidenceKind.PRIMARY, 45, "${quote(it)} — 개인정보·금융정보 입력 또는 전달 요구")
            sensitive = true
        }
        // 송금 요구와 원격제어 앱 설치 요구는 링크가 없어도 그것만으로 고위험이다.
        hits(ask, MONEY).takeIf { it.isNotEmpty() }?.let {
            findings += Finding(EvidenceKind.PRIMARY, 70, "${quote(it)} — 송금·입금·대리결제 요구")
            sensitive = true
        }
        hits(ask, GIFT).takeIf { it.isNotEmpty() }?.let {
            if (hits(ask, GIFT_VERB).isNotEmpty()) {
                findings += Finding(EvidenceKind.PRIMARY, 45, "${quote(it)} — 상품권·기프트카드 구매 또는 전달 요구")
                sensitive = true
            } else {
                findings += Finding(EvidenceKind.SUPPORT, 10, "${quote(it)} — 상품권·기프트카드 언급")
            }
        }
        val remote = hits(ask, REMOTE_APP)
        val install = hits(ask, APP_INSTALL)
        when {
            remote.isNotEmpty() && hits(ask, INSTALL_VERB).isNotEmpty() -> {
                findings += Finding(EvidenceKind.PRIMARY, 70, "${quote(remote)} — 원격제어 앱 또는 출처 불명 앱 설치·실행 요구")
                sensitive = true
            }
            remote.isNotEmpty() -> {
                findings += Finding(EvidenceKind.PRIMARY, 35, "${quote(remote)} — 원격제어 또는 출처 불명 앱 언급")
                sensitive = true
            }
            install.isNotEmpty() -> {
                findings += Finding(EvidenceKind.PRIMARY, 35, "${quote(install)} — 문자로 앱 설치를 유도")
                sensitive = true
            }
        }
        if (reply && sensitive) {
            findings += Finding(EvidenceKind.PRIMARY, 25, "문자로 회신·전달을 유도하는 패턴이 함께 확인되었습니다.")
        }
        val family = hits(body, FAMILY)
        if (family.isNotEmpty()) {
            findings += Finding(EvidenceKind.PRIMARY, 45, "${quote(family)} — 가족·지인 사칭(휴대폰 고장·번호 변경) 패턴")
        }
        val bodyHasPhone = PHONE_IN_BODY.containsMatchIn(text)
        if (hits(body, PAYMENT_NOTICE).isNotEmpty() && hits(body, NOT_ME).isNotEmpty() && bodyHasPhone) {
            findings += Finding(EvidenceKind.PRIMARY, 40, "결제·승인 통보 후 본문 속 번호로 전화를 유도(전화 유도형 사기 패턴)")
        } else if (bodyHasPhone && hits(body, CALL_ME).isNotEmpty()) {
            findings += Finding(EvidenceKind.SUPPORT, 10, "본문에 적힌 번호로 전화·문의를 유도")
        }
        hits(body, INVEST).takeIf { it.isNotEmpty() }?.let {
            findings += Finding(EvidenceKind.PRIMARY, 40, "${quote(it)} — 투자 리딩·고수익 보장 미끼")
        }
        val textPrimary = findings.drop(textStart).any { it.kind == EvidenceKind.PRIMARY }

        // ── 3. 보조 신호 ───────────────────────────────────────────────
        hits(body, URGENCY).takeIf { it.isNotEmpty() }?.let {
            findings += Finding(EvidenceKind.SUPPORT, 10 * it.size, "${quote(it)} — 긴급 조치를 압박하는 표현")
        }
        val institution = hits(body, INSTITUTION)
        if (institution.isNotEmpty()) {
            findings += Finding(EvidenceKind.SUPPORT, 10, "${quote(institution)} — 기관·택배·금융사를 내세우는 표현")
            if (unverifiedUrl) {
                findings += Finding(
                    EvidenceKind.PRIMARY, 30,
                    "기관·택배·금융사 명의인데 링크가 알려진 공식 도메인이 아닙니다."
                )
            }
        }
        hits(body, LURE_TOPIC).takeIf { it.isNotEmpty() }?.let {
            if (unverifiedUrl) {
                findings += Finding(EvidenceKind.SUPPORT, 30, "${quote(it)} — 링크 클릭을 유도하는 대표적 스미싱 주제")
            } else {
                findings += Finding(EvidenceKind.SUPPORT, 5, "${quote(it)} — 스미싱에 자주 쓰이는 주제")
            }
        }
        hits(body, MONEY_LURE).takeIf { it.isNotEmpty() }?.let {
            findings += Finding(EvidenceKind.SUPPORT, 15, "${quote(it)} — 대출·금전 미끼 표현")
        }
        hits(body, CHANNEL_MOVE).takeIf { it.isNotEmpty() }?.let {
            findings += Finding(EvidenceKind.SUPPORT, 15, "${quote(it)} — 메신저 등 다른 채널로 이동 유도")
        }
        if (hits(body, INTL_TAG).isNotEmpty()) {
            findings += Finding(EvidenceKind.SUPPORT, 15, "'국제발신' 표시 — 해외에서 발송된 문자")
        }
        if (unverifiedUrl && sensitive) {
            findings += Finding(EvidenceKind.SUPPORT, 15, "미확인 링크와 민감한 요구가 한 문자에 함께 있습니다.")
        }

        // ── 4. 발신 번호 ───────────────────────────────────────────────
        inspectSender(sender, institution.isNotEmpty(), findings)

        // ── 5. 판정 ───────────────────────────────────────────────────
        val score = findings.sumOf { it.weight }.coerceIn(0, 100)
        val level = when {
            score >= 70 -> RiskLevel.HIGH
            score >= 40 -> RiskLevel.CAUTION
            unverifiedUrl -> RiskLevel.HOLD
            compact.length < 15 || bodyHasPhone -> RiskLevel.HOLD
            else -> RiskLevel.LOW
        }
        val reason = when (level) {
            RiskLevel.HIGH -> when {
                urls.isEmpty() -> "링크 없이 민감정보·송금·원격앱 요구 감지"
                urlPrimary && textPrimary -> "위험 링크와 민감 요구 동시 감지"
                urlPrimary -> "위험 링크 특징 감지"
                else -> "미확인 링크와 스미싱 전형 패턴 동시 감지"
            }
            RiskLevel.CAUTION -> "스미싱 의심 패턴 일부 감지"
            RiskLevel.HOLD ->
                if (unverifiedUrl) "최종 목적지 미확인 (비접속 정적 분석)"
                else "고위험 요구 없음 (근거 부족으로 정상 확정 불가)"
            RiskLevel.LOW -> "위험 패턴 미발견 (텍스트 패턴 분석)"
        }

        val order = listOf(EvidenceKind.PRIMARY, EvidenceKind.SUPPORT, EvidenceKind.INFO)
        return Report(
            level = level,
            score = score,
            title = "${level.label} · $reason",
            actions = actionsFor(level, urls.isNotEmpty(), family.isNotEmpty()),
            evidence = findings.sortedBy { order.indexOf(it.kind) }.map { Evidence(it.kind, it.text) },
            urlCount = urls.size,
        )
    }

    // ───────────────────────────── URL ─────────────────────────────

    private fun inspectUrl(u: ParsedUrl, official: Boolean, out: MutableList<Finding>) {
        val host = u.host
        if (official) {
            out += Finding(
                EvidenceKind.INFO, 0,
                "$host — 알려진 공식 도메인 형태입니다. 다만 접속 검증은 하지 않았습니다."
            )
        }
        if (u.hasUserInfo) {
            out += Finding(EvidenceKind.PRIMARY, 50, "$host — 주소에 '@'를 넣어 실제 접속지를 숨기는 형태")
        }
        if (u.isIpAddress) {
            out += Finding(EvidenceKind.PRIMARY, 40, "$host — 도메인 대신 IP 주소를 직접 사용")
        }
        val pathLower = u.path.lowercase().substringBefore('?').substringBefore('#')
        if (pathLower.endsWith(".apk") || pathLower.endsWith(".xapk") || pathLower.endsWith(".apks")) {
            out += Finding(EvidenceKind.PRIMARY, 70, "$host — 앱 설치 파일(APK)을 직접 내려받게 하는 링크")
        } else if (DOWNLOAD_EXT.any { pathLower.endsWith(it) }) {
            out += Finding(EvidenceKind.PRIMARY, 40, "$host — 실행·압축 파일을 직접 내려받게 하는 링크")
        }
        if (host.split('.').any { it.startsWith("xn--") } || host.any { it.code > 127 }) {
            out += Finding(EvidenceKind.SUPPORT, 25, "$host — 다국어(퓨니코드) 도메인: 비슷한 글자로 위장하는 데 쓰일 수 있음")
        }
        if (!official && !u.isIpAddress) {
            brandIn(u)?.let {
                out += Finding(EvidenceKind.PRIMARY, 55, "$host — '$it' 이름을 넣었지만 공식 도메인이 아닌 유사 도메인")
            }
        }
        when {
            u.registeredDomain in SHORTENERS || host in SHORTENERS ->
                out += Finding(EvidenceKind.SUPPORT, 20, "$host — 단축 URL: 실제 목적지가 가려져 있음")
            u.tld in RESERVED_TLDS ->
                out += Finding(EvidenceKind.INFO, 0, "$host — 예약(테스트용) 도메인으로 실제 사이트가 아닙니다.")
            u.tld in RISKY_TLDS ->
                out += Finding(EvidenceKind.SUPPORT, 20, "$host — 스미싱에 자주 악용되는 최상위 도메인(.${u.tld})")
        }
        if (u.scheme == "http") {
            out += Finding(EvidenceKind.SUPPORT, 10, "$host — 암호화되지 않은 http 주소")
        }
        if (u.port != null && u.port != 80 && u.port != 443) {
            out += Finding(EvidenceKind.SUPPORT, 15, "$host — 비표준 포트(${u.port}) 사용")
        }
        if (!official && !u.isIpAddress) {
            val name = u.registeredDomain.substringBefore('.')
            val digits = name.count { it.isDigit() }
            if (u.labels.size >= 5 || name.count { it == '-' } >= 2 || (name.length >= 6 && digits * 2 >= name.length)) {
                out += Finding(EvidenceKind.SUPPORT, 10, "$host — 무작위 생성으로 보이는 도메인 형태")
            }
        }
    }

    private fun isOfficial(u: ParsedUrl): Boolean {
        if (u.hasUserInfo || u.isIpAddress) return false
        if (u.host.endsWith(".go.kr")) return true
        return u.registeredDomain in OFFICIAL_DOMAINS
    }

    private fun brandIn(u: ParsedUrl): String? {
        val tokens = u.host.split('.', '-').filter { it.isNotEmpty() }
        return BRANDS.firstOrNull { brand ->
            tokens.any { it == brand || (brand.length >= 5 && (it.startsWith(brand) || it.endsWith(brand))) }
        }
    }

    // ──────────────────────────── 발신 번호 ────────────────────────────

    private fun inspectSender(sender: String?, claimsInstitution: Boolean, out: MutableList<Finding>) {
        val s = sender?.trim().orEmpty()
        if (s.isEmpty()) return
        val digits = s.filter { it.isDigit() }
        val intl = (s.startsWith("+") && !digits.startsWith("82")) ||
            Regex("""^00[1-9]""").containsMatchIn(digits)
        when {
            intl -> out += Finding(EvidenceKind.SUPPORT, 20, "발신 번호가 해외 번호 형식입니다.")
            (digits.startsWith("010") || digits.startsWith("8210")) && claimsInstitution ->
                out += Finding(EvidenceKind.SUPPORT, 15, "기관·택배·금융사 명의 문자인데 발신 번호가 개인 휴대폰 번호(010)입니다.")
            digits.startsWith("070") ->
                out += Finding(EvidenceKind.SUPPORT, 10, "발신 번호가 인터넷전화(070)입니다.")
        }
    }

    // ──────────────────────────── 다음 행동 ────────────────────────────

    private fun actionsFor(level: RiskLevel, hasUrl: Boolean, family: Boolean): List<String> = when (level) {
        RiskLevel.HIGH, RiskLevel.CAUTION -> buildList {
            add("링크 클릭 및 문자 회신(인증번호·개인정보 전달) 금지")
            if (family) add("가족·지인이라면 원래 알던 번호로 직접 통화해서 본인인지 확인")
            add("발신번호로 바로 전화하지 말고, 해당 기관·택배사·금융사의 공식 앱 또는 직접 찾은 공식 대표번호로 별도 확인")
            add("이미 링크를 눌렀거나 앱을 설치했다면 즉시 모바일 백신 검사 및 결제·계정 차단 조치")
            if (level == RiskLevel.HIGH) add("의심 문자는 118(한국인터넷진흥원) 또는 112에 신고")
        }
        RiskLevel.HOLD -> buildList {
            if (hasUrl) add("링크를 누르지 말고, 공식 앱이나 직접 검색한 공식 사이트에서 같은 내용을 확인")
            add("정적 분석만으로는 정상 여부를 확정할 수 없습니다. 보낸 곳을 다른 경로로 확인하세요")
            add("이후 인증번호·개인정보·송금·앱 설치를 요구하면 응하지 말고 다시 검사")
        }
        RiskLevel.LOW -> listOf(
            "알려진 위험 패턴은 발견되지 않았지만, 정상 문자임을 보증하지는 않습니다",
            "이후 링크 접속·앱 설치·송금·인증번호를 요구하면 다시 검사",
        )
    }

    // ───────────────────────────── 유틸 ─────────────────────────────

    private fun normalize(s: String): String =
        Normalizer.normalize(s, Normalizer.Form.NFKC).replace(Regex("[\\u200B-\\u200F\\u2060\\uFEFF]"), "")

    /** 공백·기호를 지운 소문자 문자열. "인.증 번-호" 같은 끊어 쓰기를 무력화한다. */
    private fun compact(s: String): String =
        s.lowercase().filter { it.isLetterOrDigit() }

    private fun hits(compact: String, keywords: List<String>, limit: Int = 2): List<String> =
        keywords.filter { it in compact }.take(limit)

    private fun quote(words: List<String>) = words.joinToString(", ") { "'$it'" }

    // ───────────────────────────── 사전 ─────────────────────────────

    private val CLAUSE_BREAK = Regex("""(?<=마시고)|(?<=말고)|[.!?\n,]""")
    private val NEGATION = Regex("""[하주내르치받리키]지\s*(?:마|말|않)|금지""")
    private val CODE_DIGITS = Regex("""(?<![\d\-])\d{4,8}(?![\d\-])""")
    private val PHONE_IN_BODY = Regex(
        """(?<!\d)(?:(?:\+?82[\- ]?1|01)[016-9][\- .]?\d{3,4}[\- .]?\d{4}|0\d{1,2}[\- .)]\d{3,4}[\- .]\d{4}|1[5-8]\d{2}[\- .]?\d{4}|00[1-9]\d{6,})(?!\d)"""
    )

    private val AUTH_CODE = listOf("인증번호", "보안코드", "인증코드", "승인번호", "otp", "보안번호")
    private val REPLY = listOf(
        "회신", "답장", "답문", "알려주", "알려줘", "알려달", "보내주", "보내줘", "보내달", "전달해", "전달바",
        "불러주", "불러줘", "말씀해", "문자주", "문자로보내", "캡처", "캡쳐", "찍어서",
    )
    private val PERSONAL_INFO = listOf(
        "주민등록번호", "주민번호", "계좌번호", "카드번호", "비밀번호", "비번", "cvc", "신분증", "보안카드",
        "공동인증서", "공인인증서", "개인정보입력", "개인정보확인", "개인정보갱신", "개인정보업데이트", "개인정보제출",
        "여권번호", "운전면허번호",
    )
    private val MONEY = listOf(
        "송금해", "송금하", "송금부탁", "송금바", "입금해", "입금하", "입금바", "입금부탁", "입금요청", "선입금",
        "이체해", "이체하", "이체바", "안전계좌", "대신결제", "대리결제", "수수료입금", "보증금입금",
    )
    private val GIFT = listOf("상품권", "기프트카드", "기프트코드", "편의점에서")
    private val GIFT_VERB = listOf("사서", "사줘", "사다", "구매", "구입", "보내", "찍어", "핀번호", "일련번호")
    private val INSTALL_VERB = listOf("설치", "다운", "실행", "깔아", "깔고", "받아", "허용", "접속", "연결")
    private val REMOTE_APP = listOf(
        "원격제어", "원격지원", "원격앱", "원격으로", "팀뷰어", "teamviewer", "anydesk", "애니데스크", "퀵서포트",
        "quicksupport", "apk", "출처를알수없는", "알수없는앱", "보안앱설치", "백신앱설치",
    )
    private val APP_INSTALL = listOf(
        "앱설치", "앱을설치", "어플설치", "어플을설치", "어플리케이션설치", "앱다운로드", "앱을다운", "어플다운",
        "설치후", "설치해주", "설치하세요", "설치바랍",
    )
    private val FAMILY = listOf(
        "액정깨", "액정이깨", "액정파손", "액정나가", "폰고장", "폰이고장", "휴대폰고장", "휴대폰이고장", "핸드폰고장",
        "핸드폰이고장", "폰떨어", "폰수리", "폰을수리", "수리맡", "임시번호", "번호바뀌었", "번호바꼈", "번호바꿨",
        "폰보험", "휴대폰보험",
    )
    private val PAYMENT_NOTICE = listOf("해외결제", "결제완료", "승인완료", "결제승인", "결제예정", "정상처리", "해외승인", "주문완료")
    private val NOT_ME = listOf("본인아닌", "본인이아닌", "본인이아니", "본인아닐", "아닐경우", "아닌경우", "문의", "신고", "취소")
    private val CALL_ME = listOf("문의", "전화", "연락", "상담", "콜센터", "고객센터")
    private val INVEST = listOf(
        "리딩방", "고수익", "원금보장", "수익보장", "무료추천주", "급등주", "수익인증", "무료리딩", "코인리딩",
        "주식리딩", "일수익", "부업알바", "재택부업", "고액알바",
    )
    private val URGENCY = listOf(
        "즉시", "당장", "오늘안에", "긴급", "반송", "미수령", "정지", "차단", "만료", "24시간", "오늘까지", "금일까지", "지금바로",
        "압류", "연체", "미납", "체납", "고발", "소환", "구속", "영장", "보류", "불이익",
    )
    private val INSTITUTION = listOf(
        "검찰", "경찰", "금감원", "금융감독원", "국세청", "건강보험", "국민연금", "법원", "우체국", "택배",
        "대한통운", "한진", "롯데글로벌", "로젠", "배송", "관세청", "질병관리청", "정부24", "홈택스", "은행",
        "카드", "쿠팡", "네이버", "카카오", "토스", "통신사", "skt", "유플러스", "주민센터", "구청", "시청",
    )
    private val LURE_TOPIC = listOf(
        "부고", "부친상", "모친상", "장례", "별세", "청첩장", "결혼식", "돌잔치", "범칙금", "과태료", "교통위반",
        "위반사실", "무단투기", "건강검진", "검진결과", "환급", "당첨", "지원금", "쿠폰", "주소불명", "주소지",
        "주소오류", "배송불가", "배송지연", "통관", "민원", "고지서", "조회", "확인바랍", "택배", "초대장",
    )
    private val MONEY_LURE = listOf("저금리", "대환대출", "정부지원대출", "대출승인", "한도조회", "무담보", "무직자대출", "즉시대출")
    private val CHANNEL_MOVE = listOf("텔레그램", "telegram", "카톡아이디", "카톡추가", "카톡친추", "라인추가", "오픈채팅", "친구추가", "카톡으로")
    private val INTL_TAG = listOf("국제발신", "국외발신", "해외발신")

    private val DOWNLOAD_EXT = listOf(".exe", ".msi", ".zip", ".rar", ".7z", ".scr", ".bat", ".jar", ".dmg", ".ipa")

    private val SHORTENERS = setOf(
        "bit.ly", "han.gl", "me2.do", "vo.la", "url.kr", "t.co", "tinyurl.com", "is.gd", "buly.kr", "c11.kr",
        "zrr.kr", "t.ly", "cutt.ly", "goo.su", "naver.me", "kko.to", "goo.gl", "ow.ly", "rb.gy", "shorturl.at",
        "lrl.kr", "abit.ly", "reurl.kr", "tny.im", "v.gd", "rebrand.ly", "bitly.kr", "muz.so",
        "tuney.kr", "asq.kr", "iii.im", "t2m.kr", "url.co.kr", "han.gg", "s.id", "tr.ee", "qr.ae", "shorturl.asia",
    )
    private val RESERVED_TLDS = setOf("invalid", "example", "test", "localhost", "local")
    private val RISKY_TLDS = setOf(
        "xyz", "top", "icu", "club", "vip", "shop", "cc", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
        "live", "online", "site", "buzz", "cyou", "sbs", "cfd", "rest", "monster", "pw", "ws", "su", "lol", "fun",
        "kim", "mobi", "today", "world", "life", "store", "gd", "gy",
    )
    private val OFFICIAL_DOMAINS = setOf(
        "naver.com", "navercorp.com", "kakao.com", "kakaocorp.com", "daum.net", "coupang.com", "cjlogistics.com", "hanjin.com",
        "hanjin.co.kr", "lotteglogis.com", "ilogen.com", "gov.kr", "nhis.or.kr", "nps.or.kr", "kisa.or.kr",
        "fss.or.kr", "kbstar.com", "kbcard.com", "shinhan.com", "shinhancard.com", "wooribank.com",
        "wooricard.com", "hanabank.com", "hanacard.co.kr", "kebhana.com", "nonghyup.com", "ibk.co.kr",
        "toss.im", "kakaobank.com", "kakaopay.com", "kbanknow.com", "samsungcard.com", "hyundaicard.com",
        "lottecard.co.kr", "bccard.com", "google.com", "apple.com", "samsung.com", "kt.com", "sktelecom.com",
        "tworld.co.kr", "lguplus.com", "uplus.co.kr", "11st.co.kr", "gmarket.co.kr", "baemin.com",
    )
    private val BRANDS = listOf(
        "naver", "kakao", "coupang", "epost", "cjlogistics", "cjlogis", "hanjin", "lottecard", "lotteglogis", "logen", "kbstar",
        "kbcard", "kbank", "shinhan", "woori", "hana", "nonghyup", "nhbank", "ibk", "toss", "samsung", "hyundai",
        "hometax", "nts", "police", "gov", "gov24", "nhis", "nps", "efine", "apple", "google", "paypal",
        "netflix", "bccard", "kisa", "fss", "spo", "tworld", "uplus", "gmarket", "baemin",
    )
}
