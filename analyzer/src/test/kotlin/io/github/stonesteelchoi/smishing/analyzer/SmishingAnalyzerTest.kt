package io.github.stonesteelchoi.smishing.analyzer

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SmishingAnalyzerTest {

    private fun run(text: String, sender: String? = null): Report =
        SmishingAnalyzer.analyze(sender, text).also { println("${it.score}\t${it.title}\t<- ${text.take(40)}") }

    private fun Report.has(fragment: String) = evidence.any { fragment in it.text }

    // ── 고위험 ──

    @Test
    fun `링크 없이 인증번호 회신 요구는 고위험`() {
        val r = run("택배가 반송 처리됩니다. 받으신 인증번호를 이 번호로 회신해 주세요.")
        assertEquals(RiskLevel.HIGH, r.level)
        assertEquals(0, r.urlCount)
        assertTrue(r.title.contains("링크 없이"))
        assertTrue(r.has("인증번호·보안코드 입력 또는 회신 요구"))
        assertTrue(r.has("URL 문자열이 발견되지 않았습니다"))
    }

    @Test
    fun `택배 사칭 단축 URL은 고위험`() {
        val r = run("[CJ대한통운] 주소지 불명으로 배송 불가. 주소 수정 bit.ly/3xAbCd", sender = "010-1234-5678")
        assertEquals(RiskLevel.HIGH, r.level)
        assertEquals(1, r.urlCount)
        assertTrue(r.has("단축 URL"))
        assertTrue(r.has("개인 휴대폰 번호"))
    }

    @Test
    fun `APK 직접 다운로드 링크는 고위험`() {
        val r = run("모바일 청첩장이 도착했습니다 http://wedding-card.xyz/invite.apk")
        assertEquals(RiskLevel.HIGH, r.level)
        assertTrue(r.has("APK"))
    }

    @Test
    fun `가족 사칭과 상품권 요구는 고위험`() {
        val r = run("엄마 나 폰 액정 깨져서 임시번호로 연락해. 급해서 그런데 편의점에서 구글 기프트카드 좀 사서 사진 찍어서 보내줘")
        assertEquals(RiskLevel.HIGH, r.level)
        assertTrue(r.has("가족·지인 사칭"))
        assertTrue(r.actions.any { "원래 알던 번호" in it })
    }

    @Test
    fun `유사 도메인은 주의 이상`() {
        val r = run("[국민건강보험] 건강검진 결과 통보서 확인 https://nhis-kr.info/r")
        assertEquals(RiskLevel.HIGH, r.level)
        assertTrue(r.has("유사 도메인"))
    }

    @Test
    fun `골뱅이로 접속지를 숨긴 주소를 잡는다`() {
        val r = run("결제 확인 https://www.naver.com@evil.example.top/login")
        assertTrue(r.has("'@'"))
        assertTrue(r.level == RiskLevel.HIGH || r.level == RiskLevel.CAUTION)
    }

    @Test
    fun `해외결제 통보 후 전화 유도는 주의 이상`() {
        val r = run("[국제발신] 해외결제 승인완료 987,000원. 본인 아닌 경우 문의 02-1234-5678")
        assertTrue(r.level == RiskLevel.HIGH || r.level == RiskLevel.CAUTION)
        assertTrue(r.has("전화를 유도"))
    }

    @Test
    fun `끊어 쓰기 난독화도 잡는다`() {
        val r = run("고객님 계정이 정.지 됩니다. 인.증.번.호 를 답 장 으로 알려주세요")
        assertEquals(RiskLevel.HIGH, r.level)
    }

    @Test
    fun `난독화된 링크도 URL로 인식한다`() {
        val r = run("과태료 고지서 조회 hxxp://gov24-kr[.]top/a")
        assertEquals(1, r.urlCount)
        assertEquals(RiskLevel.HIGH, r.level)
    }

    @Test
    fun `원격제어 앱 설치 요구는 링크 없이도 고위험`() {
        val r = run("원격제어 앱을 설치하세요.")
        assertEquals(RiskLevel.HIGH, r.level)
        assertTrue(r.has("원격제어"))
    }

    @Test
    fun `송금 요구는 링크 없이도 고위험`() {
        assertEquals(RiskLevel.HIGH, run("오늘 안에 송금해 주세요.").level)
    }

    @Test
    fun `경고 뒤에 이어지는 실제 요구는 놓치지 않는다`() {
        assertEquals(RiskLevel.HIGH, run("링크는 누르지 마시고 받으신 인증번호를 이 번호로 회신해 주세요.").level)
    }

    // ── 판단 보류 ──

    @Test
    fun `인증번호 공유 금지 안내는 요구로 보지 않는다`() {
        val r = run("인증번호는 공유하지 마세요.")
        assertEquals(RiskLevel.HOLD, r.level)
        assertEquals(0, r.score)
        assertTrue(r.has("예방 안내"))
    }

    @Test
    fun `정상 인증 문자에 붙은 주의 문구도 요구로 보지 않는다`() {
        val r = run("[Web발신] [토스] 인증번호 [102938] 타인에게 절대 알려주지 마세요. 직원도 요구하지 않습니다.")
        assertEquals(RiskLevel.LOW, r.level)
    }

    @Test
    fun `상품권 증정 광고는 고위험이 아니다`() {
        val r = run("(광고) 연말 감사 이벤트! 매장 방문 고객께 문화상품권 증정. 무료수신거부 0801234567")
        assertTrue(r.level == RiskLevel.LOW || r.level == RiskLevel.HOLD)
    }

    @Test
    fun `예약 도메인 링크만 있으면 판단 보류`() {
        val r = run("https://example.invalid/check")
        assertEquals(RiskLevel.HOLD, r.level)
        assertEquals(0, r.score)
        assertTrue(r.title.contains("최종 목적지 미확인"))
    }

    @Test
    fun `근거가 부족한 짧은 문자는 판단 보류`() {
        val r = run("안녕하세요")
        assertEquals(RiskLevel.HOLD, r.level)
        assertTrue(r.title.contains("근거 부족"))
    }

    // ── 낮은 위험 ──

    @Test
    fun `일상 대화는 낮은 위험`() {
        val r = run("오늘 저녁 7시에 강남역 2번 출구에서 보자. 늦으면 미리 말해줘!")
        assertEquals(RiskLevel.LOW, r.level)
        assertEquals(0, r.score)
    }

    @Test
    fun `인증번호를 안내만 하는 문자는 고위험이 아니다`() {
        val r = run("[Web발신] [카카오] 인증번호 [482913]를 입력해 주세요.")
        assertEquals(RiskLevel.LOW, r.level)
        assertTrue(r.has("누구에게도 알려주지 마세요"))
    }

    @Test
    fun `공식 도메인 배송 안내는 낮은 위험`() {
        val r = run("[쿠팡] 주문하신 상품이 배송 완료되었습니다. https://www.coupang.com/my/orders")
        assertEquals(RiskLevel.LOW, r.level)
        assertTrue(r.has("공식 도메인"))
    }

    @Test
    fun `입출금 알림은 송금 요구로 보지 않는다`() {
        val r = run("[Web발신] 신한 12/15 14:02 입금 50,000원 김철수 잔액 1,250,000원")
        assertTrue(r.level == RiskLevel.LOW || r.level == RiskLevel.HOLD)
    }

    // ── URL 추출 ──

    @Test
    fun `소수점과 버전 표기는 URL이 아니다`() {
        assertEquals(0, run("이번 업데이트 v2.5.1 에서 3.5배 빨라졌습니다. 감사합니다 여러분.").urlCount)
    }

    @Test
    fun `한글 뒤에 붙은 링크와 꼬리 문장부호를 처리한다`() {
        val urls = UrlInspector.extract("확인은 여기서bit.ly/abc. 그리고 (https://a.example.com/x?y=1).")
        assertEquals(listOf("bit.ly/abc", "https://a.example.com/x?y=1"), urls.map { it.raw })
    }

    @Test
    fun `점수는 0에서 100 사이`() {
        val r = run(
            "[국제발신] 검찰 긴급 즉시 계좌번호 비밀번호 인증번호 회신 송금해 팀뷰어 설치 http://1.2.3.4:8080/a.apk",
            sender = "+86 138 0000 0000",
        )
        assertEquals(100, r.score)
        assertEquals(RiskLevel.HIGH, r.level)
    }
}
