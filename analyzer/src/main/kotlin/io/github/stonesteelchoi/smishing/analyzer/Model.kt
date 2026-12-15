package io.github.stonesteelchoi.smishing.analyzer

/** 최종 판정 등급. */
enum class RiskLevel(val label: String) {
    HIGH("고위험"),
    CAUTION("주의"),
    HOLD("판단 보류"),
    LOW("낮은 위험"),
}

/** 근거의 무게. */
enum class EvidenceKind(val label: String) {
    PRIMARY("주요 근거"),
    SUPPORT("보조 근거"),
    INFO("참고"),
}

data class Evidence(val kind: EvidenceKind, val text: String)

data class Report(
    val level: RiskLevel,
    /** 0..100 */
    val score: Int,
    /** 예: "고위험 · 링크 없이 민감정보·송금·원격앱 요구 감지" */
    val title: String,
    val actions: List<String>,
    val evidence: List<Evidence>,
    val urlCount: Int,
)
