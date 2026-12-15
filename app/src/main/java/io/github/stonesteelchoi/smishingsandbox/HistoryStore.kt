package io.github.stonesteelchoi.smishingsandbox

import android.content.Context
import io.github.stonesteelchoi.smishing.analyzer.Report
import io.github.stonesteelchoi.smishing.analyzer.RiskLevel
import org.json.JSONArray
import org.json.JSONObject

/** 검사 기록 한 줄. 문자 원문·발신 번호·근거 문장은 담지 않는다. */
data class HistoryItem(
    val id: Long,
    val time: Long,
    val level: RiskLevel,
    val title: String,
    val score: Int,
)

/**
 * 판정 요약(시각·등급·제목·점수)만 기기 내부 저장소에 남긴다.
 * 원문과 번호는 어디에도 저장하지 않는다.
 */
class HistoryStore(context: Context) {
    private val prefs = context.getSharedPreferences("history", Context.MODE_PRIVATE)

    fun load(): List<HistoryItem> = runCatching {
        val arr = JSONArray(prefs.getString(KEY, "[]"))
        (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            HistoryItem(
                id = o.getLong("id"),
                time = o.getLong("time"),
                level = RiskLevel.valueOf(o.getString("level")),
                title = o.getString("title"),
                score = o.getInt("score"),
            )
        }
    }.getOrDefault(emptyList())

    fun save(items: List<HistoryItem>) {
        val arr = JSONArray()
        items.take(MAX).forEach {
            arr.put(
                JSONObject()
                    .put("id", it.id)
                    .put("time", it.time)
                    .put("level", it.level.name)
                    .put("title", it.title)
                    .put("score", it.score)
            )
        }
        prefs.edit().putString(KEY, arr.toString()).apply()
    }

    companion object {
        const val MAX = 50
        private const val KEY = "items"

        fun itemOf(report: Report, now: Long) =
            HistoryItem(id = now, time = now, level = report.level, title = report.title, score = report.score)
    }
}
