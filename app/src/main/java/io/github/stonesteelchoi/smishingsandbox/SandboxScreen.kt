package io.github.stonesteelchoi.smishingsandbox

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.stonesteelchoi.smishing.analyzer.Evidence
import io.github.stonesteelchoi.smishing.analyzer.EvidenceKind
import io.github.stonesteelchoi.smishing.analyzer.Report
import io.github.stonesteelchoi.smishing.analyzer.RiskLevel
import io.github.stonesteelchoi.smishing.analyzer.SmishingAnalyzer
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// ── 색 ──
private val Bg = Color(0xFFF4F6FA)
private val CardLine = Color(0xFFE4E8EF)
private val FieldBg = Color(0xFFF8FAFC)
private val Ink = Color(0xFF111827)
private val Sub = Color(0xFF6B7280)
private val Blue = Color(0xFF2563EB)
private val BlueSoft = Color(0xFFEAF1FF)

private class LevelColors(val bg: Color, val line: Color, val text: Color, val dot: Color)

private fun colorsOf(level: RiskLevel) = when (level) {
    RiskLevel.HIGH -> LevelColors(Color(0xFFFDE8E8), Color(0xFFF5A3A3), Color(0xFFB42318), Color(0xFFDC2626))
    RiskLevel.CAUTION -> LevelColors(Color(0xFFFEF3C7), Color(0xFFF5C76B), Color(0xFF92400E), Color(0xFFEA580C))
    RiskLevel.HOLD -> LevelColors(Color(0xFFF1F5F9), Color(0xFFCBD5E1), Color(0xFF334155), Color(0xFFD97706))
    RiskLevel.LOW -> LevelColors(Color(0xFFDCFCE7), Color(0xFF86EFAC), Color(0xFF166534), Color(0xFF16A34A))
}

private fun barColor(kind: EvidenceKind) = when (kind) {
    EvidenceKind.PRIMARY -> Color(0xFFDC2626)
    EvidenceKind.SUPPORT -> Color(0xFFD97706)
    EvidenceKind.INFO -> Blue
}

private val timeFormat = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.KOREA)
private fun formatTime(millis: Long): String = timeFormat.format(Date(millis))

@Composable
fun SandboxScreen(
    store: HistoryStore,
    incoming: String?,
    onIncomingConsumed: () -> Unit,
    onDial: (String) -> Unit,
) {
    var sender by rememberSaveable { mutableStateOf("") }
    var message by rememberSaveable { mutableStateOf("") }

    val history = remember { mutableStateListOf<HistoryItem>().apply { addAll(store.load()) } }
    // 이번 실행에서 만든 리포트만 메모리에 둔다. 앱을 닫으면 사라진다.
    val sessionReports = remember { mutableStateMapOf<Long, Report>() }
    var selectedId by remember { mutableStateOf<Long?>(null) }
    var scrollRequest by remember { mutableIntStateOf(0) }
    var reportY by remember { mutableIntStateOf(0) }

    val scroll = rememberScrollState()
    val focus = LocalFocusManager.current
    val clipboard = LocalClipboardManager.current

    fun analyze() {
        if (message.isBlank()) return
        val report = SmishingAnalyzer.analyze(sender, message)
        val item = HistoryStore.itemOf(report, System.currentTimeMillis())
        sessionReports[item.id] = report
        history.add(0, item)
        while (history.size > HistoryStore.MAX) history.removeAt(history.lastIndex)
        store.save(history)
        selectedId = item.id
        focus.clearFocus()
        scrollRequest++
    }

    LaunchedEffect(incoming) {
        if (incoming != null) {
            sender = ""
            message = incoming
            onIncomingConsumed()
            analyze()
        }
    }
    LaunchedEffect(scrollRequest) {
        if (scrollRequest > 0) {
            withFrameNanos { }
            withFrameNanos { }
            scroll.animateScrollTo(reportY)
        }
    }

    val selected = history.firstOrNull { it.id == selectedId }

    MaterialTheme(colorScheme = lightColorScheme(primary = Blue, surface = Color.White, background = Bg)) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(Bg)
                .safeDrawingPadding()
                .verticalScroll(scroll)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Header()

            Panel {
                PanelTitle("문자 / URL 검사")
                Spacer(Modifier.height(12.dp))
                FieldLabel("발신 번호 (선택)")
                OutlinedTextField(
                    value = sender,
                    onValueChange = { sender = it.take(30) },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("예: 010-1234-5678 또는 대표번호", color = Sub) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                    shape = RoundedCornerShape(12.dp),
                    colors = fieldColors(),
                )
                Spacer(Modifier.height(14.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    FieldLabel("문자 내용 또는 의심 링크", Modifier.weight(1f))
                    TextButton(onClick = {
                        clipboard.getText()?.text?.takeIf { it.isNotBlank() }?.let { message = it.take(MAX_INPUT) }
                    }) { Text("붙여넣기", fontWeight = FontWeight.SemiBold) }
                }
                OutlinedTextField(
                    value = message,
                    onValueChange = { message = it.take(MAX_INPUT) },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("받은 문자를 그대로 붙여 넣으세요", color = Sub) },
                    minLines = 5,
                    maxLines = 12,
                    shape = RoundedCornerShape(12.dp),
                    colors = fieldColors(),
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "문자·URL 문자열만 검사하며 링크에 접속하거나 리다이렉트·다운로드하지 않습니다. " +
                        "이 앱에는 인터넷 권한이 없고, 검사 원문과 번호는 저장되지 않습니다.",
                    color = Sub, fontSize = 12.sp, lineHeight = 17.sp,
                )
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = { analyze() },
                        enabled = message.isNotBlank(),
                        modifier = Modifier.weight(1f).height(52.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Blue),
                    ) { Text("정적 분석 실행", fontWeight = FontWeight.Bold, fontSize = 16.sp) }
                    OutlinedButton(
                        onClick = { sender = ""; message = ""; selectedId = null },
                        modifier = Modifier.height(52.dp),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, CardLine),
                    ) { Text("지우기", color = Ink) }
                }
            }

            if (selected != null) {
                Box(Modifier.onGloballyPositioned { reportY = it.positionInParent().y.toInt() }) {
                    ReportPanel(selected, sessionReports[selected.id], onDial)
                }
            }

            HistoryPanel(
                history = history,
                selectedId = selectedId,
                onSelect = { selectedId = it; scrollRequest++ },
                onClear = {
                    history.clear()
                    sessionReports.clear()
                    selectedId = null
                    store.save(history)
                },
            )
        }
    }
}

private const val MAX_INPUT = 4000

// ───────────────────────────── 머리말 ─────────────────────────────

@Composable
private fun Header() {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            Modifier.size(44.dp).clip(RoundedCornerShape(12.dp)).background(BlueSoft),
            contentAlignment = Alignment.Center,
        ) {
            Image(painterResource(R.drawable.ic_shield), contentDescription = null, modifier = Modifier.size(26.dp))
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text("스미싱 샌드박스", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Ink)
            Text("비접속 정적 분석 · URL 미접속 · 원문 저장 안 함", fontSize = 12.sp, color = Sub)
        }
    }
}

// ───────────────────────────── 리포트 ─────────────────────────────

@Composable
private fun ReportPanel(item: HistoryItem, report: Report?, onDial: (String) -> Unit) {
    val c = colorsOf(item.level)
    var showOfficial by remember(item.id) { mutableStateOf(false) }

    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            PanelTitle("분석 리포트", Modifier.weight(1f))
            Mono(formatTime(item.time), color = Sub)
        }
        Spacer(Modifier.height(12.dp))

        Column(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(c.bg)
                .border(1.dp, c.line, RoundedCornerShape(14.dp))
                .padding(16.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    item.level.label, color = c.text, fontSize = 20.sp, fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                Box(
                    Modifier.clip(RoundedCornerShape(8.dp)).background(Color.White).padding(horizontal = 10.dp, vertical = 4.dp)
                ) { Mono("위험 점수 ${item.score} / 100", color = Ink, bold = true) }
            }
            Spacer(Modifier.height(8.dp))
            Text(item.title, color = c.text, fontSize = 14.sp, lineHeight = 20.sp)
        }

        if (report == null) {
            Spacer(Modifier.height(14.dp))
            Text(
                "이전 실행의 기록입니다. 원문과 근거 문장은 저장하지 않으므로 요약만 남아 있습니다. " +
                    "자세한 근거가 필요하면 문자를 다시 붙여 넣어 검사하세요.",
                color = Sub, fontSize = 13.sp, lineHeight = 19.sp,
            )
            return@Panel
        }

        Spacer(Modifier.height(18.dp))
        SectionLabel("다음 행동")
        Column(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(FieldBg)
                .border(1.dp, CardLine, RoundedCornerShape(12.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            report.actions.forEach { Text("• $it", color = Ink, fontSize = 14.sp, lineHeight = 21.sp) }
        }

        Spacer(Modifier.height(18.dp))
        SectionLabel("분석 근거")
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            report.evidence.forEach { EvidenceRow(it) }
        }

        Spacer(Modifier.height(14.dp))
        OutlinedButton(
            onClick = { showOfficial = !showOfficial },
            modifier = Modifier.fillMaxWidth().height(48.dp),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, CardLine),
        ) { Text(if (showOfficial) "공식 확인·신고 방법 닫기" else "공식 확인·신고 방법 보기", color = Blue, fontWeight = FontWeight.Bold) }

        if (showOfficial) {
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OfficialRow("118", "한국인터넷진흥원(KISA)", "스미싱·해킹 상담 및 신고", onDial)
                OfficialRow("112", "경찰청", "피해가 발생했거나 송금한 경우 즉시 신고", onDial)
                OfficialRow("1332", "금융감독원", "금융사기 피해 상담·계좌 지급정지 안내", onDial)
                Text(
                    "번호를 누르면 전화 앱의 다이얼 화면만 열립니다. 문자에 적힌 번호가 아니라 " +
                        "기관의 공식 앱이나 직접 찾은 대표번호로 확인하세요.",
                    color = Sub, fontSize = 12.sp, lineHeight = 17.sp,
                )
            }
        }
    }
}

@Composable
private fun EvidenceRow(e: Evidence) {
    val bar = barColor(e.kind)
    Box(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(FieldBg)
            .drawBehind { drawRect(bar, size = Size(3.dp.toPx(), size.height)) }
            .padding(start = 14.dp, end = 12.dp, top = 11.dp, bottom = 11.dp)
    ) {
        val prefix = if (e.kind == EvidenceKind.INFO) "" else "[${e.kind.label}] "
        Text(prefix + e.text, color = Ink, fontSize = 14.sp, lineHeight = 20.sp)
    }
}

@Composable
private fun OfficialRow(number: String, name: String, desc: String, onDial: (String) -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .border(1.dp, CardLine, RoundedCornerShape(12.dp))
            .clickable { onDial(number) }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Mono(number, color = Blue, bold = true, size = 18)
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(name, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            Text(desc, color = Sub, fontSize = 12.sp)
        }
    }
}

// ───────────────────────────── 기록 ─────────────────────────────

@Composable
private fun HistoryPanel(
    history: List<HistoryItem>,
    selectedId: Long?,
    onSelect: (Long) -> Unit,
    onClear: () -> Unit,
) {
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            PanelTitle("검사 기록 (세션 + 기존 보관)", Modifier.weight(1f))
            Text("${history.size}건", color = Sub, fontSize = 13.sp)
        }
        Spacer(Modifier.height(12.dp))
        if (history.isEmpty()) {
            Text("아직 검사 기록이 없습니다.", color = Sub, fontSize = 14.sp)
            return@Panel
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            history.forEach { item ->
                val isSelected = item.id == selectedId
                Row(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (isSelected) BlueSoft else Color.White)
                        .border(1.dp, if (isSelected) Blue else CardLine, RoundedCornerShape(12.dp))
                        .clickable { onSelect(item.id) }
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(Modifier.size(10.dp).clip(CircleShape).background(colorsOf(item.level).dot))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            item.title, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold,
                            maxLines = 2, overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(Modifier.height(2.dp))
                        Mono("${formatTime(item.time)} · 위험 점수 ${item.score}점", color = Sub)
                    }
                }
            }
        }
        Spacer(Modifier.height(6.dp))
        TextButton(onClick = onClear, modifier = Modifier.align(Alignment.End)) {
            Text("기록 모두 삭제", color = Sub)
        }
    }
}

// ───────────────────────────── 공통 ─────────────────────────────

@Composable
private fun Panel(content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = Color.White,
        border = BorderStroke(1.dp, CardLine),
    ) {
        Column(Modifier.padding(16.dp), content = content)
    }
}

@Composable
private fun PanelTitle(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier = modifier, color = Color(0xFF374151), fontSize = 15.sp, fontWeight = FontWeight.Bold)
}

@Composable
private fun FieldLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text, modifier = modifier.padding(bottom = 6.dp), color = Color(0xFF374151),
        fontSize = 13.sp, fontWeight = FontWeight.SemiBold,
    )
}

@Composable
private fun SectionLabel(text: String) {
    Text(text, Modifier.padding(bottom = 8.dp), color = Sub, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
}

@Composable
private fun Mono(text: String, color: Color, bold: Boolean = false, size: Int = 12) {
    Text(
        text, color = color, fontSize = size.sp, fontFamily = FontFamily.Monospace,
        fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal,
    )
}

@Composable
private fun fieldColors() = OutlinedTextFieldDefaults.colors(
    focusedContainerColor = FieldBg,
    unfocusedContainerColor = FieldBg,
    focusedBorderColor = Blue,
    unfocusedBorderColor = CardLine,
    focusedTextColor = Ink,
    unfocusedTextColor = Ink,
    cursorColor = Blue,
)
