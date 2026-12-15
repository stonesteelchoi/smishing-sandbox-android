package io.github.stonesteelchoi.smishingsandbox

import android.content.Intent
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

class MainActivity : ComponentActivity() {

    /** 다른 앱에서 "공유" 또는 텍스트 선택 메뉴로 넘어온 문자 본문. */
    private var incoming by mutableStateOf<String?>(null)

    /** 이미 검사한 공유 문자의 해시. 화면이 복원될 때 같은 문자를 다시 검사하지 않기 위한 것. */
    private var handledHash = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        handledHash = savedInstanceState?.getInt(KEY_HANDLED) ?: 0
        // 프로세스가 종료된 뒤 공유로 다시 열리면 저장된 상태와 새 인텐트가 함께 올 수 있다.
        // 저장 상태 유무가 아니라 "이 문자를 이미 처리했는가"로 판단한다.
        sharedText(intent)?.let { if (it.hashCode() != handledHash) accept(it) }
        val store = HistoryStore(this)
        setContent {
            SandboxScreen(
                store = store,
                incoming = incoming,
                onIncomingConsumed = { incoming = null },
                onDial = ::dial,
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        sharedText(intent)?.let { accept(it) }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(KEY_HANDLED, handledHash)
    }

    private fun accept(text: String) {
        handledHash = text.hashCode()
        incoming = text
    }

    private fun sharedText(intent: Intent?): String? {
        val text = when (intent?.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            else -> null
        }
        return text?.trim()?.takeIf { it.isNotEmpty() }
    }

    /** 다이얼 화면만 연다. 전화를 직접 걸지 않으므로 권한이 필요 없다. */
    private fun dial(number: String) {
        runCatching { startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:$number"))) }
    }

    private companion object {
        const val KEY_HANDLED = "handled_share_hash"
    }
}
