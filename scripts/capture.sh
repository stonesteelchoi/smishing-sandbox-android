#!/usr/bin/env bash
# 에뮬레이터에서 실제 앱을 조작해 README용 화면 캡처와 사용법 영상을 만든다.
# 입력은 모두 가상 문자이며, 앱은 인터넷 권한이 없어 어떤 링크에도 접속하지 않는다.
set -uo pipefail

PKG=io.github.stonesteelchoi.smishingsandbox
OUT=captures
mkdir -p "$OUT"

shot() { adb exec-out screencap -p > "$OUT/$1.png"; }

# uiautomator 덤프에서 노드를 찾아 가운데를 누른다. $1=text 일부 또는 class:이름, $2=몇 번째(0부터)
tap_node() {
  adb exec-out uiautomator dump /dev/tty > /tmp/ui.xml 2>/dev/null || true
  local xy
  xy=$(python3 - "$1" "${2:-0}" <<'PY'
import re, sys
want, idx = sys.argv[1], int(sys.argv[2])
xml = open('/tmp/ui.xml', encoding='utf-8', errors='ignore').read()
hits = []
for node in re.findall(r'<node [^>]*>', xml):
    attr = dict(re.findall(r'([\w-]+)="([^"]*)"', node))
    ok = attr.get('class', '').endswith(want[6:]) if want.startswith('class:') else want in attr.get('text', '')
    m = re.match(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', attr.get('bounds', ''))
    if ok and m:
        x1, y1, x2, y2 = map(int, m.groups())
        hits.append(((x1 + x2) // 2, (y1 + y2) // 2))
if len(hits) > idx:
    print(*hits[idx])
PY
)
  if [ -z "$xy" ]; then echo "node not found: $1"; return 1; fi
  adb shell input tap $xy
  sleep 1.5
}

hide_keyboard() {
  if adb shell dumpsys input_method | grep -q 'mInputShown=true'; then adb shell input keyevent 4; sleep 1; fi
}

share() {
  adb shell -n "am start -n $PKG/.MainActivity -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT '$1'" > /dev/null
  sleep "${2:-3}"
}

swipe_up() { adb shell input swipe 540 1700 540 "${1:-700}" 600; sleep 1.5; }

adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell settings put system show_touches 1
# 화면의 시각을 한국 시간으로
adb root > /dev/null 2>&1 && sleep 3 && adb wait-for-device
adb shell setprop persist.sys.timezone Asia/Seoul
adb shell wm size

# ── 사용법 영상 ─────────────────────────────────────────────
adb shell "screenrecord --time-limit 120 --bit-rate 4000000 /sdcard/demo.mp4" &
REC=$!
sleep 2

adb shell am start -n "$PKG/.MainActivity" > /dev/null
sleep 4
shot demo-01-start

# 1) 직접 입력: 의심 링크를 넣고 「정적 분석 실행」
tap_node class:EditText 1
adb shell input text 'https://example.invalid/check'
sleep 1.5
shot demo-02-typed
hide_keyboard
tap_node '정적 분석 실행'
sleep 2
shot demo-03-hold
swipe_up
shot demo-04-hold-evidence

# 2) 문자 앱의 「공유」로 넘겨받아 바로 검사
share '택배 주소 오류. 오늘 안에 수정하지 않으면 반송됩니다. 문자로 인증번호를 회신해 주세요.'
shot demo-05-shared-high
swipe_up 900
shot demo-06-high-evidence
tap_node '공식 확인'
sleep 1
swipe_up 900
shot demo-07-official
swipe_up 500
swipe_up 500
shot demo-08-history
sleep 1

adb shell pkill -INT screenrecord || true
wait $REC || true
sleep 2
adb pull /sdcard/demo.mp4 "$OUT/demo.mp4" || echo "screenrecord not available"

# ── 피클과 비교할 다섯 건 ───────────────────────────────────
# 입력과 리포트가 한 화면에 다 들어오도록 화면 밀도를 낮추고, 건마다 기록을 비운다.
adb shell wm density 300
sleep 2
n=0
while IFS= read -r line; do
  n=$((n + 1))
  adb shell -n pm clear "$PKG" > /dev/null
  adb shell -n am start -W -n "$PKG/.MainActivity" > /dev/null
  sleep 3
  share "$line" 4
  shot "cmp-$n"
done <<'CASES'
인증번호는 공유하지 마세요.
원격제어 앱을 설치하세요.
[CJ대한통운] 주소지 불명으로 배송 불가. 주소 수정 bit.ly/3xAbCd
엄마 나 폰 액정 깨져서 임시번호로 연락해. 편의점에서 구글 기프트카드 좀 사서 사진 찍어서 보내줘
[Web발신] [카카오] 인증번호 [482913]를 입력해 주세요.
CASES
adb shell wm density reset

ls -la "$OUT"
