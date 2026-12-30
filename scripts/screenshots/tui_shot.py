"""x-raygun TUI 화면 캡처 (SVG). Android 시뮬레이션 엔진(후킹·트래픽·저장소·덤프 시뮬레이션 서비스 포함) + InProcessClient 로
XraygunApp.run_test(size=(180, 50)) 을 실행하고 run_all 완료 후 취약점 탭에서 심각도 상인 첫 취약 항목을 연 상태(vuln),
저장소 탭에서 SQLite 의 표를 연 상태(stores), 첫 화면인 모든 값의 목록(values)을 export_screenshot 으로 SVG 로 만든다.

사용법: python scripts/screenshots/tui_shot.py <out.svg> [font_size_px=22] [font-family CSS 값] [vuln|stores|values]
이후:   node scripts/screenshots/svg2png.js <out.svg> docs/screenshots/tui.png 2        (vuln)
        node scripts/screenshots/svg2png.js <out.svg> docs/screenshots/tui-stores.png 2 (stores)
        node scripts/screenshots/svg2png.js <out.svg> docs/screenshots/tui-values.png 2 (values)
전제:   한글 고정폭 글꼴 설치 (Noto Sans Mono CJK KR; Debian/Ubuntu: apt-get install -y fonts-noto-cjk).

Rich 의 SVG 내보내기는 <text> 마다 textLength = 글자폭 x len(text) 를 지정하고 font-variant-east-asian: full-width 를 켜므로
한글(2셀)·영문이 같은 줄에서 겹치거나 밀린다. 후처리에서 글자마다 터미널 셀 위치(x 목록)를 지정하고 textLength 를 제거하며,
글꼴을 CJK 고정폭으로 바꾸고 east-asian 변형을 normal 로 강제한다. 화살표와 선 문자(→ │ ─)는 CJK 글꼴에서 전각이라 반각 고정폭 글꼴로 따로 그린다.
"""
from __future__ import annotations

import asyncio
import html
import os
import re
import sys
from pathlib import Path

from rich.cells import cell_len

from xraygun.cli import _build_engine
from xraygun.client import InProcessClient
from xraygun.config import load_project
from xraygun.tui import XraygunApp

OUT = Path(sys.argv[1])
FONT_SIZE = float(sys.argv[2]) if len(sys.argv) > 2 else 22.0
FONT = sys.argv[3] if len(sys.argv) > 3 else '"Noto Sans Mono CJK KR", "WenQuanYi Zen Hei Mono", monospace'
SCREEN = sys.argv[4] if len(sys.argv) > 4 else "vuln"
# Rich 는 화살표·선·점(동아시아 폭 '모호' 문자)을 1셀로 세지만 CJK 글꼴은 전각(2셀)으로 그려 다음 칸을 덮으므로, ASCII 가 아닌 1셀 문자는 반각 고정폭 글꼴로 그린다.
NARROW = re.compile(r"[^\x00-\xa0]")
NARROW_FONT = '"DejaVu Sans Mono", "Liberation Mono", "Noto Sans Mono", monospace'
BASELINE_SHIFT = 1.0   # px; Rich 는 기준선을 줄 위쪽 + 20 에 두어 키 큰 CJK 글리프의 여유가 적다
SIZE = (180, 50)       # run_test 화면 크기 (열, 줄)


async def wait_until(pred, timeout: float = 20.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not pred():
        if loop.time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.05)


async def capture() -> str:
    engine = _build_engine(load_project(demo="android"), run_on_start=False)
    await engine.start()
    # 터미널 없이 실행하면 Rich 콘솔 폭이 80 열로 잡힌다. App 은 생성 시점의 환경 변수를 복사하므로 생성 전에 화면 크기와 같은 COLUMNS/LINES 를 지정한다.
    os.environ["COLUMNS"], os.environ["LINES"] = str(SIZE[0]), str(SIZE[1])
    app = XraygunApp(InProcessClient(engine), dashboard_url="http://127.0.0.1:8765")
    try:
        async with app.run_test(size=SIZE) as pilot:
            state = app.state
            await wait_until(lambda: state.items)
            await engine.run_all(by="screenshot")
            await wait_until(lambda: not state.summary.get("running") and not state.summary.get("queued") and state.summary.get("done", 0) > 0)
            await wait_until(lambda: int((state.traffic or {}).get("flows") or 0) > 0, timeout=30)
            fails = [i for i, it in engine.items.items() if engine.states[i].status.value == "fail"]
            pick = next((i for i in fails if engine.items[i].severity == "high"), fails[0])
            await wait_until(lambda: state.status(state.items[pick]) == "fail")
            if SCREEN in ("stores", "values"):
                await wait_until(lambda: (state.stores or {}).get("state") == "ready")
                app.shell.jump({"tab": "stores", **({"path": "databases/app.db", "key": "users.password"} if SCREEN == "stores" else {})})
                app.shell.back.clear()
            else:
                app.shell.jump({"tab": "items", "id": pick})
            await asyncio.sleep(5)     # 요청 결과 알림이 사라지고 아래 줄에 키 안내가 보일 시간
            await pilot.pause()
            print("item:", pick, "hooks:", (state.hooks or {}).get("state"), "flows:", (state.traffic or {}).get("flows"), file=sys.stderr)
            return app.export_screenshot(title="x-raygun")
    finally:
        await engine.stop()


def postprocess(svg: str) -> str:
    """브라우저에서 한글이 올바르게 그려지도록 Rich SVG 를 보정한다 (모듈 docstring 참조)."""
    runs = re.findall(r"<text([^>]*)>([^<]*)</text>", svg)
    char_width = 12.2
    for attrs, content in runs:
        text = html.unescape(content)
        tl = re.search(r'textLength="([\d.]+)"', attrs)
        if tl and len(text) >= 10 and all(ord(ch) < 128 for ch in text):
            char_width = float(tl.group(1)) / len(text)
            break

    def _fix(m: re.Match) -> str:
        attrs, content = m.group(1), m.group(2)
        if "text-anchor" in attrs or "clip-path" not in attrs:    # 창 제목 등은 그대로
            return m.group(0)
        text = html.unescape(content)
        x0 = float(re.search(r'\sx="([\d.]+)"', attrs).group(1))
        xs, col = [], 0
        for ch in text:
            xs.append(x0 + col * char_width)
            col += cell_len(ch)
        attrs = re.sub(r'\sx="[\d.]+"', ' x="' + " ".join(f"{v:g}" for v in xs) + '"', attrs, count=1)
        attrs = re.sub(r'\sy="([\d.]+)"', lambda y: f' y="{float(y.group(1)) + BASELINE_SHIFT:g}"', attrs, count=1)
        attrs = re.sub(r'\stextLength="[\d.]+"', "", attrs)
        # 부모 <text> 의 x 목록이 tspan 안 글자에도 적용된다
        content = NARROW.sub(lambda a: f'<tspan font-family=\'{NARROW_FONT}\'>{a.group(0)}</tspan>' if cell_len(a.group(0)) == 1 else a.group(0), content)
        return f"<text{attrs}>{content}</text>"

    svg = re.sub(r"<text([^>]*)>([^<]*)</text>", _fix, svg)
    # 원격 글꼴(@font-face Fira Code) 제거, 모든 font-family 를 CJK 고정폭으로 교체.
    svg = re.sub(r"@font-face\s*\{[^}]*\}", "", svg)
    svg = re.sub(r"font-family:\s*[^;}]+", f"font-family: {FONT}", svg)
    override = (f"\n    text[clip-path] {{ font-family: {FONT} !important; font-size: {FONT_SIZE:g}px !important; "
                "font-variant-east-asian: normal !important; font-feature-settings: normal !important; }\n")
    if "<style>" in svg:
        svg = svg.replace("<style>", "<style>" + override, 1)
    return svg


if __name__ == "__main__":
    raw = asyncio.run(capture())
    out = postprocess(raw)
    OUT.write_text(out, encoding="utf-8")
    m = re.search(r'viewBox="[\d.]+\s+[\d.]+\s+([\d.]+)\s+([\d.]+)"', out)
    print(f"svg written: {OUT} size={m.group(1) if m else '?'}x{m.group(2) if m else '?'} "
          f"font-size {FONT_SIZE:g}px, textLength left: {len(re.findall('textLength=', out))}", file=sys.stderr)
