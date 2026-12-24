"""x-raygun TUI 화면 캡처 (SVG). Android 시뮬레이션 엔진(후킹·트래픽 시뮬레이션 서비스 포함) + InProcessClient 로
XraygunApp.run_test(size=(180, 50)) 을 실행하고 run_all 완료 후 취약(심각도 상) 항목에 커서를 둔 뒤, 하단 패널을 h 키로 트래픽 패널
(플로우 스트림)로 바꾼 상태에서 export_screenshot 으로 SVG 를 만든다 (요약 패널의 점검 환경에 후킹·트래픽 줄이 함께 보인다).

사용법: python scripts/screenshots/tui_shot.py <out.svg> [font_size_px=22] [font-family CSS 값]
이후:   node scripts/screenshots/svg2png.js <out.svg> docs/screenshots/tui.png 2
전제:   한글 고정폭 글꼴 설치 (Noto Sans Mono CJK KR; Debian/Ubuntu: apt-get install -y fonts-noto-cjk).

Rich 의 SVG 내보내기는 <text> 마다 textLength = 글자폭 x len(text) 를 지정하고 font-variant-east-asian: full-width 를 켜므로
한글(2셀)·영문이 같은 줄에서 겹치거나 밀린다. 후처리에서 글자마다 터미널 셀 위치(x 목록)를 지정하고 textLength 를 제거하며,
글꼴을 CJK 고정폭으로 바꾸고 east-asian 변형을 normal 로 강제한다. 화살표(→)는 CJK 글꼴에서 전각이라 반각 고정폭 글꼴로 따로 그린다.
"""
from __future__ import annotations

import asyncio
import html
import os
import re
import sys
from pathlib import Path

from rich.cells import cell_len
from textual.widgets import DataTable

from xraygun.checklist import load_checklist
from xraygun.checks import make_hooks, make_traffic
from xraygun.client import InProcessClient
from xraygun.config import load_project
from xraygun.engine import Engine
from xraygun.tui import XraygunApp

OUT = Path(sys.argv[1])
FONT_SIZE = float(sys.argv[2]) if len(sys.argv) > 2 else 22.0
FONT = sys.argv[3] if len(sys.argv) > 3 else '"Noto Sans Mono CJK KR", "WenQuanYi Zen Hei Mono", monospace'
# Rich 는 화살표(→ 등 동아시아 폭 '모호' 문자)를 1셀로 세지만 CJK 글꼴은 전각(2셀)으로 그려 다음 칸을 덮으므로, 화살표만 반각 고정폭 글꼴로 그린다.
NARROW_CHARS = "→←↑↓—"   # — (U+2014) 도 모호 폭 문자: CJK 글꼴에서 전각으로 그려져 다음 칸을 덮음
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
    cfg = load_project(demo="android")
    evidence_dir = cfg.target.evidence_dir
    hooks = make_hooks(cfg.target, cfg.hooks, evidence_dir=evidence_dir, project_dir=cfg.base_dir) if make_hooks else None
    traffic = make_traffic(cfg.target, cfg.traffic, evidence_dir=evidence_dir, project_dir=cfg.base_dir) if make_traffic else None
    engine = Engine(load_checklist(cfg.checklist), cfg.target, project_name=cfg.name, run_on_start=False,
                    hooks=hooks, traffic=traffic, warnings=cfg.warnings)
    await engine.start()
    # 터미널 없이 실행하면 Rich 콘솔 폭이 80 열로 잡혀 하단 RichLog 줄이 80 열에서 접힌다 (실제 터미널은 터미널 폭).
    # App 은 생성 시점의 환경 변수를 복사하므로 생성 전에 화면 크기와 같은 COLUMNS/LINES 를 지정한다.
    os.environ["COLUMNS"], os.environ["LINES"] = str(SIZE[0]), str(SIZE[1])
    app = XraygunApp(InProcessClient(engine), dashboard_url="http://127.0.0.1:8765")
    try:
        async with app.run_test(size=SIZE) as pilot:
            table = app.query_one("#table", DataTable)
            await wait_until(lambda: table.row_count > 0)
            await pilot.pause()
            await engine.run_all(by="screenshot")
            await wait_until(lambda: app.summary and app.summary.get("running", 1) == 0 and app.summary.get("done", 0) > 0)
            await pilot.pause()
            await asyncio.sleep(1.2)   # TUI 가 항목 이벤트를 소화하고 표·요약을 갱신할 시간
            await pilot.pause()
            ids = [table.get_row_at(i)[0].plain for i in range(table.row_count)]
            pick = next((i for i, iid in enumerate(ids)
                         if i >= 6 and engine.states[iid].status.value == "fail" and engine.items[iid].severity == "high"), None)
            if pick is None:
                pick = next((i for i, iid in enumerate(ids) if engine.states[iid].status.value == "fail"), 0)
            table.move_cursor(row=pick, scroll=True)
            await pilot.pause()
            # 하단 패널: 로그 → 후킹 → 트래픽 (서비스가 있을 때만; 플로우 줄이 들어올 때까지 잠시 대기)
            if app.traffic is not None:
                await wait_until(lambda: app.traffic and int(app.traffic.get("flows") or 0) > 0, timeout=30)
                await pilot.press("h", "h")
                await wait_until(lambda: len(app.pane_lines("flows")) > 0, timeout=30)
            await asyncio.sleep(0.5)
            await pilot.pause()
            print("cursor row:", pick, ids[pick], engine.states[ids[pick]].status.value, "pane:", app.pane,
                  "hooks:", (app.hooks or {}).get("state"), "flows:", (app.traffic or {}).get("flows"), file=sys.stderr)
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
        if any(ch in text for ch in NARROW_CHARS):   # 부모 <text> 의 x 목록이 tspan 안 글자에도 적용된다
            content = re.sub(f"[{NARROW_CHARS}]+", lambda a: f'<tspan font-family=\'{NARROW_FONT}\'>{a.group(0)}</tspan>',
                             content)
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
