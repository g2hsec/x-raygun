"""x-raygun 명령 출력 화면 (SVG). 실행 중인 서버에 명령 하나를 보내고 색이 든 출력을 그대로 그린다.

사용법: xraygun serve --demo --port 8765      (다른 터미널)
        python scripts/screenshots/cli_shot.py <out.svg> <font_size_px> <font-family CSS 값> <열 수> <줄 수> <xraygun 인자…>
        예: python scripts/screenshots/cli_shot.py vuln.svg 20 '"Noto Sans Mono CJK KR", monospace' 130 48 vuln STORAGE-01
이후:   node scripts/screenshots/svg2png.js <out.svg> docs/screenshots/cli-vuln.png 2
전제:   tui_shot.py 와 같은 글꼴. 한글 칸 맞춤도 같은 함수(postprocess)로 한다.
"""
from __future__ import annotations

import os
import subprocess
import sys

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text
from tui_shot import OUT, postprocess

WIDTH, LINES, ARGS = int(sys.argv[4]), int(sys.argv[5]), sys.argv[6:]
# 바탕, 글자, 기본 8색, 밝은 8색 (밝은 바탕 터미널)
THEME = TerminalTheme((255, 255, 255), (23, 33, 46),
                      [(23, 33, 46), (207, 34, 46), (26, 127, 75), (154, 103, 0), (27, 95, 217), (114, 57, 188), (27, 124, 131), (110, 119, 129)],
                      [(87, 96, 106), (207, 34, 46), (26, 127, 75), (255, 233, 92), (27, 95, 217), (114, 57, 188), (27, 124, 131), (140, 149, 159)])

if __name__ == "__main__":
    env = {**os.environ, "FORCE_COLOR": "1", "COLUMNS": str(WIDTH), "PYTHONUTF8": "1"}
    done = subprocess.run([sys.executable, "-m", "xraygun", *ARGS], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, encoding="utf-8")
    if done.returncode:
        raise SystemExit(done.returncode)
    lines = done.stdout.rstrip().splitlines()
    with open(os.devnull, "w", encoding="utf-8") as sink:
        console = Console(record=True, width=WIDTH, force_terminal=True, color_system="truecolor", legacy_windows=False, file=sink)
        console.print(Text(f"$ xraygun {' '.join(ARGS)}", "bold"), Text(""), *map(Text.from_ansi, lines[:LINES]), sep="\n", highlight=False, soft_wrap=True)
        OUT.write_text(postprocess(console.export_svg(title="x-raygun", theme=THEME)), encoding="utf-8")
    print(f"svg written: {OUT}, {min(len(lines), LINES)}/{len(lines)} lines", file=sys.stderr)
