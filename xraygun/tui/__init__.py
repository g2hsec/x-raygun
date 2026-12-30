"""터미널 화면. 단독 실행(엔진을 함께 띄움)과 서버 접속에서 같은 화면을 쓴다.

app.py       Shell(머리줄, 탭, 아래 줄, 키, 창)과 XraygunApp(엔진과 내장 서버의 수명, 이벤트 접속)
state.py     받은 자료와 이벤트 반영, 항목의 상태와 순서
client.py    접속 하나: 엔진과 서버의 요청을 같은 메서드로
views/       탭마다 한 파일. 새 탭을 채우는 방법은 views/base.py 머리글
overlays.py  키 안내, 고르기, 확인, 긴 내용, 실행 기록 창과 입력 줄
widgets.py   그림판, 목록, 긴 글
lines.py     자료를 한 줄 글로 바꾸는 함수
theme.py     색과 상태 이름
"""
from __future__ import annotations

from .app import SIGTERM_EXIT_CODE, Shell, XraygunApp, run_tui

__all__ = ["SIGTERM_EXIT_CODE", "Shell", "XraygunApp", "run_tui"]
