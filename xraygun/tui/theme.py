"""색과 상태 이름. 불투명한 바탕 하나만 쓴다: 터미널 배경이 비치면 노란 표시와 판정 색을 구별하기 어렵다.

그리는 코드는 아래의 어두운 색만 쓴다. 밝은 화면은 Shell.look() 이 LIGHT 표로 색을 하나씩 바꿔 만든다. 그래서 역할이 다른 색은 값도 달라야 한다.
색은 세 가지 뜻에만 쓴다: 취약과 끊김(FAIL), 고른 줄(SEL), 원문이 그대로 드러난 값(MARK). 나머지는 흰색과 회색의 밝기와 굵기로 구별한다.
"""
from __future__ import annotations

from typing import NamedTuple

from ..models import STATUS_KO

PANEL, SUB, IDLE = "#262626", "#2D2D2D", "#363636"                       # 바탕, 명령과 표 제목 줄, 초점 없는 칸에서 고른 줄
INK, INK2, INK3 = "#D7D7D7", "#B1B1B1", "#9A9A9A"                        # 본문, 보조, 흐린 글자 (바탕 대비 4.5 이상)
HEAD, ACCENT = "#F2F2F2", "#E8E8E8"                                      # 구역 제목과 지금 고른 이름, 열 수 있는 것과 찾은 말
LINE2, EDGE, FOCUS, THUMB = "#474747", "#7C7C7C", "#FAFAFA", "#CFCFCF"   # 구역 사이 선, 칸 테두리, 지금 칸의 테두리와 제목, 스크롤 막대
SEL, CELL, WHITE = "#3B5673", "#54749A", "#FFFFFF"                       # 고른 줄과 표에서 고른 칸의 바탕, 그 위의 글자
MARK, ON_MARK = "#FFE95C", "#1C1C1C"                                     # 원문이 드러난 값의 바탕과 글자. 다른 강조에 쓰면 표시의 뜻이 흐려진다
FAIL, REVIEW, PASS, MANUAL = "#F6827D", "#EDEDED", "#ABABAB", "#C6C6C6"
BAD_CODE, GOOD_CODE = "#3B2B2B", "#303030"                               # 문제가 되는 줄, 고친 줄

LIGHT: dict[str, str] = {                                                # 밝은 화면의 색
    PANEL: "#FFFFFF", SUB: "#F3F4F5", IDLE: "#E4E6E8",
    INK: "#2A2E33", INK2: "#4C5259", INK3: "#62686F",
    HEAD: "#0F1215", ACCENT: "#1A1E22",
    LINE2: "#D5D8DB", EDGE: "#8C9299", FOCUS: "#050607", THUMB: "#4A5057",
    SEL: "#C5D6E8", CELL: "#9FBEDF", WHITE: "#0B1622",
    MARK: "#FFE95C", ON_MARK: "#1C1C1C",
    FAIL: "#B4232A", REVIEW: "#15181C", PASS: "#565C63", MANUAL: "#454B52",
    BAD_CODE: "#FBECEC", GOOD_CODE: "#EEF0F1",
}


class Look(NamedTuple):
    """상태 하나의 이름과 글자색."""

    name: str
    fg: str


STATUS: dict[str, Look] = {
    "fail": Look(STATUS_KO["fail"], FAIL),
    "review": Look(STATUS_KO["review"], REVIEW),
    "pass": Look(STATUS_KO["pass"], PASS),
    "na": Look(STATUS_KO["na"], INK3),
    "pending": Look(STATUS_KO["pending"], INK3),
    "running": Look(STATUS_KO["running"], INK),
    "error": Look(STATUS_KO["error"], INK),
    # 판정이 아닌 실행 단계
    "queued": Look("대기", INK2),
    "device_wait": Look("기기 대기", INK2),
}
VERDICTS = ("fail", "review", "pass", "na")
OTHERS = ("pending", "running", "error")                                 # 항목이 있을 때만 보이는 상태
CHECKLIST = "수동 점검표"                                                  # 도구가 판단할 수 없어 점검자가 직접 보는 항목의 목록 (findings.MANUAL)
LEVEL: dict[str, str] = {"info": INK2, "ok": INK2, "warn": REVIEW, "fail": FAIL, "error": FAIL}


def look(status: str) -> Look:
    """모르는 상태(더 새 서버)는 받은 이름을 그대로 보인다."""
    return STATUS.get(status) or Look(status or "-", INK3)
