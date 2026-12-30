"""탭 하나의 바탕. 새 탭을 채우는 방법:

    class Hooks(Page):
        title = "후킹"
        panes = 3                      # 칸의 수. Tab 과 Shift+Tab 이 self.focus 를 0 부터 차례로 옮긴다. 0 은 왼쪽 열의 칸, 1 부터는 오른쪽
        find = "함수, 값 찾기"          # 비어 있지 않으면 / 로 찾기. 적은 말은 self.q 에 들어가고 typed() 가 불린다
        stay = ("at", "menu", "doc")   # 고른 줄과 넘긴 자리. 다른 탭에 갔다가 Esc 로 돌아오면 되살린다

부르는 차례
    mount()             탭을 처음 열 때 한 번. 서버에 물어볼 것이 있으면 여기서 self.shell.run(self.shell.client.…, self.받는함수)
    update(changes)     자료가 바뀔 때마다. changes 는 state.py 머리글의 이름 집합. 열지 않은 탭에는 오지 않으므로 mount() 에서 처음 상태를 읽는다
    go(ref)             다른 탭에서 넘어올 때. ref 는 {"tab": …} 사전 (findings 와 stores 가 주는 모양 그대로)
    summary(w)          접힌 칸의 한 줄. 다른 탭을 보는 동안 왼쪽 열에 나온다. mount() 전에도 불리므로 self.state 만 읽는다
    layout(w, h)        오른쪽 칸 [(칸 번호, 그리는 함수, x, y, 폭, 높이)]. 자리는 오른쪽 영역 안에서 세고, 겹치지 않게 채운다. 화면을 그릴 때마다 가장
                        먼저 불린다. 화면 폭이 100칸보다 좁으면(self.small) 고른 칸 하나만 전체 크기로 그린다
    column(c, x, y, w, h)        왼쪽 열에서 펼친 칸(0 번). 안에서 self.panel(...) 로 틀을 그리고, 돌려받은 안쪽 자리에 Menu.draw 로 그린다
    그리는 함수(c, x, y, w, h)   오른쪽 칸. 같은 방식
    on(key)             키. 처리했으면 True. 셸이 먼저 쓰는 키: 0–8 Tab Esc / : ? q R L m z y(고른 값이 있을 때)
    keys()              아래 줄의 키 안내 [(키, 하는 일)]. 동작하는 것만, 자주 쓰는 순서로. 자리가 모자라면 들어가는 것만 나온다
    help()              ? 창에 보일 이 탭의 키
    commands()          : 명령 목록에 더할 이 탭의 일 [Choice]
    picked()            지금 고른 값 (글, 이름). y 가 복사한다

셸에서 쓰는 것 (app.Shell)
    state               받은 자료 (state.State)
    client              요청 (client.TuiClient)
    run(요청, 받는함수, 실패할 때의 말)   요청을 보내고 답을 받으면 함수를 부른 뒤 다시 그린다. 실패는 아래 줄과 실행 기록에 남는다
    jump(ref)           다른 탭으로. Esc 로 지금 자리에 돌아온다
    say(글, 수준)        아래 줄 알림
    ask(이름, 처음 글, 받는함수), pick(제목, 고를 것들), confirm(물음, 설명, 할 일 이름, 함수), view(제목, 글 만드는 함수, 복사할 글)
    copy(글, 이름), paint()

앱이 만든 글은 그대로 Canvas, seg, value 에 넘기면 된다. 제어 문자는 거기서 표기로 바뀐다. 드러난 값은 value(글, spans) 로 칠한다.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Sequence

from ..overlays import Choice
from ..widgets import Canvas, Line, Tab, heading

if TYPE_CHECKING:
    from ..app import Shell

SMALL = 100       # 이 폭보다 좁으면 칸을 하나씩


class Page:
    title = ""
    panes = 1
    find = ""
    leads = True                                                        # 왼쪽 칸에서 Enter 를 누르면 오른쪽 칸으로 감. 좁은 창의 아래 줄에 Tab 을 따로 적지 않는다
    stay: tuple[str, ...] = ()                                          # focus 와 q 말고 Esc 로 돌아올 때 되살릴 속성. 받은 자료와 기다리는 요청은 적지 않는다: 떠나 있는 동안 온 답이 지워진다

    def __init__(self, shell: "Shell") -> None:
        self.shell, self.focus, self.q, self.small, self.mounted = shell, 0, "", False, False

    @property
    def state(self):
        return self.shell.state

    # ------------------------------------------------------------ 탭이 채우는 것
    def mount(self) -> None:
        """처음 열림."""

    def update(self, changes: set[str]) -> None:
        """자료가 바뀜."""

    def go(self, ref: dict[str, Any]) -> None:
        """다른 탭에서 넘어옴."""

    def typed(self) -> None:
        """찾는 말(self.q)이 바뀜."""

    def on(self, key: str) -> bool:
        return False

    def summary(self, w: int) -> Line:
        return []

    def keys(self) -> list[tuple[str, str]]:
        return []

    def help(self) -> list[tuple[str, str]]:
        return []

    def commands(self) -> list[Choice]:
        return []

    def picked(self) -> tuple[str, str] | None:
        return None

    def layout(self, w: int, h: int) -> list[tuple]:
        return []

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        """왼쪽 열에서 펼친 칸."""

    # ------------------------------------------------------------ 그리기
    def panel(self, c: Canvas, x: int, y: int, w: int, h: int, title: "str | Line | Sequence[Tab]", meta: str | Line = "", pane: int = -1, lead: str = "") -> tuple[int, int, int, int]:
        """칸의 틀과 선 위의 제목. 안쪽 자리 (x, y, 폭, 높이)를 돌려준다. 앞의 번호는 누르는 키: 왼쪽 칸은 탭 번호, 오른쪽 첫 칸은 0."""
        on = pane == self.focus
        c.box(x, y, w, h, on)
        if pane >= 0:
            c.hit(x, y, w, h, lambda: setattr(self, "focus", pane))
        key = str(self.shell.pages.index(self) + 1) if not pane else "0" if pane == 1 else ""
        heading(c, x, y, w, key, title, meta, on, lead)
        return x + 1, y + 1, w - 2, h - 2
