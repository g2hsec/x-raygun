"""셸과 Textual 앱.

XraygunApp(client, *, engine=None, server=None, dashboard_url=None)

- client: xraygun.client 의 WsClient(서버 접속) 또는 InProcessClient(엔진 직접). events() 의 첫 값은 snapshot
- engine: 단독 실행에서 이 앱이 시작하고 멈추는 Engine
- server: uvicorn.Server. 시작하지 못하면(포트 사용 중) 개요 칸과 실행 기록에 적고 화면은 계속 동작한다
- dashboard_url: 웹 대시보드 주소 (개요의 점검 환경, 명령 목록의 주소 복사)

Shell 은 화면 전체를 그리는 위젯 하나다. 왼쪽 열은 탭마다의 칸을 쌓은 것이고 지금 탭의 칸만 펼친다. 접힌 칸은 요약 한 줄이다. 오른쪽은 지금 탭의 나머지
칸과 실행 기록, 맨 아래 한 줄은 키 안내나 알림이나 입력이다. 칸 안은 views/ 의 Page 가 그린다. 원문 경고(노란 표시 안내)는 아래 줄의 어떤 상태에서도
자리를 먼저 차지한다: 값이 원문으로 보이는 화면이므로 창이 좁아도 빠지면 안 된다.
"""
from __future__ import annotations

import asyncio
import copy
import signal
from functools import lru_cache
from typing import Any, Awaitable, Callable, Sequence

from rich.cells import cell_len
from rich.segment import Segment
from rich.style import Style
from textual import events, work
from textual.app import App, ComposeResult
from textual.geometry import Region
from textual.strip import Strip
from textual.widget import Widget

from .. import __version__
from ..findings import MANUAL as LISTED
from ..models import RAW_VALUES_WARNING_SHORT
from . import lines, theme
from .client import TuiClient
from .overlays import Choice, Confirm, HelpBox, LineInput, Overlay, Picker, Records, Viewer
from .state import State
from .theme import ACCENT, CHECKLIST, FAIL, HEAD, INK, INK2, INK3, LIGHT, MARK, ON_MARK, PANEL, REVIEW, VERDICTS, look
from .views.base import SMALL, Page
from .views.device import Device
from .views.dump import Dump
from .views.hooks import Hooks
from .views.overview import Overview
from .views.report import Report
from .views.stores import Stores
from .views.traffic import Traffic
from .views.vulns import Vulns
from .widgets import Canvas, Line, Sheet, clean, cut, exposed, fit, heading, seg, value, width

SIGTERM_EXIT_CODE = 128 + int(signal.SIGTERM)       # start 가 받은 SIGTERM (cli._sigterm_as_exit 가 SystemExit 로 전달)
PAGES: tuple[type[Page], ...] = (Stores, Overview, Vulns, Hooks, Traffic, Dump, Report, Device)      # 왼쪽 칸의 순서. 처음 여는 탭은 저장소
STORES, OVERVIEW, VULNS, HOOKS, TRAFFIC, DUMP, REPORT, DEVICE = range(8)
TABS = {"overview": OVERVIEW, "items": VULNS, "stores": STORES, "manual": STORES, "hooks": HOOKS, "flows": TRAFFIC, "dumps": DUMP, "report": REPORT, "device": DEVICE}
TO = ("저장소로", "개요로", "취약점으로", "후킹으로", "트래픽으로", "덤프로", "보고서로", "기기로")
SAME_COMMAND = ("store", "status", "vulns", "hooks status", "flows list", "dump", "report", "doctor")
MIN_W, MIN_H = 80, 24
LEFT_MIN, LEFT_MAX, OPEN_MIN, LOG_FROM, LOG_H = 36, 56, 12, 30, 4       # 왼쪽 열의 폭, 펼친 칸의 높이, 실행 기록 칸이 나오는 화면 높이와 칸의 높이
KEYS = {"Enter": "enter", "Esc": "escape", "Tab": "tab", "Space": "space"}   # 아래 줄에서 누를 수 있는 이름 있는 키
HANGUL = dict(zip("ㅂㅈㄷㄱㅅㅛㅕㅑㅐㅔㅁㄴㅇㄹㅎㅗㅓㅏㅣㅋㅌㅊㅍㅠㅜㅡㄲ", "qwertyuiopasdfghjklzxcvbnmR"))   # 한글 입력 상태에서 누른 키
ARROWS = {"j": "down", "k": "up", "h": "left", "l": "right"}
COMMON: list[tuple[str, str]] = [("1–8", "왼쪽 칸으로"), ("0", "오른쪽 첫 칸으로"), ("Tab, Shift+Tab", "다음 칸, 이전 칸"), ("방향키, h j k l", "고르기, 넘기기"), ("Enter", "열기"), ("Esc", "찾는 말 지우기, 떠난 자리나 목록으로"),
                                 ("/", "찾기"), (":", "명령 목록"), ("R", "전체 점검 (고정한 판정은 그대로)"), ("m", "[수동] 목록"), ("L", "실행 기록 (로그, 후킹, 트래픽)"), ("y", "고른 값 복사"), ("z", "판정 되돌리기"),
                                 ("q", "끝내기")]


class Shell(Widget, can_focus=True):
    """화면 전체. 자료(state)와 요청(client), 탭(pages), 떠 있는 창(over), 입력 줄을 가진다."""

    ALLOW_SELECT = False

    def __init__(self, client: TuiClient, *, dashboard_url: str | None = None) -> None:
        super().__init__(id="shell")
        self.client, self.state, self.dashboard_url = client, State(), dashboard_url
        self.connection, self.connected, self.server_failed = "연결 대기", False, False
        self.pages: list[Page] = [kind(self) for kind in PAGES]
        self.at = STORES
        self.back: list[tuple[int, dict[str, Any], int, int]] = []       # (떠난 탭, 그때의 상태, 도착한 탭, 도착한 판)
        self.over: Overlay | None = None
        self.undo: list[tuple[str, str, bool]] = []                      # (항목, 이전 판정, 이전 고정 여부)
        self.msg: tuple[str, str, tuple[str, str, Callable[[], Any]] | None] | None = None
        self.line = LineInput(self)
        self.label, self.done, self.live = "", None, None                # 입력 줄: 이름, 받는 함수, 글자마다 부를 함수
        self.canvas: Canvas | None = None
        self.light = False
        self._timer = self._wait = None
        self._loading = self._again = False

    @property
    def page(self) -> Page:
        return self.pages[self.at]

    @property
    def tiny(self) -> bool:
        return self.size.width < MIN_W or self.size.height < MIN_H

    # ------------------------------------------------------------ 자료
    def receive(self, event: dict[str, Any]) -> None:
        """이벤트 하나를 반영하고 열어 둔 탭에 알린다."""
        changes = self.state.apply(event)
        if "snapshot" in changes:
            self.connected, self.connection = True, f"연결됨 ({getattr(self.client, 'description', '-')})"
        if "snapshot" in changes or "flows" in changes and not self.state.flow_rows and lines.number((self.state.traffic or {}).get("flows")):
            self.seed()                                                  # 서버는 지난 요청을 읽는 동안에도 접속을 받고, 다 읽으면 요청 없이 수만 알린다
        for text, level in self.state.notices:
            self.say(text, level)
        self.state.notices.clear()
        if {"snapshot", "stores"} & changes:
            self.load_stores()
        self.changed(changes)

    def changed(self, changes: set[str]) -> None:
        for page in self.pages:
            if page.mounted and changes:
                page.update(changes)
        self.later()

    def put(self, payload: Any) -> None:
        """판정, 비고, 증적 지정 요청의 답을 바로 반영한다 (같은 내용의 이벤트를 기다리지 않는다)."""
        if isinstance(payload, dict):
            self.changed(self.state.put(payload))

    def run(self, request: Awaitable[Any], then: Callable[[Any], Any] | None = None, fail: str | Callable[[str], Any] = "요청 실패") -> None:
        """요청을 보낸다. 답은 then 이 받고, 실패는 알림과 실행 기록에 남는다. fail 이 함수면 알리지 않고 사유를 넘긴다 (그 자리에 적을 때)."""
        async def work() -> None:
            try:
                answer = await request
            except Exception as e:  # noqa: BLE001 - 어떤 실패도 화면을 멈추지 않고 사유를 보인다
                fail(str(e) or e.__class__.__name__) if callable(fail) else self.say(f"{fail}: {e}", "error")
            else:
                if then:
                    then(answer)
            self.paint()
        self.run_worker(work(), exit_on_error=False)

    def seed(self) -> None:
        """접속 전에 쌓인 최근 후킹 이벤트와 플로우. 이미 받은 것이 있으면(재접속) 다시 받지 않는다."""
        st = self.state
        fetch = getattr(self.client, "hook_events", None)
        if st.hooks is not None and callable(fetch) and not st.hook_events:
            self.run(fetch(limit=200), lambda r: self.changed(st.add_hook_events(r.get("events"))), "후킹 이벤트 조회 실패")
        fetch = getattr(self.client, "flows", None)
        if st.traffic is not None and callable(fetch) and not st.flow_rows:
            self.run(fetch(limit=200), lambda r: self.changed(st.seed_flows(r.get("flows"))), "플로우 목록 조회 실패")

    def load_stores(self) -> None:
        """저장소 전체를 다시 가져온다. 가져오는 중에 또 바뀌면 끝난 뒤 한 번만 더 가져온다."""
        st = self.state
        if st.stores is None:
            st.overview, st.overview_error = None, ""
            return
        if self._loading:
            self._again = True
            return
        self._loading = True

        async def work() -> None:
            try:
                st.overview, st.overview_error = await self.client.stores(), ""
            except Exception as e:  # noqa: BLE001 - 사유는 저장소 탭에 적는다
                st.overview, st.overview_error = None, str(e) or e.__class__.__name__
            self._loading = False
            self.changed({"stores"})
            if self._again:
                self._again = False
                self.load_stores()
        self.run_worker(work(), exit_on_error=False)

    # ------------------------------------------------------------ 옮기기
    def go(self, tab: int) -> None:
        """번호 키나 접힌 칸으로 옮김. 번호는 왼쪽 칸의 것이므로 그 칸을 고른 상태로 연다."""
        self.at, self.back = tab, []
        self.open()
        self.page.focus = 0

    def open(self) -> None:
        if not self.page.mounted:
            self.page.mounted = True
            self.page.mount()

    def jump(self, ref: dict[str, Any]) -> None:
        """이어진 자리로 이동하고 떠난 자리를 기억한다. ref 는 findings 와 stores 가 주는 사전이고 tab 이 갈 곳이다.

        items {id | status}, stores {path, key | store, table, row, col}, manual {id | group}, hooks {ref}, flows {id}, dumps {kind | id, file, address}"""
        tab = TABS.get(str(ref.get("tab")))
        if tab is None:
            return
        here = {k: copy.copy(getattr(self.page, k)) for k in ("focus", "q", *self.page.stay)}
        was, self.at = self.at, tab
        self.open()
        self.page.go(ref)
        self.back = [*self.back[-20:], (was, here, tab, self.page.focus)]

    def leave(self) -> None:
        """Esc: 찾는 말을 지우고, 도착한 자리보다 깊은 칸이면 목록으로, 아니면 떠난 자리로 돌아간다."""
        if self.page.q:
            self.page.q = ""
            self.page.typed()
        elif self.back and self.back[-1][2] == self.at and self.page.focus <= self.back[-1][3]:
            self.at, here, *_ = self.back.pop()
            vars(self.page).update(here)
            self.page.update({"snapshot"})
        elif not self.page.on("escape"):
            self.page.focus = 0

    # ------------------------------------------------------------ 알림과 입력
    def say(self, text: str, level: str = "info", more: tuple[str, str, Callable[[], Any]] | None = None, keep: bool = True) -> None:
        """아래 줄 알림. keep 이면 실행 기록에도 남긴다. more 는 (키, 이름, 함수)로 알림 옆에서 바로 할 수 있는 일."""
        if keep:
            self.state.note(text, level)
        self.msg = (text, level, more)
        if self._timer:
            self._timer.stop()
        self._timer = self.set_timer(8 if level in ("warn", "error") else 6 if more else 4, self.hush)

    def hush(self) -> None:
        self.msg = None
        self.paint()

    def copy(self, text: str, what: str = "값") -> None:
        self.app.copy_to_clipboard(text)
        self.say(f"{what} 복사함", keep=False)

    def ask(self, label: str, text: str, done: Callable[[str], Any], hint: str = "", live: Callable[[str], Any] | None = None) -> None:
        """아래 줄에서 글자를 받는다. Enter 면 done(글), Esc 면 부르지 않는다. live 는 글자가 바뀔 때마다 부른다."""
        self.label, self.done, self.live = label, done, live
        self.line.value, self.line.placeholder = text, hint
        self.line.cursor_position = len(text)
        self.line.display = True
        self.line.focus()

    @property
    def asking(self) -> bool:
        return bool(self.label)

    def end_ask(self) -> None:
        self.label, self.done, self.live = "", None, None
        self.line.display = False
        self.focus()

    def pick(self, title: str, choices: Sequence[Choice] | Callable[[], Sequence[Choice]], none: str = "맞는 줄 없음") -> None:
        """목록에서 하나를 골라 그 줄의 함수를 부른다."""
        picker = Picker(self, title, choices if callable(choices) else lambda: choices, none)
        self.over = picker
        self.ask(title, "", lambda _: None, "글자를 적어 좁히기", picker.typed)

    def confirm(self, question: str, detail: str, yes: str, fn: Callable[[], Any]) -> None:
        self.over = Confirm(self, question, detail, yes, fn)

    def view(self, title: str, build: Callable[[int], Sheet], copy: str = "", what: str = "값", at: str = "") -> None:
        self.over = Viewer(self, title, build, copy, what, at)

    def close(self) -> None:
        self.over = None
        if self.asking:
            self.end_ask()

    def line_key(self, key: str) -> None:
        """입력칸에서 넘어온 키."""
        if key in ("escape", "ctrl+c"):
            live = self.live if self.over is None else None              # 찾기를 그만두면 찾는 말도 지움
            self.close()
            if live:
                live("")
        elif key == "enter":
            if isinstance(self.over, Picker):
                choice = self.over.chosen()
                if choice:                                               # 맞는 줄이 없으면 적은 글을 남김
                    self.close()
                    choice.fn()
            elif self.done:
                done, text = self.done, self.line.value
                self.end_ask()
                done(text)
        elif key == "tab" and isinstance(self.over, Picker):
            choice = self.over.chosen()
            if choice:
                self.line.value = choice.name
                self.line.cursor_position = len(choice.name)
        elif self.over:
            self.over.on(key)
        elif key in ("up", "down", "pageup", "pagedown"):                # 찾는 동안에도 목록을 넘길 수 있음
            self.page.on(key)
        self.paint()

    def find(self) -> None:
        page = self.page
        if not page.find:
            return self.say("이 탭에는 찾기 없음, : 로 명령 찾기", keep=False)

        def live(text: str) -> None:
            page.q = text if text.strip() else ""
            page.typed()
        self.ask("찾기", page.q, lambda _: None, page.find, live)

    # ------------------------------------------------------------ 모든 탭의 일
    def run_all(self) -> None:
        self.run(self.client.run_all(), lambda _: self.say("전체 점검 요청 (고정한 판정은 그대로)"), "전체 점검 요청 실패")

    def revert(self) -> None:
        """마지막 판정을 되돌린다. 고정하지 않았던 항목은 고정을 풀고 다시 점검해야 도구 판정으로 돌아간다."""
        if not self.undo:
            return self.say("되돌릴 판정 없음", keep=False)
        iid, status, locked = self.undo.pop()
        item = self.state.items.get(iid)
        if item is None:
            return self.say(f"{iid}: 항목 없음", "warn")

        def show() -> None:
            if self.at == VULNS:
                self.page.go({"id": iid, "focus": self.page.focus})
            else:
                self.jump({"tab": "items", "id": iid})
        if locked or not item.get("checks") or not self.state.of(item).get("results"):
            note = str(self.state.of(item).get("note") or "")
            self.run(self.client.set_status(iid, status, note if status == "pending" else None, by="tui"),
                     lambda p: (self.put(p), self.say(f"{iid} 판정을 {lines.toward(look(status).name)} 되돌림"), show()), f"{iid} 되돌리기 실패")
        else:
            self.run(self.client.run_item(iid, unlock=True), lambda _: (self.say(f"{iid} 고정을 풀고 다시 점검 (자동 판정으로 되돌림)"), show()), f"{iid} 되돌리기 실패")

    def commands(self) -> list[Choice]:
        """: 명령 목록. 지금 탭의 일이 먼저, 그다음이 모든 탭의 일, 이동."""
        st = self.state
        out = [*self.page.commands(), Choice("전체 점검", "모든 항목 점검, 고정한 판정은 그대로", self.run_all, "run"),
               Choice("실행 기록", "로그, 후킹 이벤트, 플로우를 받은 차례대로", self.records, "watch"), Choice("도움말", "지금 탭의 키", self.help, "|help"),
               Choice("어두운 화면" if self.light else "밝은 화면", "화면 색 바꾸기", self.switch, "|theme light dark")]
        if self.dashboard_url:
            out.append(Choice("대시보드 주소 복사", self.dashboard_url, lambda: self.copy(self.dashboard_url or "", "대시보드 주소")))
        out += [Choice(page.title, f"{n + 1}번 탭", lambda n=n: self.go(n), SAME_COMMAND[n]) for n, page in enumerate(self.pages)]
        out.append(Choice("[수동] 목록", "도구가 볼 수 없는 저장소와 확인 방법", lambda: self.jump({"tab": "manual"}), "manual"))
        out += [Choice(f"{look(k).name} 항목", f"{st.count(k)}건", lambda k=k: self.jump({"tab": "items", "status": k}), f"vulns {k}") for k in VERDICTS]
        listed = st.count(LISTED)
        if listed:
            out.insert(-2, Choice(CHECKLIST, f"{listed}개 중 {st.left()}개 남음, 도구가 판단할 수 없어 직접 볼 항목", lambda: self.jump({"tab": "items", "status": LISTED}), "manual"))
        for x in (st.overview or {}).get("stores") or []:
            rows, n = lines.number(x.get("rows")), lines.number(x.get("exposed"))
            out.append(Choice(f"저장소 {x.get('name')}", f"{rows:,}행" + (f", 표시된 값 {n}개" if n else ", 자동 표시 없음" if rows else "") + f", {x.get('path') or ''}", lambda x=x: self.jump({"tab": "stores", "store": x.get("id")}), f"store {x.get('id')}"))
        for x in (st.overview or {}).get("manual") or []:
            out.append(Choice(f"[수동] {x.get('short')}", str(x.get("name") or ""), lambda x=x: self.jump({"tab": "manual", "id": x.get("id")}), f"manual {x.get('id')}"))
        out += [Choice(i, str(p.get("headline") or p.get("title") or ""), lambda i=i: self.jump({"tab": "items", "id": i}), f"vuln {i}") for i, p in st.items.items()]
        return [*out, Choice("끝내기", "프로그램 닫기", self.quit, "|quit exit")]

    def switch(self) -> None:
        """밝은 화면과 어두운 화면을 바꾼다."""
        self.light = not self.light
        for part in (self.screen, self.line):
            part.set_class(self.light, "light")
        self.refresh()

    def records(self) -> None:
        self.over = Records(self)

    def help(self) -> None:
        self.over = HelpBox([(f"{self.page.title} 탭", None), *self.page.help(), ("모든 탭", None), *COMMON])

    def quit(self) -> None:
        self.run_worker(self.app.action_quit(), exit_on_error=False)

    # ------------------------------------------------------------ 키와 마우스
    def on_key(self, e: events.Key) -> None:
        e.stop()
        e.prevent_default()
        ch = HANGUL.get(e.character or "", e.character or "")
        self.key(ch if ch.isprintable() and ch.strip() else e.key)

    def key(self, key: str) -> None:
        if self.tiny:                                                    # 화면이 보이지 않으므로 끝내기만 받음
            return self.quit() if key == "q" else None
        page = self.page
        if self.over:
            if key == "escape" or not self.over.on(ARROWS.get(key, key)):
                self.close()
        elif key in ("1", "2", "3", "4", "5", "6", "7", "8"):
            self.go(int(key) - 1)
        elif key == "0":
            page.focus = min(1, page.panes - 1)
        elif key == "?":
            self.help()
        elif key == ":":
            self.pick("명령", self.commands, "맞는 명령 없음, 탭 이름이나 저장소, 점검 항목 번호로 다시 입력")
        elif key == "/":
            self.find()
        elif key == "q":
            self.quit()
        elif key == "ctrl+c":                                            # 습관으로 누르기 쉬운 키라 끝내지 않고 알림
            self.say("끝내기는 q", keep=False)
        elif key == "R":
            self.run_all()
        elif key == "L":
            self.records()
        elif key == "z":
            self.revert()
        elif key == "m":
            self.jump({"tab": "manual"})
        elif key in ("tab", "shift+tab"):
            page.focus = (page.focus + (1 if key == "tab" else -1)) % page.panes
        elif key == "escape":
            self.leave()
        elif key == "y":
            value = page.picked()
            self.copy(*value) if value else self.say("복사할 값을 먼저 고르기", keep=False)
        else:
            page.on(ARROWS.get(key, key))
        self.paint()

    def typed(self, text: str) -> None:
        """입력칸의 글이 바뀜."""
        if self.live and self.asking:
            self.live(text)
            self.paint()

    def on_click(self, e: events.Click) -> None:
        c = self.canvas
        if self.tiny or c is None:
            return
        spots = c.over if self.over else c.hits
        inside = [fn for a, b, a2, b2, fn in spots if a <= e.x < a2 and b <= e.y < b2]
        if self.over and not inside:
            self.close()
        elif self.asking and not self.over:
            self.end_ask()
        elif inside:
            inside[-1]()
        self.paint()

    def _scroll(self, e: events.MouseEvent, key: str) -> None:
        if self.tiny or self.canvas is None:
            return
        if self.over:
            for _ in range(3):
                self.over.on(key)
        elif not self.asking:
            for a, b, a2, b2, fn in self.canvas.hits:                    # 마우스가 놓인 칸을 넘김
                if a <= e.x < a2 and b <= e.y < b2 and b2 - b > 4:
                    fn()
                    break
            for _ in range(3):
                self.page.on(key)
        self.paint()

    def on_mouse_scroll_down(self, e: events.MouseScrollDown) -> None:
        self._scroll(e, "down")

    def on_mouse_scroll_up(self, e: events.MouseScrollUp) -> None:
        self._scroll(e, "up")

    # ------------------------------------------------------------ 그리기
    def on_mount(self) -> None:
        self.line.display = False
        self.focus()
        self.open()

    def on_resize(self) -> None:
        self.paint()

    def later(self) -> None:
        """이벤트로 바뀐 화면은 모아서 그린다. 점검이 도는 동안 이벤트가 초당 수십 건 온다."""
        if self._wait is None and self.is_attached:
            self._wait = self.set_timer(0.08, self.paint)

    def paint(self) -> None:
        """다시 그리고 바뀐 줄만 터미널로 보낸다."""
        if self._wait is not None:
            self._wait.stop()
            self._wait = None
        if not self.size.width or not self.is_attached:
            return
        old = self.canvas
        self.draw()
        new = self.canvas
        if old is None or (old.w, old.h) != (new.w, new.h):
            self.refresh()
        else:
            rows = [Region(0, y, new.w, 1) for y in range(new.h) if old.c[y] != new.c[y]]
            if rows:
                self.refresh(*rows)

    def draw(self) -> None:
        w, h = self.size
        c = self.canvas = Canvas(w, h)
        if self.tiny:
            c.put(2, 1, "창이 작음", INK, "", "b")
            c.put(2, 2, f"{MIN_W}x{MIN_H} 이상 필요, 지금 {w}x{h}", INK2)
            c.put(c.put(2, 4, "q", ACCENT, "", "b") + 1, 4, "끝내기", INK2)
            for n, t in enumerate(clean(RAW_VALUES_WARNING_SHORT).split(" → ")):
                c.put(2, 6 + n, t, REVIEW)
            return
        page, body = self.page, h - 1
        page.small = small = w < SMALL
        left = w if small else max(LEFT_MIN, min(LEFT_MAX, w // 3))
        log = LOG_H if h >= LOG_FROM and self.at != DEVICE else 0        # 기기 탭에는 전체 기록이 있음
        x, room, tall = 0 if small else left, w if small else w - left, body - log
        boxes = page.layout(room, tall)
        if not small or not page.focus:
            self.column(c, left, body)
        for n, draw, *box in boxes:
            if not small:
                draw(c, x + box[0], *box[1:])
            elif n == page.focus:
                draw(c, 0, 0, w, tall)
        if log and (not small or page.focus):
            self.recent(c, x, tall, room, log)
        if self.over:
            self.over.draw(c, w, h)
        self.footer(c, w, h)

    def column(self, c: Canvas, w: int, h: int) -> None:
        """왼쪽 열. 펼친 칸에 자리가 남으면 접힌 칸은 세 줄, 모자라면 한 줄."""
        rest = len(self.pages) - 1
        fold = 3 if h - 3 * rest >= OPEN_MIN else 1
        y = 0
        for k, page in enumerate(self.pages):
            tall = h - fold * rest if k == self.at else fold
            if k == self.at:
                page.column(c, 0, y, w, tall)
            else:
                self.folded(c, k, y, w, tall)
            y += tall

    def folded(self, c: Canvas, k: int, y: int, w: int, h: int) -> None:
        page = self.pages[k]
        c.box(0, y, w, h, False)
        c.hit(0, y, w, h, lambda: self.go(k))
        first = k == OVERVIEW                                            # 점검의 진행과 끊김은 개요 칸에 나옴
        meta = self.progress() if first else ""
        gone = self.trouble(h == 1 and w <= LEFT_MAX) if first else []
        line = [*gone, seg("  ")] if gone else []
        line += page.summary(w - 4 if h > 1 else w - 10 - cell_len(page.title))
        if h == 1:
            e = c.put(c.put(2, y, f"[{k + 1}]", INK) + 1, y, f"{page.title}  ", INK)
            if meta and e + width(line) + cell_len(meta) + 6 <= w:
                c.right(w - 2, y, f" {meta} ", INK2)
                if not self.problem():
                    self.runner(c, 0, y, w - 1)
            elif meta and not meta.endswith("R"):                        # 점검 중이면 진행 상태가 먼저
                line = [seg(meta, HEAD), seg("  "), *line]
            c.segs(e, y, [*cut(line, w - e - 2), seg(" ")])
            return
        heading(c, 0, y, w, str(k + 1), page.title, meta)
        if first and not self.problem():
            self.runner(c, 0, y, w)
        c.segs(2, y + 1, cut(line, w - 4))

    def problem(self) -> str:
        return "" if self.connected else self.connection

    def trouble(self, short: bool = False) -> Line:
        """먼저 알릴 문제: 서버 연결 끊김, 대시보드 시작 실패. short 는 접힌 한 줄에 대상까지 적을 때의 짧은 말."""
        text = self.problem().split(" (")[0] if short else self.problem()
        text = text or (("대시보드 실패" if short else "대시보드 시작 실패") if self.server_failed else "")
        return [seg(text, FAIL, "", "b")] if text else []

    def lost(self) -> Line:
        """왼쪽 열이 보이지 않을 때 아래 줄에 적을 끊김: 서버, 기기. 키 안내의 자리를 남기도록 짧게 적는다."""
        device, ok = self.state.device_text(short=True)
        text = self.problem().split(" (")[0] or ("" if ok else device)
        return [seg(text, FAIL, "", "b")] if text else []

    def progress(self) -> str:
        """점검 중인 항목 수. 없으면 전체 점검의 키."""
        st = self.state
        phases = [st.phase(i) for i in st.items.values()]
        busy, wait = phases.count("running"), phases.count("queued")
        return f"점검중 {busy}" + (f", 대기 {wait}" if wait else "") if busy or wait else "" if self.problem() else "전체 점검: R"

    def runner(self, c: Canvas, x: int, y: int, w: int) -> None:
        """개요 칸의 선 위에 적은 '전체 점검: R' 을 마우스로 누르는 자리."""
        text = self.progress()
        if text.endswith("R"):
            c.hit(x + w - 2 - cell_len(text), y, cell_len(text), 1, self.run_all)

    def recent(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        """실행 기록의 마지막 줄들. 누르면 전체 기록을 연다."""
        c.box(x, y, w, h, False)
        c.hit(x, y, w, h, self.records)
        heading(c, x, y, w, "", "실행 기록", "전체 기록: L")
        for n, entry in enumerate(self.state.logs()[2 - h:]):
            line = [part for t, fg, *_ in lines.log_line(entry) for part in value(t, exposed(t), fg=INK2 if fg == INK else fg)]
            c.segs(x + 2, y + 1 + n, cut(line, w - 4))

    @staticmethod
    def legend(w: int, fg: str = INK2, need: int = 0) -> list:
        """원문 경고. 값의 노란 표시가 무슨 뜻인지와 할 일을 함께 적는다. need 는 같은 줄의 다른 글이 쓸 폭: 모자라면 짧은 문구를 쓴다."""
        texts = (" 그대로 노출된 값, 화면 공유 전 확인", " 노출된 원문, 공유 전 확인", " 원문, 공유 전 확인")
        tail = [seg(f"  {__version__}", INK3)] if w >= 140 else []
        return [seg(" 노란 표시 ", ON_MARK, MARK), seg(next((t for t, least in zip(texts, (140, 100)) if w >= least and w - cell_len(t) - 22 >= need), texts[-1]), fg), *tail]

    def footer(self, c: Canvas, w: int, h: int) -> None:
        """맨 아래 줄. '하는 일: 키' 를 이어 적고 오른쪽 끝에 원문 경고."""
        y = h - 1
        c.fill(0, y, w, 1, PANEL)
        if self.asking:
            legend = self.legend(w, need=100)
            x = c.put(1, y, f"{fit(self.label, 30)}: ", HEAD, "", "b")
            end = c.right(w - 1, y, legend) - 2
            hint = "채우기: Tab | 실행: Enter | 닫기: Esc" if isinstance(self.over, Picker) else "확인: Enter | 취소: Esc"
            if end - x - cell_len(hint) >= 30:
                end = c.right(end, y, hint, INK2) - 2
            self.line.styles.offset = (x, y)
            self.line.styles.width = max(8, end - x)
            return
        if self.msg:
            text, level, more = self.msg
            extra = cell_len(more[0] + more[1]) + 4 if more else 0
            end = c.right(w - 1, y, self.legend(w, need=cell_len(clean(text)) + extra + 6)) - 2
            x = c.put(1, y, fit(text, end - 2 - extra), FAIL if level == "error" else HEAD, "", "b")
            if more:
                e = c.put(c.put(x + 2, y, f"{more[1]}: ", INK2), y, more[0], HEAD, "", "b")
                c.hit(x + 2, y, e - x - 2, 1, more[2])
            return
        page = self.page
        keys = list(self.over.keys() if self.over else page.keys())
        esc = "" if self.over else ("취소" if page.small else "찾기 지우기") if page.q and page.find else TO[self.back[-1][0]] if self.back and self.back[-1][2] == self.at else ""
        if page.small and page.panes > 1 and not self.over:
            keys = [(k, t) for k, t in keys if k != "Tab"]
            if page.focus or not page.leads:
                keys.insert(min(2 if page.focus else 1, len(keys)), ("Tab", "다음 칸"))
        if esc:
            keys.insert(min(1 if page.small else 2, len(keys)), ("Esc", esc))
        x = 1
        lost = self.lost() if page.small and page.focus else []          # 왼쪽 열이 보이지 않는 좁은 화면
        if lost:
            x = c.segs(x, y, lost) + 2
        last = [] if self.over else [(":", "명령"), ("?", "키 안내" if w >= 100 else "키")]
        side = sum(cell_len(k + t) + 5 for k, t in last)
        end = c.right(w - 1, y, self.legend(w, need=x + side + sum(cell_len(k + t) + 5 for k, t in dict(keys).items()))) - 2
        seen: set[str] = set()
        shown = []
        for k, t in keys:
            if k == "Enter" and (page.small or side + cell_len(k + t) + 5 > end - x + 3):       # 좁은 창에서는 무엇을 여는지 빼고 다음 키에 자리를 줌
                t = "열기" if t.endswith(("열기", "보기", "전체")) else "자세히" if t.endswith("자세히") else t
            size = cell_len(k + t) + 5
            if k not in seen and side + size <= end - x + 3:             # 들어가지 않는 것은 건너뛰고 다음 것을 봄
                shown.append((k, t))
                side += size
            seen.add(k)
        for n, (k, t) in enumerate([*shown, *last]):
            if n:
                x = c.put(x, y, " | ", INK3)
            a = x
            x = c.put(c.put(x, y, f"{t}: ", INK2), y, k, INK)
            if len(k) == 1 or k in KEYS:
                c.hit(a, y, x - a, 1, lambda key=KEYS.get(k, k): self.key(key))
            elif all(len(one) == 1 for one in k.split()):                # "v c g n" 처럼 이어 적은 키는 글자마다
                for m, one in enumerate(k):
                    if one.isascii() and one != " ":
                        c.hit(x - len(k) + m, y, 1, 1, lambda key=one: self.key(key))

    def render_line(self, y: int) -> Strip:
        c = self.canvas
        if c is None or (c.w, c.h) != (self.size.width, self.size.height):
            self.draw()
            c = self.canvas
        if c is None or y >= c.h:
            return Strip.blank(self.size.width)
        out, text, last = [], "", None
        for ch, *st in c.c[y]:
            if st != last:
                if text:
                    out.append(Segment(text, self.look(*last, self.light)))
                text, last = "", st
            text += ch
        return Strip([*out, Segment(text, self.look(*last, self.light))], c.w)

    @staticmethod
    @lru_cache(maxsize=2048)
    def look(fg: str, bg: str, deco: str, light: bool = False) -> Style:
        """칸의 색을 터미널의 색으로. 밝은 화면이면 LIGHT 표로 바꾼다."""
        fg, bg = (LIGHT.get(fg, fg), LIGHT.get(bg, bg)) if light else (fg, bg)
        return Style(color=fg, bgcolor=bg, bold="b" in deco, underline="u" in deco)

    def text(self) -> str:
        """지금 화면의 글자 (시험, 진단용)."""
        self.paint()
        return self.canvas.text() if self.canvas else ""


class XraygunApp(App[None]):
    """점검 상태를 보고 판정하는 터미널 화면. 엔진과 내장 서버의 수명, 이벤트 접속을 맡고 화면은 Shell 이 그린다."""

    TITLE = "x-raygun"
    ENABLE_COMMAND_PALETTE = False
    reconnect_delay: float = 2.0                    # 이벤트 접속이 끊긴 뒤 다시 접속할 때까지(초)
    CSS = """
    Screen { layers: base line; background: %(PANEL)s; overflow: hidden; }
    Shell { layer: base; width: 100%%; height: 100%%; }
    LineInput, LineInput:focus { layer: line; width: 20; height: 1; border: none; padding: 0; background: %(PANEL)s; background-tint: transparent; color: %(INK)s; }
    LineInput > .input--cursor { background: %(INK)s; color: %(PANEL)s; text-style: none; }
    LineInput > .input--selection { background: %(SEL)s; color: %(WHITE)s; }
    LineInput > .input--placeholder { color: %(INK3)s; }
    """ % vars(theme) + """
    Screen.light { background: %(PANEL)s; }
    LineInput.light, LineInput.light:focus { background: %(PANEL)s; color: %(INK)s; }
    LineInput.light > .input--cursor { background: %(INK)s; color: %(PANEL)s; }
    LineInput.light > .input--selection { background: %(SEL)s; color: %(WHITE)s; }
    LineInput.light > .input--placeholder { color: %(INK3)s; }
    """ % {name: LIGHT.get(color, "") for name, color in vars(theme).items() if isinstance(color, str)}

    def __init__(self, client: Any, *, engine: Any = None, server: Any = None, dashboard_url: str | None = None) -> None:
        super().__init__()
        self.client, self.engine, self.server, self.dashboard_url = client, engine, server, dashboard_url
        self.shell = Shell(TuiClient(client), dashboard_url=dashboard_url)
        self._server_task: asyncio.Task | None = None
        self._lifecycle_closed = False

    @property
    def state(self) -> State:
        return self.shell.state

    def compose(self) -> ComposeResult:
        yield self.shell
        yield self.shell.line

    async def on_mount(self) -> None:
        if self.engine is not None:
            await self.engine.start()
        if self.server is not None:
            self._server_task = asyncio.create_task(self._serve_guard())
        self._event_worker()
        self.set_interval(1.0, self._tick)

    async def on_unmount(self) -> None:
        await self._shutdown_embedded()

    async def action_quit(self) -> None:
        await self._shutdown_embedded()
        self.exit()

    def _tick(self) -> None:
        """다음 점검까지 남은 시간처럼 이벤트 없이 바뀌는 글을 1초마다 다시 그린다."""
        if self.shell.page.mounted and not self._lifecycle_closed:
            self.shell.page.update(set())
            self.shell.later()

    async def _serve_guard(self) -> None:
        """내장 대시보드 서버. 시작하지 못해도(포트 사용 중 등) 이 화면은 계속 동작한다. uvicorn 은 그때 sys.exit(3) 을 부르므로 SystemExit 도 여기서 받는다."""
        config = getattr(self.server, "config", None)
        where = f"{getattr(config, 'host', '-')}:{getattr(config, 'port', '-')}"
        try:
            await self.server.serve()
        except asyncio.CancelledError:
            raise
        except (SystemExit, Exception) as e:  # noqa: BLE001
            if self._lifecycle_closed:
                return
            if isinstance(e, SystemExit) and e.code == SIGTERM_EXIT_CODE:
                # SIGTERM: uvicorn 이 정상 종료를 마치고 다시 보낸 신호를 cli 가 SystemExit(143) 으로 바꿔 전달 → 시작 실패가 아니라 종료 요청
                self.exit(return_code=SIGTERM_EXIT_CODE)
                return
            self.shell.server_failed = True
            detail = "" if isinstance(e, SystemExit) else f" ({e.__class__.__name__}: {lines.clip(e, 120)})"
            self.shell.say(f"대시보드 서버 시작 실패 ({where}){detail} → 포트 사용 중 여부 확인, 웹 대시보드 없이 이 화면만 계속 동작", "error")
            self.shell.paint()

    async def _shutdown_embedded(self) -> None:
        """내장 서버와 엔진 종료. 한 번만 하고, 어떤 예외도 나머지 절차를 막지 않는다."""
        if self._lifecycle_closed:
            return
        self._lifecycle_closed = True
        self.workers.cancel_group(self, "events")
        if self.server is not None:
            self.server.should_exit = True
            if self._server_task is not None:
                try:
                    await asyncio.wait_for(self._server_task, timeout=5)
                except BaseException:  # noqa: BLE001 - 시작 실패의 SystemExit 포함
                    self._server_task.cancel()
        if self.engine is not None:
            try:
                await self.engine.stop()
            except Exception:  # noqa: BLE001
                pass
        try:
            await self.shell.client.close()
        except Exception:  # noqa: BLE001
            pass

    @work(exclusive=True, group="events", exit_on_error=False)
    async def _event_worker(self) -> None:
        """이벤트를 받는다. 끊기면 reconnect_delay 초 뒤 다시 접속한다."""
        shell = self.shell
        while not self._lifecycle_closed:
            try:
                async for event in self.client.events():
                    shell.receive(event)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                word, why = "연결 끊김", f"이벤트 스트림 연결 끊김: {e}"
            else:
                word, why = "연결 종료", "이벤트 스트림 종료"
            if self._lifecycle_closed:
                return
            shell.connected, shell.connection = False, f"{word} ({self.reconnect_delay:g}초 후 재접속)"
            shell.state.note(f"{why} → {self.reconnect_delay:g}초 후 재접속", "warn")
            shell.changed({"logs"})
            await asyncio.sleep(self.reconnect_delay)


def run_tui(client: Any, **kwargs: Any) -> Any:
    """화면 실행. kwargs: engine, server, dashboard_url."""
    return XraygunApp(client, **kwargs).run()
