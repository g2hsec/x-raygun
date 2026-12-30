"""화면 위에 뜨는 창과 입력 줄: 키 안내, 고르기(명령 목록도 이것), 확인 묻기, 긴 값 보기, 실행 기록.

창은 셸이 하나씩만 띄운다(Shell.over). 창이 떠 있는 동안 키는 창의 on() 으로만 가고, 그 밖의 화면은 눌리지 않는다. Esc 는 셸이 닫는다.
탭 모듈은 창을 직접 만들지 않고 Shell 의 pick(), confirm(), view(), ask() 를 쓴다.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Callable, NamedTuple, Sequence

from rich.cells import cell_len
from textual import events
from textual.widgets import Input

from . import lines
from .theme import ACCENT, FAIL, HEAD, INK, INK2, INK3, PANEL, SEL
from .widgets import Canvas, Doc, Line, Sheet, Tab, fit, heading, seg, wrap

if TYPE_CHECKING:
    from .app import Shell

KEEP = 500       # 실행 기록에 보일 줄 수


class LineInput(Input):
    """아래 줄의 입력칸. 한글 조합, 붙여넣기, 글자 고르기는 Textual 의 입력칸이 맡고, 화면을 움직이는 키만 셸로 넘긴다."""

    TO_SHELL = ("escape", "enter", "up", "down", "pageup", "pagedown", "tab", "shift+tab", "ctrl+c")

    def __init__(self, shell: "Shell") -> None:
        super().__init__(id="line")
        self.shell = shell

    def on_input_changed(self, e: Input.Changed) -> None:
        self.shell.typed(e.value)

    async def on_key(self, e: events.Key) -> None:
        if e.key in self.TO_SHELL and not (e.key == "ctrl+c" and not self.selection.is_empty):
            e.stop()
            e.prevent_default()
            self.shell.line_key(e.key)


class Overlay:
    """창 하나. draw 에서 누를 자리는 c.over 에 넣는다."""

    def draw(self, c: Canvas, w: int, h: int) -> None:
        raise NotImplementedError

    def on(self, key: str) -> bool:
        """키를 처리함. False 면 셸이 창을 닫는다."""
        return False

    def keys(self) -> list[tuple[str, str]]:
        """아래 줄의 키 안내."""
        return [("Esc", "닫기")]

    @staticmethod
    def window(c: Canvas, x: int, y: int, w: int, h: int, title: "str | Line | Sequence[Tab]", hint: str) -> tuple[int, int, int, int]:
        """가운데 창의 틀. 안쪽 자리를 돌려준다."""
        c.box(x, y, w, h, True)
        c.over.append((x, y, x + w, y + h, lambda: None))
        at = len(c.hits)
        heading(c, x, y, w, "", title, hint, True)
        c.over += c.hits[at:]
        del c.hits[at:]
        return x + 1, y + 1, w - 2, h - 2


class HelpBox(Overlay):
    """지금 탭의 키 안내. 아무 키나 누르면 닫힌다. 창보다 길면 위아래 키로 넘긴다."""

    def __init__(self, rows: Sequence[tuple[str, str | None]]) -> None:
        self.help, self.rows, self.off, self.room = list(rows), list(rows), 0, 0

    def draw(self, c: Canvas, w: int, h: int) -> None:
        bw = min(w - 4, 74)
        self.rows = [(a if not n else "", t) for a, b in self.help for n, t in enumerate(wrap(b, bw - 26) if b else [b])]      # 긴 설명은 다음 줄로
        bh = min(h - 2, len(self.rows) + 2)
        self.room = bh - 2
        self.off = max(0, min(self.off, len(self.rows) - self.room))
        more = len(self.rows) > self.room
        x, y, bw, _ = self.window(c, (w - bw) // 2, (h - bh) // 2, bw, bh, "키 안내", "위아래로 넘기기, Esc 닫기" if more else "아무 키나 누르면 닫힘")
        for n, (a, b) in enumerate(self.rows[self.off:self.off + self.room]):
            yy = y + n
            if b is None:
                c.put(x + 1, yy, a, HEAD, "", "b")
            else:
                c.put(x + 1, yy, a, INK)
                c.put(x + 23, yy, b, INK2, end=x + bw - 1)
        c.bar(y, self.room, self.off, len(self.rows))

    def on(self, key: str) -> bool:
        step = {"down": 1, "up": -1, "pagedown": self.room, "pageup": -self.room}.get(key)
        if step is None or len(self.rows) <= self.room:
            return False
        self.off += step
        return True


class Choice(NamedTuple):
    """고르기 한 줄. other 는 같은 일을 하는 명령줄 명령이고 | 뒤는 찾을 때만 쓰는 말."""

    name: str
    about: str
    fn: Callable[[], Any]
    other: str = ""


class Picker(Overlay):
    """아래에서 올라오는 목록. 입력칸에 적은 말로 좁힌다. 명령 목록, 범위, 지정할 증적을 고를 때 쓴다."""

    def __init__(self, shell: "Shell", title: str, choices: Callable[[], Sequence[Choice]], none: str = "맞는 줄 없음") -> None:
        self.shell, self.title, self.choices, self.none = shell, title, choices, none
        self.text, self.at, self.page = "", 0, 9

    def matches(self) -> list[Choice]:
        q = re.sub(r"^xraygun\s+", "", self.text.strip().lower())
        words = [w for w in q.split()]

        def rank(x: Choice) -> int:
            names = (x.name.lower(), *re.split(r"[| ]", x.other), x.other.split("|")[0])
            return 0 if q in names else 1 if x.name.lower().startswith(q) or x.other.startswith(q) else 2
        found = [x for x in self.choices() if all(p in f"{x.name} {x.about} {x.other}".lower() for p in words)]
        return sorted(found, key=rank) if q else found

    def typed(self, text: str) -> None:
        self.text, self.at = text, 0

    def draw(self, c: Canvas, w: int, h: int) -> None:
        m = self.matches()
        self.at = max(0, min(self.at, len(m) - 1))
        n = self.page = min(12 if h >= 34 else 9, max(1, len(m)))
        off = max(0, min(self.at - n + 1, len(m) - n))
        top = h - 3 - n
        self.window(c, 0, top, w, n + 2, f"{self.title} {len(m)}개", "같은 일을 하는 명령" if any(x.other for x in m) else "")
        if not m:
            c.put(2, h - 3, fit(self.none, w - 4), INK)
        name = min(34, w // 3, max((cell_len(x.name) for x in m), default=0)) + 3
        for k, x in enumerate(m[off:off + n]):
            on, yy = off + k == self.at, top + 1 + k
            c.fill(1, yy, w - 2, 1, SEL if on else PANEL)
            other = x.other.split("|")[0]
            end = c.right(w - 2, yy, f"xraygun {other}" if other else "", INK3)
            c.put(2, yy, fit(x.name, name - 2), ACCENT)
            c.put(2 + name, yy, fit(x.about, end - name - 4), INK2)
            c.over.append((1, yy, w - 1, yy + 1, lambda k=off + k: (setattr(self, "at", k), self.shell.line_key("enter"))))
        c.bar(top + 1, n, off, len(m))
        if m:
            c.count(f"{self.at + 1:,} / {len(m):,}")

    def on(self, key: str) -> bool:
        step = {"down": 1, "up": -1, "pagedown": self.page, "pageup": -self.page}.get(key)
        if step is None:
            return False
        self.at += step
        return True

    def chosen(self) -> Choice | None:
        m = self.matches()
        return m[max(0, min(self.at, len(m) - 1))] if m else None


class Confirm(Overlay):
    """되돌릴 수 없거나 범위가 큰 일을 하기 전에 묻는 창."""

    def __init__(self, shell: "Shell", question: str, detail: str, yes: str, fn: Callable[[], Any]) -> None:
        self.shell, self.question, self.detail, self.yes, self.fn = shell, question, detail, yes, fn

    def draw(self, c: Canvas, w: int, h: int) -> None:
        bw = min(w - 4, 70)
        body = [*[seg(t, INK, "", "b") for t in wrap(self.question, bw - 6)], *[seg(t, INK2) for t in wrap(self.detail, bw - 6) if t]]
        bh = len(body) + 6
        x, y, bw, bh = self.window(c, (w - bw) // 2, max(1, (h - bh) // 2), bw, bh, "확인", "")
        for n, line in enumerate(body):
            c.segs(x + 2, y + 1 + n, [line])
        yy = y + bh - 1
        e = c.put(x + 2, yy, f"{self.yes}: Enter", FAIL, "", "b")
        c.over.append((x + 2, yy, e, yy + 1, lambda: self.shell.key("enter")))
        a = c.put(e, yy, " | ", INK3)
        e = c.put(a, yy, "취소: Esc", INK2)
        c.over.append((a, yy, e, yy + 1, lambda: self.shell.key("escape")))

    def keys(self) -> list[tuple[str, str]]:
        return [("Enter", self.yes), ("Esc", "취소")]

    def on(self, key: str) -> bool:
        if key == "enter":
            self.shell.close()
            self.fn()
        return True


class Viewer(Overlay):
    """긴 내용 보기. build(폭) 이 돌려준 글을 넘겨 보고 y 로 copy 를 복사한다. at 은 처음에 보일 줄의 이름표 (소스 파일의 줄 번호)."""

    def __init__(self, shell: "Shell", title: str, build: Callable[[int], Sheet], copy: str = "", what: str = "값", at: str = "") -> None:
        self.shell, self.title, self.build, self.copy, self.what, self.at = shell, title, build, copy, what, at
        self.doc = Doc()
        self.kept: tuple[int, Sheet] | None = None                       # 같은 폭이면 다시 만들지 않음

    def keys(self) -> list[tuple[str, str]]:
        return [*self.doc.hint("넘기기"), *([("y", f"{self.what} 복사")] if self.copy else []), ("Esc", "닫기")]

    def heads(self) -> list[Tab]:
        """제목에 이어 적을 목록."""
        return []

    def content(self, w: int) -> Sheet:
        if self.kept is None or self.kept[0] != w:
            self.kept = w, self.build(w)
        return self.kept[1]

    def draw(self, c: Canvas, w: int, h: int) -> None:
        bw, bh = min(w - 2, 140), h - 3
        x, y, bw, bh = self.window(c, (w - bw) // 2, 1, bw, bh, self.heads() or self.title, "닫기: Esc")
        sheet, at = self.content(bw), len(c.hits)
        if self.at:                                                      # 찾은 줄을 위쪽 3분의 1 에 놓음
            row = next((n for n, r in enumerate(sheet.rows) if r[0] and r[0][0].strip() == self.at), 0)
            self.doc.off, self.at = max(0, row - bh // 3), ""
        self.doc.draw(c, x, y, bw, bh, sheet, True)
        c.over += c.hits[at:]
        del c.hits[at:]

    def on(self, key: str) -> bool:
        if key == "y" and self.copy:
            self.shell.copy(self.copy, self.what)
        elif key in ("q", "escape"):
            return False
        else:
            self.doc.on(key)
        return True


class Records(Viewer):
    """실행 기록: 로그, 후킹 이벤트, 플로우를 받은 차례대로. 새 줄이 오면 끝을 따라가고, 위로 넘긴 동안에는 멈춘다."""

    KINDS = ("로그", "후킹", "트래픽")

    def __init__(self, shell: "Shell") -> None:
        super().__init__(shell, "실행 기록", self.content)
        self.kind, self.follow = 0, True
        self.made: tuple[Any, Sheet] | None = None                       # 새 줄이 없으면 다시 만들지 않음

    def keys(self) -> list[tuple[str, str]]:
        return [("좌우 키", "로그, 후킹, 트래픽"), *super().keys()]

    def heads(self) -> list[Tab]:
        return [Tab("실행 기록 " + name if not n else name, n == self.kind, lambda n=n: self.show(n)) for n, name in enumerate(self.KINDS)]

    def show(self, kind: int) -> None:
        self.kind, self.follow = kind, True

    def content(self, w: int) -> Sheet:
        st = self.shell.state
        rows = st.logs() if self.kind == 0 else list(st.hook_events if self.kind == 1 else st.flow_rows)[-KEEP:]
        key = (self.kind, w, len(rows), id(rows[-1]) if rows else None)
        if self.made is None or self.made[0] != key:
            self.made = key, self.make(w, rows)
        return self.made[1]

    def make(self, w: int, rows: list[dict[str, Any]]) -> Sheet:
        st, d = self.shell.state, Sheet(w, 0)
        for x in rows:
            if self.kind == 0:
                d.line(lines.log_line(x), 16, mark=True)
            elif self.kind == 1:
                d.line([seg(lines.hook_event_line(x), INK3 if x.get("kind") in ("log", "progress", "hello") else INK)], 11, mark=True)
            else:
                d.line([seg(lines.flow_line(x), FAIL if lines.plain_flow(x) else INK)], 11, mark=True)
        if not rows:
            d.text("기록 없음" if self.kind == 0 else lines.hooks_empty(st.hooks) if self.kind == 1 else lines.flows_empty(st.traffic), INK2)
        return d

    def draw(self, c: Canvas, w: int, h: int) -> None:
        if self.follow:
            self.doc.off = 10 ** 9
        super().draw(c, w, h)

    def on(self, key: str) -> bool:
        if key in ("left", "right"):
            self.show((self.kind + (1 if key == "right" else -1)) % 3)
            return True
        done = super().on(key)
        self.follow = self.doc.off >= self.doc.total - self.doc.h
        return done
