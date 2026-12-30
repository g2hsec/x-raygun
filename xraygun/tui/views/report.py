"""보고서 탭. 왼쪽 열에서 넣을 내용을, 오른쪽 제목에서 형식을 고르고, 오른쪽에서 저장될 글을 줄 번호와 함께 미리 본다.

글은 서버가 만든다(xraygun report 와 같은 경로). 미리보기는 판정이 바뀌면 다시 받고, 저장할 때는 늘 새로 받아 저장한다. 수천 줄을 폭에 맞춰
접고 드러난 값을 찾는 일은 화면이 멈추지 않도록 다른 스레드에서 한다.
"""
from __future__ import annotations

import asyncio
import re
import time
from typing import Any

from rich.cells import cell_len

from ...report import SECTIONS
from .. import lines
from ..overlays import Choice
from ..theme import ACCENT, HEAD, INK, INK2, INK3, REVIEW, SUB
from ..widgets import Canvas, Doc, Line, Menu, Sheet, Tab, clean, exposed, fit, flow, seg, value, wrap
from .base import Page
from .feed import nothing, save, server_option

FORMATS = (("Markdown", "md"), ("JSON", "json"))
AGAIN = 5.0               # 판정이 바뀌는 동안 미리보기를 다시 받는 간격(초)
KEY = re.compile(r'(\s*)("[^"]*")(: )(.*)')
WARNING = "비밀번호, 토큰, 개인정보가 원문으로 들어감. 전달하기 전에 받는 사람 확인."


def preview(text: str, w: int, form: str, found: tuple[str, ...]) -> Sheet:
    """저장될 글을 폭에 맞춘 줄. 번호는 파일의 줄 번호이고 접은 줄에는 없다. found 는 근거 표에서 드러난 것으로 본 값: 글만 보고는 알 수 없는 값도 표시한다."""
    d = Sheet(w, 1)
    known = re.compile("|".join([*map(re.escape, found), *(re.escape(v[:24]) + r"[^\s`|]*…" for v in found if len(v) > 24)])) if found else None   # 요약 표는 긴 값을 …로 줄인다
    for n, raw in enumerate(text.split("\n"), 1):
        line, cut = clean(raw), len(raw) - len(raw.lstrip(" "))
        spans = list(exposed(line))
        spans += [m.span() for m in known.finditer(line) if all(m.end() <= a or m.start() >= b for a, b in spans)] if known else []
        key = KEY.match(line) if form == "json" and not spans else None
        if spans:
            shown: Line = value(line, sorted(spans))
        elif form == "md" and line.startswith("#"):
            shown = [seg(line, HEAD, "", "b")]
        elif key:
            shown = [seg(key[1]), seg(key[2], ACCENT), seg(key[3], INK3), seg(key[4])]
        else:
            shown = [seg(line, INK3 if line.startswith(("| ---", "|---")) else INK)]
        for k, part in enumerate(flow(shown, d.w - 9 - (cut if cut < 20 else 0)) or [[]]):
            d.add([seg(f"{n:>6}  " if not k else " " * 8, INK3), *([seg(" " * cut)] if k and cut < 20 else []), *part], wide=True)
    return d


class Report(Page):
    title = "보고서"
    panes = 2
    leads = False
    stay = ("menu", "doc")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.form, self.chosen, self.menu, self.doc = 0, frozenset(SECTIONS), Menu(), Doc()
        self.version, self.width = 0, 0                                  # version: 판정이나 자료가 바뀐 횟수
        self.sheet: Sheet | None = None
        self.count, self.trouble = 0, ""
        self.shown: tuple[Any, ...] = ()                                 # 보이는 미리보기의 (형식, 고른 것, 폭, version)
        self.busy, self.asked = False, 0.0

    # ------------------------------------------------------------ 미리보기
    def mount(self) -> None:
        self.version += 1

    def update(self, changes: set[str]) -> None:
        if changes & {"snapshot", "items", "stores", "dumps", "device"}:
            self.version += 1
        self.settle()

    def wanted(self) -> tuple[Any, ...]:
        return self.form, self.chosen if not self.form else None, self.width, self.version

    def settle(self) -> None:
        """미리보기를 지금 고른 것에 맞춘다. 고른 것이 바뀌면 바로, 판정만 바뀌면 몇 초에 한 번."""
        want = self.wanted()
        same = self.shown[:3] == want[:3]
        if self.busy or not self.width or self.shell.page is not self or self.shown == want or same and time.monotonic() - self.asked < AGAIN or not self.form and not self.chosen:
            return
        self.busy, self.asked = True, time.monotonic()
        self.shell.run(self.build(want))

    async def build(self, want: tuple[Any, ...]) -> None:
        try:
            text = await self.text()
            values = {r["value"][a:b] for item in self.state.items.values() for r in self.state.rows(item) for a, b in r.get("spans") or []}
            found = tuple(sorted((v for v in values if len(v) >= 6 and "\n" not in v), key=len, reverse=True))
            self.sheet = await asyncio.to_thread(preview, text, want[2], FORMATS[want[0]][1], found)
            self.count, self.trouble = text.count("\n") + 1, ""
        except Exception as e:  # noqa: BLE001 - 만들지 못한 까닭을 그 자리에 적는다
            self.sheet, self.trouble = None, str(e) or e.__class__.__name__
        finally:
            self.shown, self.busy = want, False
        self.settle()

    async def text(self) -> str:
        """지금 고른 형식과 내용의 보고서."""
        client = self.shell.client
        if self.form:
            return await client.report_json()
        every = len(self.chosen) == len(SECTIONS)
        text = await client.report_text(None if every else ",".join(k for k in SECTIONS if k in self.chosen))
        if not every and "\n- 실은 내용: " not in text:                  # 고르지 못하는 서버는 전체를 보낸다. 고른 것처럼 보이면 안 된다
            raise ValueError("서버가 넣을 내용을 고르지 못하는 이전 버전. 전체를 고르거나 서버를 이 버전으로 다시 시작")
        return text

    # ------------------------------------------------------------ 고르기
    def pick_form(self, k: int) -> None:
        self.form = k % len(FORMATS)
        self.doc.reset()
        self.settle()

    def flip(self, name: str) -> None:
        if self.form:
            return self.shell.say("JSON 보고서는 늘 전체를 담음. 내용을 고르려면 f 로 Markdown 선택", keep=False)
        self.chosen ^= {name}
        self.doc.reset()
        self.settle()

    def every(self) -> None:
        if self.form:
            return self.flip("")
        self.chosen = frozenset() if len(self.chosen) == len(SECTIONS) else frozenset(SECTIONS)
        self.doc.reset()
        self.settle()

    def command(self) -> str:
        """같은 보고서를 만드는 명령. 서버 없이 도는 화면이면 비어 있다."""
        server = server_option(self.shell)
        if server is None or not self.form and not self.chosen:
            return ""
        ext = FORMATS[self.form][1]
        part = "" if self.form or len(self.chosen) == len(SECTIONS) else f" --sections {','.join(k for k in SECTIONS if k in self.chosen)}"
        return f"xraygun report{' --format json' if self.form else part}{server} -o report.{ext}"

    def store(self) -> None:
        if not self.form and not self.chosen:
            return self.shell.say("넣을 내용을 하나 이상 고르기", "warn", keep=False)
        save(self.shell, f"report.{FORMATS[self.form][1]}", self.text, "보고서")

    def sizes(self) -> dict[str, str]:
        """부분마다 들어갈 양. 셀 수 있는 것만."""
        st = self.state
        manual = [m for m in (st.overview or {}).get("manual") or [] if isinstance(m, dict) and m.get("applies") is not False]
        n = {"fail": st.count("fail"), "review": st.count("review"), "checklist": st.count("manual"), "pass": st.count("pass") + st.count("na"), "items": len(st.items), "traffic": lines.number((st.traffic or {}).get("flows")),
             "hooks": lines.number(((st.hooks or {}).get("counts") or {}).get("evidence"))}
        return {**{k: f"{x}건" for k, x in n.items()}, "manual": f"{sum(bool(m.get('result')) for m in manual)}/{len(manual)}곳" if manual else ""}

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        return [seg(f"{FORMATS[self.form][0]}, " + ("전체" if self.form or len(self.chosen) == len(SECTIONS) else f"{len(self.chosen)}/{len(SECTIONS)} 부분"), INK2)]

    def keys(self) -> list[tuple[str, str]]:
        copy = [("y", "명령 복사")] if self.command() else []
        if self.focus:
            more = self.doc.hint()
            return [*more, *([("PgUp PgDn", "여러 줄")] if more else []), ("f", "Markdown, JSON"), ("w", "보고서 저장"), ("Tab", "넣을 내용")]
        choose = [("Space", "고르기" if self.small else "넣기, 빼기")] if not self.form else []
        return [*choose, ("w", "보고서 저장"), ("f", "Markdown, JSON"), *([("a", "모두")] if not self.form else []), *copy, ("Tab", "미리보기")]

    def help(self) -> list[tuple[str, str]]:
        return [("Space", "고른 내용 넣기, 빼기"), ("a", "모두 넣기, 모두 빼기"), ("f, 좌우 키", "Markdown, JSON 바꾸기"), ("w", "보고서를 파일로 저장"), ("y", "같은 보고서를 만드는 명령 복사")]

    def commands(self) -> list[Choice]:
        return [Choice("보고서 저장", f"{FORMATS[self.form][0]}, 지금 고른 내용", self.store, "report -o"),
                *(Choice(f"보고서 형식 {name}", "", lambda k=k: self.pick_form(k), f"report --format {ext}") for k, (name, ext) in enumerate(FORMATS))]

    def picked(self) -> tuple[str, str] | None:
        return (self.command(), "명령") if self.command() else None

    # ------------------------------------------------------------ 키
    def on(self, key: str) -> bool:
        if key == "f" or key in ("left", "right"):
            self.pick_form(self.form + 1)
        elif key == "w":
            self.store()
        elif key == "a":
            self.every()
        elif key == "escape":
            if not self.focus:
                return False
            self.focus = 0
        elif self.focus:
            return self.doc.on(key)
        elif key in ("space", "enter"):
            self.store() if self.menu.at >= len(SECTIONS) else self.flip(list(SECTIONS)[self.menu.at])
        else:
            return self.menu.move(key)
        return True

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        return [(1, self.draw_text, 0, 0, w, h)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        full = bool(self.form)
        x, y, w, h = self.panel(c, x, y, w, h, self.title, "전체" if full else f"넣을 내용 {len(self.chosen)}/{len(SECTIONS)}", 0)
        sizes, rows = self.sizes(), []
        for name, title in SECTIONS.items():
            on = full or name in self.chosen
            size = sizes.get(name, "")
            rows.append(([([seg("[x] " if on else "[ ] ", INK3 if full or not on else INK), seg(fit(title, w - 8 - cell_len(size)), INK if on else INK2)], [seg(size, INK2)])], name))
        rows.append(([([seg("보고서 저장", HEAD, "", "b")], [seg("w", INK2)])], ""))

        def click(name: str, again: bool) -> None:
            self.focus = 0
            self.flip(name) if name else self.store()
        self.menu.draw(c, x, y, w, min(h, len(rows)), rows, self.focus == 0, click)
        yy, end = y + len(rows) + 1, y + h
        notes = wrap(WARNING, w - 4)
        command = wrap(self.command(), w - 7) if self.command() else []
        if command and yy + len(command) + 1 + len(notes) < end:
            c.put(x + 1, yy, "같은 작업의 명령", INK2)
            for k, p in enumerate(command):
                yy += 1
                c.fill(x + 1, yy, w - 2, 1, SUB)
                c.put(c.put(x + 2, yy, "$ " if not k else "  ", INK2), yy, p)
            yy += 2
        for p in notes[:max(0, end - yy)]:
            c.put(x + 1, yy, p, REVIEW)
            yy += 1

    def draw_text(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        self.width = w - 2
        late = self.busy or self.sheet is not None and self.shown[:3] != self.wanted()[:3]
        tabs = [Tab(name, k == self.form, lambda k=k: self.pick_form(k)) for k, (name, _) in enumerate(FORMATS)]
        x, y, w, h = self.panel(c, x, y, w, h, tabs, "만드는 중" if late else f"미리보기, {self.count:,}줄" if self.sheet else "미리보기", 1)
        self.settle()
        if not self.form and not self.chosen:
            nothing(c, x, y, w, "넣을 내용 없음", ["왼쪽에서 하나 이상 고르기"])
        elif self.trouble:
            nothing(c, x, y, w, "보고서를 만들지 못함", [self.trouble])
        elif self.sheet and self.shown[2] == self.width:                 # 다른 폭에 맞춘 줄은 오른쪽이 잘리므로 그리지 않음
            self.doc.draw(c, x, y, w, h, self.sheet, self.focus == 1)
        else:
            c.put(x + 1, y, "보고서 만드는 중", INK3)
