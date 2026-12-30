"""화면을 이루는 조각: 글자 폭 계산, 그림판(Canvas), 고르는 목록(Menu), 긴 내용(Sheet 를 Doc 으로 그림).

한 화면을 위젯 여러 개로 나누지 않고 칸 단위 그림판 하나에 그린다. 테두리 선 위에 제목과 줄 수와 스크롤 막대를 놓고, 값의 일부에만 노란 바탕을
깔고, 80x24 부터 200x60 까지 같은 코드로 배치하기 위해서다. 그림판에 놓이는 글은 모두 seg() 나 Canvas.put() 을 지나며, 여기서 제어 문자를
표기로 바꾼다.
출력은 Segment 로만 하므로 앱이 만든 값에 든 대괄호가 꾸밈 명령으로 해석되지 않는다.

- 조각(Seg): (글자, 글자색, 바탕색, 꾸밈). 꾸밈은 b 굵게, u 밑줄. seg() 로 만든다
- value(글, spans): 값 한 줄. spans 는 드러난 구간(findings, stores 가 주는 [[시작, 끝], …])이고 노란 바탕으로 칠한다
- Canvas.box: 테두리. 마지막에 그린 테두리를 기억해 두고, 그 안에 그린 목록이 bar() 와 count() 로 스크롤 막대와 줄 수를 테두리 선 위에 놓는다
- heading, Tab: 위 테두리 선 위의 제목과, 그 칸에서 바꿔 볼 수 있는 목록의 이름
- Menu: 줄 목록. items 는 ([(왼쪽 조각들, 오른쪽 조각들), …], 자료) 의 목록이고 자료가 None 이면 고를 수 없는 제목 줄
- grid, head: Menu 에 넣을 열 맞춤 줄과 열 제목
- Sheet, Link, Doc: 이름표가 있는 긴 글. Sheet 에 줄을 쌓고 Doc.draw 로 그린다. Link 가 붙은 줄은 화살표로 고르고 Enter 로 연다
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Callable, Iterable, NamedTuple, Sequence

from rich.cells import cell_len

from ..cli_views import SHELL
from ..findings import exposed_spans
from ..models import escape_controls
from .theme import ACCENT, CELL, EDGE, FOCUS, HEAD, IDLE, INK, INK2, INK3, LINE2, MARK, ON_MARK, PANEL, SEL, SUB, THUMB, WHITE

Seg = tuple[str, str, str, str]
Line = list[Seg]
MOVES = {"down": 1, "up": -1, "home": -99999, "end": 99999}

BREAKS = re.compile(r"[/.,;&|_]|\\(?!x[0-9a-f]{2}|u[0-9a-f]{4})")          # 긴 낱말을 나눌 자리. 역슬래시는 Windows 경로의 것만 (제어 문자 표기는 나누지 않음)
UNSEEN = re.compile("[\xad\u061c\u180e\u200b-\u200f\u2028\u2029\u2060-\u2064\ufeff\U000e0001-\U000e007f]")   # 폭이 없어 눈에 보이지 않는 문자와, 줄을 바꾸는 터미널이 있는 줄, 문단 구분 문자


# ---------------------------------------------------------------- 글자 폭
def clean(text: Any) -> str:
    """화면에 놓을 글. 제어 문자와 보이지 않는 문자는 \\xNN 표기로 바꾸고 탭은 빈칸으로 바꾼다 (줄바꿈은 남김)."""
    t = str(text)
    if t.isascii() and t.isprintable():
        return t
    t = escape_controls(t).replace("\t", "  ").replace("\ufe0f", "")
    return UNSEEN.sub(lambda m: f"\\u{ord(m[0]):04x}", t)


def chunk(t: str, w: int) -> str:
    """앞에서부터 폭 w 안에 들어가는 만큼."""
    n = 0
    for i, ch in enumerate(t):
        n += cell_len(ch)
        if n > w:
            return t[:i]
    return t


def fit(text: Any, w: int) -> str:
    """한 줄로 폭에 맞춤. 한글 문장은 자리가 많이 남지 않으면 낱말 사이에서 줄인다."""
    t = clean(text).replace("\n", " ")
    if cell_len(t) <= w:
        return t
    cut = chunk(t, max(0, w - 1))
    gap = cut.rfind(" ")
    if t[len(cut):len(cut) + 1] != " " and gap > len(cut) * 0.8 and re.search("[가-힣]", t):
        cut = cut[:gap]
    return cut.rstrip(" ,") + "…" if w > 0 else ""


def tail(text: Any, w: int) -> str:
    """폭에 맞춤. 경로의 앞을 줄여 파일 이름을 남긴다."""
    t = clean(text).replace("\n", " ")
    return t if cell_len(t) <= w else "…" + chunk(t[::-1], max(0, w - 1))[::-1]


def pad(text: Any, w: int) -> str:
    t = clean(text)
    return t + " " * (w - cell_len(t))


def wrap(text: Any, w: int) -> list[str]:
    """낱말 단위 줄바꿈. 긴 경로와 토큰은 구분 기호 뒤에서 나눈다. 줄 앞의 들여쓰기는 첫 줄에 남긴다."""
    w = max(2, w)
    out: list[str] = []
    for para in clean(text).split("\n"):
        body = para.lstrip(" ")
        line = " " * min(len(para) - len(body), w // 2)
        for n, word in enumerate(body.split(" ")):
            gap = " " if n and line.strip() else ""
            if cell_len(line) + len(gap) + cell_len(word) <= w:
                line += gap + word
                continue
            if line.strip() and cell_len(word) > w and w - cell_len(line) - len(gap) >= 12:   # 한 줄보다 긴 낱말은 남은 자리부터 채움
                part = chunk(word, w - cell_len(line) - len(gap))
                line, word = line + gap + part, word[len(part):]
            if line.strip():
                out.append(line)
            while cell_len(word) > w:
                part = chunk(word, w) or word[:1]
                k = max((m.end() for m in BREAKS.finditer(word[:len(part) + 6]) if m.end() <= len(part)), default=0)
                k = k if k > len(part) * 0.6 else len(part)
                out.append(word[:k])
                word = word[k:]
            line = word
        out.append(line)
    return out


def flow(line: Iterable[Seg], w: int) -> list[Line]:
    """색이 섞인 글의 줄바꿈."""
    line = list(line)
    plain = "".join(x[0] for x in line)
    looks = [x[1:] for x in line for _ in x[0]]
    out: list[Line] = []
    at = 0
    for part in wrap(plain, w):
        at = max(at, plain.find(part, at)) if part else at
        row: Line = []
        for ch, st in zip(part, looks[at:at + len(part)]):
            if row and row[-1][1:] == st:
                row[-1] = (row[-1][0] + ch, *st)
            else:
                row.append((ch, *st))
        out.append(row)
        at += len(part)
    return out


def many(x: Any) -> list[str]:
    """글이나 목록을 빈 것 없는 목록으로."""
    return [str(t) for t in x if str(t).strip()] if isinstance(x, (list, tuple)) else [str(x)] if x else []


# ---------------------------------------------------------------- 조각
def seg(text: Any, fg: str = INK, bg: str = "", deco: str = "") -> Seg:
    return clean(text), fg, bg, deco


def width(line: Iterable[Seg]) -> int:
    return sum(cell_len(x[0]) for x in line)


@lru_cache(maxsize=4096)
def exposed(text: str) -> tuple[tuple[int, int], ...]:
    """글에서 드러난 값의 구간. 같은 줄을 화면을 그릴 때마다 다시 찾지 않도록 기억한다."""
    return tuple((a, b) for a, b in exposed_spans(text))


def value(text: Any, spans: Sequence[Sequence[int]] = (), w: int = 0, words: Sequence[str] = (), fg: str = INK) -> Line:
    """값 한 줄. 드러난 구간만 노란 바탕, words(찾는 말)는 밑줄. w 가 있으면 그 폭에서 자르고 줄임표를 붙인다.
    구간은 원래 글의 글자 번호이므로 제어 문자를 바꾸기 전에 나눈다."""
    raw = str(text)
    cuts, at = [], 0
    for a, b in sorted((max(0, int(a)), min(len(raw), int(b))) for a, b in spans):
        if b > max(a, at):
            cuts += [(raw[at:max(a, at)], ""), (raw[max(a, at):b], MARK)]
            at = b
    cuts.append((raw[at:], ""))
    find = re.compile("(" + "|".join(map(re.escape, words)) + ")", re.I) if words else None
    out: Line = []
    for part, bg in cuts:
        for n, t in enumerate(find.split(part) if find else [part]):
            if t:
                hit = find is not None and n % 2
                out.append(seg(t.replace("\n", " "), ACCENT if hit else fg, bg, "bu" if hit else ""))
    return cut(out, w) if w else out


def cut(line: Line, w: int) -> Line:
    """조각들을 폭 w 에 맞춤. 잘린 자리에 줄임표."""
    if width(line) <= w:
        return line
    out: Line = []
    room = w - 1
    for t, *st in line:
        part = chunk(t, room)
        out.append((part, *st))
        room -= cell_len(part)
        if part != t:
            break
    return [*out, seg("…", INK3)]


# ---------------------------------------------------------------- 그림판
class Canvas:
    """칸 단위 그림판. 한글은 두 칸을 차지하고 뒤 칸은 빈 글자다. hits 는 마우스로 누를 자리, over 는 떠 있는 창의 자리."""

    def __init__(self, w: int, h: int) -> None:
        self.w, self.h = w, h
        self.c: list[list[Seg]] = [[(" ", INK, PANEL, "")] * w for _ in range(h)]
        self.hits: list[tuple[int, int, int, int, Callable[..., Any]]] = []
        self.over: list[tuple[int, int, int, int, Callable[..., Any]]] = []
        self.frame = (0, 0, w, h, False)                                 # 마지막으로 그린 테두리와 그 칸이 지금 칸인지
        self.counted = 0                                                 # 그 테두리의 아래 오른쪽에 적은 글의 폭

    def fill(self, x: int, y: int, w: int, h: int, bg: str) -> None:
        a, b = max(0, x), min(self.w, x + w)
        for r in self.c[max(0, y):max(0, y + h)] if a < b else []:
            if r[a][0] == "" and a:                                      # 가장자리에 걸친 두 칸 글자는 남은 반쪽도 비움
                r[a - 1] = (" ", *r[a - 1][1:])
            if b < self.w and r[b][0] == "":
                r[b] = (" ", *r[b][1:])
            r[a:b] = [(" ", INK, bg, "")] * (b - a)

    def put(self, x: int, y: int, text: Any, fg: str = INK, bg: str = "", deco: str = "", end: int = 9999) -> int:
        """글자를 놓고 다음 칸 번호를 돌려준다."""
        t = clean(text)
        end = min(end, self.w)
        if not 0 <= y < self.h:
            return x + cell_len(t)
        r = self.c[y]
        for ch in t:
            n = cell_len(ch)
            if x + n > end:
                break
            if not n and 0 < x <= self.w:                                # 앞 글자에 붙는 글자 (자모로 나뉜 한글, 발음 부호)
                k = x - 1 if r[x - 1][0] or x < 2 else x - 2
                r[k] = (r[k][0] + ch, *r[k][1:]) if ch != "\n" else r[k]
            elif n and x >= 0:
                if r[x][0] == "" and x:                                  # 앞 글자의 뒤 칸을 덮으면 앞 칸을 비움
                    r[x - 1] = (" ", *r[x - 1][1:])
                if x + n < self.w and r[x + n][0] == "":
                    r[x + n] = (" ", *r[x + n][1:])
                back = bg or r[x][2]                                     # 노란 표시와 고른 줄 위의 글자색은 바탕이 정함
                style = (ON_MARK if back == MARK else WHITE if back in (SEL, CELL) else INK2 if back == IDLE and fg == INK3 else fg, back, deco)
                r[x] = (ch, *style)
                if n == 2:
                    r[x + 1] = ("", *style)
            x += n
        return x

    def segs(self, x: int, y: int, line: Iterable[Seg], end: int = 9999) -> int:
        for t, fg, bg, deco in line:
            x = self.put(x, y, t, fg, bg, deco, end)
        return x

    def right(self, x: int, y: int, line: str | Line, fg: str = INK, deco: str = "") -> int:
        """x 앞에 오른쪽 맞춤. 시작 칸을 돌려준다."""
        parts = [seg(line, fg, "", deco)] if isinstance(line, str) else line
        self.segs(x - width(parts), y, parts)
        return x - width(parts)

    def hit(self, x: int, y: int, w: int, h: int, fn: Callable[..., Any]) -> None:
        self.hits.append((x, y, x + w, y + h, fn))

    def box(self, x: int, y: int, w: int, h: int, on: bool) -> None:
        """칸 하나의 테두리와 바탕. 높이가 1이면 가로줄만 긋는다. on 은 지금 칸."""
        fg = FOCUS if on else EDGE
        self.fill(x, y, w, h, PANEL)
        for k in range(h):
            ends = "──" if h == 1 else "┌┐" if not k else "└┘" if k == h - 1 else "││"
            self.put(x, y + k, ends[0] + "─" * (w - 2) + ends[1] if k in (0, h - 1) else ends[0], fg)
            self.put(x + w - 1, y + k, ends[1], fg)
        self.frame, self.counted = (x, y, w, h, on), 0

    def bar(self, y: int, h: int, off: int, total: int) -> None:
        """스크롤 막대. 넘칠 때만 오른쪽 테두리 선 위에 짧은 토막으로 그린다."""
        if total > h > 0:
            n = max(1, h * h // total)
            at = round((h - n) * off / max(1, total - h))
            for k in range(at, at + n):
                self.put(self.frame[0] + self.frame[2] - 1, y + k, "┃", FOCUS if self.frame[4] else THUMB)

    def count(self, text: str) -> None:
        """아래 테두리 오른쪽에 적는 지금 줄과 전체 수."""
        x, y, w, h, on = self.frame
        if h > 1 and cell_len(text) + 4 <= w:
            self.right(x + w - 2, y + h - 1, text, FOCUS if on else INK2)
            self.counted = cell_len(text) + 1

    def note(self, line: Line) -> None:
        """아래 테두리 왼쪽의 글: 찾는 말, 범위, 읽은 시각. count() 뒤에 부르면 남은 자리에 맞춘다."""
        x, y, w, h, _ = self.frame
        if h > 1:
            self.segs(x + 2, y + h - 1, cut(line, max(1, w - 4 - self.counted)))

    def text(self) -> str:
        """그림판의 글자만. 시험과 진단에 쓴다."""
        return "\n".join("".join(cell[0] for cell in row).rstrip() for row in self.c)


# ---------------------------------------------------------------- 칸의 제목
class Tab(NamedTuple):
    """칸 하나에서 바꿔 볼 수 있는 목록. 제목에 ' - ' 로 이어 적고 지금 것만 굵게 쓴다. n 은 이름 뒤에 적는 수."""

    name: str
    on: bool
    fn: Callable[[], Any]
    n: int | None = None


def heading(c: Canvas, x: int, y: int, w: int, key: str, title: "str | Line | Sequence[Tab]", meta: str | Line = "", on: bool = False, lead: str = "") -> None:
    """위 테두리 선 위의 제목: ─[2]─취약점 - 확인필요 - 양호 ── meta ─. 자리가 모자라면 다른 이름의 수, meta, 뒤쪽 이름 차례로 빼고, 뺀 이름이 있는 쪽에 …
    를 적는다. lead 는 목록들이 함께 속한 것의 이름."""
    a, end = x + 2, x + w - 2
    if key:
        a = c.put(a, y, f"[{key}]", FOCUS if on else INK, "", "b" if on else "") + 1
    if lead:
        a = c.put(a, y, tail(lead, max(8, (end - a) // 3)) + "  ", INK2)
    if title and isinstance(title[0], Tab):
        tabs: Sequence[Tab] = title                                       # type: ignore[assignment]
        names = [f"{t.name} {t.n:,}" if t.n is not None else t.name for t in tabs]
        if width([seg(n) for n in names]) + 3 * (len(names) - 1) > end - a:
            names = [n if t.on else t.name for n, t in zip(names, tabs)]
        first, now = 0, next((k for k, t in enumerate(tabs) if t.on), 0)
        while first < now and width([seg(n) for n in names[first:now + 1]]) + 3 * (now - first) + 2 * (first > 0) + 2 * (now < len(tabs) - 1) > end - a:
            first += 1
        if first:
            c.hit(a, y, 1, 1, tabs[first - 1].fn)
            a = c.put(a, y, "… ", INK2)
        for k in range(first, len(tabs)):
            room = end - a - 3 * (k > first) - 2 * (k < len(tabs) - 1)
            if k > now and cell_len(names[k]) > room:                    # 다 적지 못한 이름이 더 있음
                c.put(a, y, " …", INK2)
                c.hit(a + 1, y, 1, 1, tabs[k].fn)
                a += 2
                break
            if k > first:
                a = c.put(a, y, " - ", INK2)
            sel = tabs[k].on
            b = c.put(a, y, fit(names[k], max(1, end - a - 2 * (k < len(tabs) - 1))), (FOCUS if on else HEAD) if sel else INK2, "", "b" if sel else "")
            c.hit(a, y, b - a, 1, tabs[k].fn)
            a = b
    else:
        name = [seg(title, FOCUS if on else INK, "", "b" if on else "")] if isinstance(title, str) else list(title)
        a = c.segs(a, y, cut(name, max(1, end - a)))
    extra = [seg(meta, INK2)] if isinstance(meta, str) and meta else meta or []
    if extra and a + width(extra) + 2 <= end:
        c.right(end, y, extra)


# ---------------------------------------------------------------- 고르는 목록
class Menu:
    """고를 수 있는 목록. 항목마다 한 줄 이상이고 제목 줄은 고를 수 없다. at 은 고른 항목의 번호(제목 줄은 세지 않음)."""

    def __init__(self) -> None:
        self.at = self.off = 0
        self.n = self.page = 0

    def draw(self, c: Canvas, x: int, y: int, w: int, h: int, items: list, focus: bool, click: Callable[[Any, bool], Any] | None = None) -> None:
        """click(자료, 다시 누름): 이미 고른 줄을 다시 누르면 True."""
        flat, k = [], -1
        for lines, data in items:
            k += data is not None
            flat += [(k if data is not None else None, a, b, data) for a, b in lines]
        self.n, self.page = k + 1, max(1, h - 2)
        self.at = max(0, min(self.at, k))
        mine = [r for r, f in enumerate(flat) if f[0] == self.at and k >= 0]
        if mine:
            top = mine[0] - (mine[0] > 0 and flat[mine[0] - 1][0] is None)   # 바로 위 제목 줄도 함께 보임
            self.off = max(min(self.off, 0 if self.at == 0 and mine[-1] < h else top), mine[-1] - h + 1)
        self.off = max(0, min(self.off, len(flat) - h))
        for n, (at, a, b, data) in enumerate(flat[self.off:self.off + h]):
            yy, on = y + n, at is not None and at == self.at
            c.fill(x, yy, w, 1, (SEL if focus else IDLE) if on else PANEL)
            end = c.right(x + w - 1, yy, b) - 1 if b else x + w - 1
            c.segs(x + 1, yy, a, end)
            if click and at is not None:
                c.hit(x, yy, w, 1, lambda at=at, data=data, again=on and focus: (setattr(self, "at", at), click(data, again)))
        c.bar(y, h, self.off, len(flat))
        if self.n:
            c.count(f"{self.at + 1:,} / {self.n:,}")

    def move(self, key: str) -> bool:
        step = MOVES.get(key) or {"pagedown": self.page, "pageup": -self.page}.get(key)
        if step is None:
            return False
        self.at = max(0, min(self.at + step, self.n - 1))
        return True


def grid(parts: Sequence[Any], w: Sequence[int]) -> list[tuple[Line, Line]]:
    """Menu 한 항목을 열에 맞춘 줄들. 칸을 넘는 글은 다음 줄로 넘긴다. 폭이 음수면 오른쪽 맞춤, 0 이면 그 열을 뺀다."""
    cells = [flow(p if isinstance(p, list) else [seg(p)], abs(n)) if n else [[]] for p, n in zip(parts, w)]
    out = []
    for y in range(max(map(len, cells))):
        line: Line = []
        for p, n in zip(cells, w):
            row = p[y] if y < len(p) else []
            gap = seg(" " * (abs(n) - width(row)))
            line += [gap, *row, seg("  ")] if n < 0 else [*row, gap, seg("  ")] if n else []
        out.append((line, []))
    return out


def head(names: Sequence[str], w: Sequence[int]) -> tuple[list, None]:
    """grid 와 열을 맞춘 제목 줄."""
    return grid([[seg(t, INK2)] for t in names], w), None


# ---------------------------------------------------------------- 긴 내용
class Link:
    """내용 안에서 고를 수 있는 줄. label 은 Enter 의 이름으로 아래 줄에 보인다. data 는 y 복사처럼 고른 줄의 자료가 필요할 때 쓴다."""

    def __init__(self, fn: Callable[[], Any], label: str, data: Any = None) -> None:
        self.fn, self.label, self.data = fn, label, data


class Doc:
    """긴 내용의 위치. 화살표는 보이는 링크를 차례로 고르고, 더 없으면 한 줄씩 넘긴다."""

    def __init__(self) -> None:
        self.off, self.at, self.h, self.total = 0, -1, 1, 0
        self.links: list[list[Any]] = []                                 # [링크, 첫 줄, 마지막 줄]

    def reset(self) -> None:
        self.off, self.at = 0, -1

    def draw(self, c: Canvas, x: int, y: int, w: int, h: int, sheet: "Sheet", focus: bool) -> None:
        rows = sheet.rows
        self.h, self.total, self.links = h, len(rows), []
        for r, row in enumerate(rows):
            if row[4] and self.links and self.links[-1][0] is row[4]:
                self.links[-1][2] = r
            elif row[4]:
                self.links.append([row[4], r, r])
        self.off = max(0, min(self.off, len(rows) - h))
        if self.at >= len(self.links) or focus and self.at < 0:
            self.at = self.seen()
        for n, (label, line, bg, wide, link) in enumerate(rows[self.off:self.off + h]):
            yy = y + n
            if label and label[0] == "─":
                c.put(x + 1, yy, "─" * (w - 2), LINE2)
                continue
            on = focus and link is not None and 0 <= self.at < len(self.links) and self.links[self.at][0] is link
            if bg or on:
                a = x if wide else x + sheet.lab
                c.fill(a, yy, x + w - a, 1, SEL if on else bg)
                if on:
                    line = [(t, f, b if b == MARK else "", k) for t, f, b, k in line]
            if label:
                c.put(x + 1, yy, label[0], label[1], "", "b")
            c.segs(x + (1 if wide else sheet.lab + 1), yy, line, x + w - 1)
            if link:
                c.hit(x, yy, w, 1, lambda link=link: link.fn())
        c.bar(y, h, self.off, len(rows))

    def seen(self) -> int:
        """화면 안의 첫 링크."""
        return next((k for k, (_, a, b) in enumerate(self.links) if a >= self.off and b < self.off + self.h), -1)

    def link(self) -> Link | None:
        return self.links[self.at][0] if 0 <= self.at < len(self.links) else None

    def hint(self, name: str = "이동") -> list[tuple[str, str]]:
        """화살표 안내. 모두 보이고 고를 줄도 하나뿐이면 눌러도 달라지지 않으므로 안내하지 않는다."""
        return [("↑↓", name)] if self.total > self.h or len(self.links) > 1 else []

    def on(self, key: str) -> bool:
        if key == "enter":
            link = self.link()
            if link:
                link.fn()
            return True
        if key in ("down", "up"):
            d = MOVES[key]
            n = self.at + d
            if self.at >= 0 and 0 <= n < len(self.links) and (self.links[n][1] < self.off + self.h if d > 0 else self.links[n][2] >= self.off):
                self.at = n
                self.off = max(self.off, self.links[n][2] - self.h + 1) if d > 0 else min(self.off, self.links[n][1])
            else:
                self.off = max(0, min(self.off + d, self.total - self.h))
                if self.at < 0:
                    self.at = self.seen()
            return True
        step = {"pagedown": self.h - 2, "pageup": 2 - self.h, "ctrl+d": 10, "ctrl+u": -10, "home": -99999, "end": 99999}.get(key)
        if step is None:
            return False
        self.scroll(step)
        return True

    def scroll(self, n: int) -> None:
        self.off, self.at = max(0, min(self.off + n, self.total - self.h)), -1


class Sheet:
    """왼쪽 이름표와 오른쪽 내용으로 이루어진 글. 줄은 (이름표, 조각들, 바탕, 전체 폭 여부, 링크)."""

    def __init__(self, w: int, label: int = 20) -> None:
        self.w, self.lab = w - 1, label                                  # 오른쪽 한 칸은 비움
        self.body = max(16, self.w - label - 2)
        self.rows: list[tuple] = []
        self.name: tuple[str, str] | None = None

    def add(self, line: Iterable[Seg] = (), bg: str = "", wide: bool = False, link: Link | None = None) -> None:
        self.rows.append((self.name, list(line), bg, wide, link))
        self.name = None

    def sec(self, name: str, fg: str = HEAD) -> None:
        """새 구역. 위에 가는 줄을 긋는다."""
        if self.rows:
            self.rows.append((("─", ""), [], "", False, None))
        self.name = (name, fg)

    def count(self, name: str, n: int) -> None:
        """이름이 이름표 폭보다 길 수 있는 구역. 건수를 이름 바로 뒤에 적는다."""
        self.sec(name)
        self.name = None
        self.add([seg(name, HEAD, "", "b"), seg(f" {n}건", INK2)], wide=True)

    def text(self, t: Any, fg: str = INK, lead: str = "", deco: str = "", link: Link | None = None, mark: bool = False) -> None:
        """문단. mark 는 글 안에 드러난 값이 있으면 표시한다 (앱에서 나온 줄에 쓴다). 줄이 너무 길면 읽기 어려워 100칸에서 접는다."""
        for n, para in enumerate(clean(t).split("\n")):
            line = value(para, exposed(para), fg=fg) if mark else [seg(para, fg, "", deco)]
            for k, part in enumerate(flow(line, min(100, self.body - cell_len(lead)))):
                self.add([seg(lead if not k and not n else " " * cell_len(lead), ACCENT, "", "b"), *part], link=link)

    def line(self, line: Line, indent: int = 0, mark: bool = False) -> None:
        """폭을 넘으면 indent 칸 들여 이어 쓰는 줄 (로그처럼 앞에 시각이 있는 줄). mark 는 드러난 값을 표시한다."""
        if mark:
            line = [part for t, fg, *_ in line for part in value(t, exposed(t), fg=fg)]
        if width(line) <= self.body:
            return self.add(line)
        for n, part in enumerate(flow(line, self.body - indent)):
            self.add([seg(" " * indent if n else ""), *part])

    def steps(self, items: Any) -> None:
        for n, t in enumerate(many(items), 1):
            self.text(t, lead=f"{n}  " if len(many(items)) > 1 else "")

    def cmd(self, t: str, link: Link | None = None, indent: int = 0) -> None:
        """실행할 명령."""
        for line in clean(t).split("\n"):
            for k, p in enumerate(wrap(line, self.body - indent - 4)):
                self.add([seg(" " * indent), seg(" $ " if not k and SHELL.match(line) else "   ", INK2, SUB), seg(pad(p, self.body - indent - 3), INK, SUB)], link=link)

    def code(self, t: str, sign: str, fg: str, bg: str) -> None:
        for line in clean(t).rstrip("\n").split("\n"):
            for n, p in enumerate(wrap(line, self.body - 3)):
                self.add([seg(f"{sign} " if not n else "  ", fg, "", "b"), seg(p)], bg)

    def table(self, cols: Sequence[tuple[str, int]], rows: Iterable[tuple[Sequence[Any], Link | None]]) -> None:
        """구역 전체 폭의 표. cols 는 (이름, 폭)이고 폭 0 은 나머지. 칸을 넘는 값은 줄을 바꿔 모두 보인다."""
        w = [n for _, n in cols]
        w = [n or self.w - 3 - sum(w) - 2 * (len(w) - 1) for n in w]
        self.add([seg(pad(" " + "  ".join(pad(name, n) for (name, _), n in zip(cols, w)), self.w - 2), INK2, SUB)], wide=True)
        for cells, link in rows:
            parts = [flow(v if isinstance(v, list) else [seg(v)], n) for v, n in zip(cells, w)]
            for y in range(max(map(len, parts))):
                line = [seg(" ")]
                for p, n in zip(parts, w):
                    row = p[y] if y < len(p) else []
                    line += [*row, seg(" " * (n - width(row) + 2))]
                self.add(line, wide=True, link=link)
