"""저장소의 표 하나(DataGrid)와 모든 저장소의 값을 이은 목록(ValueList). 필요한 쪽만 받아 두고, 고른 칸을 따라 위아래와 좌우로 넘긴다.

- 행은 PAGE 개씩 받는다. need() 가 지금 자리에 필요한 쪽 번호를 주고, 받은 답은 put() 에 넣는다
- renew() 는 표가 바뀌었을 때 부른다. 새로 받을 때까지 이전 행을 그대로 보이고, 받은 뒤에는 고르고 있던 행을 찾아간다
- 행 번호(n)는 서버가 준 번호로, 정렬하거나 걸러도 같은 행을 가리킨다. row 는 화면 순서의 번호(0부터)다
- rev() 는 고른 행을 받을 때의 서버 번호. 민감 표시를 보낼 때 함께 보내 그사이 표가 바뀌었는지 확인한다
"""
from __future__ import annotations

from itertools import count
from typing import Any, Callable, Iterable, Sequence

from rich.cells import cell_len

from ..cli_views import NAMES, NUMBERS, marks
from .theme import ACCENT, CELL, HEAD, IDLE, INK, INK2, INK3, LINE2, PANEL, SEL, SUB
from .widgets import Canvas, clean, cut, fit, seg, tail, value, width

PAGE = 200                 # 한 번에 받는 행
WIDE = 240                 # 열 폭을 정할 때 보는 값의 폭
NARROW = 34                # 자리가 모자랄 때 값이 줄어드는 폭. 그래도 넘치면 옆으로 넘긴다
TURNS = count(1)           # 요청 차례. 표 사이에서도 겹치지 않아야 떠난 표의 늦은 답이 지금 표에 들어가지 않는다
Row = dict[str, Any]


class DataGrid:
    def __init__(self) -> None:
        self.id = ""
        self.newest = False                                              # 최근 행부터 오는 표 (로그)
        self.cols: list[dict[str, str]] = []
        self.total, self.note, self.error = -1, "", ""                   # total 은 거른 뒤의 행 수, 받기 전에는 -1
        self.only, self.words, self.sort, self.desc = False, "", -1, False
        self.row = self.col = self.top = self.body = 0
        self.hold: tuple[int, tuple[str, ...] | None] | None = None      # 고른 행의 번호와 값
        self.lead = False                                                # 처음 받으면 노출된 첫 값을 고름
        self.turn, self.fresh = 0, True                                  # 요청 차례, 처음부터 다시 받는 중
        self.pages: dict[int, tuple[int, list[Row]]] = {}
        self.revs: dict[int, int | None] = {}
        self.asked: set[int] = set()
        self.wide: list[int] = []

    # ------------------------------------------------------------ 자료
    def open(self, id_: str = "", *, newest: bool = False, rows: int = 0, at: tuple[int, int] | None = None) -> None:
        """다른 표를 연다. at 은 고를 칸 (행 번호, 열)이고 rows 는 그 행의 순서를 어림할 때 쓰는 행 수."""
        self.__init__()
        self.id, self.newest, self.turn, self.lead = id_, newest, next(TURNS), at is None
        if at:
            self.aim(*at, rows)

    def aim(self, n: int, col: int, rows: int = 0) -> None:
        """행 번호로 칸을 고른다. 정렬과 거르기는 풀어야 그 행의 자리를 알 수 있다."""
        if self.only or self.words or self.sort >= 0:
            self.only, self.words, self.sort, self.desc = False, "", -1, False
            self.reset()
        self.hold, self.col, self.lead = (n, None), max(0, col), False
        self.row = self.place(n, rows or self.total)

    def place(self, n: int, rows: int) -> int:
        return max(0, rows - n if self.newest else n - 1)

    def reset(self) -> None:
        """정렬이나 거르기가 바뀜. 이전 행은 새 행이 올 때까지만 보인다."""
        self.fresh, self.row, self.top, self.hold = True, 0, 0, None
        self.renew()

    def renew(self) -> None:
        self.turn = next(TURNS)
        self.asked, self.error = set(), ""

    def need(self) -> list[int]:
        """보이는 자리와 그 앞뒤 한 화면에 아직 받지 않은 쪽."""
        if not self.id or self.error:
            return []
        rows, top = max(self.body, 1), self.begin()
        first, last = max(0, top - rows) // PAGE, (top + 2 * rows) // PAGE
        if self.total >= 0 and not self.fresh:
            last = min(last, max(0, self.total - 1) // PAGE)
        elif not self.hold:
            last = first
        return [p for p in range(first, last + 1) if p not in self.asked and self.pages.get(p, (-1,))[0] != self.turn]

    def begin(self) -> int:
        """보일 첫 행. 고른 행이 창 안에 들어오도록 필요한 만큼만 넘긴다."""
        return max(min(self.top, self.row), self.row - max(self.body, 1) + 1)

    def query(self, page: int) -> dict[str, Any]:
        """client.table 에 넘길 조건."""
        return {"offset": page * PAGE, "limit": PAGE, "q": self.words, "exposed": self.only, "sort": str(self.sort) if self.sort >= 0 else "", "desc": self.desc}

    def put(self, turn: int, page: int, answer: dict[str, Any]) -> None:
        if turn != self.turn:
            return
        self.asked.discard(page)
        if self.fresh:
            self.pages, self.revs, self.wide, self.fresh = {}, {}, [], False
        self.cols, self.total, self.note = answer["cols"], int(answer["total"]), str(answer.get("note") or "")
        rows = answer["rows"]
        self.pages[page], self.revs[page] = (turn, rows), answer.get("rev")
        self.measure(rows)
        self.follow()

    def measure(self, rows: list[Row]) -> None:
        """열마다 가장 긴 글의 폭."""
        self.wide = self.wide if len(self.wide) == len(self.cols) else [max(cell_len(clean(c["name"])) + 2, cell_len(clean(c["type"])), 6) for c in self.cols]
        for r in rows:
            for k, x in enumerate(r["cells"][:len(self.wide)]):
                self.wide[k] = max(self.wide[k], min(WIDE, cell_len(clean(x["v"][:WIDE]))))

    def fail(self, turn: int, page: int, why: str) -> None:
        if turn == self.turn:
            self.asked.discard(page)
            self.error = why

    def at(self, k: int) -> Row | None:
        """화면 순서 k 번째 행. 아직 받지 않았으면 None."""
        rows = self.pages.get(k // PAGE, (0, []))[1]
        return rows[k % PAGE] if 0 <= k % PAGE < len(rows) and k < self.total else None

    def loaded(self) -> Iterable[tuple[int, Row]]:
        return ((p * PAGE + k, r) for p, (_, rows) in sorted(self.pages.items()) for k, r in enumerate(rows))

    @staticmethod
    def values(r: Row) -> tuple[str, ...]:
        return tuple(x["v"] for x in r["cells"])

    def follow(self) -> None:
        """다시 받은 표에서 고르고 있던 행을 찾는다. 앱을 쓰는 동안 행이 늘거나 순서가 바뀌어도 같은 행을 가리키게 한다."""
        if self.lead and self.pages:
            self.lead = False
            self.row, self.col = next(((k, c) for k, r in self.loaded() for c, x in enumerate(r["cells"]) if x["x"]), (0, 0))
        elif self.hold:
            n, was = self.hold
            rows = list(self.loaded())
            same = [k for k, r in rows if was and self.values(r) == was]
            near = [k for k, r in rows if r["n"] == n and (not was or self.values(r)[:1] == was[:1])] or [k for k, r in rows if was and self.values(r)[:1] == was[:1]]
            found = same or near
            if found:
                self.row = min(found, key=lambda k: abs(k - self.row))
            elif not was and not (self.only or self.words or self.sort >= 0):
                self.row = self.place(n, self.total)
        self.clamp()

    def clamp(self) -> None:
        self.row = max(0, min(self.row, max(self.total, 1) - 1)) if self.total >= 0 else self.row
        self.col = max(0, min(self.col, len(self.cols) - 1)) if self.cols else self.col
        r = self.at(self.row)
        if r and not self.lead:
            self.hold = r["n"], self.values(r)

    def rev(self) -> int | None:
        return self.revs.get(self.row // PAGE)

    def cell(self) -> tuple[Row, dict[str, Any]] | None:
        """고른 행과 칸."""
        r = self.at(self.row)
        return (r, r["cells"][self.col]) if r and self.col < len(r["cells"]) else None

    def name(self, r: Row, col: int) -> str:
        """칸의 이름. 이름과 값으로 된 표는 그 행의 이름이고 나머지는 열 이름이다."""
        first = self.cols[0]["name"] if self.cols else ""
        return r["cells"][0]["v"] if first in NAMES and col > 0 and r["cells"][0]["v"] else self.cols[col]["name"] if col < len(self.cols) else ""

    # ------------------------------------------------------------ 키
    def move(self, key: str) -> bool:
        step = {"down": 1, "up": -1, "pagedown": max(1, self.body - 1), "pageup": 1 - max(2, self.body), "home": -10 ** 9, "end": 10 ** 9}.get(key)
        if step is None and key not in ("left", "right"):
            return False
        if step is None:
            self.col += 1 if key == "right" else -1
        else:
            self.row += step
        self.lead, self.hold = False, None                               # 아직 받지 않은 행으로 옮겨도 이전 행으로 돌아가지 않게 함
        self.clamp()
        return True

    def choose(self, row: int, col: int) -> None:
        self.row, self.col, self.lead, self.hold = row, col, False, None
        self.clamp()

    def order(self, col: int) -> None:
        """작은 값부터, 큰 값부터, 원래 순서의 차례로 바꾼다."""
        if self.sort != col:
            self.sort, self.desc = col, False
        elif not self.desc:
            self.desc = True
        else:
            self.sort, self.desc = -1, False
        self.reset()

    # ------------------------------------------------------------ 그리기
    def widths(self, room: int, first: int) -> list[int]:
        """first 열부터 놓을 때 열마다의 폭. 긴 값부터 줄인다."""
        most = max(self.wide, default=0)
        while most > NARROW and sum(min(n, most) + 3 for n in self.wide[first:]) > room:
            most -= 1
        return [min(n, most) + 2 for n in self.wide]

    def draw(self, c: Canvas, x: int, y: int, w: int, h: int, on: bool, words: Sequence[str], empty: str, click: Callable[[int, int], Any], order: Callable[[int], Any]) -> None:
        """click(행, 열) 은 칸을, order(열) 은 열 제목을 눌렀을 때 부른다."""
        room = w - 7
        typed = any(col["type"] for col in self.cols)
        hh = (2 if typed else 1) if self.cols else 0
        self.body = max(1, h - hh)
        first, cw = 0, self.widths(room, 0)                              # 고른 열이 보이도록 앞의 열을 건너뜀
        while first < self.col and sum(cw[first:self.col + 1]) + self.col + 1 - first > room:
            first += 1
            cw = self.widths(room, first)
        xs: dict[int, int] = {}
        xx, last = x + 6, len(cw)
        for k in range(first, len(cw)):
            left = x + 6 + room - xx - 1
            if left < min(cw[k], 8):
                last = k
                break
            xs[k], cw[k] = xx, min(cw[k], left)
            xx += cw[k] + 1
        num = [col["type"].upper().startswith(NUMBERS) for col in self.cols]
        c.fill(x, y, w, hh, SUB)
        for k, at in xs.items():
            sign = (" ▼" if self.desc else " ▲") if k == self.sort else ""
            found = any(q in self.cols[k]["name"].lower() for q in words)
            for n, (t, fg, deco) in enumerate(((fit(self.cols[k]["name"], cw[k] - 1 - len(sign)) + sign, HEAD if on and k == self.col else INK, ("b" if k == self.col else "") + ("u" if found else "")),
                                               (fit(self.cols[k]["type"].lower(), cw[k] - 1), INK3, ""))[:hh]):
                if num[k]:
                    c.right(at + cw[k] - 1, y + n, t, fg, deco)
                else:
                    c.put(at + 1, y + n, t, fg, "", deco)
            c.hit(at, y, cw[k], hh, lambda k=k: order(k))
        if first:
            c.put(x + 4, y, "◂", ACCENT, "", "b")
            c.hit(x, y, 6, hh, lambda: click(self.row, first - 1))
        if last < len(cw):
            c.put(x + w - 2, y, "▸", ACCENT, "", "b")
            c.hit(x + w - 3, y, 3, hh, lambda: click(self.row, last))
        self.top = max(0, min(self.begin(), max(0, self.total - self.body)))
        for n in range(self.body):
            k, yy = self.top + n, y + hh + n
            c.fill(x, yy, w, 1, PANEL)
            r = self.at(k)
            if r:
                self.line(c, x, yy, w, k, r, on, xs, cw, num, words, click)
            elif k < self.total:
                c.right(x + 4, yy, "…", INK3)
            for at in [*(at - 1 for at in xs.values()), xx - 1] if xs else ():
                c.put(at, yy, "│", LINE2)
        c.bar(y + hh, self.body, self.top, max(0, self.total))
        if self.total > 0:
            c.count(f"{self.row + 1:,} / {self.total:,}")
        if self.error or self.total <= 0:
            text = self.error or ("불러오는 중" if self.total < 0 else empty)
            c.fill(x, y + hh, w, 1, PANEL)
            c.put(x + 2, y + hh, fit(text, w - 4), INK2)

    def line(self, c: Canvas, x: int, y: int, w: int, k: int, r: Row, on: bool, xs: dict[int, int], cw: list[int], num: list[bool], words: Sequence[str], click: Callable[[int, int], Any]) -> None:
        sel = k == self.row
        if sel:
            c.fill(x, y, w, 1, SEL if on else IDLE)
        c.right(x + (5 if self.total > 999 else 4), y, str(r["n"]), INK if sel else INK3, "b" if sel else "")
        if r["fresh"]:
            c.put(x, y, "+", HEAD, "", "b")
        for i, at in xs.items():
            if i >= len(r["cells"]):
                break
            v = r["cells"][i]
            line = value(v["v"][:4 * cw[i]], marks(self.name(r, i), v), cw[i] - 2, words)      # 화면에 놓일 만큼만 다룸
            if sel and i == self.col:                                    # 고른 칸은 줄보다 밝은 바탕. 노출된 값의 노란 표시는 고른 칸에서도 남음
                c.fill(at, y, cw[i], 1, CELL if on else SEL)
                line = [(t, f, b, "b" + d.replace("b", "")) for t, f, b, d in line]
            c.segs(at + (cw[i] - 1 - width(line) if num[i] else 1), y, line, at + cw[i])
            c.hit(at, y, cw[i], 1, lambda i=i: click(k, i))


class ValueList(DataGrid):
    """모든 저장소의 값. 한 줄이 이름과 값 하나이거나 DB 의 행 하나다. DB 의 행은 열을 이어 적고, 좌우 키로 그 안의 칸을 고른다."""

    HEADS = ("저장소", "위치", "이름", "값")
    ROOMY = 90                 # 이보다 좁으면 저장소 열을 뺀다. 고른 줄의 저장소는 목록 위에 적는다

    def __init__(self) -> None:
        super().__init__()
        self.where: tuple[Any, ...] = ()                                 # 마지막으로 고른 줄의 표와 번호
        self.held = False                                                # 줄을 직접 고름. 그전에는 저장소를 읽는 동안 줄이 앞에 끼어도 맨 위를 보인다

    def query(self, page: int) -> dict[str, Any]:
        """client.stored_values 에 넘길 조건."""
        return {"offset": page * PAGE, "limit": PAGE, "q": self.words, "marked": self.only}

    def put(self, turn: int, page: int, answer: dict[str, Any]) -> None:
        rows = [{**r, "n": page * PAGE + k, "fresh": False, "cells": [x for x in r["cells"] if x["v"]] or r["cells"][:1]} for k, r in enumerate(answer["rows"], 1)]
        super().put(turn, page, {**answer, "cols": [{"name": name, "type": ""} for name in self.HEADS], "rows": rows})

    def reset(self) -> None:
        self.held = False
        super().reset()

    def follow(self) -> None:
        if not self.held:
            self.row, self.hold = 0, None
        super().follow()

    def move(self, key: str) -> bool:
        done = super().move(key)
        self.held = self.held or done
        return done

    def measure(self, rows: list[Row]) -> None:
        self.wide = self.wide or [cell_len(name) for name in self.HEADS]
        for r in rows:
            for k, text in enumerate((r["store_name"], self.place_of(r), r["name"])):
                self.wide[k] = max(self.wide[k], min(WIDE, cell_len(clean(text[:WIDE]))))

    @staticmethod
    def place_of(r: Row) -> str:
        """파일과 표의 이름."""
        return r["file"] + (f" › {r['table']}" if r["table"] else "")

    @staticmethod
    def values(r: Row) -> tuple[Any, ...]:
        """줄을 다시 찾을 때 비교할 것. DB 의 줄은 이름이 행 번호라 앞에 행이 생기면 바뀌므로 표까지만 본다."""
        return (r["path"], r["table"], "" if len(r["cells"]) > 1 else r["name"]), *(x["v"] for x in r["cells"])

    def clamp(self) -> None:
        self.row = max(0, min(self.row, max(self.total, 1) - 1)) if self.total >= 0 else self.row
        r = self.at(self.row)
        if r:
            if self.spot(r) != self.where:                               # 다른 표의 줄이면 드러난 값이나 첫 값의 칸
                self.where, self.col = self.spot(r), self.main(r)
            self.col = max(0, min(self.col, len(r["cells"]) - 1))
            self.hold = r["n"], self.values(r)

    @staticmethod
    def main(r: Row) -> int:
        """줄에서 먼저 볼 칸: 드러난 값이나 첫 값. 시각으로 시작하는 기록이면 마지막 열인 내용."""
        cells = r["cells"]
        k = next((k for k, x in enumerate(cells) if x["col"] == r["ref"]["col"]), 0)
        return len(cells) - 1 if cells[k]["n"] == "시각" and not cells[k]["x"] else k

    def spot(self, r: Row) -> tuple[Any, ...]:
        """고른 칸의 차례를 이어서 쓸 수 있는 줄: 같은 표. 표시된 값만 볼 때는 줄마다 표시된 칸을 새로 고른다."""
        return r["path"], r["table"], r["n"] if self.only else 0

    def choose(self, row: int, col: int) -> None:
        r = self.at(row)
        self.where = self.spot(r) if r and col >= 0 else ()              # 누른 칸을 그대로 고름. 칸이 아닌 자리(-1)면 그 줄의 드러난 값
        self.held = True
        super().choose(row, max(0, col))

    def name(self, r: Row, col: int) -> str:
        return str(r["cells"][col]["n"] if len(r["cells"]) > 1 and col < len(r["cells"]) else r["name"])

    def draw(self, c: Canvas, x: int, y: int, w: int, h: int, on: bool, words: Sequence[str], empty: str, click: Callable[[int, int], Any], order: Callable[[int], Any] | None = None) -> None:
        self.body = max(1, h - 1)
        size = [min(n, most) for n, most in zip(self.wide or [6] * 4, (18 if w >= self.ROOMY else 0, max(12, w // 5), max(12, w // 6)))]
        size.append(w - 2 - sum(n + 3 for n in size if n))
        xs = [x + 1 + sum(n + 3 for n in size[:k] if n) for k in range(4)]
        c.fill(x, y, w, 1, SUB)
        for at, n, name in zip(xs, size, self.HEADS):
            if n:
                c.put(at, y, name, HEAD if on and name == "값" else INK, "", "b" if name == "값" else "")
        self.top = max(0, min(self.begin(), max(0, self.total - self.body)))
        for n in range(self.body):
            k, yy = self.top + n, y + 1 + n
            c.fill(x, yy, w, 1, PANEL)
            r = self.at(k)
            if r:
                self.record(c, x, yy, w, k, r, on, xs, size, words, click)
            elif k < self.total:
                c.put(xs[3], yy, "…", INK3)
            for at, room in zip(xs[1:], size):
                if room and self.total > 0:
                    c.put(at - 2, yy, "│", LINE2)
        c.bar(y + 1, self.body, self.top, max(0, self.total))
        if self.total > 0:
            c.count(f"{self.row + 1:,} / {self.total:,}")
        if self.error or self.total <= 0:
            c.fill(x, y + 1, w, 1, PANEL)
            c.put(x + 1, y + 1, fit(self.error or ("불러오는 중" if self.total < 0 else empty), w - 3), INK2)

    def record(self, c: Canvas, x: int, y: int, w: int, k: int, r: Row, on: bool, xs: list[int], size: list[int], words: Sequence[str], click: Callable[[int, int], Any]) -> None:
        sel, cells = k == self.row, r["cells"]
        if sel:
            c.fill(x, y, w, 1, SEL if on else IDLE)
        c.hit(x, y, w, 1, lambda: click(k, self.col if sel else -1))
        for at, room, text, fg in zip(xs, size, (r["store_name"], self.place_of(r), r["name"]), (INK3, INK2, INK)):
            c.segs(at, y, value(tail(text, room) if fg == INK2 else fit(text, room), (), 0, words, fg)) if room else None
        whole = len(cells) > 1
        parts = [[*([seg(f"{x['n']} ", INK3)] if whole else []), *value(x["v"][:4 * size[3]], marks(self.name(r, i), x), 0, words)] for i, x in enumerate(cells)]
        first, target = 0, self.col if sel else self.main(r)
        while first < target and sum(width(p) + 3 for p in parts[first:target + 1]) > size[3]:                  # 고른 칸이나 드러난 값이 보이도록 앞의 칸을 건너뜀
            first += 1
        at, end = xs[3], x + w - 1
        if first:
            at = c.put(at, y, "… ", INK3)
        for i in range(first, len(cells)):
            line = cut(parts[i], end - at)
            room = width(line)
            if sel and i == self.col:                                    # 표와 같이 고른 칸은 줄보다 밝은 바탕
                c.fill(at, y, room, 1, CELL if on else SEL)
                line = [(t, f, b, "b" + d.replace("b", "")) for t, f, b, d in line]
            c.segs(at, y, line, end)
            c.hit(at, y, room, 1, lambda i=i: click(k, i))
            at += room + 3
            if at >= end - 4:
                break
