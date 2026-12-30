"""저장소 탭: 앱이 저장한 값을 DB 표처럼 보인다. 왼쪽은 저장소, 파일, 표의 나무이고 오른쪽은 고른 표와 고른 칸의 내용. 처음에는 모든 저장소의 값을 이은
목록(모든 값)을 보이고, Enter 로 그 값이 든 표를 연다.

노란 표시는 이름과 형식으로 알아본 값일 뿐이라 표시가 없는 값도 사람이 본다. 민감한 값은 M 으로 표시한다: 같은 값이나 이 이름의 값이 저장된 모든 자리가
취약의 근거가 된다.

도구가 읽을 수 없는 곳은 [수동]으로 표시하고, 고르면 오른쪽에 경로, 이유, 탐색 방법, 판정 기준을 보인다. 확인한 결과와 비고도 여기서 남긴다.

목록(state.overview)은 셸이 가져오고 이 탭은 고른 표의 행, 고른 칸, 찾기만 서버에 묻는다. 묻는 자리는 layout() 하나다: 키, 다시 읽기, 떠난 자리로
돌아오기 가운데 무엇이 고른 자리를 바꿨든 그릴 때 모자란 것만 요청한다. 표가 바뀌면(변경 확인) 같은 행을 따라간다.
"""
from __future__ import annotations

import base64
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from rich.cells import cell_len

from ... import known
from ...cli_views import FILE_STATE, SPOTS, STORE_GROUPS, amount, clock, unread
from ...stores import KINDS
from ...stores.classify import relative
from .. import lines
from ..datagrid import DataGrid, ValueList, marks
from ..overlays import Choice
from ..theme import ACCENT, FAIL, HEAD, INK, INK2, INK3, LINE2, MANUAL, PASS, REVIEW, look
from ..widgets import Canvas, Doc, Line, Link, MOVES, Menu, Sheet, Tab, fit, flow, pad, seg, tail, value, width, wrap
from .base import Page

TREE, GRID, CELL = range(3)
ALL = "*"                                                                # 나무의 첫 줄: 모든 값
SAME = 20                                                                # 서버가 알려 주는 같은 값의 자리는 여기까지 (stores.service.SAME_HITS)
UNSEEN = "자동 표시 없음, 직접 확인"                                       # 이름과 형식으로 알아보지 못한 값. 민감하지 않다는 뜻이 아니다
JUDGE = {"v": "fail", "c": "review", "g": "pass"}
WORD = {"stores": "저장소", "hooks": "후킹", "flows": "트래픽", "dumps": "메모리"}                         # 같은 값이 있는 곳
OPEN = {"stores": "저장된 값 열기", "hooks": "후킹 기록 열기", "flows": "요청 열기", "dumps": "메모리 덤프 열기"}
SEALED = ("esp", "encfile", "sealed", "sqlcipher")                       # 암호화해 둔 파일의 형식
WRITTEN = ("kv", "db", "log")                                            # 저장한 코드를 찾을 수 있는 저장소의 종류
JWT = re.compile(r"(eyJ[\w-]+)\.(eyJ[\w-]+)")
WAIT = 0.12                # 화살표를 누르고 있거나 글자를 적는 동안 칸마다, 글자마다 묻지 않도록 기다리는 시간(초)
COUNT_ROWS = 1000          # 표 구조에서 표시된 값을 세는 행 수
STATUS_LINES = 4           # 나무 아래에 읽기 상태를 적는 줄 수
MARKED = 6                 # 나무에서 표시된 값의 수를 적는 폭
RETURN = " ⏎ "             # 한 줄 입력칸에서 비고의 줄바꿈


@dataclass(slots=True)
class Node:
    """나무의 한 줄. lv 는 깊이이고 -1 은 고를 수 없는 제목이다."""

    key: str
    name: str
    lv: int = 0
    kids: bool = False
    open: bool = False
    badge: Line = field(default_factory=list)
    fresh: int = 0
    sid: str = ""
    path: str = ""
    table: str = ""
    man: str = ""
    no: int = 0
    tab: str = ""


class Stores(Page):
    title = "저장소"
    find = "저장한 값, 이름, 파일 찾기"
    stay = ("opened", "key", "sid", "path", "man", "all", "list", "table", "menu", "doc", "steps", "hits", "info", "want")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.opened: set[str] = {"g:blocked"}                            # 펼친 줄
        self.key = self.sid = self.path = self.man = ""                  # 나무의 고른 줄, 저장소, 파일, [수동] 안내
        self.all, self.list, self.table = False, ValueList(), DataGrid()  # 모든 값을 보는 중, 그 목록, 고른 표
        self.menu, self.doc, self.steps = Menu(), Doc(), Doc()
        self.hits: dict[str, Any] | None = None                          # 찾기의 답
        self.info: tuple[Any, dict[str, Any] | str] | None = None        # (칸의 자리, 서버의 답 또는 실패한 이유)
        self.asked: Any = None                                           # 물어본 칸
        self.guides: dict[str, dict[str, Any]] = {}                      # [수동] 안내의 전체 내용
        self.tools: dict[str, dict[str, Any]] = {}
        self.want: dict[str, Any] | None = None                          # 목록을 받은 뒤에 갈 자리
        self.seen: Any = None                                            # 마지막으로 반영한 목록
        self.began = self.opened_once = False                            # 첫 읽기를 시작함, 처음 보일 목록을 열었음
        self.turn = 0
        self.kept: tuple[Any, list[Node]] | None = None

    @property
    def panes(self) -> int:
        return 2 if self.man else 3

    # ------------------------------------------------------------ 자료
    @property
    def data(self) -> dict[str, Any]:
        return self.state.overview or {}

    def stores(self) -> list[dict[str, Any]]:
        return self.data.get("stores") or []

    @property
    def view(self) -> DataGrid:
        """지금 보는 표: 모든 값의 목록이나 고른 표."""
        return self.list if self.all else self.table

    def store(self, sid: str = "") -> dict[str, Any]:
        return next((s for s in self.stores() if s["id"] == (sid or self.sid)), {})

    def file(self) -> dict[str, Any]:
        return next((f for f in self.store().get("files") or [] if f["path"] == self.path), {})

    def meta(self) -> dict[str, Any]:
        """보고 있는 표의 요약. 모든 값에서는 고른 줄의 표."""
        spot = self.spot() if self.all else None
        return next((t for t in self.file().get("tables") or [] if t["id"] == (spot[0] if spot else self.table.id)), {})

    def places(self) -> list[tuple[dict[str, Any], dict[str, Any]]]:
        """저장소의 (파일, 표). 표가 없는 파일은 빈 표로 한 번 나온다."""
        return [(f, t) for f in self.store().get("files") or [] for t in f["tables"] or [{}]]

    def entry(self) -> dict[str, Any]:
        """보고 있는 [수동] 안내의 요약."""
        return next((m for m in self.data.get("manual") or [] if m["id"] == self.man), {})

    def number(self, id_: str) -> int:
        """안내의 번호. xraygun manual 의 번호와 같다."""
        return next((n for n, m in enumerate(self.data.get("manual") or [], 1) if m["id"] == id_), 0)

    def words(self) -> list[str]:
        return [self.q.strip().lower()] if self.q.strip() else []

    # ------------------------------------------------------------ 나무
    def nodes(self) -> list[Node]:
        made = (self.state.overview, self.hits, self.q, frozenset(self.opened), len(self.guides), self.state.hook_events[-1] if self.q and self.state.hook_events else None)
        if self.kept is None or any(a is not b and a != b for a, b in zip(self.kept[0], made)):
            self.kept = made, self.make()
        return self.kept[1]

    def make(self) -> list[Node]:
        words = self.words()
        out = [Node(ALL, "모든 값", badge=self.found(lines.number((self.hits or {}).get("total"))) if words else self.sums(sum(s["rows"] for s in self.stores()), self.data["exposed"]))] if self.stores() else []
        hits = (self.hits or {}).get("hits") or [] if words else []
        files, tables = Counter(x["path"] for x in hits), Counter(x["ref"].get("table") for x in hits if x["table"] or x["name"])
        named = lambda *names: any(q in str(n).lower() for q in words for n in names)
        for group, title in STORE_GROUPS.get(self.state.platform, {}).items():
            part: list[Node] = []
            for s in (s for s in self.stores() if s["group"] == group):
                listed = [f for f in s["files"] if not words or files[f["path"]]]
                if words and not listed and not named(s["name"]):
                    continue
                opened = s["id"] in self.opened or bool(words)
                part.append(Node(s["id"], s["name"], kids=bool(listed), open=opened, badge=self.found(sum(files[f["path"]] for f in listed)) if words else self.store_badge(s), fresh=s["fresh"], sid=s["id"]))
                for f in listed if opened else []:
                    many = any(t["name"] for t in f["tables"])
                    key, inside = f"{s['id']}/{f['path']}", f["path"] in self.opened or bool(words)
                    part.append(Node(key, f["name"], 1, many, inside, self.found(files[f["path"]]) if words else self.file_badge(f), sum(t["fresh"] for t in f["tables"]), s["id"], f["path"],
                                     f["tables"][0]["id"] if f["tables"] and not many else ""))
                    for t in f["tables"] if many and inside else []:
                        if not words or tables[t["id"]]:
                            part.append(Node(t["id"], t["name"] or "이름 없음", 2, badge=self.found(tables[t["id"]]) if words else self.sums(t["rows"], t["exposed"]), fresh=t["fresh"], sid=s["id"], path=f["path"], table=t["id"]))
            if part:
                out += [Node("", title, -1), *part]
        rest = self.elsewhere() if words else []
        if rest:
            out += [Node("", "다른 탭에서도 찾음", -1), *(Node(f"o:{tab}", WORD[tab], badge=self.found(n), tab=tab) for tab, n in rest)]
        for group, title in SPOTS.items():
            listed = [(n, m) for n, m in enumerate(self.data.get("manual") or [], 1) if m["group"] == group and (not words or named(m["name"], m["short"], *(self.guides.get(m["id"]) or {}).get("paths") or []))]
            if listed:
                key = f"g:{group}"
                opened = key in self.opened or bool(words)
                here = sum(m["applies"] is not False for _, m in listed)
                out.append(Node(key, title, kids=True, open=opened, badge=[seg("[수동] ", MANUAL), seg(str(here))]))
                out += [Node(f"m:{m['id']}", m["short"], 1, badge=self.spot_badge(m), man=m["id"], no=n) for n, m in listed if opened]
        return out

    @staticmethod
    def found(n: int) -> Line:
        return [seg(f"일치 {n}", INK2)] if n else []

    @staticmethod
    def sums(rows: int, exposed: int) -> Line:
        """저장된 행 수와 표시된 값의 수. 앞의 수가 본 수이고 표시가 없으면 뒤를 비운다."""
        return [seg(f"{rows:,}", INK if rows else INK3), seg(f"{exposed or '':>{MARKED}}", HEAD, "", "b")]

    def store_badge(self, s: dict[str, Any]) -> Line:
        if s["rows"] or s["exposed"]:
            return self.sums(s["rows"], s["exposed"])
        if unread(s):
            return [seg("[수동]" if s["manual"] else "읽지 못함", MANUAL if s["manual"] else REVIEW)]
        return self.sums(0, 0) if s["files"] else [seg("" if self.data.get("state") in ("idle", "reading") else "기록 없음" if s["kind"] in ("key", "log", "sdk") else "파일 없음", INK3)]

    def file_badge(self, f: dict[str, Any]) -> Line:
        if f["state"] in ("locked", "unread"):
            return [seg("[수동]" if f["manual"] else "읽지 못함", MANUAL if f["manual"] else REVIEW)]
        return self.sums(sum(t["rows"] for t in f["tables"]), f["exposed"]) if f["tables"] else []

    @staticmethod
    def spot_badge(m: dict[str, Any]) -> Line:
        if m["result"]:
            return [seg(look(m["result"]).name, look(m["result"]).fg)]
        return [seg("해당 없음", INK3)] if m["applies"] is False else [seg("비고", INK2)] if m["note"] else []

    def elsewhere(self) -> list[tuple[str, int]]:
        """이 화면이 받아 둔 후킹 기록과 요청에서도 찾은 수. 그 탭이 찾기를 갖고 있을 때만."""
        q, out = self.words()[0], []
        for tab, rows, line in (("hooks", self.state.hook_events, lines.hook_event_line), ("flows", self.state.flow_rows, lines.flow_line)):
            page = next(p for p in self.shell.pages if p.title == WORD[tab])
            n = sum(q in line(x).lower() for x in rows) if page.find else 0
            out += [(tab, n)] if n else []
        return out

    def rows(self) -> list[Node]:
        """고를 수 있는 줄."""
        return [n for n in self.nodes() if n.key]

    def node(self) -> Node | None:
        return next((n for n in self.rows() if n.key == self.key), None)

    # ------------------------------------------------------------ 자리 고르기
    def show(self, sid: str, path: str = "", table: str = "", at: tuple[int, int] | None = None) -> None:
        """표 열기. 표를 정하지 않으면 표시된 값이 있는 첫 표, at 은 고를 칸 (행 번호, 열)."""
        self.man, self.all = "", False
        s = self.store(sid)
        places = [(f, t) for f in s.get("files") or [] if path in ("", f["path"]) for t in f["tables"] or [{}]]
        f, t = next(((f, t) for f, t in places if t and t["id"] == table), None) or next(((f, t) for f, t in places if t and t["exposed"]), None) or next(iter(places), ({}, {}))
        self.sid, self.path = sid, f.get("path", "")
        newest, rows = f.get("kind") == "log", t.get("shown", 0)
        if t.get("id", "") != self.table.id or not t:
            self.table.open(t.get("id", ""), newest=newest, rows=rows, at=at)
        elif at:
            self.table.aim(*at, rows)
        self.doc.reset()

    def sync(self) -> None:
        """보고 있는 표에 맞춰 나무의 고른 줄을 옮긴다. 접혀 있으면 펼친다."""
        f = self.file()
        many = any(t["name"] for t in f.get("tables") or [])
        self.opened |= {self.sid, *([self.path] if many else [])}
        self.key = self.table.id if many else f"{self.sid}/{self.path}" if f else self.sid

    def show_all(self) -> None:
        """모든 저장소의 값을 이은 목록."""
        self.all, self.man, self.key = True, "", ALL
        if not self.list.id:
            self.list.open(ALL)
        self.doc.reset()

    def choose(self, n: Node) -> None:
        """나무에서 고른 줄을 오른쪽에 연다."""
        self.key = n.key
        if n.key == ALL:
            self.show_all()
        elif n.man:
            self.man, self.all = n.man, False
            self.steps.reset()
        elif n.sid and not (n.kids and self.sid == n.sid and n.path in ("", self.path) and self.table.id and not self.man and not self.all):      # 보고 있는 표의 위 줄이면 표를 그대로 둠
            self.show(n.sid, n.path, n.table, self.first_hit(n))

    def first_hit(self, n: Node) -> tuple[int, int] | None:
        """찾는 동안에는 그 줄에서 맞는 첫 칸."""
        ref = next((x["ref"] for x in (self.hits or {}).get("hits") or [] if self.q and x["ref"].get("row") and (x["ref"]["table"] == n.table if n.table else x["path"] == n.path if n.path else x["store"] == n.sid)), None)
        return (ref["row"], ref["col"]) if ref and (n.table or not n.kids) else None

    def mount(self) -> None:
        self.renew()

    def update(self, changes: set[str]) -> None:
        if "snapshot" in changes or self.state.overview is not self.seen:
            self.renew()

    def renew(self) -> None:
        """목록이 바뀜. 보고 있던 표와 행을 유지하고 내용만 다시 받는다."""
        data = self.seen = self.state.overview
        if data is None:
            return
        if data.get("state") == "idle" and not self.began:               # xraygun store 처럼 처음 볼 때 읽기 시작
            self.began = True
            self.shell.run(self.shell.client.read_stores(), lambda _: self.state.note("저장소 읽기 시작", "info"), "저장소 읽기 실패")     # 첫 화면이라 알림으로 키 안내를 가리지 않음
        if any((self.guides.get(m["id"]) or {}).get(k) != m[k] for m in data.get("manual") or [] for k in ("result", "note", "applies")):
            self.shell.run(self.shell.client.manual(), self.learn, "[수동] 안내 조회 실패")
        if self.want:
            ref, self.want = self.want, None
            self.go(ref)
        elif not self.key:
            self.show_all()
            if not self.opened_once:                                     # 첫 화면은 저장된 값의 목록. 1 을 누르면 저장소 나무
                self.focus, self.opened_once = GRID, True
        elif self.all or self.man:
            pass
        elif not self.file() or self.table.id and not self.meta():       # 보던 파일이나 표가 없어짐
            self.show(self.sid if self.store() else next((s["id"] for s in self.stores()), ""), self.path if self.file() else "")
            self.key = self.key if self.node() else ""
            if not self.key:
                self.sync()
        elif not self.table.id and self.file()["tables"]:                # 이제 읽을 수 있게 된 파일
            self.show(self.sid, self.path)
        self.list.renew()
        self.table.renew()
        self.asked = None
        if self.q:
            self.search(False)

    def learn(self, answer: dict[str, Any]) -> None:
        self.guides = {m["id"]: m for m in answer.get("entries") or []}
        self.tools = {t["name"]: t for t in answer.get("tools") or []}

    def go(self, ref: dict[str, Any]) -> None:
        manual = ref.get("tab") == "manual"
        self.focus = TREE if manual and not ref.get("id") else GRID
        if not self.data:
            self.want = ref
            return
        self.q, self.hits = "", None
        if not any(ref.get(k) for k in ("id", "group", "path", "store", "row")) and not manual:
            return self.show_all()
        if manual:
            return self.guide(str(ref.get("id") or ""), str(ref.get("group") or ""))
        path = relative(self.state.platform, str(ref.get("path") or ""))
        spot = next(((s, f) for s in self.stores() for f in s["files"] if f["path"] == path), None) or next(((s, f) for s in self.stores() for f in s["files"] if path and f["path"].endswith("/" + path)), None)
        if spot is None and ref.get("path"):
            return self.shell.say(f"{ref['path']}: 저장소 목록에 없는 파일, r 로 다시 읽기", "warn", keep=False)
        sid, path = (spot[0]["id"], spot[1]["path"]) if spot else (str(ref.get("store") or self.sid), "")
        if not self.store(sid):
            return self.shell.say(f"{sid}: 없는 저장소", "warn", keep=False)
        key = str(ref.get("key") or "")
        if ref.get("row"):
            self.show(sid, path, str(ref.get("table") or ""), (int(ref["row"]), int(ref.get("col") or 0)))
        else:
            head = key.partition(".")[0]
            table = next((t["id"] for t in (spot[1]["tables"] if spot else []) if t["name"] and t["name"] == head), "")
            self.show(sid, path, str(ref.get("table") or table))
            if key and self.table.id:
                self.aim(key.partition(".")[2] if table else key, bool(table))
        self.sync()

    def aim(self, key: str, column: bool) -> None:
        """근거에 적힌 이름의 칸을 고른다. column 이면 열 이름(users.password)이고 아니면 행의 이름(auth_token)이다. 표가 하나인 파일(CSV)은 열 이름만 적으므로 그 이름의 행이 없으면 열에서 찾는다."""
        grid, id_ = self.table, self.table.id

        def pick(answer: dict[str, Any]) -> None:
            if self.table is not grid or grid.id != id_:
                return
            names, rows = [c["name"] for c in answer["cols"]], answer["rows"]
            if column:
                at = names.index(key) if key in names else -1
                return grid.aim(next((r["n"] for r in rows if r["cells"][at]["x"]), 1), at, self.meta().get("shown", 0)) if at >= 0 else None
            for r in rows:
                cells = r["cells"]
                if cells[0]["v"] == key or cells[0]["v"].endswith("." + key):
                    return grid.aim(r["n"], next((k for k, x in enumerate(cells) if x["x"]), min(2, len(cells) - 1)), self.meta().get("shown", 0))
            if key in names:
                self.aim(key, True)
        self.shell.run(self.shell.client.table(id_, exposed=column, q="" if column else key), pick, "근거의 자리 조회 실패")

    def guide(self, id_: str, group: str = "") -> None:
        """[수동] 안내로. id 가 없으면 묶음의 첫 안내를 나무에서 고른다."""
        entries = self.data.get("manual") or []
        m = next((m for m in entries if m["id"] == id_), None) if id_ else next((m for m in entries if not group or m["group"] == group), None)
        if m is None:
            return self.shell.say(f"{id_ or group}: 없는 안내", "warn", keep=False)
        self.opened.add(f"g:{m['group']}")
        self.man, self.all, self.key = m["id"], False, f"m:{m['id']}"
        self.steps.reset()

    # ------------------------------------------------------------ 찾기
    def typed(self) -> None:
        self.focus = GRID if self.all else TREE                          # 모든 값은 목록을 좁히고, 표를 보는 중이면 맞는 첫 칸으로 간다
        if self.q:
            return self.search(not self.all)
        self.hits = None
        if self.table.words:
            self.table.words = ""
            self.table.reset()
        if not self.man and not self.all:
            self.sync()

    def soon(self, fn: Callable[[], Any]) -> None:
        self.turn += 1
        turn = self.turn
        self.shell.set_timer(WAIT, lambda: fn() if turn == self.turn else None)

    def search(self, first: bool) -> None:
        """모든 저장소에서 찾는다. first 면 맞는 첫 칸으로 간다."""
        q = self.q

        def got(answer: dict[str, Any]) -> None:
            if q != self.q:
                return
            self.hits = answer
            if first and answer["hits"] and not self.all:
                self.visit(answer["hits"][0]["ref"])
        self.soon(lambda: self.shell.run(self.shell.client.search_stores(q), got, "저장소 찾기 실패") if q == self.q else None)

    def visit(self, ref: dict[str, Any]) -> None:
        s = next((s for s in self.stores() for f in s["files"] if f["path"] == ref["path"]), None)
        if s:
            self.show(s["id"], ref["path"], str(ref.get("table") or ""), (ref["row"], ref["col"]) if ref.get("row") else None)
            self.sync()

    def step(self, d: int) -> None:
        """다음, 이전 맞는 칸."""
        spots = [x["ref"] for x in (self.hits or {}).get("hits") or [] if x["ref"].get("row")]
        if not self.q or not spots:
            return self.shell.say("맞는 칸 없음" if self.q else "찾는 말 없음, / 로 찾기", keep=False)
        at = None if self.man else self.spot()
        places = [(r["table"], r["row"], r["col"]) for r in spots]
        k = (places.index(at) + d) % len(spots) if at in places else 0 if d > 0 else len(spots) - 1
        self.visit(spots[k])
        self.shell.say(f"맞는 칸 {len(spots)}개 중 {k + 1}번째", keep=False)

    def lost(self) -> bool:
        """찾는 말과 맞는 칸이 하나도 없음."""
        return bool(self.q) and self.hits is not None and not self.hits["hits"] and not self.man and not self.all

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        st, busy = self.state.stores, self.reading()
        if st is None:
            return [seg("읽을 수 없는 서버" if self.state.items else "", INK2)]
        if busy or st.get("state") == "error":
            return [seg(busy or "읽기 실패", HEAD)]
        if st.get("state") == "idle" and not self.stores():
            return [seg("아직 읽지 않음", INK2)]
        n = lines.number(st.get("exposed"))
        mark = [seg("표시된 값 ", INK2), seg(f"{n:,}개")] if n else [seg(UNSEEN, INK2)]
        if not self.stores():                                            # 목록을 받는 중
            return mark
        out = [seg("저장된 값 ", INK2), seg(f"{sum(s['rows'] for s in self.stores()):,}행")]
        return [*out, seg(", ", INK2), *mark] if width(out) + 2 + width(mark) <= w else out

    def reading(self) -> str:
        """읽는 중이면 진행 상태."""
        if (self.state.stores or {}).get("state") != "reading" and self.data.get("state") != "reading":
            return ""
        done = self.data.get("progress") or {}
        return "읽는 중" + (f", 파일 {done['done']}/{done['total']}" if done.get("total") else "")

    def watching(self) -> bool:
        return bool((self.state.stores or {}).get("watch"))

    def when(self) -> Line:
        """아래 테두리에 적을 읽기 상태와 변경 확인."""
        at, on = clock((self.state.stores or {}).get("read_at")), self.watching()
        read = self.reading() or (f"{at} 읽음" if at else "")
        return [seg(f"{read}, " if read else "", INK2), seg(f"변경 확인 {'켬' if on else '끔'}", INK2 if on else HEAD, "", "" if on else "b")]      # 켜진 것이 보통이라 끈 때를 알아보게

    def keys(self) -> list[tuple[str, str]]:
        busy = [("r", "읽기 중단" if self.reading() else "다시 읽기"), ("w", "변경 확인 끄기" if self.watching() else "변경 확인 켜기")]
        if self.state.stores is None:
            return []
        doc = self.steps if self.man else self.doc
        link = [("Enter", doc.link().label)] if doc.link() else []
        step = [("n", "다음 맞는 칸")] if self.q else []
        turn, item = [("[ ]", "표 바꾸기")] if len(self.places()) > 1 else [], [("i", "점검 항목")] if self.linked() else []
        if self.focus == TREE:
            n = self.node()
            enter = "" if n is None else "그 탭에서 보기" if n.tab else "안내로 이동" if n.man else "접기, 펼치기" if n.key.startswith("g:") else "여는 방법 보기" if self.shut() else "표로 이동"
            enter = "목록으로 이동" if self.all else enter
            return [*([("Enter", enter)] if enter else []), ("/", "찾기"), *step, *busy, ("좌우", "펼치기, 접기"), ("m", "[수동] 목록")]
        if self.man:
            return [*(link or doc.hint()), ("v c g", "확인 결과"), ("e", "비고"), *item, *([("y", "명령 모두 복사")] if self.picked() else [])]
        here = self.view.cell()
        mark = [("M", "표시 해제" if here[1].get("m") else "민감 표시")] if here and here[1]["v"] else []
        only = ("x", "모두 보기" if self.view.only else "표시된 값만")
        if self.focus == GRID and self.all:
            return [*([("Enter", "표에서 보기")] if here else []), *mark, only, ("/", "찾기"), *([("y", "값 복사"), ("o", "행 전체")] if here else []), *item, *busy, ("좌우", "같은 행의 다른 열")]
        if self.focus == GRID:
            if self.shut():
                return [("Enter", "여는 방법 보기"), *step, *turn, *item, *busy]
            if not self.table.id:
                return [*turn, *item, *busy]
            return [("Enter", "값 자세히"), *mark, *step, ("y", "값 복사"), only, ("s", "정렬"), *turn, *item, ("o", "행 전체"),
                    ("c", "CSV 저장"), ("t", "표 구조"), *busy, ("방향키", "칸 이동")]
        return [*(link or doc.hint()), *mark, ("y", "값 복사"), ("o", "행 전체"), *item, *step]

    def help(self) -> list[tuple[str, str]]:
        return [("M", "고른 값이나 이름을 민감으로 표시, 표시한 값이면 해제"), ("x", "표시된 값이 있는 행만"), ("좌우", "저장소 펼치기, 접기. 모든 값에서는 같은 행의 다른 열"), ("[ ]", "같은 저장소의 다른 표"), ("s", "고른 열로 정렬, 다시 누르면 반대로, 원래대로"), ("n, N", "다음, 이전 맞는 칸"), ("f", "찾는 말이 든 행만"),
                ("o", "고른 행의 모든 열"), ("t", "표 구조 (열, 형식, 표시된 값)"), ("c", "표 전체를 CSV 파일로 저장"), ("u", "도구가 열지 못한 파일을 여는 방법"), ("i", "점검 항목 열기"), ("r", "저장소 다시 읽기, 읽는 중에는 중단"),
                ("w", "변경 확인 끄기, 켜기. 켜 두면 앱을 쓰는 동안 바뀐 행에 + 표시"), ("v c g", "[수동] 확인 결과 적기, 같은 결과는 지우기"), ("e", "[수동] 비고 쓰기")]

    def commands(self) -> list[Choice]:
        if self.state.stores is None:
            return []
        sid, t, out = self.sid, self.table, []
        if self.man:
            n = self.number(self.man)
            out = [Choice(f"확인 결과 {look(k).name}", f"{n}번 안내에 저장", lambda k=k: self.judge(k), f"manual {n} --result {k}") for k in JUDGE.values()] + [Choice("비고 쓰기", f"{n}번 안내", self.write_note, f"manual {n} --note")]
        elif self.all:
            out = [Choice("모든 행 보기" if self.list.only else "표시된 값만", "모든 저장소", lambda: self.on("x"))]
        elif t.id:
            name = self.meta().get("name") or self.file().get("name", "")
            table = f"store {sid} " + (f'"{name}"' if " " in name else name)
            out = [Choice("모든 행 보기" if t.only else "표시된 값만", name, lambda: self.on("x"), f"{table} --exposed"), Choice("CSV 저장", f"{name} 표 전체", self.save, f"{table} --csv FILE"), Choice("표 구조", f"{name}의 열, 형식, 노출된 값", self.structure),
                   Choice("행 전체 보기", "고른 행의 모든 열", self.whole), *(Choice(f"정렬: {c['name']}", f"{name}의 열", lambda k=k: t.order(k)) for k, c in enumerate(t.cols))]
        if self.spot() and not self.man:
            out.insert(0, Choice("민감 표시, 해제", "고른 값이나 이름", self.mark, "values mark"))
        on = self.watching()
        return [*out, *([] if self.all else [Choice("모든 값", "모든 저장소의 값을 한 목록으로", lambda: self.shell.jump({"tab": "stores"}), "store --all")]), Choice("읽기 중단" if self.reading() else "저장소 다시 읽기", "기기에서 다시 읽기", self.read, "store --refresh"),
                Choice("변경 확인 끄기" if on else "변경 확인 켜기", "앱을 쓰는 동안 새로 생기거나 바뀐 행 표시", self.watch, "store --watch"), Choice("저장소 읽기 상태", "읽은 곳, 읽지 못한 이유", self.report)]

    def picked(self) -> tuple[str, str] | None:
        if self.man:
            text = "\n".join(s["cmd"] for s in (self.guides.get(self.man) or {}).get("steps") or [] if s["cmd"])
            return (text, "명령") if text else None
        here = self.view.cell()
        if here is None or self.lost():
            return None
        info = self.info[1] if self.info and self.info[0] == self.spot() and isinstance(self.info[1], dict) else None
        text = info["value"] if info else "" if here[1]["cut"] else here[1]["v"]
        return (text, "값") if text else None

    def on(self, key: str) -> bool:
        t = self.table
        if self.state.stores is None:
            return False
        if key == "r":
            self.read()
        elif key == "w":
            self.watch()
        elif key in ("n", "N") and not self.all:
            self.step(1 if key == "n" else -1)
        elif key == "M" and not self.man:
            self.mark()
        elif key == "i":
            self.items()
        elif key == "u" and not self.man:
            id_ = self.file().get("manual") or self.store().get("manual")
            self.shell.jump({"tab": "manual", "id": id_}) if id_ else self.shell.say("이 저장소에는 직접 여는 안내 없음", keep=False)
        elif self.man and self.focus and key in JUDGE:
            self.judge(JUDGE[key])
        elif self.man and self.focus and key == "e":
            self.write_note()
        elif self.all and key in ("x", "o"):
            self.act(key)
        elif key in ("[", "]") and not self.man and not self.all:
            self.turn_table(1 if key == "]" else -1)
        elif t.id and not self.man and not self.all and key in ("x", "f", "s", "c", "t", "o"):
            self.act(key)
        elif self.focus == TREE:
            return self.climb(key)
        elif key == "escape":
            self.focus = TREE if self.man else self.focus - 1
        elif self.man or self.focus == CELL:
            return (self.steps if self.man else self.doc).on(key)
        elif key == "enter":
            here = self.list.cell() if self.all else None
            if here:                                                     # Esc 로 이 줄에 돌아온다
                self.shell.jump({**here[0]["ref"], "col": here[1]["col"]})
            elif self.shut():
                self.shell.jump({"tab": "manual", "id": self.shut()})
            elif t.cell() and not self.all:
                self.focus = CELL
        elif self.view.id and self.view.move(key):
            self.doc.reset()
        else:
            return False
        return True

    def act(self, key: str) -> None:
        """표에 하는 일."""
        t = self.view
        if key == "x":
            t.only = not t.only
            t.reset()
            t.lead = t.only and not self.all
        elif key == "f":
            if not self.q:
                return self.shell.say("찾는 말 없음, / 로 찾기", keep=False)
            t.words = "" if t.words else self.q.strip()
            t.reset()
        elif key == "s":
            if t.cols:
                t.order(t.col)
                self.shell.say(f"정렬: {t.cols[t.col]['name']}, {'큰 값부터' if t.desc else '작은 값부터'}" if t.sort >= 0 else "정렬 해제, 저장된 순서", keep=False)
        else:
            {"c": self.save, "t": self.structure, "o": self.whole}[key]()

    def climb(self, key: str) -> bool:
        """나무에서 누른 키."""
        rows = self.rows()
        if not rows:
            return False
        at = next((k for k, n in enumerate(rows) if n.key == self.key), 0)
        n = rows[at]
        if key == "enter" and n.tab:
            q = self.q
            self.shell.jump({"tab": n.tab})
            self.shell.page.q = q
            self.shell.page.typed()
        elif key == "enter" and not n.kids and self.shut():
            self.shell.jump({"tab": "manual", "id": self.shut()})
        elif n.key.startswith("g:") and key in ("enter", "space"):
            self.opened ^= {n.key}
        elif key in ("right", "enter", "space") and n.kids and not n.open:
            self.opened.add(n.path or n.key)
        elif key == "right" and n.kids and at + 1 < len(rows):
            self.choose(rows[at + 1])
        elif key in ("enter", "right"):
            if n.key != self.key:
                self.choose(n)
            self.focus = GRID
        elif key == "space" and n.kids:
            self.opened.discard(n.path or n.key)
        elif key == "left":
            up = next((x for x in reversed(rows[:at]) if x.lv < n.lv), None)
            if n.kids and n.open and not self.q:
                self.opened.discard(n.path or n.key)
            elif up:
                self.choose(up)
        else:
            step = MOVES.get(key) or {"pagedown": self.menu.page, "pageup": -self.menu.page}.get(key)
            if step is None:
                return False
            self.choose(rows[max(0, min(at + step, len(rows) - 1))])
        return True

    def click(self, n: Node, again: bool) -> None:
        self.focus = TREE
        if n.kids and (n.key == self.key or n.key.startswith("g:")):
            self.opened ^= {n.path or n.key}
        elif n.kids:
            self.opened.add(n.path or n.key)
        if n.key.startswith("g:"):
            self.key = n.key
        else:
            self.choose(n)
        if again and not n.kids:
            self.climb("enter")

    # ------------------------------------------------------------ 하는 일
    def read(self) -> None:
        sh = self.shell
        if self.reading():
            sh.run(sh.client.cancel_stores(), lambda _: sh.say("저장소 읽기 중단 요청"), "저장소 읽기 중단 실패")
        else:
            sh.run(sh.client.read_stores(), lambda _: sh.say("저장소 읽기 시작"), "저장소 읽기 실패")

    def watch(self) -> None:
        sh, on = self.shell, not self.watching()
        text = "변경 확인 켬, 앱을 쓰는 동안 새로 생기거나 바뀐 행에 + 표시" if on else "변경 확인 끔, 바뀐 값을 보려면 r 로 다시 읽거나 w 로 켜기"
        sh.run(sh.client.watch_stores(on), lambda _: sh.say(text), "변경 확인 바꾸기 실패")

    def shut(self) -> str:
        """열지 못한 파일이나 저장소의 [수동] 안내."""
        f, s = self.file(), self.store()
        if self.man or self.all or self.table.id:
            return ""
        return str((f.get("manual") if f else s.get("manual") if unread(s) else "") or "") if s else ""

    def turn_table(self, d: int) -> None:
        places = self.places()
        at = next((k for k, (f, t) in enumerate(places) if f["path"] == self.path and t.get("id", "") == self.table.id), 0)
        if len(places) < 2:
            return self.shell.say("이 저장소의 표는 하나", keep=False)
        f, t = places[(at + d) % len(places)]
        self.show(self.sid, f["path"], t.get("id", ""))
        self.sync()

    def linked(self) -> list[str]:
        """보고 있는 저장소나 안내와 이어진 점검 항목."""
        return [i for i in (self.entry() or self.store()).get("items") or [] if i in self.state.items]

    def items(self) -> None:
        ids = self.linked()
        jump = lambda i: self.shell.jump({"tab": "items", "id": i})
        if len(ids) > 1:
            self.shell.pick("점검 항목", [Choice(i, self.headline(i), lambda i=i: jump(i), f"vuln {i}") for i in ids])
        elif ids:
            jump(ids[0])
        else:
            self.shell.say("연결된 점검 항목 없음", keep=False)

    def headline(self, id_: str) -> str:
        i = self.state.items[id_]
        return str(i.get("headline") or i.get("title") or "")

    def judge(self, result: str) -> None:
        m, n = self.entry(), self.number(self.man)
        new = None if m["result"] == result else result
        self.store_result(m, new, m["note"], f"{n}번 확인 결과 {look(result).name} " + ("저장함" if new else "지움"))

    def write_note(self) -> None:
        m, n = self.entry(), self.number(self.man)

        def done(text: str) -> None:
            note = text.replace(RETURN.strip(), "\n").replace(" \n ", "\n").strip()
            self.store_result(m, self.entry().get("result"), note, f"{n}번 비고 {'저장함' if note else '지움'}")
        self.shell.ask(f"{n}번 비고", m["note"].replace("\n", RETURN), done, "보고서에 함께 실림")

    def store_result(self, m: dict[str, Any], result: str | None, note: str, text: str) -> None:
        def done(answer: dict[str, Any]) -> None:
            self.guides[m["id"]] = {**self.guides.get(m["id"], {}), **answer}
            m.update({k: answer[k] for k in ("result", "note")})         # 같은 내용의 이벤트를 기다리지 않고 바로 보임
            self.kept = None
            self.shell.say(text)
        self.shell.run(self.shell.client.save_manual(m["id"], result, note), done, "확인 결과 저장 실패")

    def save(self) -> None:
        """표 전체를 CSV 로. 거르기와 정렬은 적용하지 않는다 (서버가 만든 파일 그대로)."""
        f, t, id_ = self.file(), self.meta(), self.table.id
        name = re.sub(r"[^\w.가-힣-]+", "_", f"{self.sid}_{f['name'].rpartition('/')[2]}" + (f"_{t['name']}" if t["name"] else "")).strip("_")[:100]

        def write(path: Path) -> None:
            async def work() -> int:
                body = await self.shell.client.export_table(id_)
                path.parent.mkdir(parents=True, exist_ok=True)
                return path.write_bytes(body)
            self.shell.run(work(), lambda _: self.shell.say(f"CSV 저장: {path} ({t['shown']:,}행, 원문 값 포함)"), "CSV 저장 실패")

        def done(text: str) -> None:
            if text.strip():
                path = Path(text.strip().strip('"')).expanduser().absolute()
                self.shell.confirm(f"{path.name} 파일을 덮어쓸까", str(path.parent), "덮어쓰기", lambda: write(path)) if path.exists() else write(path)
        self.shell.ask("CSV 저장할 파일", f"{name}.csv", done, "표 전체, 원문 값 그대로")

    # ------------------------------------------------------------ 민감 표시
    def mark(self) -> None:
        """고른 값을 민감으로 표시하거나, 이미 한 표시를 해제한다. 값과 이름의 전체는 서버에 물어 정한다: 표에는 앞부분만 있을 수 있다."""
        spot, here, rev, sh = self.spot(), self.view.cell(), self.view.rev(), self.shell
        if spot is None or here is None or self.lost():
            return sh.say("표시할 값을 먼저 고르기", keep=False)

        def told(info: dict[str, Any]) -> None:
            if not str(info["value"]).startswith(here[1]["v"]):
                sh.say("그 사이 표가 바뀜, 값을 다시 고르기", "warn", keep=False)
                return self.renew()
            self.unmark(info) if info.get("mark") else self.pick_scope(spot, rev, info)
        sh.run(sh.client.cell(*spot), told, "값 조회 실패")

    def pick_scope(self, spot: tuple[str, int, int], rev: int | None, info: dict[str, Any]) -> None:
        """같은 값이 저장된 모든 자리로 할지, 이 이름으로 할지."""
        sh, name, file = self.shell, str(info["name"]), str(info["file"])
        same = sum(q["tab"] == "stores" for q in info.get("same") or [])
        many = f"지금 다른 {same}곳" + (" 이상" if same >= SAME else "") if same else "지금은 이 자리뿐"
        try:
            known.markable(info["value"])
            why = ""
        except known.KnownError as e:                                    # 짧거나 흔한 값은 다른 자리에서 우연히 같을 수 있음
            why = str(e).split(" → ")[0]
        named = (self.file().get("kind") or "") != "log"                 # 기록에는 다시 찾을 이름이 없음
        by_value = Choice("이 값", f"{why}, 값으로는 표시할 수 없음" if why else f"같은 값이 있는 모든 자리를 취약으로 판정, {many}",
                          lambda: sh.say(f"{why}, 값으로는 표시할 수 없음", "warn", keep=False) if why else self.pick_label(spot, rev, info, "value"))
        by_name = Choice("이 이름", f"내용과 관계없이 취약으로 판정, {tail(file, 22)}의 {fit(name, 22)}", lambda: self.pick_label(spot, rev, info, "name"))
        sh.pick("민감 표시", [by_value] if not named else [by_name, by_value] if why else [by_value, by_name])

    def pick_label(self, spot: tuple[str, int, int], rev: int | None, info: dict[str, Any], scope: str) -> None:
        """값의 종류. 표와 보고서에 적는 이름이고 판정은 달라지지 않는다."""
        sh, guess = self.shell, str(info.get("label") or "")
        send = lambda label: sh.run(sh.client.mark(*spot, scope, label.strip(), rev), lambda a: self.marked(info, a), self.refused)
        names = sorted(known.LABELS, key=lambda x: x != guess)
        sh.pick("값의 종류", [Choice("종류 없이 표시", "표와 보고서에 민감 표시로 적음", lambda: send("")), Choice("직접 입력", "목록에 없는 종류", lambda: sh.ask("값의 종류", "", send, "예: 진료 기록")),
                          *(Choice(x, "도구가 알아본 종류" if x == guess else "", lambda x=x: send(x)) for x in names)], "맞는 종류 없음, 글자를 지우고 직접 입력 고르기")

    def marked(self, info: dict[str, Any], answer: dict[str, Any]) -> None:
        n = int(answer["same"]["count"])
        value = answer["scope"] == "value"
        what = fit(info["value"] if value else info["name"], 30)
        self.shell.say(f"민감 표시함: {what}, " + (f"{'같은 값이 있는' if value else '같은 이름의'} 다른 {n}곳에도 적용" if n else "다른 곳에는 같은 값 없음" if value else "이 이름의 값은 하나"),
                       more=("M", "표시 해제", self.mark))
        self.renew()

    def refused(self, why: str) -> None:
        """표시하지 못한 까닭. 표가 바뀐 것이면 다시 받아 바로 고를 수 있게 한다."""
        self.shell.say(f"민감 표시 실패: {why}", "error")
        self.renew()

    def unmark(self, info: dict[str, Any]) -> None:
        sh, by_value = self.shell, info["mark"]["scope"] == "value"
        same = sum(q["tab"] == "stores" for q in info.get("same") or [])
        what = fit(info["value"] if by_value else info["name"], 40)

        def done(_: Any) -> None:
            sh.say(f"표시 해제함: {what}")
            self.renew()
        detail = f"값 {what}" + (f". 같은 값이 있는 다른 {same}곳의 표시도 함께 해제" if same else "") if by_value else f"이름 {what}, {tail(info['file'], 40)}. 이 이름의 모든 값에서 해제"
        sh.confirm("민감 표시를 해제할까", detail + ". 도구가 스스로 알아본 값의 노란 표시는 그대로", "표시 해제", lambda: sh.run(sh.client.unmark(info["mark"]["id"]), done, "표시 해제 실패"))

    def whole(self) -> None:
        """고른 행의 모든 열. 잘리지 않은 값은 서버에 다시 묻는다."""
        spot = self.spot()
        if spot is None:
            return self.shell.say("고른 행 없음", keep=False)
        title = f"{self.place_name()} {spot[1]}행"

        def show(info: dict[str, Any]) -> None:
            self.shell.view(title, lambda w: self.row_sheet(Sheet(w, 24), info), "\n".join(f"{x['name']}: {x['v']}" for x in info["cells"]), "행")
        self.shell.run(self.shell.client.cell(*spot), show, "행 조회 실패")

    def row_sheet(self, d: Sheet, info: dict[str, Any]) -> Sheet:
        for k, x in enumerate(info["cells"]):
            d.name = (fit(x["name"], d.lab - 2), HEAD if k == info["col"] else INK2)
            name = info["name"] if k == info["col"] else x["name"]
            for line in flow(value(x["v"], marks(name, x)), d.body) if x["v"] else [[seg("빈 값", INK3)]]:
                d.add(line)
        return d

    def structure(self) -> None:
        """표의 열과 형식, 열마다 표시된 값."""
        f, s, t, id_ = self.file(), self.store(), self.meta(), self.table.id
        first = self.table

        def show(answer: dict[str, Any]) -> None:
            seen = [Counter(r["cells"][k]["t"] or "종류 모름" for r in answer["rows"] if k < len(r["cells"]) and r["cells"][k]["x"]) for k in range(len(answer["cols"]))]

            def build(w: int) -> Sheet:
                d = Sheet(w, 16)
                for name, text in (("저장소", f"{s['name']}, {s['note']}"), ("파일", f["path"]), ("형식", KINDS.get(f["kind"], f["kind"])), ("크기", amount(f["size"]) if f["size"] else ""),
                                   ("마지막 변경", clock(f["mtime"]) if f["mtime"] else ""), ("행", f"{t['rows']:,}행" + (f", 이 중 {t['shown']:,}행 표시" if t["shown"] < t["rows"] else "")), ("백업", s["backup"]), ("알림", first.note or f["reason"])):
                    if text:
                        d.name = (name, HEAD)
                        d.text(text, mark=name == "파일")
                d.add()
                d.table([("열", 26), ("형식", 14), ("표시된 값", 0)], [([[seg(c["name"], INK, "", "b")], [seg(c["type"].lower() or "글", INK2)], ", ".join(f"{label} {n}개" for label, n in seen[k].most_common())], None) for k, c in enumerate(answer["cols"])])
                if answer["total"] > COUNT_ROWS:
                    d.text(f"표시된 값은 앞의 {COUNT_ROWS:,}행에서 센 수", INK2)
                others = [x for x in f["tables"] if x["id"] != id_]
                if others:
                    d.sec("같은 파일의 표")
                    for x in others:
                        d.text(f"{x['name'] or '이름 없음'}, {x['rows']:,}행" + (f", 표시된 값 {x['exposed']}개" if x["exposed"] else ""))
                return d
            self.shell.view(f"{self.place_name()} 구조", build)
        self.shell.run(self.shell.client.table(id_, exposed=True, limit=COUNT_ROWS), show, "표 구조 조회 실패")

    def report(self) -> None:
        """읽기 상태 전체. 나무 아래에는 앞부분만 보인다."""
        def build(w: int) -> Sheet:
            data, d = self.data, Sheet(w, 16)
            for name, rows in (("상태", [self.reading() or {"idle": "아직 읽지 않음", "error": "읽기 실패"}.get(str(data.get("state")), "읽음"), str(data.get("error") or "")]), ("읽은 곳", [str((data.get("source") or {}).get("label") or "")]),
                               ("읽은 시각", [lines.stamp(data["read_at"]) if data.get("read_at") else ""]), ("변경 확인", [f"켬, {data.get('interval') or 0:g}초마다" if self.watching() else "끔"]), ("읽지 못한 것", data.get("problems") or []),
                               ("제외한 파일", [f"어느 저장소에도 속하지 않는 파일 {data['hidden']}개" if data.get("hidden") else ""]), *((s["name"], [s["reason"]]) for s in self.stores() if s["reason"])):
                rows = [t for t in rows if t]
                if rows:
                    d.sec(name)
                    for t in rows:
                        d.text(t)
            return d
        self.shell.view("저장소 읽기 상태", build)

    # ------------------------------------------------------------ 모자란 자료 묻기
    def spot(self) -> tuple[str, int, int] | None:
        """고른 칸의 자리 (표, 행 번호, 열)."""
        here = self.view.cell()
        if here and self.all:
            return here[0]["ref"]["table"], here[0]["ref"]["row"], here[1]["col"]
        return (self.table.id, here[0]["n"], self.table.col) if here else None

    def fetch(self) -> None:
        t, client = self.view, self.shell.client
        if self.all:
            if t.words != self.q.strip():                                # 찾는 말은 목록을 좁힌다
                t.words = self.q.strip()
                t.reset()
            here = t.cell()
            self.sid, self.path = (here[0]["store"], here[0]["path"]) if here else ("", "")          # 아래 칸과 점검 항목이 볼 자리
        for page in t.need():
            t.asked.add(page)
            turn = t.turn
            self.shell.run(client.stored_values(**t.query(page)) if self.all else client.table(t.id, **t.query(page)), lambda got, page=page: t.put(turn, page, got), lambda why, page=page: t.fail(turn, page, why))
        spot = self.spot()
        if spot is None or spot == self.asked:
            return
        self.asked = spot

        def told(answer: dict[str, Any] | str) -> None:
            if self.asked == spot:
                self.info = spot, answer

        def ask() -> None:
            if self.asked == spot:
                self.shell.run(client.cell(*spot), told, told)
        self.shell.set_timer(WAIT, ask)

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        if self.state.stores is None or not self.data:
            self.focus = TREE
            return [(GRID, lambda c, *box: self.panel(c, *box, "저장된 값", "", GRID), 0, 0, w, h)]
        if self.man:
            self.focus = min(self.focus, GRID)
            return [(GRID, self.how, 0, 0, w, h)]
        self.fetch()
        ih = h // 3 if self.all else h * 2 // 5
        return [(GRID, self.every if self.all else self.grid, 0, 0, w, h - ih), (CELL, self.inspect, 0, h - ih, w, ih)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        self.nothing(c, x, y, w, h) if self.state.stores is None or not self.data else self.tree(c, x, y, w, h)

    def nothing(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        """목록이 아직 없음."""
        x, y, w, h = self.panel(c, x, y, w, h, self.title, "", TREE)
        st = self.state
        head, text = ("저장소 목록을 가져오지 못함", st.overview_error) if st.overview_error else ("저장소 목록을 가져오는 중", "") if st.stores is not None else \
            ("저장소를 읽을 수 없는 서버", "저장소 기능이 없는 버전의 서버에 접속함" if st.items else self.shell.problem() or "서버의 자료를 기다리는 중")
        c.put(x + 1, y, head, HEAD, "", "b")
        for n, t in enumerate(wrap(text, w - 2)[:h - 1] if text else []):
            c.put(x + 1, y + 1 + n, t, INK2)

    def status(self, w: int, roomy: bool) -> list[Line]:
        """나무 아래에 적을 읽기 문제와 읽은 곳. 넘치면 명령 목록의 저장소 읽기 상태에서 본다."""
        data = self.data
        notes = [str(data.get("error") or ""), *map(str, data.get("problems") or [])]
        out = [[seg(t, REVIEW)] for text in notes if text for t in wrap(text, w)]
        if len(out) > STATUS_LINES:
            out = [*out[:STATUS_LINES - 1], [seg("전체는 눌러서 보기", ACCENT, "", "u")]]
        label = str((data.get("source") or {}).get("label") or "")
        return [*out, *([[seg(fit(label, w), INK3)]] if label and roomy else [])]

    def tree(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        n = lines.number((self.hits or {}).get("total"))
        cut = (self.hits or {}).get("cut")
        meta = ("찾는 중" if self.hits is None else f"맞는 칸 {n:,}개" + (f", {len(self.hits['hits'])}개 표시" if cut else "")) if self.q else ""
        x, y, w, h = self.panel(c, x, y, w, h, self.title, meta, TREE)
        note = [seg(f"찾기: {self.q}", HEAD)] if self.q else self.when()
        below = self.status(w - 2, h >= 20)
        if below:
            h -= len(below) + 1
            c.put(x + 1, y + h, "─" * (w - 2), LINE2)
            for k, line in enumerate(below):
                c.segs(x + 1, y + h + 1 + k, line, x + w - 1)
            c.hit(x, y + h + 1, w, len(below), self.report)
        nodes = self.nodes()
        if not nodes:
            c.put(x + 1, y, "맞는 저장소 없음" if self.hits else "찾는 중", HEAD, "", "b")
            c.note(note if width(note) + c.counted + 4 <= c.frame[2] else note[-1:])     # 좁으면 읽은 시각을 뺌
            return
        if not self.q:                                                   # 두 수의 이름
            c.right(x + w - 1, y, [seg("행", INK3), seg(" " * (MARKED - 4) + "표시", INK3)])
            y, h = y + 1, h - 1
        items = []
        for n in nodes:
            if n.lv < 0:
                items.append(([([seg(n.name, HEAD, "", "b")], [])], None))
                continue
            group = n.key.startswith("g:")
            right = [*([seg(f"+{n.fresh}  ", HEAD, "", "b")] if n.fresh and not self.q else []), *n.badge]
            if n.man:
                texts = wrap(n.name, w - 7 - (width(right) + 1 if right else 0))
                items.append(([([seg(f"{n.no:>3}  " if not k else "     ", INK2), seg(t)], right if not k else []) for k, t in enumerate(texts)], n))
                continue
            name = (tail if n.path and n.lv == 1 else fit)(n.name, w - 5 - n.lv * 2 - width(right))
            items.append(([([seg("  " * n.lv), seg("▾ " if n.kids and n.open else "▸ " if n.kids else "  ", INK3), seg(name, HEAD if group else INK, "", "b" if group else "")], right)], n))
        self.menu.at = next((k for k, n in enumerate(self.rows()) if n.key == self.key), 0)
        self.menu.draw(c, x, y, w, h, items, self.focus == TREE, self.click)
        c.note(note if width(note) + c.counted + 4 <= c.frame[2] else note[-1:])     # 좁으면 읽은 시각을 뺌

    def place_name(self) -> str:
        """파일과 표의 이름."""
        here = self.list.cell() if self.all else None
        if here:
            return self.list.place_of(here[0])
        t = self.meta()
        return self.file().get("name", "") + (f" › {t['name']}" if t.get("name") else "")

    def every(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        """모든 저장소의 값."""
        t, here = self.list, self.list.cell()
        n, exposed = sum(s["rows"] for s in self.stores()), self.data["exposed"]
        x, y, w, h = self.panel(c, x, y, w, h, "모든 값", "저장소 순서, 로그는 맨 뒤" if w >= 90 else "", GRID)
        part = t.total >= 0 and (t.only or t.words)
        right = [*([seg("맞는 행만   ", HEAD, "", "b")] if t.words else []), *([seg("표시된 값만   ", HEAD, "", "b")] if t.only else []),
                 seg(f"{n:,}행 중 {t.total:,}행" if part else f"{n:,}행"), seg(f"   표시된 값 {exposed}개" if exposed else f"   {UNSEEN}" if n else "", INK2)]
        left = c.right(x + w - 1, y, right)
        if here:
            c.put(x + 1, y, tail(f"{here[0]['store_name']}, {here[0]['path']}", max(8, left - x - 3)), INK2, end=left - 1)
        y, h = y + 1, h - 1
        if t.note and t.total > 0:
            c.put(x + 1, y, fit(t.note, w - 2), REVIEW)
            y, h = y + 1, h - 1
        empty = "읽는 중" if self.reading() else "아직 읽지 않음, r 로 읽기" if self.data.get("state") == "idle" else "맞는 값 없음" if t.words else f"{UNSEEN}. x 로 모두 보기" if t.only else t.note or "저장된 값 없음"
        t.draw(c, x, y, w, h, self.focus == GRID, self.words(), empty, self.take)

    def take(self, row: int, col: int) -> None:
        """표나 목록의 칸을 마우스로 고름."""
        self.focus = GRID
        self.view.choose(row, col)
        self.doc.reset()

    def grid(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        s, f, t, on = self.store(), self.file(), self.meta(), self.focus == GRID
        if not f or self.lost():
            x, y, w, h = self.panel(c, x, y, w, h, "찾은 곳" if self.lost() else s.get("name", "저장소"), "", GRID)
            return self.blank(c, x, y, w, s)
        x, y, w, h = self.panel(c, x, y, w, h, *self.names(f, t))
        self.about(c, x, y, w, f, t)
        y, h = y + 1, h - 1
        note, guide = self.table.note or f["reason"] or (FILE_STATE.get(f["state"], "표로 나눌 내용 없음") if not t else ""), f["manual"]
        if note or guide:
            a = c.put(x + 1, y, "[수동] ", MANUAL) if guide else x + 1
            word = f"여는 방법 보기: {'Enter' if not t else 'u'}"
            a = c.put(a, y, fit(note or "도구가 열지 못한 파일", x + w - a - (cell_len(word) + 4 if guide else 1)), REVIEW)
            if guide:
                c.put(a + 2, y, word, ACCENT, "", "u")
                c.hit(x, y, w, 1, lambda: self.shell.jump({"tab": "manual", "id": guide}))
            y, h = y + 1, h - 1
        if t:
            empty = "맞는 행 없음" if self.table.words else f"{UNSEEN}. x 로 모두 보기" if self.table.only else "저장된 행 없음"
            self.table.draw(c, x, y, w, h, on, self.words(), empty, self.take, lambda col: (setattr(self, "focus", GRID), self.table.order(col)))
        else:
            for k, (name, text) in enumerate((("형식", KINDS.get(f["kind"], f["kind"])), ("경로", f["path"]))[:max(0, h - 1)]):
                c.put(x + 1, y + k, name, INK2)
                c.put(x + 8, y + k, tail(text, w - 9))

    def blank(self, c: Canvas, x: int, y: int, w: int, s: dict[str, Any]) -> None:
        """표가 없는 저장소와 찾기."""
        if self.lost():
            head, text = "맞는 칸 없음", "저장소에는 없고 다른 탭에서 찾음" if any(n.tab for n in self.nodes()) else (self.hits or {}).get("note") or "찾는 말 변경"
        elif self.data.get("state") == "idle":
            head, text = "아직 읽지 않음", "r 로 읽기"
        elif self.reading() and not s.get("files"):
            head, text = "읽는 중", s.get("path", "")
        else:
            head, text = "읽지 못한 저장소" if s.get("reason") else "저장된 기록 없음" if s.get("kind") in ("key", "log", "sdk") else "저장된 파일 없음", s.get("path", "")
        c.put(x + 1, y, head, HEAD, "", "b")
        yy = y + 1
        for t, fg in ((text, INK2), (s.get("reason", "") if not self.lost() else "", REVIEW)):
            for line in wrap(t, w - 2) if t else []:
                c.put(x + 1, yy, line, fg)
                yy += 1
        guide = s.get("manual") if not self.lost() else None
        if guide:
            c.put(x + 1, yy + 1, f"[수동] 여는 방법 보기: {'Enter' if self.shut() else 'u'}", ACCENT, "", "u")
            c.hit(x, yy + 1, w, 1, lambda: self.shell.jump({"tab": "manual", "id": guide}))

    def names(self, f: dict[str, Any], t: dict[str, Any]) -> tuple[Any, str, int, str]:
        """칸 제목: 파일 안의 표들, 또는 저장소의 파일들. 표가 여럿인 파일은 그 이름을 앞에 적는다."""
        many = any(k["name"] for k in f["tables"])
        places = [(g, k) for g, k in self.places() if (g is f if many else not any(q["name"] for q in g["tables"]))]
        tabs = [Tab((k.get("name") or "이름 없음") if many else g["name"].rpartition("/")[2], g is f and k.get("id") == t.get("id"),
                    lambda g=g, k=k: (setattr(self, "focus", GRID), self.show(self.sid, g["path"], k.get("id", "")), self.sync())) for g, k in places]
        return tabs, "", GRID, f["name"].rpartition("/")[2] if many else ""

    def about(self, c: Canvas, x: int, y: int, w: int, f: dict[str, Any], t: dict[str, Any]) -> None:
        """표 위의 줄: 경로와 크기, 행 수, 거른 조건."""
        right: Line = []
        if t:
            g = self.table
            narrow = w < 90
            if t["fresh"]:
                right += [seg("+", HEAD, "", "b"), seg(f" 바뀐 {t['fresh']}행   " if narrow else f" 새로 생기거나 바뀐 {t['fresh']}행   ", INK2)]
            if g.sort >= 0 and g.sort < len(g.cols):
                right += [seg(f"정렬 {fit(g.cols[g.sort]['name'], 16)} {'▼' if g.desc else '▲'}   ", INK2)]
            if g.only or g.words:
                right += [seg("맞는 행만   " if g.words else "표시된 값만   ", HEAD, "", "b")]
            part = g.total >= 0 and (g.only or g.words)
            right += [seg(f"{t['shown']:,}행 중 {g.total:,}행" if part else f"{t['rows']:,}행")]
            if t["exposed"] or t["rows"]:                                # 표시가 없는 것은 민감한 값이 없다는 뜻이 아님
                right.append(seg(f"   표시된 값 {t['exposed']}개" if t["exposed"] else "   자동 표시 없음" + ("" if narrow else ", 직접 확인"), INK2))
        left = c.right(x + w - 1, y, right)
        e = c.put(x + 1, y, tail(f["path"], max(8, left - x - 3)), INK2, end=left - 1)
        for text in (amount(f["size"]) if f["size"] else "", f"마지막 변경 {clock(f['mtime'])}" if f["mtime"] else ""):
            if text and e + 3 + cell_len(text) < left - 1:
                e = c.put(e + 3, y, text, INK3)

    def inspect(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        spot = None if self.lost() else self.spot()
        here = self.view.cell() if spot else None
        name = self.view.name(here[0], self.view.col) if here else "값"
        x, y, w, h = self.panel(c, x, y, w, h, fit(name, w // 2), f"{tail(self.place_name(), w // 3)}  {spot[1]}행" if spot else "", CELL)
        if here is None:
            self.doc.links = []
            c.put(x + 1, y, "고른 값 없음", INK2)
            return
        self.doc.draw(c, x, y, w, h, self.cell_sheet(w, name, here[1]), self.focus == CELL)

    def cell_sheet(self, w: int, name: str, x: dict[str, Any]) -> Sheet:
        """고른 값의 전체. 서버의 답이 오기 전에는 표에 있는 만큼 먼저 보인다."""
        d, s, f = Sheet(w, 21), self.store(), self.file()
        got = self.info[1] if self.info and self.info[0] == self.spot() else None
        info: dict[str, Any] = got if isinstance(got, dict) else {}
        text = info.get("value", x["v"])
        x = {**x, "v": text, "x": info.get("exposed", x["x"])}
        d.name = ("값", HEAD)
        for line in flow(value(text, marks(name, x)), d.body) if text else [[seg("빈 값", INK3)]]:
            d.add(line)
        if x["cut"] and not info and not isinstance(got, str):
            d.text("나머지 불러오는 중", INK2)
        fg, head, note = self.meaning(s, f, x, info)
        d.name = ("상태", HEAD)
        d.add([seg(head, fg, "", "b" if fg != INK else ""), *([seg(f"  {info.get('label') or x['t']}", INK2)] if x["x"] and (info.get("label") or x["t"]) else [])])
        if note:
            d.text(note, INK2)
        mark = info.get("mark")
        if mark:
            d.name = ("민감 표시", HEAD)
            d.text("점검자가 표시한 값, 같은 값이 저장된 모든 자리에 적용" if mark["scope"] == "value" else f"점검자가 표시한 이름, {info['name']}에 저장된 값에 적용")
            d.add([seg("표시 해제: M", ACCENT, "", "u")], link=Link(self.mark, "표시 해제"))
        if isinstance(got, str):
            d.text(got, REVIEW)
        if f.get("manual") and not x["x"]:
            m = f["manual"]
            d.name = ("[수동]", HEAD)
            d.add([seg("여는 방법 보기", ACCENT, "", "u")], link=Link(lambda: self.shell.jump({"tab": "manual", "id": m}), "안내 열기"))
        self.origin(d, s, x, info)
        for title, part in zip(("JWT 머리글", "JWT 내용"), decode(text)):
            d.name = (title, HEAD)
            d.text(part)
        same = info.get("same") or []
        twice = Counter(q["label"] for q in same)                        # 같은 표의 여러 행은 행 번호로 구분
        for k, q in enumerate(same):
            d.name = (f"같은 값이 있는 곳 {len(same)}", HEAD) if not k else None
            link = Link(lambda q=q: self.shell.jump(q["ref"]), OPEN.get(q["tab"], "열기"))
            row = f" {q['ref']['row']}행" if twice[q["label"]] > 1 and q["ref"].get("row") else ""
            for n, p in enumerate(wrap(q["label"] + row, d.body - 9)):
                d.add([seg(pad(WORD.get(q["tab"], q["tab"]) if not n else "", 9), INK2), seg(p, ACCENT)], link=link)
        for k, i in enumerate(i for i in (info.get("items") or s.get("items") or [] if x["x"] else []) if i in self.state.items):
            d.name = ("점검 항목", HEAD) if not k else None
            link = Link(lambda i=i: self.shell.jump({"tab": "items", "id": i}), "항목 열기")
            for n, p in enumerate(wrap(self.headline(i), d.body - 16)):
                d.add([seg(pad(i if not n else "", 15), ACCENT), seg(p)], link=link)
        facts = [("변경", "최근에 새로 생기거나 바뀐 행" if info.get("fresh") else ""), ("길이", f"{info['length']:,}자" if info else ""), ("형식", str(info.get("type") or "")), ("저장 위치", f"{s.get('name', '')}, {f.get('path', '')}"),
                 ("백업", str(info.get("backup") or ""))]
        for title, part in facts:
            if part:
                d.name = (title, HEAD)
                d.text(part, INK2)
        if len(info.get("cells") or []) > 1:
            d.sec("행 전체")
            for k, q in enumerate(info["cells"]):
                own = marks(name if k == info["col"] else q["name"], q)
                for n, line in enumerate(flow(value(q["v"], own), max(12, d.body - 20)) if q["v"] else [[seg("빈 값", INK3)]]):
                    d.add([seg(pad(fit(q["name"], 18) if not n else "", 20), INK2), *line])
        return d

    def origin(self, d: Sheet, s: dict[str, Any], x: dict[str, Any], info: dict[str, Any]) -> None:
        """저장한 코드. 저장하는 순간의 후킹 기록에서 나온다."""
        writer = info.get("writer")
        if writer:
            d.name = ("저장한 코드", HEAD)
            link = Link(lambda: self.shell.jump(writer["ref"]), OPEN["hooks"])
            d.text(writer["code"], ACCENT, link=link)
            d.text(f"{writer['at']}  {writer['api']}, {'같은 값' if writer['by'] == 'value' else '같은 이름'}을 저장한 기록", INK2)
        elif info and x["x"] and s.get("kind") in WRITTEN and self.state.hooks is not None:
            d.name = ("저장한 코드", HEAD)
            d.text("저장 순간의 기록 없음. 후킹을 켠 채 앱에서 다시 저장하면 표시", INK3)

    def meaning(self, s: dict[str, Any], f: dict[str, Any], x: dict[str, Any], info: dict[str, Any]) -> tuple[str, str, str]:
        """값의 상태: (글자색, 한 줄, 설명)."""
        ios, kind = self.state.platform == "ios", s.get("kind")
        if not x["x"]:
            if f.get("kind") in SEALED:
                return INK, "암호화된 값", "키는 Keychain에서 확인" if ios else "키 보관 위치는 Android Keystore에서 확인"
            if not x["v"] and f.get("manual"):
                return MANUAL, "읽지 못한 값일 수 있음", f.get("reason", "")
            return (INK, UNSEEN, "민감한 값이면 M 으로 표시") if x["v"] else (INK, "빈 값", "")
        if ios and kind == "key":
            when = next((q["v"] for q in info.get("cells") or [] if q["name"] == "접근 가능 시점"), "")
            return (FAIL, "잠금과 관계없이 읽을 수 있음", "키체인이 암호화해 보관하지만, 접근 가능 시점이 항상이라 잠긴 휴대폰에서도 꺼낼 수 있는 값") if when.startswith("항상") else \
                (INK, "키체인에 보관된 값", f"접근 가능 시점: {when}" if when else "")
        if kind == "log":
            return FAIL, "로그에 그대로 남음", "USB로 연결한 PC나 오류 보고서에서 읽을 수 있는 값"
        if kind == "sdk" and f.get("kind") == "log":
            return FAIL, "외부 SDK에 그대로 전달됨", "SDK 개발사의 서버로 나갈 수 있는 값"
        if s.get("group") == "external":
            return FAIL, "암호화 없이 저장됨", s.get("note", "")
        return FAIL, "암호화 없이 저장됨", "휴대폰이나 백업을 얻으면 그대로 읽을 수 있는 값" if info.get("backup") == "백업에 포함" else f"{'탈옥' if ios else '루팅'}한 휴대폰이나 디버그 접속으로 읽을 수 있는 값"

    # ------------------------------------------------------------ [수동] 안내
    def how(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        """자동으로 읽을 수 없는 저장소의 확인 방법."""
        m = {**self.entry(), **(self.guides.get(self.man) or {})}
        room = w - 18 - len(self.man)
        x, y, w, h = self.panel(c, x, y, w, h, f"[수동] {fit(m.get('name', ''), room)}", self.man if room >= 24 else "", GRID)
        if "steps" not in m:
            self.steps.links = []
            c.put(x + 1, y, "안내를 가져오는 중", INK2)
            return
        self.steps.draw(c, x, y, w, h, self.guide_sheet(w, m, room), self.focus == GRID)

    def guide_sheet(self, w: int, m: dict[str, Any], room: int) -> Sheet:
        d, sh = Sheet(w, 22), self.shell
        if cell_len(m["name"]) > room:
            d.text(m["name"], deco="b")
        d.text(f"{self.number(m['id'])}번, {SPOTS[m['group']]}", INK2)
        if m["when"]:
            d.text(f"해당하는 경우: {m['when']}" + (". 이 기기는 해당 없음" if m["applies"] is False else ""), REVIEW if m["applies"] is False else INK2)
        if m["result"] or m["note"]:
            d.sec("확인 결과")
            if m["result"]:
                now = look(m["result"])
                d.add([seg(now.name, now.fg, "", "b"), seg(f"  {clock(m.get('at'))}" if m.get("at") else "", INK2)])
            if m["note"]:
                d.text(m["note"])
        d.sec("경로")
        for p in m["paths"]:
            d.text(p, ACCENT)
        d.sec("볼 수 없는 이유" if m["group"] == "blocked" else "자동으로 못 보는 이유")
        d.text(m["why"])
        if m["go"]:
            d.add([seg("메모리 덤프 열기" if m["go"] == "memory" else "덤프 열기", ACCENT, "", "u")], link=Link(lambda: sh.jump({"tab": "dumps", "kind": m["go"]}), "덤프 열기"))
        d.sec("탐색 방법")
        for n, step in enumerate(m["steps"], 1):
            d.text(step["text"], lead=f"{n}  ")
            if step["cmd"]:
                d.cmd(step["cmd"], Link(lambda step=step: sh.copy(step["cmd"], "명령"), "명령 복사"), 3)
            if n < len(m["steps"]):
                d.add()
        d.sec("판정 기준")
        size = 10 if m["maybe"] else 6
        for k, t in (("fail", m["bad"]), ("review", m["maybe"]), ("pass", m["good"])):
            for n, p in enumerate(wrap(t, min(94, d.body - size)) if t else []):
                d.add([seg(pad(look(k).name if not n else "", size), look(k).fg, "", "b"), seg(p)])
        if m["tools"]:
            d.sec("필요한 도구")
        for name in m["tools"]:
            tool = self.tools.get(name) or {}
            ok = bool(tool.get("found"))
            install = str(tool.get("install") or "")
            link = Link(lambda install=install: sh.copy(install, "설치 방법"), "설치 방법 복사") if install and not ok else None
            size = max(map(cell_len, m["tools"])) + 2
            for n, p in enumerate(wrap(install, max(10, d.body - size - 11)) if link else [""]):
                d.add([seg(pad(name if not n else "", size)), seg(pad(("설치됨" if ok else "설치 필요") if not n else "", 11), PASS if ok else REVIEW), seg(p, INK2)], link=link)
        ids = [i for i in m["items"] if i in self.state.items]
        if ids:
            d.sec("점검 항목")
        for i in ids:
            now, link = look(self.state.status(self.state.items[i])), Link(lambda i=i: sh.jump({"tab": "items", "id": i}), "항목 열기")
            for n, p in enumerate(wrap(self.headline(i), d.body - 26)):
                d.add([seg(pad(i if not n else "", 15), ACCENT), seg(pad(now.name if not n else "", 10), now.fg, "", "b"), seg(p)], link=link)
        return d


def decode(text: str) -> list[str]:
    """JWT 의 머리글과 내용. JWT 가 아니면 빈 목록."""
    m = JWT.search(text)
    try:
        return [json.dumps(json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))), ensure_ascii=False) for p in m.groups()] if m else []
    except (ValueError, RecursionError):
        return []
