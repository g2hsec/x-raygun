"""덤프 탭: 전체 덤프(기기에 저장된 앱 파일)와 프리다 덤프(메모리, DEX, 네이티브 모듈, Keychain)의 실행과 결과.

왼쪽 열에서 종류를 고르고, 오른쪽 위에서 옵션을 정하고, 그 아래에서 진행 상태와 저장한 결과를 본다. 옵션 아래에는 같은 일을 하는 xraygun dump 명령이 있다: 보내는 요청과
명령은 같은 옵션 값에서 만든다. 덤프 파일은 서버가 있는 PC에 남고 화면에는 목록(manifest.json)의 내용만 보인다.
"""
from __future__ import annotations

import os
import re
import shlex
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from rich.cells import cell_len

from ... import exposure
from ...cli_views import DUMPS, DUMP_GROUPS, amount, clock
from ...dump.memory import REGION_KO
from ...dump.store import CANCELLED
from ...stores.classify import relative
from .. import lines
from ..datagrid import NAMES as NAMED
from ..overlays import Choice
from ..theme import ACCENT, FAIL, HEAD, INK, INK2, INK3, LINE2, PASS, REVIEW, SUB, look
from ..widgets import Canvas, Doc, Line, Link, Menu, Sheet, exposed, fit, flow, pad, seg, tail, value, width, wrap
from .base import Page
from .feed import nothing

KINDS, OPTIONS, RESULT = range(3)
NAMES = {"files": "앱 데이터 폴더", "memory": "메모리", "dex": "DEX", "module": "네이티브 모듈", "keychain": "Keychain"}
ABOUT = {
    "files": "앱이 기기에 저장한 설정, DB, 파일, 캐시를 폴더째 PC로 복사.", "memory": "실행 중인 앱의 메모리에서 값을 찾거나 파일로 저장. 파일에는 암호화해 두었어도 메모리에는 풀린 값이 남는지 확인.",
    "dex": "보호 도구로 감싼 앱도 실행되면 원래 코드가 메모리에 풀림. 그 DEX를 꺼내 소스 코드 분석에 사용.", "module": "앱이 불러온 네이티브 라이브러리를 메모리에서 꺼내 저장.",
    "keychain": "앱이 접근할 수 있는 키체인 항목의 값과 접근 가능 시점을 읽음."}
NEED = {("files", "android"): "adb만 쓰므로 Frida가 필요 없음. 루팅한 기기이거나 디버그 앱일 때 가능.", ("files", "ios"): "iOS에서는 Frida로 앱 폴더를 읽음.", ("module", "ios"): "App Store 암호화가 풀린 실행 파일을 저장."}
ITEM = {"memory": "STORAGE-01", "dex": "RESILIENCE-11", "module": "CODE-06", "keychain": "STORAGE-05"}          # 결과와 이어진 점검 항목
OUTCOME = {"failed": ("덤프 실패", FAIL), "cancelled": ("덤프 중단", REVIEW)}
PEEK = 20                  # 고른 파일에서 미리 보는 노출된 값의 수
LINES = 6                  # 결과가 함께 보일 때 남기는 진행 문구 수


@dataclass(frozen=True, slots=True)
class Option:
    key: str                # POST /api/dumps 본문의 이름
    label: str
    cli: str                # 같은 일을 하는 명령줄 옵션. 빈 글이면 이름 없이 적는 인자
    eg: str = ""            # 글로 받는 옵션의 예. 없으면 켜고 끄는 옵션
    many: bool = False      # 값을 여러 개 받음


OF = {"files": (Option("external", "외부 저장소의 앱 폴더도 복사", "--external"),),
      "memory": (Option("search", "찾을 값", "--search", "P@ssw0rd!", True), Option("patterns", "찾을 바이트", "--hex", "30 82 ?? ?? 30", True), Option("save", "메모리를 파일로 저장", "--save"),
                 Option("markers", "등록한 개인정보 값 찾기", "--markers"), Option("everything", "메모리에 올라온 파일도 저장", "--all")),
      "dex": (Option("deep", "머리글이 지워진 DEX도 찾기", "--deep"), Option("everything", "운영체제 DEX도 저장", "--all")),
      "module": (Option("names", "모듈 이름", "", "libapp*.so", True), Option("everything", "운영체제 모듈도 저장", "--all")), "keychain": ()}
PROCESS, LIMIT = Option("process", "프로세스", "--process", "앱의 메인 프로세스"), Option("max_mb", "저장 상한", "--max-mb", "MB")


@dataclass(slots=True)
class Item:
    """결과의 한 줄이 가리키는 것. text 는 아래 상자에 모두 보이는 값, copy 는 y 가 복사하는 글, keys 는 다른 탭이 이 줄을 찾을 때의 이름."""

    name: str
    note: str = ""
    text: str = ""
    spans: list = field(default_factory=list)
    copy: str = ""
    what: str = "값"
    keys: tuple[str, ...] = ()
    path: str = ""          # 저장소 탭의 파일


class Dump(Page):
    title = "덤프"
    panes = 3
    find = "값, 파일 이름 찾기"
    stay = ("kind", "menu", "opts", "doc", "sel", "want")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.kind = ""
        self.given: dict[tuple[str, str], Any] = {("memory", "save"): True}      # (종류, 옵션) 의 값
        self.menu, self.opts, self.doc = Menu(), Menu(), Doc()
        self.past: list[dict[str, Any]] = []                             # 지난 덤프, 새것부터
        self.loaded = False
        self.sel: dict[str, str] = {}                                    # 종류마다 고른 지난 덤프. 없으면 최근 것
        self.details: dict[tuple[str, bool], dict[str, Any]] = {}
        self.asked: set[Any] = set()
        self.peeks: dict[str, list[tuple[str, dict[str, Any]]]] = {}     # 저장소의 표마다 노출된 값
        self.refused: dict[str, str] = {}                                # 종류마다 시작을 거부한 이유
        self.seen: Any = None                                            # 마지막으로 반영한 실행 상태
        self.want: tuple[str, ...] = ()                                  # 결과를 받은 뒤에 고를 줄

    # ------------------------------------------------------------ 자료
    @property
    def status(self) -> dict[str, Any]:
        return self.state.dumps or {}

    @property
    def run(self) -> dict[str, Any]:
        return self.status.get("run") or {}

    @property
    def busy(self) -> bool:
        return bool(self.status.get("running"))

    def kinds(self) -> list[dict[str, Any]]:
        """이 앱에서 할 수 있는 종류. 전체 덤프가 먼저다."""
        return sorted((k for k in self.status.get("kinds") or [] if k["available"]), key=lambda k: k["kind"] != "files")

    def info(self) -> dict[str, Any]:
        return next((k for k in self.kinds() if k["kind"] == self.kind), {})

    def history(self, kind: str = "") -> list[dict[str, Any]]:
        """끝난 덤프. 진행 중인 것은 진행 상태로 따로 보인다."""
        return [d for d in self.past if d["kind"] == (kind or self.kind) and not (self.busy and d["id"] == self.run.get("dump"))]

    def current(self) -> dict[str, Any]:
        """보고 있는 지난 덤프의 요약."""
        found = self.history()
        return next((d for d in found if d["id"] == self.sel.get(self.kind)), found[0] if found else {})

    def detail(self) -> dict[str, Any]:
        d = self.current()
        return self.details.get((d["id"], d["complete"]), {}) if d else {}

    def mount(self) -> None:
        self.load()
        self.update({"dumps"})

    def update(self, changes: set[str]) -> None:
        if not self.kind and self.kinds():
            self.kind = self.kinds()[0]["kind"]
        now = (self.run.get("started"), self.run.get("state"), self.run.get("dump"))
        if "snapshot" in changes or now != self.seen:                    # 시작, 저장 폴더 생김, 끝남
            self.seen = now
            self.asked.clear()
            self.load()

    def load(self) -> None:
        if self.state.dumps is not None:
            self.shell.run(self.shell.client.dumps(), self.listed, "덤프 목록 조회 실패")

    def listed(self, answer: dict[str, Any]) -> None:
        self.past, self.loaded = answer.get("dumps") or [], True

    def fetch(self) -> None:
        """보고 있는 덤프의 내용. 끝난 덤프는 바뀌지 않으므로 한 번만 받는다."""
        d, client = self.current(), self.shell.client
        key = (d["id"], d["complete"]) if d else None
        if key and key not in self.details and key not in self.asked:
            self.asked.add(key)
            self.shell.run(client.dump(d["id"]), lambda got: self.details.__setitem__(key, got), "덤프 결과 조회 실패")

    def go(self, ref: dict[str, Any]) -> None:
        name = str(ref.get("id") or "")
        kind = str(ref.get("kind") or name.partition("_")[2].partition("-")[0])
        if kind in NAMES:
            self.kind = kind
        self.focus = RESULT if name else OPTIONS
        self.q = ""
        self.opts = Menu()
        self.doc.reset()
        if name:
            self.sel[self.kind] = name
            self.want = tuple(str(ref[k]) for k in ("address", "file") if ref.get(k))
            if self.loaded and all(d["id"] != name for d in self.past):
                self.shell.say(f"{name}: 목록에 없는 덤프", "warn", keep=False)

    def typed(self) -> None:
        self.focus = RESULT
        self.doc.reset()

    # ------------------------------------------------------------ 옵션과 명령
    def options(self) -> list[Option]:
        """이 종류의 옵션. 앱의 다른 프로세스는 Android 에서 Frida 로 붙을 때만 고를 수 있다."""
        android = self.status.get("platform") == "android"
        return [*(o for o in OF[self.kind] if android or o.key != "external"), *([PROCESS] if android and self.info().get("method") == "Frida" else []), LIMIT]

    def of(self, o: Option) -> Any:
        """옵션의 값. 지금 쓸 수 없는 옵션은 켜 두었어도 빼고 보낸다."""
        return None if self.closed(o) else self.given.get((self.kind, o.key))

    def closed(self, o: Option) -> str:
        """옵션을 쓸 수 없는 이유."""
        if o.key == "markers" and not self.status.get("markers"):
            return "등록한 값 없음, xraygun values add로 점검 계정 값 등록 필요"
        if (self.kind, o.key) == ("memory", "everything") and not self.given.get(("memory", "save")):
            return "메모리를 파일로 저장할 때만 선택 가능"
        return ""

    def ready(self) -> bool:
        return self.kind != "memory" or any(self.of(o) for o in self.options() if o.key in ("search", "patterns", "save", "markers"))

    def body(self) -> dict[str, Any]:
        return {"kind": self.kind, **{o.key: v for o in self.options() if (v := self.of(o))}}

    def command(self) -> str:
        """같은 일을 하는 명령."""
        out = ["xraygun dump", self.kind]
        for o in self.options():
            v = self.of(o)
            for one in v if isinstance(v, list) else [v] if v else []:
                out += [p for p in (o.cli, "" if one is True else quote(str(one))) if p]
        return " ".join(out)

    def reason(self) -> str:
        """시작할 수 없는 이유."""
        if self.status.get("reason"):
            return str(self.status["reason"])
        if self.busy and self.run["kind"] != self.kind:
            return f"{NAMES[self.run['kind']]} 덤프 진행 중, 끝난 뒤 시작 가능"
        return "" if self.ready() else "찾을 값이나 저장 선택 필요"

    def start(self) -> None:
        """덤프 시작. 진행 중이면 중단."""
        sh, kind = self.shell, self.kind
        if self.busy and self.run["kind"] == kind:
            if self.run["state"] == "stopping":
                return sh.say("중단하는 중, 기기의 응답 대기", keep=False)
            return sh.run(sh.client.cancel_dump(), lambda _: sh.say("덤프 중단 요청"), "덤프 중단 실패")
        if self.reason():
            return sh.say(self.reason(), "warn", keep=False)
        self.refused.pop(kind, None)

        def begun(answer: dict[str, Any]) -> None:
            self.state.dumps = answer
            self.sel.pop(kind, None)                                     # 끝나면 새 결과를 보임
            self.doc.reset()
            sh.say(f"{NAMES[kind]} 덤프 시작")
            self.update({"dumps"})
        sh.run(sh.client.start_dump(**self.body()), begun, lambda why: self.refused.__setitem__(kind, why))

    def use(self, row: tuple[Option | None, int]) -> None:
        """옵션 한 줄을 바꾼다."""
        o, n = row
        if o is None:
            return self.start()
        if self.closed(o):
            return self.shell.say(self.closed(o), keep=False)
        key = (self.kind, o.key)
        if not o.eg:
            self.given[key] = not self.given.get(key)
            return
        had = self.given.get(key)

        def done(text: str) -> None:
            text = text.strip()
            if o is LIMIT and text and not (text.isdigit() and int(text)):
                return self.shell.say("저장 상한은 1 이상의 숫자", "warn", keep=False)
            if o.many:
                self.given[key] = [t for t in [*(had or [])[:n], text, *(had or [])[n + 1:]] if t]
            else:
                self.given[key] = int(text) if o is LIMIT and text else text
        now = (had or [])[n:n + 1] if o.many else [str(had)] if had else []
        self.shell.ask(o.label, now[0] if now else "", done, "비우면 지움" if now else self.example(o))

    def example(self, o: Option) -> str:
        """값이 없을 때 그 자리에 보일 글."""
        if o is LIMIT:
            return f"기본 {self.info().get('max_mb') or 0:,} MB"
        return f"기본: {o.eg}" if o is PROCESS else "예: App*" if o.key == "names" and self.status.get("platform") == "ios" else f"예: {o.eg}"

    def rows(self) -> list[tuple[Option | None, int]]:
        """옵션 칸의 줄. 값을 여러 개 받는 옵션은 값마다 한 줄이고 끝에 새 값을 적을 줄이 있다. 마지막은 덤프를 시작하는 줄."""
        return [*((o, n) for o in self.options() for n in range(len(self.given.get((self.kind, o.key)) or []) + 1 if o.many else 1)), (None, 0)]

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        d, run = self.status, self.run
        if self.state.dumps is None:
            return [seg("사용 안 함" if self.state.items else "", INK2)]
        if run:
            word, fg = {"running": ("진행 중", HEAD), "stopping": ("중단하는 중", HEAD), "done": ("완료", INK), "failed": ("실패", FAIL), "cancelled": ("중단함", INK)}.get(str(run.get("state")), (str(run.get("state") or ""), INK))
            return [seg(f"{NAMES.get(str(run.get('kind')), run.get('label') or run.get('kind'))} 덤프 {word}", fg)]
        if self.past:
            return [seg(f"최근 {NAMES[self.past[0]['kind']]} {when(self.past[0])}")]
        if not d.get("available"):
            return [seg(str(d.get("reason") or "사용 불가").split(" → ")[0], INK2)]
        return [seg("덤프 없음" if self.loaded else "진행 중인 덤프 없음", INK2)]

    def keys(self) -> list[tuple[str, str]]:
        if not self.kind:
            return []
        mine = self.busy and self.run["kind"] == self.kind
        go = [("d", "덤프 중단" if mine else "덤프 시작")] if mine or not self.reason() else []
        more = [*([("[ ]", "이전, 다음 결과")] if len(self.history()) > 1 else []), *([("o", "지난 덤프")] if self.past else [])]
        if self.focus == KINDS:
            return [("Enter", "옵션으로"), *go, ("y", "명령 복사"), *more]
        if self.focus == OPTIONS:
            o, n = self.rows()[min(self.opts.at, len(self.rows()) - 1)]
            enter = ("Enter", "값 쓰기") if o and o.eg else ("Space", "바꾸기" if self.small else "켜기, 끄기")
            return [*([enter] if o else []), *go, ("y", "명령 복사")]
        link = self.doc.link()
        item = link.data if link else None
        return [*([("Enter", link.label)] if link else self.doc.hint()), ("y", f"{item.what} 복사" if item and item.copy else "명령 복사"), ("/", "찾기"), *more, *go]

    def help(self) -> list[tuple[str, str]]:
        return [("d", "덤프 시작, 진행 중에는 중단"), ("Space", "고른 옵션 켜기, 끄기"), ("Enter", "옵션 값 쓰기, 결과에서는 이어진 자리 열기"), ("[ ]", "이전, 다음 결과"), ("o", "모든 종류의 지난 덤프에서 고르기"), ("r", "지난 덤프 목록 다시 읽기"),
                ("y", "같은 작업의 명령 복사, 결과에서는 고른 값이나 경로")]

    def commands(self) -> list[Choice]:
        if not self.kind:
            return []
        mine = self.busy and self.run["kind"] == self.kind
        return [Choice("덤프 중단" if mine else "덤프 시작", NAMES[self.kind], self.start, f"dump {self.kind}"), Choice("같은 작업의 명령 복사", self.command(), lambda: self.shell.copy(self.command(), "명령")),
                Choice("지난 덤프", f"{len(self.past)}개", self.browse), Choice("지난 덤프 목록 다시 읽기", "명령줄에서 만든 덤프도 표시", self.reload),
                *(Choice(f"덤프: {NAMES[k['kind']]}", DUMPS[k["kind"]], lambda k=k: self.go({"kind": k["kind"]}), f"dump {k['kind']}") for k in self.kinds())]

    def picked(self) -> tuple[str, str] | None:
        if not self.kind:
            return None
        link = self.doc.link() if self.focus == RESULT else None
        item = link.data if link else None
        return (item.copy, item.what) if item and item.copy else (self.command(), "명령")

    def on(self, key: str) -> bool:
        if not self.kind:
            return False
        if key == "d":
            self.start()
        elif key == "o":
            self.browse()
        elif key == "r":
            self.reload()
        elif key in ("[", "]"):
            self.turn(1 if key == "[" else -1)
        elif key == "escape":
            self.focus = max(0, self.focus - 1)
        elif self.focus == OPTIONS and key in ("enter", "space"):
            self.use(self.rows()[min(self.opts.at, len(self.rows()) - 1)])
        elif self.focus == OPTIONS:
            return self.opts.move(key)
        elif self.focus == RESULT:
            return self.doc.on(key)
        elif key in ("enter", "right"):
            self.focus = OPTIONS
        elif self.menu.move(key):
            self.choose(self.kinds()[self.menu.at]["kind"])
        else:
            return False
        return True

    def choose(self, kind: str) -> None:
        if kind != self.kind:
            self.kind, self.opts, self.want = kind, Menu(), ()
            self.doc.reset()

    def turn(self, d: int) -> None:
        """이전(+1), 다음(-1) 결과."""
        found = self.history()
        if len(found) < 2:
            return self.shell.say("다른 결과 없음", keep=False)
        at = max(0, min(found.index(self.current()) + d, len(found) - 1))
        self.sel[self.kind] = found[at]["id"]
        self.doc.reset()

    def reload(self) -> None:
        self.asked.clear()
        self.shell.run(self.shell.client.dumps(), lambda got: (self.listed(got), self.shell.say(f"지난 덤프 {len(self.past)}개", keep=False)), "덤프 목록 조회 실패")

    def browse(self) -> None:
        if not self.past:
            return self.shell.say("지난 덤프 없음", keep=False)
        self.shell.pick("지난 덤프", [Choice(f"{NAMES[d['kind']]} {when(d)}", ", ".join([*facts(d), outcome(d)[0]]), lambda d=d: self.go({"id": d["id"]})) for d in self.past])

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        if not self.kind:
            self.focus = KINDS
            return [(RESULT, lambda c, x, y, w, h: self.panel(c, x, y, w, h, "결과"), 0, 0, w, h)]
        self.fetch()
        top = max(5, min(len(self.rows()) + len(self.under(w - 2)) + 2, h - 9))
        return [(OPTIONS, self.settings, 0, 0, w, top), (RESULT, self.result, 0, top, w, h - top)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        if self.kind:
            return self.types(c, x, y, w, h)
        x, y, w, h = self.panel(c, x, y, w, h, self.title, "", KINDS)
        old = bool(self.state.items) and self.state.dumps is None
        nothing(c, x, y, w, "덤프할 수 없는 서버" if old else "서버의 자료를 기다리는 중", ["덤프 기능이 없는 버전의 서버에 접속함" if old else self.shell.problem()])

    def types(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        x, y, w, h = self.panel(c, x, y, w, h, self.title, "", KINDS)
        items, last = [], None
        for k in self.kinds():
            group = DUMP_GROUPS[k["kind"] != "files"][0]
            if group != last:
                last = group
                items.append(([([seg(group, HEAD, "", "b")], [seg("Frida 필요" if k["method"] == "Frida" else "Frida 필요 없음", INK2)])], None))
            d = next(iter(self.history(k["kind"])), None)
            mark = seg("진행 중", HEAD, "", "b") if self.busy and self.run["kind"] == k["kind"] else seg(f"최근 {when(d)}" if d["complete"] else "목록 없음", INK2 if d["complete"] else REVIEW) if d else \
                seg("덤프한 적 없음" if self.loaded else "", INK3)
            items.append(([([seg("  " + NAMES[k["kind"]], HEAD)], [mark]), ([seg("  " + fit(DUMPS[k["kind"]], w - 4), INK3)], [])], k["kind"]))
        self.menu.at = [k["kind"] for k in self.kinds()].index(self.kind)
        self.menu.draw(c, x, y, w, h, items, self.focus == KINDS, lambda kind, again: (self.choose(kind), setattr(self, "focus", OPTIONS if again else KINDS)))

    def under(self, w: int) -> list[Line]:
        """옵션 아래의 글: 기기가 없거나 시작할 수 없는 이유와 같은 작업의 명령."""
        device, ok = self.state.device_text()
        out: list[Line] = [[seg(p, fg)] for t, fg in ((str(self.status.get("reason") or "") if self.small else "", REVIEW), ("" if ok else device, FAIL)) if t for p in wrap(t, w - 2)]
        for n, p in enumerate(wrap(self.command(), w - 12)):
            out.append([seg(pad("같은 명령" if not n else "", 9), INK2), seg(" $ " if not n else "   ", INK2, SUB), seg(p + " ", INK, SUB)])
        return out

    def settings(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        x, y, w, h = self.panel(c, x, y, w, h, "옵션", self.state.device_text(short=True)[0], OPTIONS)
        items = []
        for o, n in self.rows():
            if o is None:
                text, live = self.button()
                items.append(([([seg(text, HEAD if live else INK3, "", "b" if live else "")], [seg("d", INK2)] if live else [])], (o, n)))
            elif o.eg:
                v = self.given.get((self.kind, o.key))
                v = v[n] if o.many and n < len(v or []) else "" if o.many or not v else f"{v:,} MB" if o is LIMIT else str(v)
                items.append(([([seg(pad(o.label if not n else "", 12)), seg(tail(v, w - 15) if v else fit(self.example(o) if not n else "하나 더 쓰기", w - 15), HEAD if v else INK3)], [])], (o, n)))
            else:
                on, shut = bool(self.of(o)), bool(self.closed(o))
                right = [seg(f"등록 {self.status.get('markers') or 0}개", INK3)] if o.key == "markers" else []
                items.append(([([seg("[x] " if on else "[ ] ", INK3 if shut else INK), seg(o.label, INK3 if shut else INK)], right)], (o, n)))
        below = self.under(w)
        self.opts.draw(c, x, y, w, min(len(items), h - min(1, len(below))), items, self.focus == OPTIONS, lambda row, again: (setattr(self, "focus", OPTIONS), self.use(row)))
        yy = y + min(len(items), h - min(1, len(below)))
        for n, line in enumerate(below[:y + h - yy]):
            c.segs(x + 1, yy + n, line, x + w - 1)
            c.hit(x, yy + n, w, 1, lambda: self.shell.copy(self.command(), "명령"))

    def button(self) -> tuple[str, bool]:
        """시작 줄의 글과 누를 수 있는지."""
        if self.busy and self.run["kind"] == self.kind:
            return ("중단하는 중", False) if self.run["state"] == "stopping" else ("덤프 중단", True)
        if self.status.get("reason"):
            return "덤프 시작 불가", False
        return (self.reason(), False) if self.reason() else ("덤프 시작", True)

    def result(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        d, found = self.current(), self.history()
        place = f"{len(found)}개 중 {found.index(d) + 1}번째, " if len(found) > 1 else ""
        meta = "" if not d else f"{place}{lines.stamp(d['started'])}, {took(d)}" if d["complete"] and w > 70 else f"{place}{when(d)}"
        x, y, w, h = self.panel(c, x, y, w, h, f"{NAMES[self.kind]} 덤프 결과", meta, RESULT)
        path = str(self.detail().get("path") or "")
        under = 0 if h < 22 or not d else 9 if self.kind == "files" else 7 if self.kind in ("memory", "keychain") else 0
        sheet = self.sheet(w, h, True)
        if under and len(sheet.rows) > h - under:                        # 다 보이지 않으면 표의 값은 한 줄로 줄이고 고른 값을 아래에 모두 보임
            sheet = self.sheet(w, h, False)
        items = [r[4].data for r in sheet.rows if r[4] and r[4].data]
        if not any(i.text or i.path for i in items):
            under = 0
        size = min(len(sheet.rows), h - under)
        self.doc.draw(c, x, y, w, size if under else h, sheet, self.focus == RESULT)
        if self.want and self.detail():
            self.aim(size)
            self.doc.draw(c, x, y, w, size if under else h, sheet, self.focus == RESULT)
        if under:
            link = self.doc.link()
            item = link.data if link and link.data else next(i for i in items if i.text or i.path)
            self.box(c, x, y + size, w, h - size, item)
        if path:
            c.note([seg("저장 위치 ", INK2), seg(tail(path, max(8, w - 14)), INK2)])
            c.hit(x, y + h, w, 1, lambda: self.shell.copy(path, "경로"))

    def aim(self, h: int) -> None:
        """다른 탭이 가리킨 주소나 파일의 줄을 고른다."""
        want, self.want = self.want, ()
        for name in want:
            k = next((k for k, (link, *_) in enumerate(self.doc.links) if link.data and name in link.data.keys), None)
            if k is not None:
                self.doc.at, self.doc.off = k, max(0, self.doc.links[k][1] - h // 3)
                return

    def box(self, c: Canvas, x: int, y: int, w: int, h: int, item: Item) -> None:
        """고른 줄의 값 전체."""
        c.put(x + 1, y, "─" * (w - 2), LINE2)
        e = c.put(x + 2, y + 1, fit(item.name, w // 2), HEAD, "", "b")
        c.put(e + 2, y + 1, fit(item.note, x + w - e - 4), INK2)
        rows = flow(value(item.text, item.spans), w - 5) if item.text else []
        if item.path:
            for name, cell in self.peek(item.path):
                part = flow(value(cell["v"], marks(name, cell)), w - 28)
                rows += [[seg(pad(fit(name, 22) if not n else "", 24), INK2), *line] for n, line in enumerate(part)]
        for k, line in enumerate(rows[:h - 2]):
            if k == h - 3 and len(rows) > h - 2:
                line = [seg("나머지는 Enter로 저장소에서 보기" if item.path else "나머지는 Enter로 보기", INK2)]
            c.segs(x + 2, y + 2 + k, line, x + w - 1)

    # ------------------------------------------------------------ 결과의 글
    def sheet(self, w: int, h: int, whole: bool) -> Sheet:
        d, now, got = Sheet(w, 0), self.current(), self.detail()
        for t in wrap(" ".join(t for t in (ABOUT[self.kind], NEED.get((self.kind, str(self.status.get("platform"))), "")) if t), min(100, w - 4)):
            d.add([seg(" " + t, INK2)], wide=True)
        if h > 20:
            d.add()
        self.going(d, bool(now))
        if not now:
            if not self.busy or self.run["kind"] != self.kind:
                d.add([seg(" " + ("덤프한 적 없음" if self.loaded else "지난 덤프를 가져오는 중"), HEAD, "", "b")], wide=True)
            return d
        text, fg = outcome(now)
        folder = "/".join([*re.split(r"[\\/]", str(got.get("path") or now["id"]))[-3:], ""])
        head: Line = [seg(" " + ", ".join([*self.found(got), *facts(now)]), HEAD, "", "b"), seg(("  " if facts(now) else "") + text, fg)]
        gap = d.w - 2 - width(head) - cell_len(folder)
        for line in [[*head, seg(" " * gap + folder, INK2)]] if gap > 2 else [*([seg(" "), *p] for p in flow([seg(head[0][0][1:], HEAD, "", "b"), head[1]], w - 4)), [seg(" " + folder, INK2)]]:
            d.add(line, wide=True)
        if not got:
            return d
        if not now["complete"]:
            d.add([seg(" 저장한 파일은 폴더에서 확인", INK2)], wide=True)
            return d
        words = [self.q.strip().lower()] if self.q.strip() else []
        before = len(d.rows)
        {"memory": self.memory, "keychain": self.keychain}.get(self.kind, lambda *_: None)(d, got, words, whole)
        self.files(d, got, words)
        if words and len(d.rows) == before:
            d.add([seg(f" {self.q}: 맞는 줄 없음", HEAD, "", "b")], wide=True)
        self.missing(d, got, words)
        if not words and now["files_total"]:
            self.after(d, got)
        return d

    def going(self, d: Sheet, results: bool) -> None:
        """시작하지 못한 이유, 진행 상태, 마지막 실행이 실패한 이유."""
        why = self.refused.get(self.kind) or self.status.get("reason")
        if why:
            d.add([seg(" "), seg("덤프할 수 없음" if self.status.get("reason") else "시작하지 못함", REVIEW, "", "b")], wide=True)
            for t in wrap(str(why), min(100, d.w - 4)):
                d.add([seg(" " + t)], wide=True)
            d.add()
        run = self.run
        if run.get("kind") != self.kind:
            return
        said = run.get("progress") or []
        if self.busy:
            d.add([seg(" "), seg("중단하는 중" if run["state"] == "stopping" else "진행 중", HEAD, "", "b"), seg(f"  {lines.hms(run['started'])} 시작, {took(run)} 지남", INK2)], wide=True)
        elif run["state"] in OUTCOME and self.current().get("id") in (run.get("dump"), None) or run["state"] in OUTCOME and not run.get("dump"):
            title, fg = OUTCOME[run["state"]]
            d.add([seg(" "), seg(title, fg, "", "b"), seg(f"  {lines.hms(run['finished'])}, {took(run)}" + ("" if run.get("dump") else ", 저장한 파일 없음"), INK2)], wide=True)
            for t in wrap(str(run["error"] or ""), min(100, d.w - 4)) if run["error"] != CANCELLED else []:
                d.add([seg(" " + t)], wide=True)
        else:
            return
        for p in said[-LINES if results else -100:]:
            for n, t in enumerate(wrap(p["msg"], max(20, d.w - 13))):
                d.add([seg(f" {lines.hms(p['ts']) if not n else '':<10}", INK3), seg(t, INK2)], wide=True)
        d.add()

    def found(self, got: dict[str, Any]) -> list[str]:
        """찾은 값의 수."""
        if self.kind == "keychain":
            return [f"항목 {len((got.get('keychain') or {}).get('items') or [])}개"] if got else []
        results, n = (got.get("search") or {}).get("results") or [], (got.get("memory") or {}).get("sensitive_total")
        return [*([f"찾은 곳 {sum(r['total'] for r in results):,}곳"] if results else []), *([f"노출된 값 {n}종"] if n else [])]

    def memory(self, d: Sheet, got: dict[str, Any], words: list[str], whole: bool) -> None:
        """찾는 말이 있는 주소와 저장한 메모리에 남은 값."""
        room, search, groups = d.w - 3, got.get("search") or {}, {}
        for r in search.get("results") or []:
            groups.setdefault(r["search"], []).append(r)
        for label, results in groups.items():
            places = [(r["encoding"], a) for r in results for a in r["addresses"] if self.hit(words, label, a["address"], a["mapping"], REGION_KO.get(a["region"], ""))]
            total = sum(r["total"] for r in results)
            if words and not places:
                continue
            d.add()
            shown = sum(len(r["addresses"]) for r in results)
            count = ", ".join(f"{r['encoding']} {r['total']:,}곳" + (" 이상" if r["truncated"] else "") for r in results if r["total"]) or "찾지 못함"
            for n, p in enumerate(wrap(f"{label}  {count}" + (f", 앞의 {shown}곳" if shown < total else ""), room)):
                d.add([seg(" " + p, INK if total else INK2, "", "b" if total else "")], wide=True)
            if places:
                d.table([("메모리 구역", 12), ("주소", 16), ("형식", 8), ("구역 이름", 0)],
                        [([gray(REGION_KO.get(a["region"], a["region"])), a["address"], gray(kind), gray(a["mapping"] or "-")], self.copying(a["address"], "주소", f"{REGION_KO.get(a['region'], a['region'])}, {kind}, {a['mapping'] or '이름 없는 구역'}")) for kind, a in places])
        if search.get("failed_total"):
            d.add([seg(f" 읽지 못해 찾지 못한 구역 {search['failed_total']}개", REVIEW)], wide=True)
        part = got.get("memory") or {}
        strings = [s for s in part.get("sensitive") or [] if self.hit(words, s["text"], *s["files"])]
        if strings:
            d.add()
            more = f", 앞의 {len(part['sensitive'])}종. 전체는 manifest.json" if part["sensitive_total"] > len(part["sensitive"]) else ""
            d.add([seg(f" 메모리에 남은 노출된 값 {part['sensitive_total']}종{more}", HEAD, "", "b")], wide=True)
            rows = []
            for s in strings:
                kind, text = apart(s["text"])
                spans = exposed(text) or [(0, len(text))]
                item = Item(kind or "값", f"{s['count']}곳, {', '.join(s['files'])}", text, spans, text, keys=(s["text"], text))
                rows.append(([gray(kind or "-"), num(f"{s['count']:,}", 7), value(text, spans, 0 if whole else room - 25)], Link(lambda i=item: self.open(i), "값 자세히", item)))
            d.table([("종류", 12), (rjust("찾은 수", 7), 7), ("값", 0)], rows)

    def keychain(self, d: Sheet, got: dict[str, Any], words: list[str], whole: bool) -> None:
        rows, wide = [], d.w >= 84
        size = d.w - 3 - (14 + 12 + 30 + 6 if wide else 14 + 12 + 4)
        for i in (got.get("keychain") or {}).get("items") or []:
            name = i["account"] or i["tag"] or i["label"]
            if not self.hit(words, name, i["service"], i["value"], i["accessible"]):
                continue
            text = str(i["value"]) if i["value"] is not None else ""
            spans = next((s for n in (i["account"], i["service"], i["label"], i["tag"]) if n and (s := spans_of(n, text))), []) if str(i["accessible"]).startswith("Always") else []
            facts_ = [("종류", i["class"]), ("계정", i["account"]), ("서비스", i["service"]), ("이름표", i["label"]), ("태그", i["tag"]), ("접근 그룹", i["access_group"]), ("접근 가능 시점", i["accessible"]), ("수정 시각", i["modified"])]
            item = Item(name or i["class"], f"서비스 {i['service'] or '-'}, 접근 가능 시점 {i['accessible'] or '-'}", text, spans, text, keys=(name, i["service"]))
            shown = value(text, spans, 0 if whole else size) if text else [seg("인증 필요 또는 값 없음", INK3)]
            rows.append(([gray(name or "-", INK), gray(i["service"] or "-"), shown, *([gray(i["accessible"] or "-")] if wide else [])], Link(lambda i=item, f=facts_: self.open(i, f), "항목 자세히", item)))
        if rows:
            d.add()
            d.table([("계정", 14), ("서비스", 12), ("값", 0 if not wide else size), *([("접근 가능 시점", 30)] if wide else [])], rows)

    def files(self, d: Sheet, got: dict[str, Any], words: list[str]) -> None:
        """저장한 파일. 값이 나온 파일이 앞에 온다."""
        if self.kind == "keychain":
            return
        folder, counts = str(got.get("path") or ""), Counter(f for s in (got.get("memory") or {}).get("sensitive") or [] for f in s["files"])
        kept = {f["path"]: f for s in (self.state.overview or {}).get("stores") or [] for f in s["files"]} if self.kind == "files" else {}
        rows = []
        for f in got.get("files") or []:
            if not self.hit(words, f["file"], f["source"]):
                continue
            path = relative(str(self.status.get("platform")), f["source"])
            n = kept[path]["exposed"] if path in kept else counts[f["file"]]
            where = f.get("address") or ", ".join(f.get("addresses") or [])
            full = f"{folder}{'/' if '/' in folder else os.sep if folder else ''}{f['file'] if '/' in folder else f['file'].replace('/', os.sep)}"
            item = Item(f["file"], ", ".join(t for t in (amount(f["size"]), f"저장소 점검에서 찾은 값 {n}개" if path in kept else "저장소 목록에 없는 파일" if self.kind == "files" else where) if t), copy=full, what="경로",
                        keys=(f["file"], f["source"], *(f.get("addresses") or []), str(f.get("address") or "")), path=path if path in kept else "")
            link = Link(lambda p=path: self.shell.jump({"tab": "stores", "path": p}), "저장소에서 보기", item) if path in kept else Link(lambda i=item, f=f: self.open(i, about(f)), "파일 자세히", item)
            rows.append((n, f, where, link))
        if not rows:
            return
        rows.sort(key=lambda r: -r[0])
        d.add()
        total, listed = got["files_total"], len(got.get("files") or [])
        more = f", 앞의 {listed}개. 전체는 manifest.json" if listed < total else ""
        title, wide = f"저장한 파일 {total:,}개{more}", d.w >= 92
        if self.kind in ("dex", "module"):
            d.add([seg(f" {title}", HEAD, "", "b")], wide=True)
            last = ("클래스", 7) if self.kind == "dex" else ("형태", 20)
            cols = [("파일", 0), (rjust("크기", 9), 9), ("메모리 주소", 14), last, *([("SHA-256 앞부분", 16)] if wide else [])]
            d.table(cols, [([f["file"], num(amount(f["size"]), 9), gray(where or "-"), gray(str(f.get("classes") if self.kind == "dex" and f.get("classes") is not None else f.get("form") or "-")), *([gray(f["sha256"][:16], INK3)] if wide else [])], link)
                            for _, f, where, link in rows])
        else:
            d.add([seg(f" {title}", HEAD, "", "b"), seg("  찾은 값은 저장소 점검의 결과" if kept else "", INK2)], wide=True)
            d.table([("파일", 0), (rjust("크기", 10), 10), (rjust("찾은 값" if self.kind == "files" else "노출된 값", 9), 9)],
                    [([f["file"], num(amount(f["size"]), 10), [seg(f"{n or '-':>9}", INK if n else INK3, "", "b" if n else "")]], link) for n, f, _, link in rows])

    def missing(self, d: Sheet, got: dict[str, Any], words: list[str]) -> None:
        rows = [s for s in got.get("skipped") or [] if self.hit(words, s["source"], s["reason"])]
        absent = [k for k, v in (got.get("roots") or {}).items() if not v.get("present", True)] if not words else []
        if rows:
            d.add()
            n = got["skipped_total"]
            d.add([seg(f" 미수집 {n:,}건" + (f", 앞의 {len(got['skipped'])}건. 전체는 manifest.json" if len(got["skipped"]) < n else ""), REVIEW, "", "b")], wide=True)
            d.table([("대상", max(20, (d.w - 5) * 2 // 5)), ("이유", 0)], [([s["source"], gray(s["reason"])], None) for s in rows])
        if absent:
            d.add()
            d.add([seg(f" 기기에 없는 폴더: {', '.join(absent)}", INK2)], wide=True)

    def after(self, d: Sheet, got: dict[str, Any]) -> None:
        """이어서 할 일: 저장한 코드를 확인하는 명령과 관련된 점검 항목."""
        folder, step = str(got.get("path") or ""), ()
        if self.kind == "dex":
            step = "저장한 DEX를 소스 코드로 풀어 APK에는 없던 코드가 있는지 확인", f"jadx -d dex-src {quote(os.path.join(folder, 'dex'))}"
        elif self.kind == "module" and got.get("files"):
            step = "스택 보호(canary)와 주소 무작위 배치(pic)가 켜져 있는지 확인", f"rabin2 -I {quote(os.path.join(folder, *got['files'][0]['file'].split('/')))}"
        if step:
            d.add()
            d.add([seg(" 다음에 할 일", HEAD, "", "b")], wide=True)
            for t in wrap(step[0], min(100, d.w - 4)):
                d.add([seg(" " + t)], wide=True)
            link = self.copying(step[1], "명령")
            for n, t in enumerate(wrap(step[1], d.w - 8)):
                d.add([seg(" "), seg(" $ " if not n else "   ", INK2, SUB), seg(pad(t, d.w - 8), INK, SUB)], wide=True, link=link)
        i = ITEM.get(self.kind)
        if i in self.state.items:
            item = self.state.items[i]
            now, link = look(self.state.status(item)), Link(lambda: self.shell.jump({"tab": "items", "id": i}), "항목 열기")
            d.add()
            for n, t in enumerate(wrap(str(item.get("headline") or item.get("title") or ""), max(16, d.w - 44))):
                d.add([seg(pad(" 관련 점검 항목" if not n else "", 18), HEAD, "", "b"), seg(pad(i if not n else "", 15), ACCENT), seg(pad(now.name if not n else "", 10), now.fg, "", "b"), seg(t)], wide=True, link=link)

    @staticmethod
    def hit(words: list[str], *texts: Any) -> bool:
        return not words or any(q in str(t or "").lower() for q in words for t in texts)

    def copying(self, text: str, what: str, note: str = "") -> Link:
        return Link(lambda: self.shell.copy(text, what), f"{what} 복사", Item(text, note, copy=text, what=what, keys=(text,)))

    def open(self, item: Item, rows: list[tuple[str, Any]] | None = None) -> None:
        """고른 줄의 내용 전체."""
        def build(w: int) -> Sheet:
            d = Sheet(w, 18)
            if item.text:
                d.name = ("값", HEAD)
                for line in flow(value(item.text, item.spans), d.body):
                    d.add(line)
            for name, text in rows if rows is not None else [("위치", item.note)]:
                if text not in (None, ""):
                    d.name = (name, HEAD)
                    d.text(text)
            return d
        self.shell.view(item.name, build, item.copy, item.what)

    # ------------------------------------------------------------ 저장소와 잇기
    def peek(self, path: str) -> list[tuple[str, dict[str, Any]]]:
        """저장소 점검에서 그 파일에서 찾은 값 (이름, 칸). 처음 볼 때 받아 온다."""
        f = next((f for s in (self.state.overview or {}).get("stores") or [] for f in s["files"] if f["path"] == path), {})
        out: list[tuple[str, dict[str, Any]]] = []
        for t in f.get("tables") or []:
            if not t["exposed"]:
                continue
            key = f"{t['id']} {(self.state.overview or {}).get('rev')}"
            if key not in self.peeks and key not in self.asked:
                self.asked.add(key)
                self.shell.run(self.shell.client.table(t["id"], limit=PEEK, exposed=True), lambda got, key=key, t=t: self.peeks.__setitem__(key, cells(got, t["name"])), "저장소의 값 조회 실패")
            out += self.peeks.get(key) or []
        return out


# ---------------------------------------------------------------- 글
def quote(text: str) -> str:
    """터미널에 붙여 넣을 인자. Windows 는 큰따옴표만 묶는 기호로 읽는다."""
    if os.name != "nt":
        return shlex.quote(text)
    return '"' + text.replace('"', '\\"') + '"' if re.search(r"[^\w@%+=:,./\\*!#-]", text) or not text else text


def gray(text: str, fg: str = INK2) -> Line:
    return [seg(text, fg)]


def rjust(text: str, n: int) -> str:
    return " " * (n - cell_len(text)) + text


def num(text: str, n: int) -> Line:
    return [seg(rjust(text, n), INK3)]


def apart(text: str) -> tuple[str, str]:
    """목록의 '[비밀번호] password=…' 를 종류와 값으로."""
    m = re.match(r"\[([^\]\n]{1,20})\] ", text)
    return (m[1], text[m.end():]) if m else ("", text)


def spans_of(name: str, text: str) -> list[tuple[int, int]]:
    return [(a, b) for a, b, _ in exposure.parts(name, text)[1]]


def marks(name: str, cell: dict[str, Any]) -> list[tuple[int, int]]:
    return spans_of(name.rpartition(".")[2], cell["v"]) or [(0, len(cell["v"]))]


def cells(answer: dict[str, Any], table: str) -> list[tuple[str, dict[str, Any]]]:
    """표의 노출된 칸. 이름과 값으로 된 표는 행 이름을, 나머지는 표와 열 이름을 붙인다."""
    names = [c["name"] for c in answer["cols"]]
    return [(r["cells"][0]["v"] if names[0] in NAMED and k else ".".join(t for t in (table, names[k]) if t), x) for r in answer["rows"] for k, x in enumerate(r["cells"]) if x["x"]]


def about(f: dict[str, Any]) -> list[tuple[str, Any]]:
    """저장한 파일의 기록."""
    return [("원래 자리", f["source"]), ("기기의 경로", f.get("path")), ("크기", f"{f['size']:,} bytes"), ("메모리 주소", f.get("address") or ", ".join(f.get("addresses") or [])),
            ("구역", ", ".join(t for t in (REGION_KO.get(str(f.get("region")), ""), str(f.get("mapping") or "")) if t)), ("클래스", f.get("classes")), ("형태", f.get("form")),
            ("고친 머리글", ", ".join(map(str, f.get("repaired") or []))), ("읽지 못한 부분", f"{f['missing_bytes']:,} bytes, 0으로 채움" if f.get("missing_bytes") else ""), ("보호 등급", f.get("protection")), ("SHA-256", f["sha256"])]


def when(d: dict[str, Any]) -> str:
    """덤프한 시각. 목록 파일이 없으면 폴더 이름의 시각."""
    if d["complete"]:
        return clock(d["started"])
    try:
        return clock(datetime.strptime(d["id"][:15], "%Y%m%d-%H%M%S").isoformat())
    except ValueError:
        return d["id"][:15]


def took(d: dict[str, Any]) -> str:
    """걸린 시간. 끝나지 않았으면 지금까지."""
    try:
        a = datetime.fromisoformat(d["started"])
        n = int(((datetime.fromisoformat(d["finished"]) if d.get("finished") else datetime.now(a.tzinfo)) - a).total_seconds())
    except (TypeError, ValueError, KeyError):
        return "시간 모름"
    return f"{n // 60}분 {n % 60}초" if n >= 60 else f"{max(0, n)}초"


def facts(d: dict[str, Any]) -> list[str]:
    if not d["complete"]:
        return []
    return [*([f"파일 {d['files_total']:,}개", amount(d["total_bytes"])] if d["files_total"] else ["저장한 파일 없음"]), *([f"미수집 {d['skipped_total']:,}건"] if d["skipped_total"] else [])]


def outcome(d: dict[str, Any]) -> tuple[str, str]:
    if not d["complete"]:
        return "목록 없음, 다른 곳에서 진행 중이거나 강제로 끝난 덤프", REVIEW
    return (f"일부 저장: {d['error']}", REVIEW) if d["error"] else ("완료", PASS)
