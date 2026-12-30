"""후킹 탭. 왼쪽 열은 스크립트, 오른쪽 위는 앱이 부른 기능, 아래는 고른 호출의 내용(넘긴 값, 부른 위치).

이벤트는 셸이 쌓아 둔 것(state.hook_events)과 이 탭이 서버에 더 물어 받은 것(older)을 합쳐 최근 순으로 보인다. 같은 호출이 반복되면 서버는 횟수만
올리고 이벤트를 다시 보내지 않으므로, 탭이 열려 있는 동안 횟수가 바뀌면 몇 초에 한 번 다시 받는다.
"""
from __future__ import annotations

import re
import time
from collections import Counter
from typing import Any, Iterable

from rich.cells import cell_len

from ... import exposure
from ...client import ServerError
from ...hooks.scripts import lint_source_rules, parse_header
from ...report import DETACH_REASON_KO, ORIGIN_KO, SCRIPT_MODE_KO
from .. import lines
from ..names import brief, hook_tag, hook_tags, script_name
from ..overlays import Choice
from ..theme import ACCENT, FAIL, HEAD, INK, INK2, INK3, REVIEW, look
from ..widgets import Canvas, Doc, Line, Link, Menu, Sheet, Tab, clean, exposed, fit, flow, grid, head, pad, seg, tail, value, width, wrap
from .base import Page
from .feed import compact, item_rows, nothing, open_item, pin, pinned, text_view, when, windowed

FETCH = 1000              # 한 번에 물어볼 이벤트 수 (서버의 상한)
KEEP = 4000               # 받아 둘 호출 수, 그 밖의 이벤트 수
AGAIN = 5.0               # 횟수를 다시 물어보는 간격(초)
SKEW = 2000               # 이보다 큰 기기와 PC 의 시각 차이(ms)는 알림
CALLS = frozenset({"evidence", "finding", "verdict"})
KINDS: tuple[tuple[str, frozenset[str] | None], ...] = (
    ("호출", CALLS), ("판정", frozenset({"finding", "verdict"})), ("로그", frozenset({"log"})), ("파일", frozenset({"file"})),
    ("진행", frozenset({"hello", "progress", "summary"})), ("전체", None))
SELF = re.compile(r"(?:settings|webview)=[0-9a-f]+")                      # 웹 화면 스크립트가 맨 앞에 싣는 객체 번호. 넘긴 값이 아님
KEYED = re.compile(r"(?:put|set|add|insert|append)\w*|header")             # 첫 인자가 이름, 둘째 인자가 값인 호출
WORDS = {"loading": "적용 중", "error": "오류", "disabled": "사용 안 함"}      # 그 밖의 적용되지 않은 상태는 "꺼짐"
LINT_KO = {"error": "오류", "warning": "주의", "info": "안내"}
RESTART = "지금까지 받은 호출 목록을 비우고 새 세션으로 시작. 증적 파일은 남음"
PROBE = "실행 중 보호 기능이 있는 앱은 종료될 수 있음. 다른 확인을 끝낸 뒤 실행"
TECHNIQUE = "우회 스크립트를 적용하는 동안 관련 항목의 자동 판정은 보류됨"


def ref_of(e: dict[str, Any]) -> str:
    """이벤트 하나를 가리키는 '세션:번호'. 증적 지정과 근거 표의 링크가 같은 모양을 쓴다."""
    return f"{e.get('session') or ''}:{lines.number(e.get('seq'))}"


def seen_at(e: dict[str, Any]) -> float:
    try:
        return float(e.get("last_ts") or e.get("ts") or 0)
    except (TypeError, ValueError):
        return 0.0


def kind_of(e: dict[str, Any]) -> str:
    return str(e.get("kind") or "evidence")


def times(e: dict[str, Any]) -> int:
    return max(1, lines.number(e.get("count")))


def arguments(e: dict[str, Any]) -> list[tuple[str, tuple[tuple[int, int], ...]]]:
    """넘긴 값마다 (글, 드러난 구간). 이름과 값을 함께 넘기는 호출은 이름을 보고 값을 가린다. 스크립트가 민감하다고 본 복사 값은 이름이 없어도 드러난 값이다."""
    args, out = [compact(a) for a in e.get("args") or []], []
    method = re.split(r"[.\s:\]]", str(e.get("api") or "").rstrip("]"))[-1]
    copied = "sensitive" in (e.get("tags") or [])
    for n, text in enumerate(args):
        before, _, name = args[0].partition("=")
        name = args[0] if n == 1 and KEYED.fullmatch(method) else name if n == 1 and before == "label" else ""
        spans = tuple((a, b) for a, b, _ in exposure.parts(name, text)[1]) if name else ()
        start = len("text=") if text.startswith("text=") else 0
        if not spans and copied and (start or n == 1 and before == "label") and exposure.readable(text[start:]):
            spans = ((start, len(text)),)
        out.append((text, spans or exposed(text)))
    return out


def told(e: dict[str, Any]) -> tuple[str, list[tuple[str, tuple[tuple[int, int], ...]]]]:
    """목록의 (불린 기능, 넘긴 값). 호출이 아닌 이벤트는 종류와 내용을 같은 칸에 적는다."""
    kind, extra = str(e.get("kind") or "evidence"), e.get("extra") if isinstance(e.get("extra"), dict) else {}
    if kind in ("finding", "verdict"):
        return f"스크립트 판정: {look(str(e.get('status') or 'review')).name}", [plain(e.get("summary"))]
    if kind == "log":
        return f"로그: {lines.LEVEL_KO.get(str(e.get('level') or 'info'), str(e.get('level')))}", [plain(e.get("msg"))]
    if kind == "file":
        return "저장한 파일", [plain(e.get("name") or "-"), *([plain(extra["note"])] if extra.get("note") else [])]
    if kind == "progress":
        failed = lines.number(extra.get("failed"))
        return "적용 진행", [plain(f"{extra.get('phase') or '-'}, 함수 {lines.number(extra.get('hooked'))}개" + (f", 실패 {failed}개" if failed else ""))]
    if kind == "hello":
        return "스크립트 시작", [plain(f"Frida {extra.get('fridaVersion') or '-'}, pid {extra.get('pid') or '-'}, {extra.get('arch') or '-'}")]
    if kind == "summary":
        return "이벤트 생략", [plain(f"한 번에 보낼 수 있는 수를 넘어 {lines.number(e.get('dropped'))}건 생략")]
    return str(e.get("api") or "send"), arguments(e)


def plain(text: Any) -> tuple[str, tuple[tuple[int, int], ...]]:
    return str(text or ""), exposed(str(text or ""))


def short_api(api: str, w: int) -> str:
    """칸에 들어가는 만큼만: 전체, 클래스와 함수, 함수."""
    if api.startswith(("-[", "+[")):
        return fit(api, w)
    cls, _, fn = api.rpartition(".")
    return next((t for t in (api, f"{cls.split('.')[-1]}.{fn}" if cls else fn, fn) if cell_len(clean(t)) <= w), tail(fn, w))


class Hooks(Page):
    title = "후킹"
    panes = 3
    find = "함수, 값, 코드 찾기"
    stay = ("script", "kind", "at", "open", "folded", "menu", "list", "doc", "held")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.script, self.kind, self.at, self.focus = "", 0, "", 1       # at: 고른 이벤트의 '세션:번호'. 비어 있으면 가장 최근 것을 따라감
        self.open = self.folded = False                                  # 호출 없음 묶음을 펼침, 그 줄을 고름
        self.menu, self.list, self.doc = Menu(), Menu(), Doc()
        self.older: dict[str, dict[str, Any]] = {}
        self.held: list[dict[str, Any]] | None = None                    # 멈춘 동안 보일 목록
        self.issues: dict[str, list[dict[str, Any]]] = {}                # 서버가 적용을 거부하며 알려 준 문제
        self.sid, self.rev, self.counted, self.asked = "", 0, -1, 0.0
        self.made: dict[str, tuple[Any, Any]] = {}
        self.texts: dict[int, tuple[Any, str]] = {}

    # ------------------------------------------------------------ 자료
    @property
    def hooks(self) -> dict[str, Any]:
        return self.state.hooks or {}

    def mount(self) -> None:
        self.update({"snapshot"})

    def update(self, changes: set[str]) -> None:
        if changes & {"snapshot", "hooks", "hook_events"}:
            sid = str(self.hooks.get("session_id") or "")
            if sid and self.sid and sid != self.sid:                     # 새 세션: 이전 세션의 호출은 증적 파일에만 남음
                self.older, self.held, self.at = {}, None, ""
            self.sid = sid or self.sid
            self.rev += 1
        self.refresh()

    def refresh(self) -> None:
        """서버가 센 호출 수가 바뀌었으면 최근 이벤트를 다시 받는다."""
        counts, now = self.hooks.get("counts"), time.monotonic()
        n = lines.number(counts.get("evidence")) if isinstance(counts, dict) else 0
        if self.state.hooks is None or n == self.counted or now - self.asked < AGAIN or self.shell.page is not self:
            return
        self.counted, self.asked = n, now
        self.fetch()

    def fetch(self, script: str = "") -> None:
        self.shell.run(self.read(script), self.take, "후킹 이벤트 조회 실패")

    async def read(self, script: str) -> list[Any]:
        """최근 이벤트. 로그와 진행 기록에 밀려 다 오지 않았으면 호출과 판정을 따로 물어, 호출이 있는 스크립트를 없다고 보이지 않게 한다."""
        client = self.shell.client
        got = (await client.hook_events(limit=FETCH, **({"script": script} if script else {})) or {}).get("events") or []
        if len(got) >= FETCH:
            for kind in sorted(CALLS):
                got = [*got, *((await client.request("GET", "/api/hooks/events", kind=kind, script=script or None, limit=FETCH) or {}).get("events") or [])]
        return got

    def take(self, got: list[Any]) -> None:
        """받은 이벤트를 합친다. 오래 켜 두면 끝없이 늘어나므로 호출과 나머지에서 최근 것만 남긴다."""
        have = {**self.older, **{ref_of(e): e for e in got if isinstance(e, dict)}}
        if len(have) > KEEP:
            newest = sorted(have.items(), key=lambda x: seen_at(x[1]), reverse=True)
            have = dict([x for x in newest if kind_of(x[1]) in CALLS][:KEEP] + [x for x in newest if kind_of(x[1]) not in CALLS][:KEEP])
        self.older = have
        self.rev += 1

    def kept(self, name: str, key: Any, make: Any) -> Any:
        """자료가 그대로면 다시 만들지 않는다. 목록은 한 번 그릴 때 여러 번 쓰인다."""
        old = self.made.get(name)
        if old is None or old[0] != key:
            old = key, make()
            self.made = {**self.made, name: old}
        return old[1]

    def fresh(self) -> list[dict[str, Any]]:
        """지금까지 받은 이벤트, 최근 순. 두 번 받은 이벤트는 횟수가 큰 쪽이 나중 것이다."""
        def make() -> list[dict[str, Any]]:
            best: dict[str, dict[str, Any]] = {}
            for e in [*self.older.values(), *self.state.hook_events]:
                key = ref_of(e) if e.get("seq") else f"{id(e)}"
                if key not in best or times(e) >= times(best[key]):
                    best[key] = e
            return sorted(best.values(), key=lambda e: (seen_at(e), lines.number(e.get("seq"))), reverse=True)
        return self.kept("fresh", self.rev, make)

    def rows(self) -> list[dict[str, Any]]:
        return self.fresh() if self.held is None else self.held

    def of_kind(self) -> list[dict[str, Any]]:
        kinds = KINDS[self.kind][1]
        return self.kept("kind", (self.rev, self.kind, id(self.held)), lambda: [e for e in self.rows() if kinds is None or kind_of(e) in kinds])

    def seen(self) -> Counter:
        """스크립트마다 지금 종류의 이벤트 수."""
        return self.kept("seen", (self.rev, self.kind, id(self.held)), lambda: Counter(str(e.get("script") or "") for e in self.of_kind()))

    def text(self, e: dict[str, Any]) -> str:
        """찾기 대상 글: 함수, 넘긴 값, 돌려준 값, 부른 위치, 스크립트와 태그의 두 이름, 항목, 글."""
        old = self.texts.get(id(e))
        if old is None or old[0] is not e:
            tags = [str(t) for t in e.get("tags") or []]
            parts = [e.get("api"), *map(compact, e.get("args") or []), e.get("ret"), *map(str, e.get("backtrace") or []), e.get("script"), script_name(e.get("script")), *tags,
                     *(hook_tag(t)[0] for t in tags), e.get("item"), *map(str, e.get("items") or []), e.get("summary"), e.get("msg"), e.get("name"), e.get("module"), e.get("test")]
            old = self.texts[id(e)] = e, clean(" ".join(str(p) for p in parts if p)).lower()
        return old[1]

    def calls(self) -> list[dict[str, Any]]:
        q = self.q.lower().split()
        return self.kept("calls", (self.rev, self.kind, id(self.held), self.script, self.q), lambda: [
            e for e in self.of_kind() if (not self.script or str(e.get("script") or "") == self.script) and all(p in self.text(e) for p in q)])

    def event(self) -> dict[str, Any] | None:
        calls = self.calls()
        return next((e for e in calls if ref_of(e) == self.at), None) or (calls[0] if calls else None)

    def scripts(self) -> list[dict[str, Any]]:
        return [s for s in self.hooks.get("scripts") or [] if isinstance(s, dict) and s.get("name")]

    def one(self, name: str) -> dict[str, Any] | None:
        return next((s for s in self.scripts() if s["name"] == name), None)

    @staticmethod
    def broken(s: dict[str, Any]) -> bool:
        return s.get("state") == "error" or lines.number((s.get("lint") or {}).get("errors")) > 0

    def nodes(self) -> list[tuple[str, dict[str, Any] | None]]:
        """모든 스크립트(빈 이름), 문제가 있거나 호출이 있는 스크립트, 호출 없음 묶음('-')과 그 안의 것."""
        seen = self.seen()
        order = sorted(self.scripts(), key=lambda s: (not self.broken(s), -seen[s["name"]], script_name(s["name"])))
        busy = [s for s in order if seen[s["name"]] or self.broken(s)]
        idle = [s for s in order if s not in busy]
        return [("", None), *((s["name"], s) for s in busy), *([("-", None)] if idle else []), *(((s["name"], s) for s in idle) if self.open else [])]

    # ------------------------------------------------------------ 옮기기
    def choose(self, name: str) -> None:
        """스크립트를 고른다. 서버에 이 스크립트의 이벤트가 더 있으면 가져온다."""
        self.script, self.at, self.folded = name, "", False
        self.doc.reset()
        s = self.one(name)
        if s and self.held is None and lines.number(s.get("events")) > sum(str(e.get("script")) == name for e in self.fresh()):
            self.fetch(name)

    def select(self, e: dict[str, Any], pane: int) -> None:
        self.at, self.focus = ref_of(e), pane
        self.doc.reset()

    def show(self, kind: int) -> None:
        self.kind, self.at = kind % len(KINDS), ""
        self.doc.reset()

    def typed(self) -> None:
        self.script, self.folded, self.focus, self.at = "", False, 1, ""
        self.doc.reset()

    def go(self, ref: dict[str, Any]) -> None:
        """근거 표와 지정한 증적에서 넘어옴. 목록에 없는 이벤트는 번호로 물어본다."""
        at = str(ref.get("ref") or "")
        self.script, self.q, self.folded, self.held, self.focus = str(ref.get("script") or ""), "", False, None, 1
        self.doc.reset()
        if not at:
            return
        session, _, seq = at.rpartition(":")
        self.at = at

        def reveal() -> bool:
            e = next((e for e in self.fresh() if ref_of(e) == at), None)
            kinds = KINDS[self.kind][1]
            if e and kinds is not None and str(e.get("kind") or "evidence") not in kinds:
                self.kind = len(KINDS) - 1
            return e is not None

        def look_up(answer: Any) -> None:
            self.take(answer)
            if not reveal():
                self.shell.say(f"후킹 이벤트 {at}: 지금 목록에 없음. 이전 세션의 기록은 증적 폴더 hooks/{session}에 있음", "warn", keep=False)
        if not reveal():
            n = lines.number(seq)
            if self.state.hooks is None or not n or session and session != self.sid:
                look_up({})
            else:
                self.shell.run(self.shell.client.hook_events(since=n - 1, limit=1), look_up, "후킹 이벤트 조회 실패")

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        h = self.hooks
        if self.state.hooks is None:
            return [seg("사용 안 함", INK2)]
        state = str(h.get("state") or "idle")
        text = [seg(lines.hook_state(h), FAIL if state == "error" else HEAD if state == "attached" else INK2)]
        return [*text, seg(f", 스크립트 {lines.hook_scripts(h)[0]}개") if state == "attached" else seg(""), seg(", 우회 적용 중" if h.get("bypass_active") else "", HEAD)]

    def link_state(self) -> Line:
        """아래 테두리에 적을 연결 상태."""
        h = self.hooks
        if self.state.hooks is None:
            return []
        extra = "우회 적용 중" if h.get("bypass_active") else f"pid {h['pid']}" if h.get("pid") and self.attached() else ""
        return [seg(lines.hook_state(h), FAIL if h.get("state") == "error" else INK), *([seg(f", {extra}", HEAD if h.get("bypass_active") else INK2)] if extra else [])]

    def keys(self) -> list[tuple[str, str]]:
        if self.state.hooks is None:
            return []
        if self.focus == 0:
            s, turn = self.one(self.script), self.turn(self.one(self.script))
            enter = ("Enter", "접기" if self.open else "펼치기") if self.folded else ("Enter", "호출 보기")
            return [enter, *([("Space", turn)] if turn and not self.folded else []), *([("v", "스크립트 정보")] if s and not self.folded else []), ("a", "부착, 분리")]
        e = self.event()
        about = [*([("i", "점검 항목")] if e and self.items(e) else []), *([("y", "넘긴 값 복사")] if self.picked() else []), *([("p", "증적 지정")] if e and self.can_pin(e) else [])]
        if self.focus == 1:
            return [*([("Enter", "자세히")] if e else []), ("/", "찾기"), ("f", "종류"), ("Space", "이어 보기" if self.held is not None else "멈춤"), *about, ("a", "부착, 분리")]
        link = self.doc.link()
        return [*([("Enter", link.label)] if link else self.doc.hint()), *about]

    def help(self) -> list[tuple[str, str]]:
        return [("a", "부착, 분리, 다시 시작, 후킹 탐지 시험"), ("Space", "스크립트 켜기와 끄기, 호출 목록 멈춤과 이어 보기"), ("v", "스크립트 정보, 검증에서 찾은 문제, 원문"),
                ("f, 좌우 키", "호출, 판정, 로그, 파일, 진행, 전체"), ("i", "점검 항목 열기"), ("y", "넘긴 값 복사"), ("p", "고른 호출을 항목의 증적으로 지정")]

    def commands(self) -> list[Choice]:
        if self.state.hooks is None:
            return []
        e = self.event()
        return [*self.actions(), Choice("후킹 연결 정보", "기기, Frida, 세션, 받은 수", self.session, "hooks status"),
                Choice("호출 목록 이어 보기" if self.held is not None else "호출 목록 멈춤", "새 호출이 와도 목록을 그대로 둠", self.pause),
                *([Choice("증적 지정", "고른 호출을 점검 항목에 붙임", lambda: pin(self.shell, "hook", ref_of(e), self.items(e)), "hooks pin")] if e and self.can_pin(e) else []),
                *(Choice(f"스크립트 {script_name(s['name'])}", s["name"], lambda s=s: self.jump_to(s["name"])) for s in self.scripts())]

    def jump_to(self, name: str) -> None:
        self.focus, self.held = 1, None
        self.choose(name)

    def picked(self) -> tuple[str, str] | None:
        e = self.event()
        values = [text for text, _ in told(e)[1]] if e else []
        return (", ".join(values), "넘긴 값") if any(values) else None

    # ------------------------------------------------------------ 서버에 시키는 일
    def act(self, action: str, name: str | None = None, body: dict[str, Any] | None = None, done: str = "", fail: str = "") -> None:
        """후킹 명령. 상태가 바뀐 알림은 서버의 이벤트로 따로 온다. 검증에서 거부한 스크립트는 문제가 있는 줄을 바로 보인다."""
        async def work() -> None:
            try:
                await self.shell.client.hook_action(action, name, body)
            except ServerError as e:
                if e.issues and name:
                    self.issues = {**self.issues, name: e.issues}
                    self.about(name)
                raise
        self.shell.run(work(), lambda _: done and self.shell.say(done), fail)

    def attached(self) -> bool:
        return self.hooks.get("state") == "attached"

    def actions(self) -> list[Choice]:
        """지금 상태에서 할 수 있는 연결 명령."""
        def start(action: str, mode: str | None, word: str) -> None:
            self.shell.say(f"후킹 {word} 요청함", keep=False)
            self.act(action, body={"mode": mode}, fail=f"후킹 {word} 실패")

        def again(mode: str | None) -> None:
            self.shell.confirm("후킹을 다시 시작할까", RESTART, "다시 시작", lambda: start("restart", mode, "다시 시작"))
        state = str(self.hooks.get("state") or "idle")
        out = []
        if state in ("idle", "detached", "error", "waiting"):
            out += [Choice("부착", "프로젝트 설정의 방식으로", lambda: start("attach", None, "부착"), "hooks attach"),
                    Choice("실행 중인 앱에 부착", "앱을 다시 켜지 않음", lambda: start("attach", "attach", "부착"), "hooks attach --mode attach"),
                    Choice("앱을 새로 켜서 부착", "시작할 때의 호출까지 기록", lambda: start("attach", "spawn", "부착"), "hooks attach --mode spawn")]
        if state != "idle":
            if state not in ("detached", "error"):
                out.append(Choice("분리", "스크립트를 모두 내리고 연결을 끊음", lambda: self.shell.confirm(
                    "후킹을 분리할까", "적용한 스크립트를 모두 내림. 받은 호출과 증적 파일은 남음", "분리", lambda: self.act("detach", fail="후킹 분리 실패")), "hooks detach"))
            out += [Choice("다시 시작", "호출 목록을 비우고 새 세션 시작", lambda: again(None), "hooks restart"),
                    Choice("앱을 새로 켜서 다시 시작", "시작할 때의 호출까지 기록", lambda: again("spawn"), "hooks restart --mode spawn")]
        if state == "attached":
            out.append(Choice("후킹 탐지 시험", "앱이 후킹을 알아채고 막는지 확인", lambda: self.shell.confirm(
                "후킹 탐지 시험을 시작할까", PROBE, "시작", lambda: self.act("probe", done="후킹 탐지 시험 시작", fail="후킹 탐지 시험 실패")), "hooks probe"))
        return [*out, Choice("지난 세션 불러오기", "증적 폴더에 남은 세션의 호출을 목록에 더함", self.bring, "hooks import")]

    def bring(self) -> None:
        def done(text: str) -> None:
            if text.strip():
                self.act("import", body={"session": text.strip()}, done=f"후킹 세션 {text.strip()} 불러옴", fail="세션 불러오기 실패")
                self.counted, self.asked = -1, 0.0
        self.shell.ask("세션 번호", "", done, "hk-날짜-시각-pid, 증적 폴더 hooks 아래의 이름")

    def turn(self, s: dict[str, Any] | None) -> str:
        """이 스크립트에 지금 할 수 있는 일. 서버는 관측 스크립트를 마지막에 적용한 것만 내려 준다 (나머지는 다시 시작으로)."""
        if s is None or not self.attached() or s.get("disabled") or s.get("state") == "loading":
            return ""
        if s.get("state") != "loaded":
            return "켜기"
        last = max((lines.number(x.get("load_seq")) for x in self.scripts() if x.get("state") == "loaded"), default=0)
        return "끄기" if s.get("mode") != "observe" or lines.number(s.get("load_seq")) == last > 0 else ""

    def toggle(self, s: dict[str, Any]) -> None:
        name, korean, turn = s["name"], script_name(s["name"]), self.turn(s)
        if not turn:
            why = s.get("disabled_reason") or "사용 안 함으로 둔 스크립트" if s.get("disabled") else "부착한 뒤 켤 수 있음, a 부착" if not self.attached() else \
                "적용하는 중" if s.get("state") == "loading" else "관측 스크립트는 따로 끌 수 없음, a에서 다시 시작하면 다시 적용"
            return self.shell.say(f"{korean}: {why}", "warn", keep=False)
        action, done = ("load", "켬") if turn == "켜기" else ("unload", "끔")

        def run() -> None:
            self.issues = {k: v for k, v in self.issues.items() if k != name}
            self.act(action, name, done=f"{korean} {done}", fail=f"{korean} {turn} 실패")
        ask = {"probe": PROBE, "technique": TECHNIQUE}.get(str(s.get("mode")), "") if turn == "켜기" else ""
        self.shell.confirm(f"{korean} 스크립트를 켤까", ask, "켜기", run) if ask else run()

    def pause(self) -> None:
        self.held = None if self.held is not None else list(self.fresh())

    def items(self, e: dict[str, Any]) -> list[str]:
        return [str(i) for i in dict.fromkeys([e.get("item"), *(e.get("items") or [])]) if i]

    @staticmethod
    def can_pin(e: dict[str, Any]) -> bool:
        return bool(e.get("session") and e.get("seq"))

    # ------------------------------------------------------------ 키
    def on(self, key: str) -> bool:
        e = self.event()
        if self.state.hooks is None:
            return False
        if key == "a":
            self.shell.pick("후킹 연결", self.actions)
        elif key == "v" and self.one(self.script):
            self.about(self.script)
        elif key == "i" and e:
            open_item(self.shell, self.items(e))
        elif key == "p" and e and self.can_pin(e):
            pin(self.shell, "hook", ref_of(e), self.items(e))
        elif key == "f" or self.focus == 1 and key in ("left", "right"):
            self.show(self.kind + (-1 if key == "left" else 1))
        elif key == "escape":
            if not self.focus:
                return False
            self.focus -= 1
        elif self.focus == 0:
            return self.on_scripts(key)
        elif self.focus == 1 and key == "space":
            self.pause()
        elif self.focus == 1 and key == "enter":
            if e:
                self.select(e, 2)
        elif self.focus == 2:
            return self.doc.on(key)
        else:
            calls = self.calls()
            self.list.at = next((n for n, x in enumerate(calls) if x is e), 0)
            if not self.list.move(key):
                return False
            if calls:
                self.at = ref_of(calls[self.list.at]) if self.list.at else ""       # 맨 위로 올라가면 다시 가장 최근 호출을 따라감
                self.doc.reset()
        return True

    def on_scripts(self, key: str) -> bool:
        nodes = self.nodes()
        s = self.one(self.script)
        if self.folded and key in ("enter", "space", "left", "right"):
            self.open = key == "right" or key != "left" and not self.open
        elif key == "space" and s:
            self.toggle(s)
        elif key in ("enter", "right"):
            self.focus = 1
        else:
            self.menu.at = self.place(nodes)
            if not self.menu.move(key):
                return False
            name = nodes[min(self.menu.at, len(nodes) - 1)][0]
            if name == "-":
                self.folded = True
            else:
                self.choose(name)
        return True

    def place(self, nodes: list[tuple[str, dict[str, Any] | None]]) -> int:
        return next((n for n, (name, _) in enumerate(nodes) if name == ("-" if self.folded else self.script)), 0)

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        low = max(8, h * 2 // 5)
        return [(1, self.draw_calls, 0, 0, w, h - low), (2, self.draw_detail, 0, h - low, w, low)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        on, total = lines.hook_scripts(self.hooks)
        x, y, w, h = self.panel(c, x, y, w, h, self.title, f"{on}/{total}개 켜짐" if total else "", 0)
        if self.state.hooks is None:
            return nothing(c, x, y, w, "후킹 사용 안 함", ["프로젝트 설정의 hooks.enabled 를 켜고 다시 실행"])
        seen, nodes, rows = self.seen(), self.nodes(), []
        for name, s in nodes:
            if s:
                state, n = str(s.get("state") or "pending"), seen[name]
                word = "오류" if self.broken(s) else str(n) if n else "" if state == "loaded" else WORDS.get(state, "꺼짐")
                rows.append(([([seg(script_name(name), INK if state == "loaded" else INK3)], [seg(word, FAIL if word == "오류" else INK2)])], name))
            elif not name:
                rows.append(([([seg("모든 스크립트")], [seg(str(len(self.of_kind())), INK2)])], name))
            else:
                idle = sum(not seen[t["name"]] and not self.broken(t) for t in self.scripts())
                rows.append(([([seg("▾ " if self.open else "▸ ", INK3), seg(f"{KINDS[self.kind][0]} 없음", INK2)], [seg(f"{idle}개", INK2)])], name))
        self.menu.at = self.place(nodes)

        def click(name: str, again: bool) -> None:
            self.focus = 0
            if name == "-":
                self.folded, self.open = True, not self.open
            else:
                self.choose(name)
        self.menu.draw(c, x, y, w, h, rows, self.focus == 0, click)
        c.note(self.link_state())
        c.hit(x, y + h, w - 12, 1, self.session)

    def draw_calls(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        calls, e = self.calls(), self.event()
        meta = script_name(self.script) if self.script else "최근 순"
        if self.held is not None:
            late = len(self.fresh()) - len(self.held)
            meta = f"멈춤, 새 이벤트 {late}건" if late > 0 else "멈춤"
        tabs = [Tab(name, k == self.kind, lambda k=k: self.show(k), len(calls) if k == self.kind else None) for k, (name, _) in enumerate(KINDS)]
        x, y, w, h = self.panel(c, x, y, w, h, tabs, [seg(meta, INK2 if self.held is None else HEAD)], 1)
        note = [seg(f"찾기: {self.q}", HEAD)] if self.q else []
        if not calls:
            c.note(note)
            return self.empty(c, x, y, w)
        cols = [35, 0, 21, 13, -4, 8] if w >= 124 else [31, 0, 14, 13, -4, 8] if w >= 100 else [24, 0, 14, 0, -4, 8] if w >= 76 else [23, 0, 12, 0, 0, 0]     # 좁으면 시각을 빼고 넘긴 값에
        cols[1] = w - 2 - sum(abs(n) + 2 for n in cols if n)
        c.segs(x + 1, y, head(["불린 기능", "넘긴 값", "주의할 점", "점검 항목", "횟수", "시각"], cols)[0][0][0], x + w - 1)

        def row(r: dict[str, Any]) -> tuple[Line, Line]:
            api, values = told(r)
            line: Line = []
            name = f"{api.rpartition('.')[2]}="                          # "setX=true" 처럼 함수 이름을 되풀이하는 값은 이름을 빼고 적음
            for n, (text, spans) in enumerate([v for v in values if not SELF.fullmatch(v[0])] or values):
                if text.startswith(name):
                    text, spans = text[len(name):], tuple((max(0, a - len(name)), b - len(name)) for a, b in spans if b > len(name))
                left = cols[1] - width(line) - (2 if n else 0)
                if left > 4:
                    line += ([seg(", ", INK3)] if n else []) + value(text, spans, left, fg=INK2)
            tag, tone = next(iter(hook_tags(r.get("tags") or [])), ("", INK3))
            items = self.items(r)
            fg = look(str(r.get("status") or "review")).fg if r.get("kind") in ("finding", "verdict") else INK
            named = short_api(api, cols[0]) if kind_of(r) == "evidence" else fit(api, cols[0])
            return grid([[seg(named, fg)], line, [seg(fit(brief(tag, cols[2]), cols[2]), tone)], [seg(items[0] if items else "", INK2)],
                         [seg(times(r), INK2)], [seg(lines.hms_epoch(r.get("last_ts") or r.get("ts")), INK3)]], cols)[0]
        self.list.at = next((n for n, r in enumerate(calls) if r is e), 0)
        self.list.draw(c, x, y + 1, w, h - 1, windowed(calls, self.list.at, h, row), self.focus == 1, lambda r, again: self.select(r, 2 if again else 1))
        c.count(f"{self.list.at + 1:,} / {len(calls):,}")
        c.note(note)

    def empty(self, c: Canvas, x: int, y: int, w: int) -> None:
        """이벤트가 없는 이유와 다음에 할 일."""
        if self.q:
            return nothing(c, x, y, w, "맞는 호출 없음", ["찾는 말을 바꾸거나 Esc 로 지우기"])
        if self.of_kind() or self.fresh():
            return nothing(c, x, y, w, f"이 스크립트의 {KINDS[self.kind][0]} 없음" if self.script else f"{KINDS[self.kind][0]} 이벤트 없음", ["f 로 다른 종류 보기"])
        title, _, about = lines.hooks_empty(self.state.hooks).partition(" → ")
        nothing(c, x, y, w, title, [about] if about else [])

    def draw_detail(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        if self.focus == 0 and not self.small:                           # 스크립트를 고르는 동안에는 그 스크립트의 설명
            s = self.one(self.script)
            x, y, w, h = self.panel(c, x, y, w, h, script_name(s["name"]) if s else "연결", "스크립트 정보" if s else "", 2)
            return Doc().draw(c, x, y, w, h, self.script_sheet(s, w) if s else self.session_sheet(w), False)
        e = self.event()
        again = f", 같은 호출 {times(e)}회" if e and times(e) > 1 else ""
        x, y, w, h = self.panel(c, x, y, w, h, script_name(e.get("script")) if e else "호출 내용", f"{lines.hms_epoch(e.get('ts'))}{again}" if e else "", 2)
        if e:
            self.doc.draw(c, x, y, w, h, self.event_sheet(e, w), self.focus == 2)

    def event_sheet(self, e: dict[str, Any], w: int) -> Sheet:
        d, kind, extra = Sheet(w, 14), str(e.get("kind") or "evidence"), e.get("extra") if isinstance(e.get("extra"), dict) else {}
        api, values = told(e)
        d.name = ("불린 기능" if kind == "evidence" else "내용", HEAD)
        d.text(api, deco="b")
        if e.get("api") and kind != "evidence":
            d.text(e["api"])
        if values:
            d.name = ("넘긴 값", HEAD) if kind == "evidence" else None
        many = kind == "evidence" and len(values) > 1
        for n, (text, spans) in enumerate(values, 1):
            for k, part in enumerate(flow(value(text, spans), d.body - 3 * many) or [[]]):
                d.add([seg((f"{n}  " if not k else "   ") if many else "", INK3), *part])
        if e.get("ret") not in (None, ""):
            d.name = ("돌려준 값", HEAD)
            d.text(compact(e["ret"]), mark=True)
        if e.get("path"):
            path = str(e["path"])
            d.name = ("증적 파일", HEAD)
            d.text(path, ACCENT, link=Link(lambda: self.open_file(path), "파일 열기"))
        if e.get("tags"):
            d.name = ("주의할 점", HEAD)
            for part in flow([part for n, (name, tone) in enumerate(hook_tags(e["tags"])) for part in ([seg(", ", INK3)] if n else []) + [seg(name, tone)]], d.body):
                d.add(part)
        items = self.items(e)
        if items:
            d.name = ("점검 항목", HEAD)
            if not item_rows(d, self.shell, items):
                d.text(", ".join(items), INK2)
        self.places(d, e, extra)
        d.name = ("스크립트", HEAD)
        d.text(str(e.get("script") or "-"), INK2, link=Link(lambda: self.about(str(e.get("script"))), "스크립트 정보") if self.one(str(e.get("script"))) else None)
        about = str((self.one(str(e.get("script"))) or {}).get("description") or "")
        if about:
            d.name = ("감시하는 함수", HEAD)
            d.text(about, INK2)
        rest = {k: v for k, v in extra.items() if k not in ("callers", "note", "app_frame", "bridges", "restored_count") and v not in (None, "", [], {})}
        if e.get("module"):
            rest["module"] = e["module"]
        if rest:
            d.name = ("그 밖의 기록", HEAD)
            for k, v in rest.items():
                d.line([seg(f"{k}: ", INK3), seg(compact(v))], 2, mark=True)
        d.name = ("기록", HEAD)
        d.text(f"{ref_of(e)}{', 지난 세션에서 불러옴' if e.get('restored') else ''}{', 시험 ' + str(e['test']) if e.get('test') else ''}", INK2)
        got = pinned(self.shell, "hook", ref_of(e))
        if got:
            d.name = ("지정한 증적", HEAD)
            d.text(", ".join(got))
        return d

    def places(self, d: Sheet, e: dict[str, Any], extra: dict[str, Any]) -> None:
        """부른 위치. 앱 패키지 이름은 줄마다 되풀이되므로 뺀다."""
        frames = [str(f).removeprefix("at ") for f in e.get("backtrace") or []]
        if not frames:
            return
        d.name = ("부른 위치", HEAD)
        prefix = f"{self.state.package}."
        own = extra.get("app_frame")
        for n, f in enumerate(frames):
            shown = f.removeprefix(prefix) if self.state.package else f
            for k, p in enumerate(wrap(shown, d.body - 4)):
                d.add([seg(f"{n + 1:<3} " if not k else "    ", INK3), seg(p, INK if shown != f or n == own else INK2)])
        d.add([seg("    1번이 직접 부른 코드", INK3)])
        for f in extra.get("callers") or []:
            for k, p in enumerate(wrap(str(f).removeprefix("at ").removeprefix(prefix), d.body - 4)):
                d.add([seg("또  " if not k else "    ", INK3), seg(p)])

    # ------------------------------------------------------------ 창
    def open_file(self, path: str) -> None:
        """후킹 스크립트가 저장한 증적 파일."""
        def show(data: bytes) -> None:
            text = data.decode("utf-8", "replace")
            if "\0" in text:
                return self.shell.say(f"글이 아닌 파일 ({len(data):,} bytes): {path}", keep=False)
            text_view(self.shell, path.rpartition("/")[2], text)
        self.shell.run(self.shell.client.evidence(path), show, "증적 파일 열기 실패")

    def session(self) -> None:
        if self.state.hooks is not None:
            self.shell.view("후킹 연결 정보", self.session_sheet)

    def session_sheet(self, w: int) -> Sheet:
        """연결, 세션, 받은 수."""
        h, d = self.hooks, Sheet(w, 14)
        dev, f, counts = h.get("device") or {}, h.get("frida") or {}, h.get("counts") or {}

        def row(name: str, text: Any, fg: str = INK) -> None:
            if text not in (None, ""):
                d.name = (name, HEAD)
                d.text(text, fg)
        state = str(h.get("state") or "idle")
        row("상태", f"{lines.hook_state(h)}{', ' + str(h['detail']) if h.get('detail') else ''}", FAIL if state == "error" else INK)
        why = h.get("detached") if isinstance(h.get("detached"), dict) else {}
        crash = why.get("crash") if isinstance(why.get("crash"), dict) else {}
        row("분리 사유", ", ".join(str(t) for t in (why.get("reason_ko") or DETACH_REASON_KO.get(str(why.get("reason")), why.get("reason")), crash.get("report_file") and f"크래시 기록 {crash['report_file']}") if t), REVIEW)
        row("진단", h.get("diagnostic"), REVIEW)
        row("앱 대기", f"{when(h['waiting_since'])}부터, 기기에서 앱을 실행하면 부착" if state == "waiting" and h.get("waiting_since") else "", REVIEW)
        row("앱", ", ".join(str(t) for t in (h.get("process"), f"pid {h['pid']}" if h.get("pid") else "", {"attach": "실행 중인 앱에 부착", "spawn": "앱을 새로 켜서 부착"}.get(str(h.get("mode")), "")) if t))
        row("기기", ", ".join(str(t) for t in (dev.get("name"), dev.get("os"), dev.get("arch"), dev.get("type")) if t))
        same = {True: ", 버전 일치", False: ", 버전 다름"}.get(f.get("version_match"), "")
        row("Frida", f"PC {f.get('host') or '-'}, 기기 {f.get('server') or '-'}{same}" if f else "", REVIEW if f.get("version_match") is False else INK)
        row("세션", ", ".join(t for t in (str(h.get("session_id") or ""), f"{when(h['attached_at'])} 시작" if h.get("attached_at") else "", f"다시 연결 {h['reconnects']}회" if h.get("reconnects") else "") if t))
        row("불러온 세션", f"{h['restored_from']}, {lines.number(h.get('restored_events'))}건" if h.get("restored_from") else "")
        skew = lines.number(h.get("skew_ms"))
        row("시각 차이", f"기기와 PC 가 {abs(skew) / 1000:.1f}초 다름" if abs(skew) >= SKEW else "", REVIEW)
        row("우회", f"{', '.join(map(script_name, h['bypass_active']))} 적용 중. {TECHNIQUE}" if h.get("bypass_active") else "", REVIEW)
        row("시험", "후킹 탐지 시험 중" if h.get("probe_active") and state == "attached" else "", REVIEW)
        on, total = lines.hook_scripts(h)
        row("스크립트", f"{total}개 중 {on}개 켜짐")
        row("받은 수", ", ".join(f"{lines.HOOK_KIND_KO.get(k, {'invalid': '형식 오류', 'dropped': '버림', 'evicted': '오래되어 밀려남', 'restored': '불러옴'}.get(k, k))} {n}" for k, n in counts.items() if n))
        for t in h.get("terminations") or []:                            # 부착한 뒤 앱이 종료된 기록
            row("앱 종료", f"부착 {lines.number(t.get('seconds'))}초 뒤{', 후킹 탐지 시험 직후' if t.get('probe') else ''}{', ' + str(t['crash']) if t.get('crash') else ''}", REVIEW)
        row("증적 폴더", h.get("evidence_dir"), INK2)
        return d

    def about(self, name: str) -> None:
        """스크립트 정보 창. 원문을 받아 머리말과 작성 규칙의 문제를 함께 보인다. 서버가 적용을 거부한 까닭은 그대로 둔다."""
        s = self.one(name)
        if s is None:
            return

        def show(source: str) -> None:
            meta, found = parse_header(source, stem=name, origin=str(s.get("origin") or "project"))
            local = [i.to_dict() for i in [*found, *lint_source_rules(meta, source)]]
            self.shell.view(f"{script_name(name)} ({name})", lambda w: self.script_sheet(s, w, local, source), source, "원문")

        async def read() -> str:
            try:
                return await self.shell.client.script_source(name)
            except ServerError:                                          # 원문을 주지 않는 서버라도 정보는 보임
                return ""
        self.shell.run(read(), lambda source: show(source) if source else self.shell.view(f"{script_name(name)} ({name})", lambda w: self.script_sheet(s, w)), "스크립트 원문 조회 실패")

    def script_sheet(self, s: dict[str, Any], w: int, local: Iterable[dict[str, Any]] = (), source: str = "") -> Sheet:
        d, state = Sheet(w, 14), str(s.get("state") or "pending")

        def row(name: str, text: Any, fg: str = INK) -> None:
            if text not in (None, "", [], {}):
                d.name = (name, HEAD)
                d.text(text, fg)
        problems = [*self.issues.get(str(s["name"]), []), *local]
        lint = s.get("lint") or {}
        errors, warnings = lines.number(lint.get("errors")), lines.number(lint.get("warnings"))
        row("하는 일", s.get("description"))
        word = "켜짐" if state == "loaded" else WORDS.get(state, "꺼짐")
        row("상태", ", ".join(t for t in (word, f"{when(s['loaded_at'])}부터" if s.get("loaded_at") and state == "loaded" else "", f"이벤트 {lines.number(s.get('events'))}건",
                                        f"오류 {s['errors']}건" if s.get("errors") else "") if t), FAIL if state == "error" else INK)
        row("오류", s.get("error"), FAIL)
        row("사용 안 함", s.get("disabled_reason"), REVIEW)
        row("바뀜", "적용한 뒤 파일이 바뀜, 다시 시작하면 새 내용으로 적용" if s.get("stale") else "", REVIEW)
        if errors or warnings or problems:
            d.name = ("검증", HEAD)
            if errors or warnings:
                d.text(f"서버의 검증 결과 오류 {errors}건, 주의 {warnings}건", FAIL if errors else REVIEW)
            for i in {(str(i.get("level")), i.get("line"), str(i.get("message"))): i for i in problems}.values():
                level = str(i.get("level"))
                d.line([seg(pad(LINT_KO.get(level, level), 6), {"error": FAIL, "warning": REVIEW}.get(level, INK2), "", "b"), seg(f"{i['line']}번째 줄: " if i.get("line") else "", INK2), seg(i.get("message"))], 6)
        elif state != "error":
            row("검증", "문제 없음", INK2)
        go = s.get("progress") if isinstance(s.get("progress"), dict) else {}
        failed = go.get("failed")
        row("적용", ", ".join(t for t in (f"함수 {lines.number(go.get('hooked'))}개 감시" if go.get("hooked") is not None else "", f"실패 {compact(failed)}" if failed else "", "일부만 적용" if go.get("partial") else "") if t),
            REVIEW if failed else INK)
        row("방식", {"observe": "관측", "probe": "시험", "technique": "우회", "custom": "사용자 스크립트"}.get(str(s.get("mode")), SCRIPT_MODE_KO.get(str(s.get("mode")), s.get("mode"))) + (", 부착할 때 자동으로 켜짐" if s.get("autorun") else ", 직접 켜야 함"))
        if s.get("items"):
            d.name = ("점검 항목", HEAD)
            if not source or not item_rows(d, self.shell, s["items"]):
                d.text(", ".join(map(str, s["items"])))
        row("시험 번호", ", ".join(map(str, s.get("tests") or [])), INK2)
        row("설정값", ", ".join(f"{k}={compact(v)}" for k, v in (s.get("params") or {}).items()), INK2)
        row("파일", f"{ORIGIN_KO.get(str(s.get('origin')), s.get('origin'))}, {s.get('path') or '-'}", INK2)
        row("버전", f"{s.get('version') or '-'}, sha256 {str(s.get('sha256') or '-')[:12]}, Frida {s.get('frida') or '-'}", INK2)
        if source:
            d.name = ("원문", HEAD)
            d.text(f"{len(source.splitlines())}줄", ACCENT, link=Link(lambda: text_view(self.shell, f"{s['name']}.js", source, "원문", numbered=True), "원문 보기"))
        return d
