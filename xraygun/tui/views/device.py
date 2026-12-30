"""기기 탭. 왼쪽 열은 기기와 앱, 연결된 기기, 점검에 쓰는 도구. 오른쪽 위는 고른 것의 자세한 정보, 아래는 실행 기록.

'기기와 앱'은 엔진이 이미 알고 있는 점검 대상의 상태이고, '연결된 기기'는 탭을 열 때와 r 을 누를 때 서버가 두 플랫폼의 기기를 모두 확인한 결과다
(GET /api/devices). 도구가 있는지는 이 PC 의 설치 상태만 본다.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from rich.cells import cell_len

from ...devices import PLATFORM_NAME, STATE_KO
from ...knowledge import PLATFORMS, manual_stores
from .. import lines
from ..overlays import Choice
from ..theme import FAIL, HEAD, INK, INK2, INK3, LEVEL, PASS, REVIEW
from ..widgets import Canvas, Doc, Line, Menu, Sheet, Tab, clean, exposed, fit, flow, pad, seg, value, wrap
from .base import Page
from .feed import nothing, text_view, when

OK, NEED, FREE, DOWN = ("정상", PASS), ("설치 필요", REVIEW), ("없어도 됨", INK3), ("확인 필요", FAIL)
TOOLS, ABOUT, LOG = range(3)
DUMP = re.compile(r"\d{8}-\d{6}_[\w-]+")                                  # 덤프 이름. 기록에서 그 덤프로 이동한다
KINDS: tuple[tuple[str, Any], ...] = (
    ("전체", lambda e: True), ("주의와 오류", lambda e: e.get("level") in ("warn", "error", "fail")), ("점검", lambda e: bool(e.get("item"))), ("후킹", lambda e: e.get("category") == "hook"),
    ("트래픽", lambda e: e.get("category") == "flow"), ("저장소와 덤프", lambda e: e.get("category") in ("stores", "dump")), ("엔진", lambda e: not e.get("item") and not e.get("category")))
NAMES = {"frida": "Frida", "브리지 번들": "Frida 브리지", "mitmdump": "mitmproxy"}


def guides(platform: str) -> dict[str, list[str]]:
    """도구 이름 → 그 도구를 쓰는 직접 확인 안내의 이름."""
    out: dict[str, list[str]] = {}
    for m in manual_stores(platform):
        for name in m["tools"]:
            out.setdefault(name, []).append(m["name"])
    return out


class Device(Page):
    title = "기기"
    panes = 3
    find = "실행 기록 찾기"
    stay = ("menu", "log", "kind", "at", "held")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.menu, self.log, self.doc = Menu(), Menu(), Doc()
        self.auto: list[dict[str, Any]] | None = None                    # 자동 점검에 쓰는 도구. None 이면 다른 PC 의 서버라 알 수 없음
        self.hand: list[dict[str, Any]] = []
        self.uses: dict[str, dict[str, list[str]]] = {}                  # 플랫폼 → 도구 → 그 도구를 쓰는 직접 확인 안내
        self.checked = ""
        self.linked: dict[str, Any] | None = None                        # 연결된 기기 (devices.scan 의 답). None 이면 확인하는 중이거나 이 기능이 없는 서버
        self.kind, self.at = 0, 0                                        # at: 고른 기록의 순번(맨 위가 0)
        self.held: list[dict[str, Any]] | None = None
        self.rev, self.made = 0, (None, None)
        self.lines_of: dict[int, tuple[Any, int, Any]] = {}

    # ------------------------------------------------------------ 자료
    def mount(self) -> None:
        self.check()
        self.scan()

    def scan(self, again: bool = False) -> None:
        """연결된 기기를 확인한다. 응답 없는 기기가 있으면 몇 초 걸리므로 도구 확인과 따로 보낸다."""
        def failed(why: str) -> None:
            self.linked = None
            if again:
                self.shell.say(f"연결된 기기 확인 실패: {why}", "error")
        self.shell.run(self.shell.client.devices(again), lambda found: setattr(self, "linked", found if isinstance(found, dict) else None), failed)

    def update(self, changes: set[str]) -> None:
        if changes:
            self.rev += 1

    def local(self) -> bool:
        """서버가 이 PC 에서 도는지. 다른 PC 의 서버라면 이 PC 의 도구를 확인해도 뜻이 없다."""
        raw = self.shell.client.raw
        return getattr(raw, "engine", None) is not None or urlsplit(str(getattr(raw, "base_url", ""))).hostname in ("127.0.0.1", "localhost", "::1")

    def check(self, told: bool = False) -> None:
        """도구가 설치되어 있는지 확인한다."""
        async def work() -> None:
            if self.local():
                from ...cli import DOCTOR_TOOLS, doctor_rows              # 화면 모듈은 명령줄 모듈보다 먼저 불릴 수 있음
                other = {name for name, _, platform, _ in DOCTOR_TOOLS if platform != self.state.platform} | ({"androguard"} if self.state.platform == "ios" else set())
                rows = await asyncio.to_thread(doctor_rows, None)         # 프로젝트를 넘기지 않으면 PC 만 보고 기기에는 묻지 않는다
                self.auto = [r for r in rows if r["component"] not in other and r["status"] != "수동"]
            self.uses = {p: guides(p) for p in PLATFORMS}
            self.hand = [t for t in await self.shell.client.tools() if isinstance(t, dict) and self.needed(str(t.get("name")))]
            self.checked = datetime.now().strftime("%H:%M:%S")
        self.shell.run(work(), lambda _: told and self.shell.say(f"도구 {len(self.auto or []) + len(self.hand)}개 다시 확인함", keep=False), "도구 확인 실패")

    def needed(self, name: str) -> bool:
        """이 플랫폼의 직접 확인 안내에 나오는 도구. 어느 안내에도 없는 도구는 숨기지 않는다."""
        return name in self.uses.get(self.state.platform, {}) or not any(name in uses for uses in self.uses.values())

    def groups(self) -> list[tuple[str, list[dict[str, Any]]]]:
        """왼쪽 칸의 묶음: 이름, 상태, 찾은 것, 설명, 자세히 볼 줄."""
        out = [("기기와 앱", self.target())]
        if self.linked is not None:
            out.append(("연결된 기기", self.phones(self.linked)))
        if self.auto is not None:
            out.append(("자동 점검에 쓰는 도구", [self.tool(r) for r in self.auto]))
        both = {str(r["component"]).lower() for r in self.auto or []}              # 자동 점검에도 쓰는 도구는 위 묶음에 한 번만
        hand = [t for t in self.hand if str(t.get("name")).lower() not in both]
        if hand:
            out.append(("수동 확인에 쓰는 도구", [
                {"name": t.get("name"), "state": OK if t.get("found") else NEED, "found": t.get("path") or t.get("install") or "", "about": t.get("use") or "",
                 "more": [("용도", t.get("use")), ("쓰는 안내", ", ".join(self.uses.get(self.state.platform, {}).get(t.get("name"), []))), ("찾은 자리", t.get("path")), ("설치 방법", t.get("install"))]} for t in hand]))
        return out

    @staticmethod
    def phones(found: dict[str, Any]) -> list[dict[str, Any]]:
        """연결된 기기마다 한 줄. 도구 문제와 기기가 없을 때의 안내도 같은 자리에."""
        out = []
        for d in found.get("devices") or []:
            app, frida = d.get("app") or {}, d.get("frida") or {}
            ready = d.get("state") == "ready"
            installed = {True: " ".join(t for t in ("설치됨", app.get("version")) if t), False: "미설치"}.get(app.get("installed"), "확인 안 됨")
            ran = {True: ", 실행 중", False: ", 실행 안 됨"}.get(app.get("running"), "")
            out.append({"name": d.get("name") or d.get("model") or d.get("id"), "state": OK if ready and not d.get("actions") else DOWN if ready else (STATE_KO.get(str(d.get("state")), "확인 필요"), FAIL),
                        "found": d.get("message") or ", ".join(t for t in (d.get("os"), d.get("connection"), d.get("id")) if t), "about": f"{'점검 대상, ' if d.get('selected') else ''}frida-server {frida.get('text') or '확인 안 됨'}",
                        "more": [("상태", STATE_KO.get(str(d.get("state")), d.get("state"))), ("문제와 조치", "\n".join(t for t in (d.get("message"), *(d.get("actions") or [])) if t)), ("ID", d.get("id")), ("연결", d.get("connection")),
                                 ("모델", d.get("model")), ("운영체제", " ".join(t for t in (d.get("os"), d.get("abi")) if t)), ("탈옥" if d.get("platform") == "ios" else "루트", d.get("root_text")),
                                 ("대상 앱", f"{app['id']} {installed}{ran}" if app else ""), ("frida-server", frida.get("text")), ("점검 대상", f"{'예' if d.get('selected') else '아니오'}, {d.get('why')}")]})
        for p in found.get("problems") or []:
            out.append({"name": p.get("tool"), "state": DOWN if p.get("needed", True) else FREE, "found": p.get("message"), "about": f"{PLATFORM_NAME.get(str(p.get('platform')), '')} 기기를 찾는 도구", "more": [("문제와 조치", p.get("message"))]})
        for hint in found.get("hints") or []:
            out.append({"name": "기기 없음", "state": FREE, "found": hint, "about": "연결 방법", "more": [("확인할 것", hint)]})
        return out or [{"name": "기기 없음", "state": FREE, "found": "연결된 기기 없음", "about": "연결 방법", "more": [("확인할 것", "연결된 기기 없음")]}]

    def tool(self, r: dict[str, Any]) -> dict[str, Any]:
        optional = self.state.simulated or "선택" in f"{r.get('purpose')} {r.get('hint')}"
        return {"name": NAMES.get(str(r["component"]), r["component"]), "state": OK if r.get("installed") else FREE if optional else NEED, "found": r.get("detail") or r.get("status") or "",
                "about": str(r.get("purpose") or ""), "more": [("용도", r.get("purpose")), ("쓰는 안내", ", ".join(n for t, names in self.uses.get(self.state.platform, {}).items() if t.lower() == str(r["component"]).lower() for n in names)), ("상태", r.get("status")), ("찾은 자리" if r.get("installed") else "확인 결과", r.get("detail")), ("설치 방법", r.get("hint"))]}

    def target(self) -> list[dict[str, Any]]:
        """기기, 앱, Frida, 프록시. 엔진이 알고 있는 상태만 쓴다."""
        st, env, art = self.state, self.state.environment or {}, self.state.artifact or {}
        connected = (st.device or {}).get("connected", True) is not False
        model = lines.environment_line(env)
        detail = str((st.device or {}).get("detail") or "")
        name = {"android": "Android", "ios": "iOS"}.get(st.platform, st.platform)
        rows = [{"name": name, "state": OK if connected else ("연결 안 됨", FAIL), "found": (model or ("시뮬레이션" if st.simulated else "모델 정보 없음")) if connected else detail or "기기 미연결",
                 "about": "점검 대상, 시뮬레이션" if st.simulated else "점검 대상",
                 "more": [("상태", st.device_text()[0]), ("확인 시각", when((st.device or {}).get("since")) if (st.device or {}).get("since") else ""), ("접근 방식", st.snap.get("backend")),
                          ("기기 정보", "\n".join(str(t) for t in env.get("evidence") or [])), ("수집한 점검", env.get("check"))]}]
        info = env.get("app") if isinstance(env.get("app"), dict) else {}
        version = art.get("version") or info.get("CFBundleShortVersionString")
        code = art.get("version_code") or info.get("CFBundleVersion")
        rows.append({"name": "앱", "state": OK if st.package else DOWN, "found": f"{st.package or '대상 앱 미지정'}{f' {version}' if version else ''}{f' ({code})' if code else ''}",
                     "about": lines.artifact_line(art) or ("앱 pid " + str(env["pid"]) if env.get("pid") else "점검한 앱"),
                     "more": [("앱", st.package), ("버전", f"{version or '-'}{f' ({code})' if code else ''}, {art['version_source']} 기준" if art.get("version_source") else version), ("앱 파일", art.get("path") or art.get("name")), ("크기", f"{art['size']:,} bytes" if art.get("size") else ""),
                              ("sha256", art.get("sha256")), ("앱 파일 메모", "\n".join(map(str, art.get("notes") or []))), *((f"점검한 {key}", st.target.get(key)) for key in lines.INPUT_KEYS), ("증적 폴더", st.target.get("evidence_dir")), ("앱 pid", env.get("pid"))]})
        h, f = st.hooks, (st.hooks or {}).get("frida") or {}
        if h is None:
            rows.append({"name": "후킹", "state": FREE, "found": "사용 안 함", "about": "프로젝트 설정 hooks.enabled", "more": [("상태", "프로젝트 설정에서 후킹을 끔 (hooks.enabled: false)")]})
        else:
            state = str(h.get("state") or "idle")
            rows.append({"name": "후킹", "state": OK if state == "attached" and f.get("version_match") is not False else DOWN if state in ("error", "detached") or f.get("version_match") is False else ("대기", INK2),
                         "found": f"PC {f.get('host') or '-'}, 기기 {f.get('server') or '-'}" if f else lines.hook_state(h), "about": f"Frida, {lines.hook_state(h)}",
                         "more": [("상태", lines.hooks_line(h)), ("상세", h.get("detail")), ("조치", h.get("diagnostic")), ("기기", ", ".join(str(v) for v in (h.get("device") or {}).values() if v))]})
        t = st.traffic
        live = (t or {}).get("active_session") or {}
        proxy = live.get("proxy") if isinstance(live.get("proxy"), dict) else {}
        warning = lines.traffic_warning(t)
        if t is None:
            rows.append({"name": "프록시", "state": FREE, "found": "사용 안 함", "about": "프로젝트 설정 traffic.enabled", "more": [("상태", "프로젝트 설정에서 트래픽 분석을 끔 (traffic.enabled: false)")]})
        else:
            down = live.get("proxy_reachable") is False
            rows.append({"name": "프록시", "state": OK if live and not down and not warning else DOWN, "found": f"{proxy.get('listen') or '캡처 세션 없음'}{', 연결되지 않음' if down else ''}",
                         "about": f"통신 기록, 요청 {lines.number(t.get('flows'))}건", "more": [("상태", lines.traffic_line(t)), ("주의", warning), ("프록시", ", ".join(str(v) for v in proxy.values() if v))]})
        d = st.dumps
        if d is not None:
            rows.append({"name": "덤프", "state": OK if d.get("available") else FREE if st.simulated else DOWN, "found": "사용 가능" if d.get("available") else str(d.get("reason") or "사용할 수 없음").split(" → ")[0],
                         "about": "메모리, DEX, 앱 파일 저장", "more": [("상태", "사용 가능" if d.get("available") else d.get("reason")), ("종류", ", ".join(str(k.get("label")) for k in d.get("kinds") or [] if isinstance(k, dict) and k.get("available")))]})
        return rows

    def rows(self) -> list[dict[str, Any]]:
        return [r for _, part in self.groups() for r in part]

    def row(self) -> dict[str, Any] | None:
        rows = self.rows()
        return rows[max(0, min(self.menu.at, len(rows) - 1))] if rows else None

    def entries(self) -> list[dict[str, Any]]:
        """보일 실행 기록, 최근 순."""
        key = (self.rev, self.kind, self.q, id(self.held))
        if self.made[0] != key:
            q = self.q.lower().split()
            base = self.held if self.held is not None else self.state.logs()[::-1]
            self.made = key, [e for e in base if KINDS[self.kind][1](e) and all(p in clean(f"{e.get('msg')} {e.get('item') or ''}").lower() for p in q)]
        return self.made[1]

    def entry(self) -> dict[str, Any] | None:
        found = self.entries()
        return found[max(0, min(self.at, len(found) - 1))] if found else None

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        """루팅(탈옥)과 Frida. 루팅 상태는 연결된 기기를 확인한 뒤에만 안다."""
        f = (self.state.hooks or {}).get("frida") or {}
        mine = next((d for d in (self.linked or {}).get("devices") or [] if d.get("selected")), {})
        root = {"yes": "사용 가능", "no": "사용 불가"}.get(str(mine.get("root")), str(mine.get("root_text") or ""))
        bad = f.get("version_match") is False
        frida = "Frida 버전 다름" if bad else f"Frida {f['server']}" if f.get("server") else f"Frida PC {f['host']}" if f.get("host") else "Frida 확인 안 함"
        return [seg(f"{'탈옥:' if mine.get('platform') == 'ios' else '루트'} {root}, " if root else ""), seg(frida, FAIL if bad else INK if f else INK2)]

    def counts(self) -> str:
        """상태마다의 수. 손볼 것이 먼저."""
        got = [r["state"][0] for r in self.rows()]
        order = [*(n for n in dict.fromkeys([DOWN[0], NEED[0], *got]) if n not in (OK[0], FREE[0])), OK[0]]
        return ", ".join(f"{name} {got.count(name)}" for name in order if name in got)

    def keys(self) -> list[tuple[str, str]]:
        copy = [("y", self.picked()[1] + " 복사")] if self.picked() else []
        if self.focus != LOG:
            return [*([("Enter", "자세히")] if not self.focus else self.doc.hint()), ("r", "다시 확인"), *copy, ("Tab", "다음 칸")]
        e = self.entry()
        return [*([("Enter", self.leads(e)[0])] if e else []), ("f", "종류"), ("Space", "이어 보기" if self.held is not None else "멈춤"), ("/", "찾기"), *copy, ("Tab", "다음 칸")]

    def help(self) -> list[tuple[str, str]]:
        return [("r", "연결된 기기와 이 PC의 도구 다시 확인"), ("Enter", "기기와 도구의 자세한 정보, 기록이 가리키는 항목이나 덤프"), ("f, 좌우 키", "실행 기록의 종류"), ("Space", "실행 기록 멈춤, 이어 보기"), ("y", "찾은 자리나 설치 방법, 기록 복사")]

    def commands(self) -> list[Choice]:
        return [Choice("기기와 도구 다시 확인", "연결된 기기, 이 PC에 설치된 도구", self.again, "devices|doctor"),
                *(Choice(f"실행 기록 {name}", "", lambda k=k: (setattr(self, "focus", LOG), self.show(k))) for k, (name, _) in enumerate(KINDS))]

    def picked(self) -> tuple[str, str] | None:
        if self.focus == LOG:
            e = self.entry()
            return (str(e.get("msg") or ""), "기록") if e else None
        r = self.row()
        found = str((r or {}).get("found") or "")
        return (found, "설치 방법" if r and r["state"] == NEED and r["found"] in [v for k, v in r["more"] if k == "설치 방법"] else "찾은 것") if found else None

    # ------------------------------------------------------------ 키
    def show(self, kind: int) -> None:
        self.kind, self.at = kind % len(KINDS), 0

    def typed(self) -> None:
        self.focus, self.at = LOG, 0

    def again(self) -> None:
        self.check(True)
        self.scan(True)

    def on(self, key: str) -> bool:
        if key == "r":
            self.again()
        elif key == "escape":
            if not self.focus:
                return False
            self.focus = TOOLS
        elif self.focus == TOOLS:
            if key == "enter":
                self.focus = ABOUT
                return True
            if not self.menu.move(key):
                return False
            self.doc.reset()
        elif self.focus == ABOUT:
            return self.doc.on(key)
        elif key == "f" or key in ("left", "right"):
            self.show(self.kind + (-1 if key == "left" else 1))
        elif key == "space":
            self.held = None if self.held is not None else self.state.logs()[::-1]
            self.at = 0
        elif key == "enter":
            e = self.entry()
            if e:
                self.leads(e)[1]()
        else:
            self.log.at = self.at
            if not self.log.move(key):
                return False
            self.at = self.log.at
        return True

    def leads(self, e: dict[str, Any]) -> tuple[str, Any]:
        """기록에서 갈 수 있는 곳: 점검 항목, 덤프. 없으면 기록 전체."""
        iid, dump = str(e.get("item") or ""), DUMP.search(str(e.get("msg") or ""))
        if iid in self.state.items:
            return "항목 열기", lambda: self.shell.jump({"tab": "items", "id": iid})
        if dump and e.get("category") == "dump":
            return "덤프 열기", lambda: self.shell.jump({"tab": "dumps", "id": dump[0]})
        return "전체 보기", lambda: text_view(self.shell, f"실행 기록 {when(e.get('ts'))}", str(e.get("msg") or ""), "기록")

    def sheet(self, r: dict[str, Any], w: int) -> Sheet:
        d = Sheet(w, 18)
        for name, text in [("요약", ", ".join(str(t) for t in (r["found"], r["about"]) if t)), *r["more"]]:
            if text not in (None, ""):
                d.name = (name, HEAD)
                d.text(text, mark=True)
        return d

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        top = max(8, min(h * 2 // 5, 16))
        return [(ABOUT, self.draw_about, 0, 0, w, top), (LOG, self.draw_log, 0, top, w, h - top)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        x, y, w, h = self.panel(c, x, y, w, h, self.title, f"{self.checked} 확인" if self.checked else "확인하는 중", TOOLS)
        items, n, wide = [], 0, 18 if w >= 44 else 15
        for title, part in self.groups():
            items.append(([([seg(title, INK, "", "b")], [])], None))
            for r in part:
                name, tone = r["state"]
                right = [] if name == OK[0] else [seg(name, tone)]
                room = w - 4 - wide - (cell_len(name) + 2 if right else 0)
                found = fit(str(r["found"]).split("\n")[0], room) if room >= 10 or not right else ""     # 몇 글자뿐이면 자세한 정보 칸에만
                items.append(([([seg("  " + pad(fit(r["name"], wide - 2), wide - 1)), seg(found, INK2)], right)], n))
                n += 1
        if self.auto is None and self.checked:
            items += [(([([seg(t, INK2)], [])]), None) for t in wrap("자동 점검에 쓰는 도구는 서버 PC에서 xraygun doctor 로 확인", w - 2)]

        def click(k: int, again: bool) -> None:
            self.focus = ABOUT if again else TOOLS
            self.doc.reset()
        self.menu.draw(c, x, y, w, h, items, self.focus == TOOLS, click)
        left = self.counts()
        c.note([seg(left, HEAD)] if left else [])

    def draw_about(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        r = self.row()
        name, tone = r["state"] if r else ("", INK2)
        x, y, w, h = self.panel(c, x, y, w, h, str(r["name"]) if r else "자세히", [seg(name, tone)] if name else "", ABOUT)
        if r:
            self.doc.draw(c, x, y, w, h, self.sheet(r, w), self.focus == ABOUT)

    def draw_log(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        found = self.entries()
        late = len(self.state.logs()) - len(self.held) if self.held is not None else 0
        meta = f"멈춤, 새 기록 {late}건" if late > 0 else "멈춤" if self.held is not None else "최근 순"
        tabs = [Tab(name if k else "실행 기록", k == self.kind, lambda k=k: self.show(k), len(found) if k == self.kind else None) for k, (name, _) in enumerate(KINDS)]
        x, y, w, h = self.panel(c, x, y, w, h, tabs, [seg(meta, INK2 if self.held is None else HEAD)], LOG)
        note = [seg(f"찾기: {self.q}", HEAD)] if self.q else []
        if not found:
            c.note(note)
            return nothing(c, x, y, w, "맞는 기록 없음" if self.q or self.kind else "실행 기록 없음")
        self.log.at = max(0, min(self.at, len(found) - 1))
        items = [(self.told(e, w), n) for n, e in enumerate(found)]

        def click(n: int, again: bool) -> None:
            self.focus, self.at = LOG, n
            if again:
                self.leads(found[n])[1]()
        self.log.draw(c, x, y, w, h, items, self.focus == LOG, click)
        c.note(note)

    def told(self, e: dict[str, Any], w: int) -> list[tuple[Line, Line]]:
        """기록 하나. 좁은 칸에서는 세 줄까지 접고, 더 긴 글은 Enter 로 본다. 기록은 바뀌지 않으므로 한 번 만든 줄을 다시 쓴다."""
        seen = self.lines_of.get(id(e))
        if seen and seen[0] is e and seen[1] == w:
            return seen[2]
        level, deep = str(e.get("level") or "info"), 3 if w < 60 else 1
        label, msg = lines.LEVEL_KO.get(level, level), " ".join(clean(e.get("msg") or "").split())
        room = w - 20
        size = room * deep
        while len(parts := flow(value(fit(msg, size), exposed(msg)), room)) > deep:   # 낱말 단위로 나누면 줄 끝이 남아 줄 수가 넘기도 함
            size -= 5
        out = [([seg(pad(lines.hms(e.get("ts")) if not k else "", 10), INK3), seg(pad(label if not k else "", 8), LEVEL.get(level, INK2)), *p], []) for k, p in enumerate(parts)]
        if len(self.lines_of) > 4 * len(self.state.logs()):
            self.lines_of.clear()
        self.lines_of[id(e)] = e, w, out
        return out

