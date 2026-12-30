"""트래픽 탭. 왼쪽 열은 요청 목록, 오른쪽은 고른 요청과 응답. 서버와 캡처 세션 보기는 같은 자리를 쓴다.

목록은 셸이 쌓아 둔 요청(state.flow_rows)과 이 탭이 서버에서 더 받은 것(older)을 번호로 합쳐 최근 순으로 보인다. 고른 요청의 헤더와 본문은
화면에 보일 때 서버에 물어본다.
"""
from __future__ import annotations

import time
from typing import Any

from rich.cells import cell_len

from ...report import CA_TRUST_KO, IMPORT_KIND_KO, TRANSPORT_KO
from .. import lines
from ..names import flow_tag
from ..overlays import Choice
from ..theme import FAIL, HEAD, INK, INK2, INK3, REVIEW
from ..widgets import Canvas, Doc, Line, Menu, Sheet, Tab, clean, exposed, cut, fit, grid, head, pad, seg, value, width
from .base import Page
from .feed import nothing, open_item, pin, text_view, when, windowed
from .flow_sheets import CLASSES, address, cipher, content, failed, full_text, host_sheet, names, plain, record, request_sheet, response_sheet, said, session_marks, session_sheet

PAGE = 500                # 한 번에 물어볼 요청 수 (서버의 상한)
DETAILS = 300             # 내용을 기억해 둘 요청 수
AGAIN = 2.0               # 요청이 들어오는 동안 서버와 세션 목록을 다시 받는 간격(초)
KINDS = (("전체", "전체"), ("평문 통신", "평문"), ("개인정보", "개인정보"), ("외부 SDK", "SDK"), ("연결 실패", "실패"), ("서버", "서버"), ("세션", "세션"))
HOSTS, SESSIONS = 5, 6
BROAD, ROWS_FROM = 120, 60                    # 요청과 응답을 좌우로 놓을 폭, 목록을 여러 열로 나눌 폭
MORE = {"id": ""}         # 목록 끝의 "이전 요청 더 보기" 줄
TESTS = (lambda r: True, plain, lambda r: bool(r.get("sensitive") or {"pii", "marker", "plaintext_json", "token_in_url"} & set(r.get("tags") or [])),
         lambda r: r.get("host_class") in ("third_party_sdk", "tracker") or "third_party" in (r.get("tags") or []), failed)


class Traffic(Page):
    title = "트래픽"
    panes = 3
    find = "주소, 표시, 상태 찾기"
    stay = ("kind", "at", "session", "host", "chosen", "menu", "left", "right")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.kind, self.at, self.session, self.host, self.chosen = 0, "", "", "", ""       # at: 고른 요청(비어 있으면 가장 최근 것), session: 이 세션의 요청만
        self.menu, self.left, self.right = Menu(), Doc(), Doc()
        self.older: dict[str, dict[str, Any]] = {}
        self.details: dict[str, tuple[Any, Any]] = {}                    # 요청 번호 → (그때의 목록 줄, 내용 또는 실패 문구)
        self.asked: frozenset[str] = frozenset()
        self.hosts: list[dict[str, Any]] = []
        self.sessions: list[dict[str, Any]] = []
        self.stale, self.counted, self.trouble = False, 0.0, ""          # 서버와 세션 목록: 다시 받아야 함, 받은 때, 받지 못한 까닭
        self.rev, self.made = 0, {}

    # ------------------------------------------------------------ 자료
    def mount(self) -> None:
        self.update({"snapshot"})

    def update(self, changes: set[str]) -> None:
        if changes & {"snapshot", "flows", "items"}:
            self.rev += 1
        if "snapshot" in changes:                                        # 다시 접속함: 끊긴 동안 받지 못한 내용은 다시 물어봄
            self.details = {k: v for k, v in self.details.items() if not isinstance(v[1], str)}
        self.stale |= bool(changes & {"snapshot", "flows"})
        now = time.monotonic()
        if self.stale and self.state.traffic is not None and self.shell.page is self and now - self.counted >= AGAIN:
            self.stale, self.counted = False, now
            self.shell.run(self.inventory(), None, lambda reason: setattr(self, "trouble", reason))

    async def inventory(self) -> None:
        """서버와 캡처 세션 목록. 요청이 들어올 때마다 수가 달라진다. 받지 못한 까닭은 알리지 않고 그 목록을 볼 때 적는다."""
        client = self.shell.client
        self.hosts = [h for h in await client.request("GET", "/api/flows/hosts") or [] if isinstance(h, dict)]
        got = await client.request("GET", "/api/flows/sessions") or {}
        self.sessions = sorted((s for s in got.get("sessions") or [] if isinstance(s, dict)), key=lambda s: str(s.get("started") or ""), reverse=True)
        self.trouble = ""
        self.rev += 1

    def kept(self, name: str, key: Any, make: Any) -> Any:
        """자료가 그대로면 다시 만들지 않는다."""
        old = self.made.get(name)
        if old is None or old[0] != key:
            old = key, make()
            self.made = {**self.made, name: old}
        return old[1]

    def rows(self) -> list[dict[str, Any]]:
        """받은 요청 전부, 최근 순. 같은 번호는 나중에 받은 것이 맞다."""
        def make() -> list[dict[str, Any]]:
            best = {**self.older, **{str(r.get("id")): r for r in self.state.flow_rows}}
            return sorted(best.values(), key=lambda r: float(r.get("ts") or 0) if isinstance(r.get("ts"), (int, float)) else 0.0, reverse=True)
        return self.kept("rows", self.rev, make)

    def linked(self) -> dict[str, list[str]]:
        """요청 번호 → 이 요청을 근거로 쓴 점검 항목. 취약과 확인필요가 먼저."""
        def make() -> dict[str, list[str]]:
            out: dict[str, list[str]] = {}
            order = sorted(self.state.items, key=lambda i: {"fail": 0, "review": 1}.get(self.state.status(self.state.items[i]), 2))
            for iid in order:
                for name, res in (self.state.of(self.state.items[iid]).get("results") or {}).items():
                    data = res.get("data") if isinstance(res, dict) and str(name).startswith("flow.") else None
                    for fid in data.get("flow_ids") or [] if isinstance(data, dict) else []:
                        if iid not in out.setdefault(str(fid), []):
                            out[str(fid)].append(iid)
            return out
        return self.kept("linked", self.rev, make)

    def text(self, r: dict[str, Any]) -> str:
        """찾기 대상 글: 주소, 방식, 상태, 표시의 두 이름, 분류, 점검 항목."""
        tags = [str(t) for t in r.get("tags") or []]
        kind = str(r.get("host_class") or "")
        parts = [address(r), r.get("method"), r.get("status"), cipher(r)[0], *tags, *(flow_tag(t)[0] for t in tags), kind, CLASSES.get(kind), r.get("id"), "실패" if failed(r) else "", *self.linked().get(str(r.get("id")), [])]
        return clean(" ".join(str(p) for p in parts if p not in (None, ""))).lower()

    def match(self, kind: int) -> list[dict[str, Any]]:
        def make() -> list[dict[str, Any]]:
            q = self.q.lower().split()
            return [r for r in self.rows() if TESTS[kind](r) and (not self.session or r.get("session") == self.session) and (not q or all(p in self.text(r) for p in q))]
        return self.kept(f"match{kind}", (self.rev, self.q, self.session), make)

    def listed(self) -> list[dict[str, Any]]:
        """지금 보는 목록. 서버에 더 있으면 끝에 더 받는 줄을 붙인다."""
        q = self.q.lower().split()
        if self.kind == HOSTS:
            return [h for h in self.hosts if all(p in f"{h.get('host')} {h.get('class')} {CLASSES.get(str(h.get('class')), '')}".lower() for p in q)]
        if self.kind == SESSIONS:
            return [s for s in self.sessions if all(p in f"{s.get('id')} {s.get('name')} {s.get('notes')}".lower() for p in q)]
        return [*self.match(self.kind), *([MORE] if self.kind == 0 and self.behind() > 0 else [])]

    def behind(self) -> int:
        """서버에는 있고 아직 받지 않은 요청 수."""
        total = lines.number((self.state.traffic or {}).get("flows"))
        if self.session:
            total = next((lines.number(s.get("flows")) for s in self.sessions if s.get("id") == self.session), 0)
        return 0 if self.q else total - len([r for r in self.rows() if not self.session or r.get("session") == self.session])

    def flow(self) -> dict[str, Any] | None:
        rows = self.match(self.kind) if self.kind < HOSTS else []
        return next((r for r in rows if r.get("id") == self.at), None) or (rows[0] if rows else None)

    def one(self) -> dict[str, Any] | None:
        """고른 서버 또는 세션."""
        key, at = ("host", self.host) if self.kind == HOSTS else ("id", self.chosen)
        rows = self.listed() if self.kind >= HOSTS else []
        return next((r for r in rows if r.get(key) == at), None) or (rows[0] if rows else None)

    def items(self, r: dict[str, Any] | None) -> list[str]:
        return self.linked().get(str((r or {}).get("id")), [])

    # ------------------------------------------------------------ 고르기
    def turn(self) -> None:
        self.left.reset()
        self.right.reset()

    def select(self, r: dict[str, Any]) -> None:
        if r is MORE:
            return self.older_rows()
        if self.kind == HOSTS:
            self.host = str(r.get("host"))
        elif self.kind == SESSIONS:
            self.chosen = str(r.get("id"))
        else:
            self.at = str(r.get("id"))
        self.turn()

    def show(self, kind: int) -> None:
        self.kind = kind % len(KINDS)
        self.focus = 0
        self.turn()

    def typed(self) -> None:
        self.focus = 0
        self.turn()
        if self.q and self.kind < HOSTS and len(self.rows()) < lines.number((self.state.traffic or {}).get("flows")):
            q = self.q
            self.shell.set_timer(0.3, lambda: self.fetch(q=q) if q == self.q else None)

    def fetch(self, **filters: Any) -> None:
        """서버에서 목록을 더 받는다. 이미 있는 요청은 새 내용으로 바뀐다."""
        def take(answer: Any) -> None:
            self.older = {**self.older, **{str(r.get("id")): r for r in (answer or {}).get("flows") or [] if isinstance(r, dict)}}
            self.rev += 1
        self.shell.run(self.shell.client.flows(limit=PAGE, **({"session": self.session} if self.session else {}), **filters), take, "요청 목록 조회 실패")

    def older_rows(self) -> None:
        self.fetch(offset=len([r for r in self.rows() if not self.session or r.get("session") == self.session]))

    def go(self, ref: dict[str, Any]) -> None:
        """근거 표와 지정한 증적에서 넘어옴. 목록에 없는 요청은 번호로 물어본다."""
        self.kind, self.q, self.session, self.focus = 0, "", "", 0
        self.turn()
        fid = str(ref.get("id") or ref.get("ref") or "")
        if ref.get("host") and not fid:
            self.q = str(ref["host"])
        if not fid:
            return
        self.at = fid
        if any(str(r.get("id")) == fid for r in self.rows()):
            return

        def take(f: Any) -> None:
            req, res = f.get("request") or {}, f.get("response") or {}
            server = f.get("server") or {}
            self.older = {**self.older, fid: {**f, "method": req.get("method"), "scheme": req.get("scheme"), "host": req.get("host") or server.get("host"), "port": req.get("port") or server.get("port"),
                                              "path": req.get("path"), "status": res.get("status"), "tls_version": (f.get("client") or {}).get("tls_version"), "tls_failed": f.get("kind") == "tls_failed",
                                              "size": (res.get("body") or {}).get("size"), "sensitive": bool(f.get("sensitive_hits") or f.get("markers"))}}
            self.rev += 1

        async def ask() -> Any:
            return await self.shell.client.flow(fid)
        self.shell.run(ask(), take, f"요청 {fid} 은 서버의 목록에 없음 (오래되어 밀려났거나 서버를 다시 시작함). 증적 파일 flows/flows.jsonl 확인")

    def detail(self, r: dict[str, Any]) -> Any:
        """요청 내용. 아직 없으면 물어보고 None. 목록 줄이 바뀌면(응답이 뒤늦게 도착) 다시 묻는다."""
        fid = str(r.get("id"))
        seen = self.details.get(fid)
        if (seen is None or seen[0] != r) and fid not in self.asked:
            self.asked |= {fid}

            async def read() -> None:
                try:
                    got: Any = await self.shell.client.flow(fid)
                except Exception as e:  # noqa: BLE001 - 실패한 까닭을 그 자리에 적는다
                    got = str(e) or e.__class__.__name__
                keep = list(self.details.items())[-DETAILS:]
                self.details, self.asked = {**dict(keep), fid: (r, got)}, self.asked - {fid}
            self.shell.run(read())
        return seen[1] if seen else None

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        t = self.state.traffic
        if t is None:
            return [seg("사용 안 함", INK2)]
        live = isinstance(t.get("active_session"), dict) and bool(t["active_session"])
        return [seg("캡처 중" if live else "캡처 세션 없음", HEAD if live else INK2), seg(f", 요청 {lines.number(t.get('flows')):,}건")]

    def tabs(self, short: bool = False) -> list[Tab]:
        """칸 제목에 이어 적는 종류. 첫 종류(전체)의 이름은 탭 이름을 겸한다."""
        n = [len(self.match(k)) for k in range(HOSTS)] + [len(self.hosts), len(self.sessions)]
        if not self.q and not self.session:
            n[0] = max(n[0], n[0] + self.behind())
        return [Tab(KINDS[k][short] if k else self.title, k == self.kind, lambda k=k: self.show(k), n[k]) for k in range(len(KINDS))]

    def keys(self) -> list[tuple[str, str]]:
        if self.state.traffic is None:
            return []
        doc, move = (None, self.left, self.right)[self.focus], [("/", "찾기"), ("f", "종류별 보기"), ("a", "세션, 가져오기")]
        link = doc.link() if doc else None
        if self.kind >= HOSTS:
            rows = [("Enter", "이 서버의 요청" if self.kind == HOSTS else "이 세션의 요청")] if self.one() else []
            return [*(doc.hint() if doc else rows), *move, *([("y", "복사")] if self.picked() else [])]
        r = self.flow()
        about = [*([("i", "점검 항목")] if self.items(r) else []), *([("y", "내용 복사" if self.focus else "주소 복사")] if self.picked() else []), *([("p", "증적 지정")] if r else [])]
        return [*([("Enter", "열기")] if r else []), *move[:2], *about, move[2]] if not doc else [*([("Enter", link.label)] if link else doc.hint()), ("Tab", "요청, 응답"), *about]

    def help(self) -> list[tuple[str, str]]:
        return [("f, 좌우 키", "전체, 평문 통신, 개인정보, 외부 SDK, 연결 실패, 서버, 세션"), ("a", "캡처 세션 시작과 종료, CA 상태, 표시 남기기, 파일 가져오기"), ("i", "점검 항목 열기"),
                ("y", "주소 복사, 오른쪽 칸에서는 헤더와 본문 복사"), ("p", "고른 요청을 항목의 증적으로 지정")]

    def commands(self) -> list[Choice]:
        if self.state.traffic is None:
            return []
        r = self.flow()
        return [*self.actions(), *(Choice(f"{name} 보기", "트래픽 종류", lambda k=k: self.show(k), "flows hosts" if k == HOSTS else "flows session status" if k == SESSIONS else "") for k, (name, _) in enumerate(KINDS)),
                *([Choice("기록 원문 보기", "고른 요청의 JSON", lambda: self.raw(r), "flows show"), Choice("증적 지정", "고른 요청을 점검 항목에 붙임", lambda: pin(self.shell, "flow", str(r["id"]), self.items(r)), "flows pin")] if r else [])]

    def picked(self) -> tuple[str, str] | None:
        if self.kind >= HOSTS:
            x = self.one()
            return (str(x.get("host") or x.get("id")), "서버 이름" if self.kind == HOSTS else "세션 번호") if x else None
        r = self.flow()
        if r is None:
            return None
        got = (self.details.get(str(r.get("id"))) or (None, None))[1] if self.focus else None
        text = content(got.get("request" if self.focus == 1 else "response") or {}) if isinstance(got, dict) else ""
        return (text, "요청 내용" if self.focus == 1 else "응답 내용") if text else (address(r), "주소")

    # ------------------------------------------------------------ 서버에 시키는 일
    def recount(self) -> None:
        """방금 한 일이 목록에 바로 보이게 한다."""
        self.counted = 0.0
        self.update({"flows"})

    def act(self, action: str, done: Any, fail: str, **fields: Any) -> None:
        def take(s: Any) -> None:
            self.shell.say(done(s) if callable(done) else done)
            self.recount()
        self.shell.run(self.shell.client.flow_session(action, **fields), take, fail)

    def actions(self) -> list[Choice]:
        """캡처 세션과 가져오기. 진행 중인 세션이 있어야 하는 일은 있을 때만."""
        live = (self.state.traffic or {}).get("active_session") or {}
        out = [] if live and not live.get("auto") else [Choice("캡처 세션 시작", "이제부터 받는 요청을 한 단계로 묶음", self.start, "flows session start")]
        if live:
            out += [Choice("캡처 세션 종료", f"{live.get('name') or live.get('id')}", lambda: self.shell.confirm(
                        "캡처 세션을 종료할까", "이 세션의 요청으로 트래픽 항목을 판정함. 이후 요청은 세션 없이 기록됨", "종료", lambda: self.act("stop", f"캡처 세션 {live.get('id')} 종료", "캡처 세션 종료 실패", id=live.get("id"))), "flows session stop"),
                    Choice("프록시 CA 상태 바꾸기", f"지금 {CA_TRUST_KO.get(str(live.get('ca_trust')), '미확인')}", lambda: self.trust(lambda v: self.update_ca(v)), "flows session update --ca-trust"),
                    Choice("동의한 때 표시", "이 뒤의 요청은 개인정보 동의 후로 봄", lambda: self.act("mark", "동의한 때를 표시함", "표시 실패", marker={"kind": "consent"}), "flows mark consent"),
                    Choice("점검 단계 표시", "로그인, 결제처럼 하는 일의 이름을 남김", lambda: self.shell.ask(
                        "단계 이름", "", lambda t: t.strip() and self.act("mark", f"점검 단계 표시: {t.strip()}", "표시 실패", marker={"kind": "phase", "label": t.strip()}), "예: 로그인"), "flows mark phase --label"),
                    Choice("세션 정보 바꾸기", "이름, 메모, 전송 경로, TLS 최소 버전", self.edit, "flows session update")]
        s = self.one() if self.kind == SESSIONS else None
        if s and s.get("ended"):
            out.append(Choice("고른 세션 이어 쓰기", str(s.get("name") or s.get("id")), lambda: self.act("resume", f"캡처 세션 {s.get('id')} 이어 씀", "세션 이어 쓰기 실패", id=s.get("id")), "flows session resume"))
        return [*out, Choice("통신 기록 가져오기", "HAR, Burp XML, Caido, mitmproxy 파일", self.bring, "flows import")]

    def trust(self, fn: Any) -> None:
        about = {"none": "프록시 인증서를 설치하지 않은 상태", "user": "사용자가 설치한 인증서로 등록", "system": "시스템 인증서로 등록 (iOS는 전체 신뢰 켬)", "unknown": "아직 확인하지 않음"}
        self.shell.pick("기기에 설치한 프록시 CA", [Choice(CA_TRUST_KO[k], t, lambda k=k: fn(k)) for k, t in about.items()])

    def start(self) -> None:
        def named(name: str) -> None:
            self.trust(lambda v: self.act("start", lambda s: f"캡처 세션 시작: {s.get('id')}", "캡처 세션 시작 실패", name=name.strip() or None, ca_trust=v))
        self.shell.ask("세션 이름", "", named, "이 단계에서 하는 일 (비워도 됨)")

    def update_ca(self, trust: str) -> None:
        def send(retag: bool) -> None:
            self.act("update", f"프록시 CA 상태: {CA_TRUST_KO[trust]}", "세션 정보 바꾸기 실패", ca_trust=trust, retag=retag or None)
        self.shell.pick("이미 받은 요청은", [Choice("그대로 둠", "바꾼 뒤에 받는 요청에만 적용", lambda: send(False)), Choice("함께 바꿈", "이 세션의 요청을 모두 이 상태에서 받은 것으로 고침", lambda: send(True))])

    def edit(self) -> None:
        live = (self.state.traffic or {}).get("active_session") or {}

        def put(**fields: Any) -> None:
            self.act("update", "캡처 세션 정보 바꿈", "세션 정보 바꾸기 실패", **fields)
        low = bool(live.get("tls_floor_lowered"))
        self.shell.pick("세션 정보 바꾸기", [
            Choice("이름", str(live.get("name") or "없음"), lambda: self.shell.ask("세션 이름", str(live.get("name") or ""), lambda t: put(name=t.strip()))),
            Choice("메모", str(live.get("notes") or "없음"), lambda: self.shell.ask("메모", str(live.get("notes") or ""), lambda t: put(notes=t.strip()))),
            Choice("TLS 최소 버전을 낮춘 상태" if not low else "TLS 최소 버전을 낮추지 않은 상태", "프록시가 TLS 1.0, 1.1도 받도록 설정했는지", lambda: put(tls_floor_lowered=not low)),
            *(Choice(f"전송 경로: {name}", "프록시로 보내는 방법", lambda k=k: put(transport=k)) for k, name in TRANSPORT_KO.items())])

    def bring(self) -> None:
        """내보낸 통신 기록 파일. 읽을 수 있는 폴더는 서버가 정하고, 거부하면 그 문구를 보인다."""
        def take(a: Any) -> None:
            got, moved, merged, bad = (lines.number(a.get(k)) for k in ("imported", "assigned", "merged", "invalid"))
            kind = str(a.get("kind") or "")
            notes = ", ".join(map(str, a.get("notes") or []))
            self.shell.say(f"통신 기록 {got}건 가져옴 ({IMPORT_KIND_KO.get(kind, kind)}{f', 세션에 넣음 {moved}건' if moved else ''}{f', 이미 있던 기록과 합침 {merged}건' if merged else ''}{f', 읽지 못함 {bad}건' if bad else ''}){'. ' + notes if notes else ''}",
                           "warn" if bad and not got + moved + merged else "info")
            self.fetch()
            self.recount()
        self.shell.ask("가져올 파일", "", lambda t: t.strip() and self.shell.run(self.shell.client.flows_import(t.strip().strip('"')), take, "통신 기록 가져오기 실패"), "서버 PC의 경로")

    def raw(self, r: dict[str, Any]) -> None:
        self.shell.run(self.shell.client.flow(str(r.get("id"))), lambda f: text_view(self.shell, f"통신 기록 {r.get('id')}", record(f), "기록 원문"), "기록 조회 실패")

    def whole(self, r: dict[str, Any], side: str) -> None:
        name = "요청 본문" if side == "request" else "응답 본문"
        self.shell.run(self.shell.client.flow(str(r.get("id")), body="full"), lambda f: text_view(self.shell, f"{name} {address(r)}", full_text(f.get(side) or {}), name), "본문 조회 실패")

    # ------------------------------------------------------------ 키
    def on(self, key: str) -> bool:
        if self.state.traffic is None:
            return False
        r = self.flow()
        if key == "f" or key in ("left", "right") and not self.focus:
            self.show(self.kind + (-1 if key == "left" else 1))
        elif key == "a":
            self.shell.pick("캡처 세션과 가져오기", self.actions)
        elif key == "i" and r:
            open_item(self.shell, self.items(r))
        elif key == "p" and r:
            pin(self.shell, "flow", str(r["id"]), self.items(r))
        elif key == "escape":
            if self.focus:
                self.focus = 0
            elif self.session:
                self.session = ""
            else:
                return False
        elif self.focus:
            return (self.left if self.focus == 1 else self.right).on(key)
        elif key == "enter":
            self.enter()
        else:
            rows = self.listed()
            self.menu.at = self.place(rows)
            if not self.menu.move(key):
                return False
            if rows:
                self.pick_row(rows[self.menu.at])
        return True

    def pick_row(self, x: dict[str, Any]) -> None:
        if x is MORE:
            self.at = "+"                                                # 더 보기 줄에 섬. Enter 로 받는다
        else:
            self.select(x)
            if x is self.listed()[0] and self.kind < HOSTS:
                self.at = ""                                             # 맨 위로 올라가면 다시 가장 최근 요청을 따라감

    def enter(self) -> None:
        if self.at == "+" and self.kind == 0:
            self.older_rows()
            self.at = str(self.match(0)[-1].get("id")) if self.match(0) else ""
        elif self.kind == HOSTS and self.one():
            self.host = str(self.one().get("host"))
            self.kind, self.q, self.session, self.at = 0, self.host, "", ""
            self.typed()
        elif self.kind == SESSIONS and self.one():
            self.session, self.q, self.at = str(self.one().get("id")), "", ""
            self.kind = 0
            if self.behind() > 0:
                self.fetch()
        elif self.flow():
            self.at, self.focus = str(self.flow().get("id")), 1
            self.turn()

    def place(self, rows: list[dict[str, Any]]) -> int:
        if self.at == "+" and rows and rows[-1] is MORE:
            return len(rows) - 1
        now = self.one() if self.kind >= HOSTS else self.flow()
        return next((n for n, x in enumerate(rows) if x is now), 0)

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        if w >= BROAD:
            half = w // 2
            return [(1, self.draw_left, 0, 0, half, h), (2, self.draw_right, half, 0, w - half, h)]
        half = (h + 1) // 2
        return [(1, self.draw_left, 0, 0, w, half), (2, self.draw_right, 0, half, w, h - half)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        rows = self.listed()
        real = [r for r in rows if r is not MORE]
        x, y, w, h = self.panel(c, x, y, w, h, self.tabs(w < 80), "", 0)
        note = ", ".join([*([f"찾기: {fit(self.q, 24)}"] if self.q else []), *([f"세션 {self.session}"] if self.session and self.kind < HOSTS else []),
                          *([f"받은 {len(self.match(0)):,}건 중에서" if self.kind else f"{len(real):,}건 받음"] if self.kind < HOSTS and self.behind() > 0 else [])])
        c.note([seg(note, HEAD)] if note else [])
        warning = lines.traffic_warning(self.state.traffic)
        if warning and h > 5:
            texts = ("캡처 세션 없음: 받은 요청이 어느 단계의 것인지 남지 않음. a 에서 세션 시작", "캡처 세션 없음, 단계 구분 안 됨. a 로 시작", "캡처 세션 없음. a 로 시작")
            c.put(x + 1, y, next((t for t in texts if width([seg(t)]) <= w - 2), texts[-1]), REVIEW, "", "b")
            y, h = y + 1, h - 1
        if not real:
            return self.empty(c, x, y, w)
        make = {HOSTS: self.host_row, SESSIONS: self.session_row}.get(self.kind, self.flow_row)
        titles, cols = make(None, w)
        c.segs(x + 1, y, head(titles, cols)[0][0][0], x + w - 1)
        self.menu.at = self.place(rows)

        def row(r: dict[str, Any]) -> tuple[Line, Line]:
            if r is MORE:
                return [seg(f"이전 요청 {self.behind()}건 더 보기", HEAD, "", "u")], []
            return grid(make(r, w)[0], cols)[0]

        def click(r: dict[str, Any], again: bool) -> None:
            self.focus = 0
            if r is MORE:
                return self.older_rows()
            self.select(r)
            if again:
                self.enter()
        self.menu.draw(c, x, y + 1, w, h - 1, windowed(rows, self.menu.at, h, row), self.focus == 0, click)
        c.note([seg(note, HEAD)] if note else [])

    def flow_row(self, r: dict[str, Any] | None, w: int) -> tuple[list, list[int]]:
        """목록 한 줄과 열의 폭. 좁은 왼쪽 열에는 응답과 요청(방식, 주소)만 놓는다. 평문 통신은 주소 앞에 http:// 를 붙인다."""
        thin = w < ROWS_FROM
        cols = [-4, 0] if thin else [-4, 7, 20, 0, 7, 20, 8] if w >= 96 else [-4, 7, 18, 0, 0, 14, 0]
        at = 1 if thin else 3
        cols[at] = w - 2 - sum(abs(n) + 2 for n in cols if n)
        if r is None:
            return ["응답", "요청"] if thin else ["응답", "방식", "서버", "경로", "암호화", "주의할 점", "시각"], cols
        kind = str(r.get("kind") or "http")
        method = {"websocket": "소켓", "tls_failed": "TLS", "tls_ok": "TLS", "tcp": "TCP"}.get(kind) or str(r.get("method") or "-")
        status = "실패" if failed(r) else str(r["status"]) if r.get("status") is not None else "-"
        path, (tls, tone) = said(r), cipher(r)
        first = [[seg(status, INK if status != "-" else INK3)], [seg(fit(method, 7), INK2)]]
        if thin:
            host = [seg(pad(method, 4) + " ", INK2), seg("http://" if plain(r) and r.get("scheme") == "http" else "", FAIL)]
            name, left = clean(r.get("host") or "-"), cols[1] - width(host)
            if r.get("path") and cell_len(name) + cell_len(clean(path)) > left:       # 서버 이름의 뒤를 줄여, 요청마다 다른 경로가 보이게 함
                name = fit(name, max(min(cell_len(name.partition(".")[0]) + 1, 10), left - cell_len(clean(path))))
            host.append(seg(name))
            room = cols[1] - width(host)
            return [first[0], [*cut(host, cols[1]), *(value(path if r.get("path") else f"  {path}", exposed(path) if r.get("path") else (), room, fg=INK2) if room > 1 and path else [])]], cols
        return [*first, [seg(fit(r.get("host") or "-", cols[2]))], value(path, exposed(path), cols[3], fg=INK2 if r.get("path") else INK3), [seg(tls, tone)], names(r.get("tags") or [], cols[5]),
                [seg(lines.hms_epoch(r.get("ts")), INK3)]], cols

    def host_row(self, r: dict[str, Any] | None, w: int) -> tuple[list, list[int]]:
        thin = w < ROWS_FROM
        cols = [0, -5, -5] if thin else [0, 20, -5, -9, -9, -9, -9, 8] if w >= 96 else [0, 16, -5, 0, -9, -9, 0, 0]
        cols[0] = w - 2 - sum(abs(n) + 2 for n in cols if n)
        if r is None:
            return ["서버", "요청", "평문"] if thin else ["서버", "분류", "요청", "내용 확인", "평문 통신", "연결 실패", "개인정보", "마지막"], cols
        kind = str(r.get("class") or "unknown")
        n = {k: lines.number(r.get(k)) for k in ("count", "decrypted", "cleartext", "tls_failed", "sensitive")}
        name, open_ = [seg(fit(r.get("host") or "-", cols[0]))], [seg(n["cleartext"] or "-", FAIL if n["cleartext"] else INK3)]
        if thin:
            return [name, [seg(n["count"])], open_], cols
        return [name, [seg(fit(CLASSES.get(kind, kind), cols[1]), REVIEW if kind in ("third_party_sdk", "tracker", "ip_literal") else INK2)], [seg(n["count"])], [seg(n["decrypted"], INK2)], open_,
                [seg(n["tls_failed"] or "-", REVIEW if n["tls_failed"] else INK3)], [seg(n["sensitive"] or "-", REVIEW if n["sensitive"] else INK3)], [seg(lines.hms_epoch(r.get("last_ts")), INK3)]], cols

    def session_row(self, r: dict[str, Any] | None, w: int) -> tuple[list, list[int]]:
        thin = w < ROWS_FROM
        cols = [0, -5, 7] if thin else [0, 14, 19, 19, -6, -9] if w >= 96 else [0, 14, 19, 0, -6, 0]
        cols[0] = w - 2 - sum(abs(n) + 2 for n in cols if n)
        if r is None:
            return ["캡처 세션", "요청", "상태"] if thin else ["캡처 세션", "프록시 CA", "시작", "종료", "요청", "연결 실패"], cols
        trust, live = str(r.get("ca_trust") or "unknown"), not r.get("ended")
        name = [seg(fit(r.get("name") or r.get("id"), cols[0]), INK if live else INK2)]
        if thin:
            return [name, [seg(lines.number(r.get("flows")))], [seg("진행 중" if live else "종료", INK if live else INK3)]], cols
        return [name, [seg(fit(CA_TRUST_KO.get(trust, trust), 14), REVIEW if trust == "unknown" else INK2)], [seg(when(r.get("started")), INK2)], [seg(when(r["ended"]) if r.get("ended") else "진행 중", INK2)],
                [seg(lines.number(r.get("flows")))], [seg(lines.number(r.get("tls_failures")) or "-", INK2)]], cols

    def empty(self, c: Canvas, x: int, y: int, w: int) -> None:
        if self.state.traffic is None:
            return nothing(c, x, y, w, "트래픽 분석 사용 안 함", ["프로젝트 설정의 traffic.enabled 를 켜고 다시 실행"])
        if self.kind >= HOSTS and self.trouble:
            return nothing(c, x, y, w, "목록을 받지 못함", [self.trouble])
        if self.q:
            return nothing(c, x, y, w, "맞는 것 없음", ["찾는 말을 바꾸거나 Esc 로 지우기"])
        if self.kind == SESSIONS:
            return nothing(c, x, y, w, "캡처 세션 없음", ["a 에서 세션 시작"])
        if self.rows() and self.kind < HOSTS:
            return nothing(c, x, y, w, f"{KINDS[self.kind][0]} 없음" if self.kind else "이 세션의 요청 없음", ["f 로 다른 종류 보기"])
        nothing(c, x, y, w, "받은 요청 없음", ["기기의 프록시를 이 서버로 보내는 방법: xraygun proxy addon-path", "이미 받은 기록이 있으면 a 에서 가져오기"])

    def draw_left(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        if self.kind >= HOSTS:
            s = self.one()
            title = "서버" if self.kind == HOSTS else "캡처 세션"
            x, y, w, h = self.panel(c, x, y, w, h, title, "", 1)
            if s:
                self.left.draw(c, x, y, w, h, host_sheet(s, w) if self.kind == HOSTS else session_sheet(s, w, str(self.state.platform or "")), self.focus == 1)
            return
        r = self.flow()
        x, y, w, h = self.panel(c, x, y, w, h, "요청", fit(r.get("host") or "", max(8, w - 14)) if r else "", 1)
        got = self.ready(c, x, y, w, r)
        if got:
            self.left.draw(c, x, y, w, h, self.sheet("left", r, got, w), self.focus == 1)

    def draw_right(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        if self.kind >= HOSTS:
            s = self.one()
            x, y, w, h = self.panel(c, x, y, w, h, "이 서버의 요청" if self.kind == HOSTS else "점검 표시", "", 2)
            if s:
                self.right.draw(c, x, y, w, h, self.host_flows(s, w) if self.kind == HOSTS else session_marks(s, w), self.focus == 2)
            return
        r = self.flow()
        state = ("연결 실패" if failed(r) else str(r["status"]) if r.get("status") is not None else "없음") if r else ""
        x, y, w, h = self.panel(c, x, y, w, h, "응답", state, 2)
        got = self.ready(c, x, y, w, r)
        if got:
            self.right.draw(c, x, y, w, h, self.sheet("right", r, got, w), self.focus == 2)

    def ready(self, c: Canvas, x: int, y: int, w: int, r: dict[str, Any] | None) -> dict[str, Any] | None:
        """그릴 내용. 없으면 까닭을 그 자리에 적는다."""
        got = self.detail(r) if r else None
        if isinstance(got, dict):
            return got
        if got:
            nothing(c, x, y, w, "내용을 받지 못함", [str(got)])
        elif r:
            c.put(x + 1, y, "받는 중", INK3)
        return None

    def sheet(self, side: str, r: dict[str, Any], got: dict[str, Any], w: int) -> Sheet:
        def make() -> Sheet:
            if side == "left":
                return request_sheet(self.shell, r, got, w, self.items(r), lambda: self.whole(r, "request"), lambda: self.raw(r))
            return response_sheet(r, got, w, lambda: self.whole(r, "response"))
        return self.kept(side, (self.rev, r.get("id"), id(got), w), make)

    def host_flows(self, h: dict[str, Any], w: int) -> Sheet:
        d = Sheet(w, 0)
        rows = [r for r in self.rows() if r.get("host") == h.get("host")]
        for r in rows[:50]:
            path = said(r)
            d.add([seg(f"{lines.hms_epoch(r.get('ts'))}  ", INK3), seg(f"{r.get('method') or ('TCP' if r.get('kind') == 'tcp' else 'TLS')} ", INK2), *value(path, exposed(path), max(8, w - 24), fg=INK)])
        if not rows:
            d.text("받아 둔 목록에 없음. Enter 로 서버에서 찾기", INK3)
        return d
