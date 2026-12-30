"""취약점 탭: 왼쪽은 판정별 목록과 수동 점검표, 오른쪽은 고른 항목의 내용.

수동 점검표는 도구가 판단할 수 없어 사람이 직접 보는 항목이다. 판정별 목록에는 나오지 않고, 양호나 해당없음으로 정하면 점검표에 확인한 것으로 남으며,
취약으로 정하면 결과로 옮겨진다. 도구가 찾은 의심 근거는 단서로 보이고, 단서가 있는 항목이 목록의 맨 앞에 온다.

내용은 받은 항목 자료로 여기서 만든다 (근거 표는 findings, 설명은 knowledge). 점검자가 읽는 순서를 따라 무엇이 왜 취약한지, 찾은 근거, 악용, 고치는
방법이 먼저 나오고 점검 도구의 기록(점검마다의 결과, 관찰, 증적 파일, 이력)은 그 아래에 이어진다. 근거 줄은 고른 뒤 Enter 로 그 자리(저장소, 후킹,
요청, 코드)로 간다.

판정은 저장하면 고정되고 자동 점검이 바꾸지 않는다. u 로 풀면 다시 점검해 도구의 판정으로 돌아간다.
"""
from __future__ import annotations

from typing import Any, Callable

from rich.cells import cell_len

from ... import knowledge
from ...cli_views import LEADS, NO_SUSPICION, STANDARDS, area, found_by, leads, severity
from ...findings import MANUAL, quiet_rows
from ...models import METHOD_KO
from ...report import PIN_KIND_KO, result_label
from .. import lines
from ..overlays import Choice
from ..theme import ACCENT, BAD_CODE, CHECKLIST, FAIL, FOCUS, GOOD_CODE, HEAD, INK, INK2, INK3, OTHERS, PASS, REVIEW, SUB, VERDICTS, look
from ..widgets import Canvas, Doc, Line, Link, MOVES, Menu, Sheet, Tab, exposed, fit, flow, many, pad, seg, value, width, wrap
from .base import Page

JUDGE = {"v": "fail", "c": "review", "g": "pass", "n": "na"}
WORD = {"stores": "저장소", "hooks": "후킹", "flows": "요청", "code": "코드"}                            # 근거 표의 열기 칸
OPEN = {"stores": "저장된 값 열기", "hooks": "후킹 기록 열기", "flows": "요청 열기", "code": "코드 열기"}
PLATFORM_KO = {"android": "Android", "ios": "iOS"}
ROWS_SHOWN = 60            # 내용에 바로 보이는 근거 수. 나머지는 전체 보기에서
VALUE_SHOWN = 600          # 표에 보이는 값의 글자 수. 전체는 근거 전체 보기에서
FILES_SHOWN = HISTORY_SHOWN = NOTES_SHOWN = 10
CODE_AROUND = 1500         # 소스 파일에서 찾은 줄의 앞뒤로 보일 줄 수
PIN_CHOICES = 200          # 지정할 증적으로 고를 수 있는 최근 기록 수
RETURN = " ⏎ "             # 한 줄 입력칸에서 비고의 줄바꿈


class Vulns(Page):
    title = "취약점"
    panes = 2
    find = "항목, 파일, 값 찾기"
    stay = ("kind", "sel", "keep", "scope", "menu", "doc")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.kind, self.sel, self.keep = "fail", "", ""
        self.scope: tuple[str, str] | None = None                        # ("group" 또는 "platform", 값)
        self.menu, self.doc = Menu(), Doc()
        self.made: tuple[Any, ...] | None = None                         # (재료, 만든 내용)

    # ------------------------------------------------------------ 목록
    @property
    def views(self) -> list[str]:
        """고를 수 있는 목록. 수동 점검표, 미점검, 점검중, 오류는 항목이 있을 때만."""
        some = lambda *kinds: [k for k in kinds if k == self.kind or self.state.count(k)]
        return [*VERDICTS[:2], *some(MANUAL), *VERDICTS[2:], *some(*OTHERS), "all"]

    def match(self, kind: str) -> list[dict[str, Any]]:
        words, st = self.q.lower().split(), self.state

        def inside(i: dict[str, Any]) -> bool:
            if self.scope is None:
                return True
            key, want = self.scope
            return i.get("group") == want if key == "group" else want in (i.get("platform") or [])
        return [i for i in st.items.values() if st.inside(i, kind) and inside(i) and (not words or all(w in st.text(i) for w in words))]

    def items(self) -> list[dict[str, Any]]:
        """목록. 고른 항목의 판정이 바뀌면 다른 항목을 고를 때까지 그 자리에 남긴다."""
        found = self.match(self.kind)
        if self.keep and not self.q and self.keep in self.state.items and all(i["id"] != self.keep for i in found):
            found.append(self.state.items[self.keep])
        if self.kind in ("fail", "review"):
            return self.state.ordered(found)
        ids = {i["id"] for i in found}
        rows = [i for i in self.state.items.values() if i["id"] in ids]
        return sorted(rows, key=lambda i: (self.closed(i), not leads(i))) if self.kind == MANUAL else rows      # 남은 것이 먼저, 그 안에서는 단서가 있는 것이 먼저

    def closed(self, i: dict[str, Any]) -> bool:
        """수동 점검표의 '확인함' 묶음에 있는 항목. 방금 정한 항목은 다른 항목을 고를 때까지 제자리에 둔다."""
        return self.state.done(i) and i["id"] != self.keep

    def item(self) -> dict[str, Any] | None:
        found = self.items()
        i = next((i for i in found if i["id"] == self.sel), found[0] if found else None)
        self.sel = i["id"] if i else self.sel
        return i

    def choose(self, id_: str) -> None:
        if id_ != self.sel:
            self.keep = ""
            self.doc.reset()
        self.sel = id_

    def show(self, kind: str) -> None:
        self.kind, self.keep, self.focus = kind, "", 0
        self.doc.reset()
        self.item()

    def typed(self) -> None:
        self.focus = 0                                                   # 좁은 창에서도 찾은 목록이 바로 보이게
        self.doc.reset()

    def update(self, changes: set[str]) -> None:
        if "items" in changes and self.sel in self.state.items and not self.state.inside(self.state.items[self.sel], self.kind):
            self.keep = self.sel                                         # 보고 있던 항목이 점검 결과로 다른 목록으로 감

    def go(self, ref: dict[str, Any]) -> None:
        if ref.get("status"):
            self.q, self.scope = "", ("group", str(ref["group"])) if ref.get("group") else None
            return self.show(str(ref["status"]))
        id_ = str(ref.get("id") or "")
        item = self.state.items.get(id_)
        if item is None:
            return self.shell.say(f"{id_}: 점검 항목 없음", "warn")
        if id_ != self.sel or self.q:
            self.doc.reset()
        self.q, self.keep, self.scope, self.sel, self.focus = "", "", None, id_, int(ref.get("focus", 1))
        if self.kind != "all":
            self.kind = MANUAL if self.state.listed(item) else self.state.status(item)

    # ------------------------------------------------------------ 요약, 키
    def summary(self, w: int) -> Line:
        st, out = self.state, []
        count = {k: st.left() if k == MANUAL else st.count(k) for k in (*VERDICTS[:2], MANUAL, VERDICTS[2], *OTHERS)}
        kinds = [k for k, n in count.items() if n or k in VERDICTS]
        size = {k: cell_len(f"{self.kind_name(k)} {count[k]}  ") for k in kinds}
        for k in [k for k in reversed(kinds) if k != "fail" and not count[k]]:          # 모자라면 0건인 판정부터 뺌
            if sum(size[k] for k in kinds) > w + 2:
                kinds.remove(k)
        for k in kinds:
            n = count[k]
            part = [seg(f"{self.kind_name(k)} ", INK2), seg(f"{n}", FAIL if k == "fail" and n else INK, "", "b" if k == "fail" and n else ""), seg("  ")]
            if width([*out, *part]) > w + 2:                             # 그래도 모자라면 뒤쪽 판정부터
                break
            out += part
        return out[:-1] if st.items else [seg("점검 항목 없음", INK2)]

    def scope_name(self) -> str:
        if self.scope is None:
            return ""
        key, want = self.scope
        return PLATFORM_KO.get(want, want) if key == "platform" else self.areas().get(want, want)

    def areas(self) -> dict[str, str]:
        return {str(i.get("group")): area({"id": i.get("group"), "title": i.get("group_title")}) for i in self.state.items.values()}

    @staticmethod
    def kind_name(kind: str) -> str:
        return "전체" if kind == "all" else CHECKLIST if kind == MANUAL else look(kind).name

    def tabs(self) -> list[Tab]:
        """칸 제목에 이어 적는 판정별 목록. 첫 목록의 이름은 탭 이름을 겸한다. 수동 점검표의 수는 남은 항목이다."""
        size = lambda k: self.state.left(self.match(k)) if k == MANUAL else len(self.match(k))
        return [Tab("취약점" if k == "fail" else self.kind_name(k), k == self.kind, lambda k=k: self.show(k), size(k)) for k in self.views]

    def keys(self) -> list[tuple[str, str]]:
        i, out = self.item(), []
        if not i:
            return [("Enter", "전체에서 보기")] if self.q and self.match("all") else [("f", "다른 판정 보기"), *([("a", "범위 바꾸기")] if self.scope else [])]
        if self.focus == 0:
            out = [("Enter", "열기"), ("v c g n", "판정")]
        else:
            link = self.doc.link()
            out = [*([("Enter", link.label)] if link else self.doc.hint()), ("v c g n", "판정"), *([("o", "근거 전체")] if link and isinstance(link.data, dict) and "raw" in link.data and link.label != "근거 전체 보기" else []),
                   *([("x", "지정 해제")] if link and isinstance(link.data, dict) and "ref" in link.data and "raw" not in link.data else [])]
        if self.stored(i) and not any(k == "Enter" and t == OPEN["stores"] for k, t in out):
            out.append(("s", "저장된 값"))
        if self.shell.undo:
            out.append(("z", "되돌리기"))
        return [*out, ("/", "찾기"), ("f", "다른 판정 보기"), ("e", "비고"), ("u", "고정 풀기" if self.state.locked(i) else "판정 고정"), ("r", "다시 점검"), ("a", "범위"), ("p", "증적 지정")]

    def help(self) -> list[tuple[str, str]]:
        return [("v", "취약으로 판정"), ("c", "확인필요로 판정"), ("g", "양호로 판정"), ("n", "해당없음으로 판정"), ("u", "지금 판정 고정, 고정한 항목은 풀고 다시 점검"), ("e", "비고 쓰기"), ("r", "이 항목만 다시 점검"),
                ("f, 좌우 키", "취약, 확인필요, 수동 점검표, 양호 등 다른 목록"), ("a", "분류나 플랫폼으로 좁히기"), ("s", "근거가 나온 저장소 열기"), ("o", "고른 근거의 전체 내용"), ("p", "요청이나 후킹 이벤트를 증적으로 지정"),
                ("x", "고른 지정 증적 해제"), ("Ctrl+D, Ctrl+U", "목록에서 내용 넘기기")]

    def commands(self) -> list[Choice]:
        i = self.item()
        out = [Choice("범위 고르기", "분류나 플랫폼으로 좁히기", self.pick_scope)]
        if i:
            iid = i["id"]
            out = [Choice("다시 점검", f"{iid} 항목만", lambda: self.rerun(i), f"run {iid}"), Choice("비고 쓰기", iid, lambda: self.write_note(i), f"note {iid}"),
                   Choice("증적 지정", f"받은 요청이나 후킹 이벤트를 {iid}에 붙이기", lambda: self.pick_pin(i)), *out,
                   Choice("판정과 결과 지우기", f"{iid} 항목의 결과와 비고를 지우고 미점검으로", lambda: self.wipe(i), f"set {iid} pending")]
        return out

    def picked(self) -> tuple[str, str] | None:
        link = self.doc.link() if self.focus == 1 else None
        if link is None or link.data is None:
            return None
        return (link.data["value"], "값") if isinstance(link.data, dict) and "raw" in link.data else (link.data["ref"], "증적 번호") if isinstance(link.data, dict) else (str(link.data), "경로")

    def stored(self, i: dict[str, Any]) -> dict[str, Any] | None:
        """근거가 나온 첫 저장소의 자리."""
        return next((r["ref"] for r in self.state.rows(i) if r["ref"] and r["ref"].get("tab") == "stores"), None)

    def on(self, key: str) -> bool:
        i = self.item()
        if key == "f" or self.focus == 0 and key in ("left", "right"):
            views = self.views
            self.show(views[(views.index(self.kind) + (-1 if key == "left" else 1)) % len(views)])
        elif key == "a":
            self.pick_scope()
        elif not i:
            if key == "enter" and self.q:
                self.kind = "all"
        elif key in JUDGE:
            self.judge(i, JUDGE[key])
        elif key == "u":
            self.lock(i)
        elif key == "r":
            self.rerun(i)
        elif key == "e":
            self.write_note(i)
        elif key == "p":
            self.pick_pin(i)
        elif key == "s":
            ref = self.stored(i)
            self.shell.jump(ref) if ref else self.shell.say(f"{i['id']}: 저장소에서 나온 근거 없음", keep=False)
        elif key in ("ctrl+d", "ctrl+u"):
            self.doc.scroll(10 if key == "ctrl+d" else -10)
        elif self.focus == 1:
            link = self.doc.link()
            data = link.data if link and isinstance(link.data, dict) else {}
            if key == "o" and "raw" in data:
                self.open_row(i, data)
            elif key == "x" and data and "raw" not in data:
                self.unpin(i, data)
            elif key == "left":
                self.focus = 0
            else:
                return self.doc.on(key)
        elif key == "enter":
            self.focus = 1
        else:
            ids = [x["id"] for x in self.items()]
            step = MOVES.get(key) or {"pagedown": 10, "pageup": -10}.get(key)
            if step is None:
                return False
            self.choose(ids[max(0, min(len(ids) - 1, ids.index(i["id"]) + step))])
        return True

    # ------------------------------------------------------------ 판정, 비고, 증적 지정
    def save(self, i: dict[str, Any], status: str | None, note: str | None, then: Callable[[], Any], fail: str) -> None:
        self.shell.run(self.shell.client.set_status(i["id"], status, note, by="tui"), lambda p: (self.shell.put(p), then()), f"{i['id']} {fail}")

    def judge(self, i: dict[str, Any], new: str) -> None:
        st, sh, iid = self.state, self.shell, i["id"]
        old, locked = st.status(i), st.locked(i)
        if old == new and locked:
            return sh.say(f"{iid} 이미 {lines.toward(look(new).name)} 고정", keep=False)

        def done() -> None:
            sh.undo.append((iid, old, locked))
            now = st.items.get(iid) or i
            if not (st.listed(now) and st.done(i)):                      # 확인한 항목의 판정만 바꾸면 확인함 묶음에 둠
                self.keep = iid
            text = f"{iid} {look(new).name} 판정 고정" if old == new else f"{iid} 판정을 {look(old).name}에서 {lines.toward(look(new).name)} 변경"
            if st.listed(i) and not st.listed(now):                      # 취약으로 정한 점검표 항목
                text += ", 점검표에서 결과로 옮김"
            elif st.listed(now) and st.done(now):
                text += f", 점검표 {st.left()}개 남음"
            sh.say(text, more=("z", "되돌리기", sh.revert))
        self.save(i, new, None, done, "판정 실패")

    def lock(self, i: dict[str, Any]) -> None:
        """고정한 판정은 풀고 다시 점검하고, 고정하지 않은 판정은 고정한다."""
        st, sh, iid, status = self.state, self.shell, i["id"], self.state.status(i)
        if not st.locked(i):
            return self.judge(i, status) if status in VERDICTS else sh.say(f"{iid}: {look(status).name} 상태는 고정할 수 없음, v c g n으로 판정", "warn", keep=False)
        self.keep = iid
        if i.get("checks"):
            sh.run(sh.client.run_item(iid, unlock=True), lambda _: sh.say(f"{iid} 고정을 풀고 다시 점검"), f"{iid} 고정 풀기 실패")
        else:                                                            # 자동 점검이 없으면 돌아갈 도구 판정도 없음
            self.save(i, "pending", self.own_note(i), lambda: sh.say(f"{iid} 고정을 풀고 미점검으로 되돌림"), "고정 풀기 실패")

    def rerun(self, i: dict[str, Any]) -> None:
        sh, iid = self.shell, i["id"]
        if not i.get("checks"):
            sh.say(f"{iid}: 자동 점검이 없는 수동 항목 → 재점검 대상 아님", "warn")
        elif self.state.locked(i):
            sh.say(f"{iid}: 수동 판정 고정 항목 → u로 고정을 풀고 다시 점검", "warn")
        else:
            sh.run(sh.client.run_item(iid), lambda _: sh.say(f"{iid} 재점검 요청"), f"{iid} 재점검 요청 실패")

    def wipe(self, i: dict[str, Any]) -> None:
        sh, iid = self.shell, i["id"]

        def go() -> None:
            self.keep = iid
            self.save(i, "pending", None, lambda: sh.say(f"{iid} 미점검으로 되돌리고 결과와 비고를 지움"), "지우기 실패")
        sh.confirm(f"{iid} 판정, 점검 결과, 비고를 지울까", "되돌릴 수 없음. 이력과 증적 파일은 남고, 자동 점검이 있는 항목은 곧 다시 점검", "지우기", go)

    def own_note(self, i: dict[str, Any]) -> str:
        """점검자가 쓴 비고. 도구가 적은 요약은 비고가 아니다."""
        s = self.state.of(i)
        note = str(s.get("note") or "")
        return note if s.get("note_manual", note != str(s.get("auto_summary") or "")) else ""

    def write_note(self, i: dict[str, Any]) -> None:
        def done(text: str) -> None:
            note = text.replace(RETURN.strip(), "\n").replace(" \n ", "\n")
            self.save(i, None, note, lambda: self.shell.say(f"{i['id']} 비고 {'저장' if note.strip() else '지움'}"), "비고 저장 실패")
        self.shell.ask(f"{i['id']} 비고", self.own_note(i).replace("\n", RETURN), done, "보고서에 함께 실림")

    def pick_scope(self) -> None:
        items = list(self.state.items.values())

        def choice(name: str, scope: tuple[str, str] | None, n: int) -> Choice:
            return Choice(name, f"{n}개 항목" + (", 지금 범위" if scope == self.scope else ""), lambda: (setattr(self, "scope", scope), self.show(self.kind)))
        platforms = list(dict.fromkeys(p for i in items for p in i.get("platform") or []))
        self.shell.pick("범위", [choice("모든 항목", None, len(items)), *(choice(name, ("group", g), sum(i.get("group") == g for i in items)) for g, name in self.areas().items()),
                               *(choice(f"{PLATFORM_KO.get(p, p)} 항목", ("platform", p), sum(p in (i.get("platform") or []) for i in items)) for p in platforms)])

    def pick_pin(self, i: dict[str, Any]) -> None:
        """받은 요청과 후킹 이벤트 가운데 하나를 항목의 증적으로 지정한다. 메모를 물어 함께 남긴다."""
        st, sh, iid = self.state, self.shell, i["id"]

        def ask(kind: str, ref: str) -> None:
            def pin(note: str) -> None:
                sh.run(sh.client.pin_evidence(iid, kind, ref, note.strip() or None), lambda p: (sh.put(p), sh.say(f"{iid} 증적 지정: {PIN_KIND_KO.get(kind, kind)} {ref}")), f"{iid} 증적 지정 실패")
            sh.ask("메모", "", pin, "이 증적을 붙이는 이유 (비워도 됨)")
        flows = [Choice(f"요청 {r['id']}", lines.flow_line(r), lambda r=r: ask("flow", str(r["id"]))) for r in reversed(st.flow_rows) if r.get("id")]
        hooks = [Choice(f"후킹 {e.get('script')}", lines.hook_event_line(e), lambda e=e: ask("hook", f"{e['session']}:{e['seq']}")) for e in reversed(st.hook_events) if e.get("session") and e.get("seq") is not None]
        sh.pick(f"{iid} 증적 지정", [*flows[:PIN_CHOICES], *hooks[:PIN_CHOICES]], "받은 요청과 후킹 이벤트 없음" if not flows and not hooks else "맞는 기록 없음")

    def unpin(self, i: dict[str, Any], pin: dict[str, Any]) -> None:
        sh, iid, kind, ref = self.shell, i["id"], str(pin.get("kind")), str(pin.get("ref"))
        sh.confirm(f"{iid}에 지정한 증적을 해제할까", lines.pin_line(pin), "해제", lambda: sh.run(
            sh.client.pin_evidence(iid, kind, ref, action="unpin"), lambda p: (sh.put(p), sh.say(f"{iid} 증적 지정 해제: {PIN_KIND_KO.get(kind, kind)} {ref}")), f"{iid} 증적 해제 실패"))

    # ------------------------------------------------------------ 근거의 자리
    def open_row(self, i: dict[str, Any], row: dict[str, Any]) -> None:
        """근거 하나의 전체: 줄이지 않은 값, 호출한 코드, 점검이 남긴 원래 줄."""
        def build(w: int) -> Sheet:
            d = Sheet(w, 16)
            for name, text in (("위치", row["where"]), ("이름", row["name"])):
                d.sec(name)
                d.text(text)
            d.sec("값")
            for line in flow(value(row["value"], row["spans"]), d.body):
                d.add(line)
            if row.get("frame"):
                d.sec("호출한 코드")
                d.text(row["frame"])
            d.sec("찾은 방법")
            d.text(f"{found_by(row['check'])} ({row['check']}), {look(row['status']).name}")
            if row.get("raw"):
                d.sec("점검이 남긴 줄")
                for line in str(row["raw"]).split("\n"):
                    d.line([seg(line)], mark=True)
            return d
        self.shell.view(f"{i['id']} 근거", build, row["value"])

    def open_code(self, i: dict[str, Any], row: dict[str, Any]) -> None:
        """소스 파일을 그 줄에 맞춰 연다. 이 프로그램이 파일을 읽을 수 없으면 근거 전체를 보인다."""
        ref = row["ref"]

        def show(text: str | None) -> None:
            if text is None:
                return self.open_row(i, row)
            rows, at = text.splitlines(), lines.number(ref.get("line"))
            first, last = max(1, at - CODE_AROUND), min(len(rows), at + CODE_AROUND)

            def build(w: int) -> Sheet:
                d = Sheet(w, 8)
                if last - first + 1 < len(rows):
                    d.add([seg(f"전체 {len(rows)}줄 중 {first}–{last}줄", INK2)])
                for n, line in enumerate(rows[first - 1:last], first):
                    d.name = (f"{n:>5}", HEAD if n == at else INK3)
                    for part in flow(value(line, exposed(line) if n == at else ()), d.body):
                        d.add(part, BAD_CODE if n == at else "")
                return d
            self.shell.view(f"{ref['file']} {at}줄", build, f"{ref['file']}:{at}", "파일 자리", str(at))
        self.shell.run(self.shell.client.source(str(ref.get("file"))), show, "소스 파일 읽기 실패")

    def link(self, i: dict[str, Any], row: dict[str, Any]) -> Link:
        tab = (row["ref"] or {}).get("tab")
        if tab == "code":
            return Link(lambda: self.open_code(i, row), OPEN[tab], row)
        return Link(lambda: self.shell.jump(row["ref"]), OPEN[tab], row) if tab in OPEN else Link(lambda: self.open_row(i, row), "근거 전체 보기", row)

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        return [(1, self.detail, 0, 0, w, h)]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        st, items, sel = self.state, self.items(), self.item()

        def mine(i: dict[str, Any]) -> bool:                             # 판정이 바뀌어 잠시 남겨 둔 항목은 세지 않음
            return st.inside(i, self.kind) and not (self.kind == MANUAL and st.done(i) and not self.closed(i))
        rank = self.kind in ("fail", "review")
        x, y, w, h = self.panel(c, x, y, w, h, self.tabs(), "", 0)
        note = ", ".join([*([f"찾기: {fit(self.q, 16)}"] if self.q else []), *([f"범위: {self.scope_name()}"] if self.scope else [])])
        if not items:
            c.note([seg(note, HEAD)] if note else [])
            return self.nothing(c, x, y, w)
        areas = self.areas()

        def group(i: dict[str, Any]) -> str:
            if self.kind == MANUAL:
                return "확인함" if self.closed(i) else f"{LEADS} 있음" if leads(i) else areas.get(str(i.get("group")), "")
            return (NO_SUSPICION if self.kind == "review" and st.quiet(i) else f"심각도 {severity(i)}") if rank else areas.get(str(i.get("group")), "")
        count: dict[str, int] = {}
        for i in items:
            count[group(i)] = count.get(group(i), 0) + mine(i)
        rows, last, wide = [], None, max(cell_len(i["id"]) for i in items) + 1
        for i in items:
            if group(i) != last:
                last = group(i)
                rows.append(([([seg(last, HEAD, "", "b")], [seg(str(count[last]), INK2)])], None))
            status, phase, n = st.status(i), st.phase(i), leads(i)
            tags = [*([seg("고정", INK2)] if st.locked(i) else []), *([seg("비고", INK2)] if self.own_note(i) else []),
                    *(lead := [seg(f"단서 {n}", INK3)] if n and self.kind == MANUAL else []),
                    *([seg(look(phase).name, look(phase).fg)] if phase != status or self.kind != status and not (self.kind == MANUAL and status == "review") else [seg(f"근거 {n}", INK3)] if n and w >= 64 and not lead else [])]
            right = [part for t in tags for part in (seg(" "), t)]
            title = fit(i.get("headline") or i.get("title") or i["id"], w - wide - 3 - width(right))
            rows.append(([([seg(pad(i["id"], wide), INK2), seg(title)], right)], i["id"]))
        self.menu.at = [i["id"] for i in items].index(sel["id"])
        self.menu.draw(c, x, y, w, h, rows, self.focus == 0, lambda id_, again: (self.choose(id_), setattr(self, "focus", 1 if again else 0)))
        c.note([seg(note, HEAD)] if note else [])

    def nothing(self, c: Canvas, x: int, y: int, w: int) -> None:
        """빈 목록: 다른 판정에 있는 것과 할 수 있는 일."""
        st = self.state
        if self.q:
            head, rest = "맞는 항목 없음", [f"{look(k).name}에 {n}건" for k in self.views if k != "all" and (n := len(self.match(k)))]
            text = ", ".join(rest) or "찾는 말 변경"
        elif not st.items:
            head, rest, text = "점검 항목 없음", [], self.shell.problem() or "서버의 자료를 기다리는 중"
        else:
            head, rest, text = "항목 없음", [], f"미점검 {st.count('pending')}건, R 로 전체 점검" if st.count("pending") and self.kind != "pending" else ""
        c.put(x + 1, y, head, HEAD, "", "b")
        body = [t for t in wrap(text, w - 2) if t]
        for n, t in enumerate(body):
            c.put(x + 1, y + 1 + n, t, INK2)
        if rest:
            yy = y + 2 + len(body)
            c.put(x + 1, yy, "전체에서 보기: Enter", ACCENT)
            c.hit(x, yy, w, 1, lambda: setattr(self, "kind", "all"))

    def detail(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        i = self.item()
        if not i:
            self.doc.links = []
            self.panel(c, x, y, w, h, "내용", "", 1)
            return
        st = self.state
        now, title = look(st.phase(i)), str(i.get("headline") or i.get("title") or "")
        meta = f"심각도 {severity(i)}, {self.areas().get(str(i.get('group')), '')}"
        fg = FOCUS if self.focus == 1 else INK
        x, y, w, h = self.panel(c, x, y, w, h, [seg(i["id"], fg, "", "b"), seg("  "), seg("남음" if st.listed(i) and st.phase(i) in ("review", "pending") else now.name, now.fg if now.fg == FAIL else fg, "", "b")], meta, 1)
        # 재료가 그대로면 다시 만들지 않는다: 키를 누를 때마다 근거 수백 줄의 줄바꿈을 다시 계산하지 않기 위함
        made = (i, w, self.q, st.remaining(i), st.hooks, st.traffic, st.hook_events[-1] if st.hook_events else None, st.overview, self.shell.connected)
        if self.made is None or len(self.made[0]) != len(made) or any(a is not b and a != b for a, b in zip(self.made[0], made)):
            self.made = made, self.sheet(i, title, w)
        self.doc.draw(c, x, y, w, h, self.made[1], self.focus == 1)

    # ------------------------------------------------------------ 내용
    def tool_verdict(self, i: dict[str, Any]) -> str:
        """고정한 항목에서 마지막 자동 점검이 낸 판정. 남아 있는 이력에 없으면 빈 글."""
        return next((str(h.get("status")) for h in reversed(self.state.of(i).get("history") or []) if h.get("kind") == "auto"), "")

    def sheet(self, i: dict[str, Any], title: str, w: int) -> Sheet:
        st, s = self.state, self.state.of(i)
        x, status, tool = knowledge.explain(i["id"], st.platform) or {}, st.status(i), self.tool_verdict(i) if st.locked(i) else ""
        kind = tool if status in ("pass", "na") and tool in ("fail", "review") else status       # 내 판정이 양호라도 도구가 찾은 근거의 설명은 남김
        d, rows = Sheet(w, 20), st.rows(i)

        def sec(name: str, v: Any, fn: Callable[[Any], Any] | None = None) -> None:
            if v:
                d.sec(name)
                (fn or (lambda v: [d.text(p) for p in many(v)]))(v)
        if title:
            for p in wrap(title, min(100, w - 4)):
                d.add([seg(p, HEAD, "", "b")], wide=True)
        if i.get("title") and i.get("title") != (title or i.get("headline")):
            for p in wrap(i["title"], min(100, w - 4)):
                d.add([seg(p, INK2)], wide=True)
        self.verdict(d, i, tool)
        if st.listed(i):
            d.sec(CHECKLIST)
            d.text("도구가 판단할 수 없어 직접 확인하는 항목. " + ("확인을 마쳐 점검표에 결과로 남음" if st.done(i) else "g 양호나 n 해당없음이면 점검표에 확인한 것으로 남고, v 취약이면 결과로 옮김"), INK2)
        sec("비고", self.own_note(i))
        if kind == "na":
            sec("적용하지 않은 이유", self.why_not(i))
            if rows:
                self.found(d, i, rows)
        elif kind == "pass" or kind == "review" and st.quiet(i):
            sec("어떤 문제일 수 있나", x.get("what") or i.get("description"))
            sec("왜 위험한가", x.get("why"))
            self.results(d, i, kind)
            if rows:
                self.found(d, i, rows)
            if kind == "review":
                sec("확인할 것", x.get("retest") or i.get("howto"), d.steps)
                d.text("확인한 뒤 v 취약이나 g 양호로 판정", INK2)
        else:
            fail = kind == "fail"
            sec("무슨 취약점인가" if fail else "어떤 문제일 수 있나", x.get("what") or i.get("description"))
            sec("왜 취약한가" if fail else "왜 위험한가", x.get("why"))
            if rows:
                self.found(d, i, rows)
            else:
                sec("이 앱에서 찾은 근거", "아직 점검하지 않음" if kind == "pending" and not s.get("results") else "자동으로 찾은 근거 없음, 직접 확인 필요")
            if not fail:
                sec("확인할 것", x.get("retest") or i.get("howto"), d.steps)
                d.text("확인한 뒤 v 취약이나 g 양호로 판정", INK2)
            sec("어떻게 악용되나", x.get("attack"), d.steps)
            sec("예상 피해", x.get("impact") or i.get("risk"))
            sec("고치는 방법", x.get("fix"), d.steps)
            self.code(d, x.get("code") or {})
            if fail:
                sec("다시 확인하는 방법", x.get("retest"), d.steps)
            sec(f"심각도 {severity(i)}, 이유", x.get("basis"))
        self.pins(d, i)
        if kind not in ("na", "pass") and not (kind == "review" and st.quiet(i)):     # 그 밖의 항목은 검사한 것에 이미 적음
            self.methods(d, i, rows)
        self.places(d, i, rows)
        self.standards(d, i, x)
        self.record(d, i)
        return d

    def verdict(self, d: Sheet, i: dict[str, Any], tool: str) -> None:
        """판정과 실행 상태. 바꿀 것이 없는 평범한 항목에는 줄을 만들지 않는다."""
        st, status, phase = self.state, self.state.status(i), self.state.phase(i)
        wait = {"running": "점검중", "queued": "실행 차례를 기다리는 중", "device_wait": "기기 연결을 기다리는 중, 연결되면 자동 점검"}.get(phase)
        if wait and phase != status:
            d.sec("실행")
            d.text(f"{wait}, 직전 판정 {look(status).name}")
        if st.locked(i):
            d.sec("판정")
            differs = tool and tool != status
            d.text(f"도구 판정 {look(tool).name}, 내 판정 {look(status).name}" if differs else f"내 판정 {look(status).name}", deco="b")
            d.text("고정한 판정이라 자동 점검이 바꾸지 않음" + (", u로 고정을 풀고 다시 점검" if i.get("checks") else ""), INK2)
            if differs and not self.own_note(i):
                d.text("바꾼 이유를 e 비고에 적으면 보고서에 함께 표시", INK2)

    def why_not(self, i: dict[str, Any]) -> str:
        only = i.get("platform") or []
        if only and self.state.platform not in only:
            return f"{', '.join(PLATFORM_KO.get(p, p) for p in only)} 전용 항목이라 이번 {PLATFORM_KO.get(self.state.platform, self.state.platform)} 점검 대상이 아님"
        return str(self.state.of(i).get("auto_summary") or "점검자가 이 앱에 해당하지 않는다고 판정")

    def results(self, d: Sheet, i: dict[str, Any], kind: str) -> None:
        """문제가 나오지 않은 항목: 무엇을 검사했고 어떤 결과였는지."""
        quiet = quiet_rows(self.state.of(i))
        ran = [(name, r) for name, r in lines.results_of(i) if r.get("status") != "skip" and name not in quiet]
        d.sec("검사한 것")
        if not ran and quiet:
            return self.nothing_found(d, quiet)
        if not ran:
            d.text("실행한 자동 점검 없음" + (", 점검자가 직접 판정" if self.state.locked(i) else ""))
            return
        for name, r in ran:
            d.text(f"{found_by(name)}: {r.get('summary') or '-'}")
        self.nothing_found(d, quiet)
        if kind == "review":
            d.sec("결과")
            d.text("문제가 되는 코드와 설정이 나오지 않음. 자동 점검만으로는 문제가 없다고 확정할 수 없어 양호로 두지 않음")

    @staticmethod
    def nothing_found(d: Sheet, quiet: dict[str, dict[str, Any]]) -> None:
        """나온 것이 없는 검색은 앱에 대해 말해 주는 것이 없으므로 무엇을 찾아보았는지만 한 줄로 적는다."""
        if quiet:
            d.text(f"찾았으나 나오지 않은 것 {len(quiet)}개 ({', '.join(dict.fromkeys(map(found_by, quiet)))})", INK3)

    def found(self, d: Sheet, i: dict[str, Any], rows: list[dict[str, Any]]) -> None:
        suspects = leads(i)
        lead = suspects > 0 and self.state.listed(i)                      # 수동 점검표의 의심 근거는 목록과 같은 말로
        d.count(LEADS if lead else "이 앱에서 찾은 근거", suspects if lead else len(rows))
        if 0 < suspects < len(rows):
            d.rows[-1][1].append(seg(f", 참고할 근거 {len(rows) - suspects}건" if lead else f", 이 중 의심 근거 {suspects}건", INK2))
        self.table(d, i, rows[:ROWS_SHOWN])
        if len(rows) > ROWS_SHOWN:
            def whole(w: int) -> Sheet:
                sheet = Sheet(w, 19)
                self.table(sheet, i, rows)
                return sheet
            d.add([seg(f" 나머지 {len(rows) - ROWS_SHOWN}건 포함 모두 보기", ACCENT, "", "u")], wide=True, link=Link(lambda: self.shell.view(f"{i['id']} 근거 {len(rows)}건", whole), "모두 보기"))

    def table(self, d: Sheet, i: dict[str, Any], rows: list[dict[str, Any]]) -> None:
        """근거 표. 값은 줄을 바꿔 모두 보이고, 항목의 판정과 다른 근거에는 그 판정을 적는다."""
        words, status = self.q.split(), self.state.status(i)

        def shown(r: dict[str, Any]) -> Line:
            text = str(r["value"])
            line = value(text[:VALUE_SHOWN], r["spans"], words=words)
            more = [seg(f"… 전체 {len(text):,}자는 o", INK3)] if len(text) > VALUE_SHOWN else []
            other = [seg(f"  {look(r['status']).name}", look(r["status"]).fg)] if r["status"] != status and r["status"] in VERDICTS and not self.state.locked(i) else []
            return [*line, *more, *other]

        def opens(r: dict[str, Any]) -> str:
            return WORD.get((r["ref"] or {}).get("tab"), "전체")
        if d.w >= 88:
            long = max(cell_len(r["value"][:99]) for r in rows) > 40       # 긴 값이 있으면 값 칸을 넓힘
            a, b = (min(most, max(cell_len(r[k]) for r in rows)) for k, most in (("where", 26 if long else 32), ("name", 20 if long else 26)))
            d.table([("위치", max(a, 4)), ("이름", max(b, 4)), ("값", 0), ("열기", 6)],
                    [([value(r["where"], (), words=words, fg=INK2), value(r["name"], (), words=words), shown(r), [seg(opens(r), ACCENT, "", "u")]], self.link(i, r)) for r in rows])
            return
        d.add([seg(pad(" 위치, 이름, 값", d.w - 2), INK2, SUB)], wide=True)
        for r in rows:
            link = self.link(i, r)
            for n, line in enumerate(flow([*value(r["where"], (), words=words, fg=INK2), seg("  "), *value(r["name"], (), words=words)], d.w - 13)):
                d.add([seg(" "), *line, *([seg(" " * (d.w - 10 - width(line))), seg(opens(r), ACCENT, "", "u")] if not n else [])], wide=True, link=link)
            for line in flow(shown(r), d.w - 7):
                d.add([seg("    "), *line], wide=True, link=link)

    @staticmethod
    def code(d: Sheet, code: dict[str, Any]) -> None:
        for name, text, sign, fg, bg in (("문제가 되는 코드 예시", code.get("bad"), "-", FAIL, BAD_CODE), ("고친 코드", code.get("good"), "+", PASS, GOOD_CODE)):
            if text:
                d.add()
                d.add([seg(name, INK2, "", "b")])
                d.code(str(text), sign, fg, bg)

    def pins(self, d: Sheet, i: dict[str, Any]) -> None:
        pins = [p for p in self.state.of(i).get("pinned") or [] if isinstance(p, dict)]
        if pins:
            d.sec("지정한 증적")
        for p in pins:
            tab = {"flow": "flows", "hook": "hooks"}.get(str(p.get("kind")))
            ref = {"tab": tab, "id" if tab == "flows" else "ref": str(p.get("ref") or "")}
            d.text(lines.pin_line(p), link=Link(lambda ref=ref: self.shell.jump(ref), OPEN[tab], {"kind": p.get("kind"), "ref": str(p.get("ref") or ""), "label": p.get("label"), "note": p.get("note")}) if tab else None, mark=True)

    def methods(self, d: Sheet, i: dict[str, Any], rows: list[dict[str, Any]]) -> None:
        seen, quiet = {r["check"] for r in rows}, quiet_rows(self.state.of(i))
        ran = {name: str(r.get("status")) for name, r in lines.results_of(i) if r.get("status") != "skip" and name not in quiet}
        hit = list(dict.fromkeys(found_by(k) for k, v in ran.items() if k in seen or v == "fail"))
        miss = [n for n in dict.fromkeys(found_by(k) for k, v in ran.items() if k not in seen and v not in ("fail", "error")) if n not in hit]
        broken = list(dict.fromkeys(found_by(k) for k, v in ran.items() if v == "error"))
        if hit or miss or broken or quiet:
            d.sec("찾은 방법")
            for text, fg in ((", ".join(hit), INK), (f"{'함께 확인, ' if hit else ''}발견 없음: {', '.join(miss)}" if miss else "", INK2), (f"실행 오류: {', '.join(broken)}" if broken else "", REVIEW)):
                if text:
                    d.text(text, fg)
            self.nothing_found(d, quiet)

    def places(self, d: Sheet, i: dict[str, Any], rows: list[dict[str, Any]]) -> None:
        """근거가 나온 저장소와, 같은 소스 파일에서 근거가 나온 다른 항목."""
        shops: dict[str, list[Any]] = {}
        for r in rows:
            if r["ref"] and r["ref"].get("tab") == "stores":
                shops.setdefault(str(r["ref"].get("path")), [0, r["ref"]])[0] += 1
        names = {str(f.get("path")): str(s.get("name")) for s in (self.state.overview or {}).get("stores") or [] for f in s.get("files") or []}
        if shops:
            d.sec("근거가 나온 저장소")
            size = max(cell_len(names.get(path, "저장소")) for path in shops) + 2
            for path, (n, ref) in shops.items():
                link = Link(lambda ref=ref: self.shell.jump(ref), OPEN["stores"], path)
                for k, part in enumerate(flow([seg(path), seg(f"  근거 {n}", INK2)], max(12, d.body - size))):
                    d.add([seg(pad(names.get(path, "저장소") if not k else "", size), ACCENT), *part], link=link)

        def files(item: dict[str, Any]) -> set[str]:
            return {str(r["ref"]["file"]) for r in self.state.rows(item) if r["ref"] and r["ref"].get("tab") == "code"}
        mine = files(i)
        near = [q for q in self.state.items.values() if q is not i and self.state.status(q) in ("fail", "review") and mine & files(q)] if mine else []
        if near:
            d.sec("같은 파일의 항목")
            for q in self.state.ordered(near)[:4]:
                link = Link(lambda q=q: self.shell.jump({"tab": "items", "id": q["id"]}), "항목 열기", q["id"])
                for n, t in enumerate(wrap(q.get("headline") or q.get("title") or "", d.body - 16)):
                    d.add([seg(pad(q["id"] if not n else "", 15), ACCENT), seg(t)], link=link)

    def standards(self, d: Sheet, i: dict[str, Any], x: dict[str, Any]) -> None:
        d.sec("기준")
        covers = [str(t)[len("covers:"):] for t in i.get("tags") or [] if str(t).startswith("covers:")]
        table = [*((name, many(i.get(key) or x.get(key)), about) for key, name, about in STANDARDS), ("Top 10", many(i.get("mtop10")), "모바일 10대 위험"), ("상세 코드", covers, "점검 코드")]
        for name, ids, about in table:
            for n, sid in enumerate(ids):
                known = self.state.standards.get(sid)
                title = str((known or {}).get("title") or "") if known else "" if name in ("CWE", "상세 코드") else "표준 목록에 없는 번호"
                for k, t in enumerate(wrap(f"{sid}  {title if title != sid else ''}".rstrip(), d.body - 30)):
                    first = not n and not k
                    d.add([seg(pad(name if first else "", 10), INK2), seg(pad(about if first else "", 20), INK3), seg(t)])

    def record(self, d: Sheet, i: dict[str, Any]) -> None:
        """점검 도구의 기록: 점검마다의 결과, 관찰, 증적 파일, 시각, 이력."""
        st, s, specs = self.state, self.state.of(i), lines.specs_of(i)
        results, quiet = dict(lines.results_of(i)), quiet_rows(s)
        if not specs:
            d.sec("자동 점검")
            d.text("자동 점검 없음 (직접 확인해 판정하는 항목)", INK2)
        specs = [spec for spec in specs if str(spec.get("name") or "") not in quiet]      # 나온 것이 없는 검색은 위의 한 줄이 전부
        if specs:
            d.sec("자동 점검")
        for spec in specs:
            name, r = str(spec.get("name") or ""), results.get(str(spec.get("name") or "")) or {}
            every = f"{spec['interval']}초마다" if spec.get("interval") else "한 번"
            label = [seg(result_label(r), look(str(r.get("status"))).fg, "", "b")] if r else [seg("결과 없음", INK3)]
            d.line([seg(found_by(name), INK, "", "b"), seg(f"  {name}, {every}  ", INK3), *label])
            if r:
                d.text(f"{r.get('summary') or '-'} ({lines.hms(r.get('ts'))})", lead="  ", mark=True)
                data = lines.compact_data(r.get("data"))
                d.line([seg(f"  증적 {len(r.get('evidence') or [])}줄" + (f", data: {lines.clip_cells(data, lines.DATA_LINE_LIMIT)}" if data else ""), INK3)], 2)
        notes = [t for t in st.notes(i) if not t.startswith("증적 파일:")]           # 파일은 아래 구역에 있음
        if notes:
            d.sec("점검 범위")
            for t in notes[:NOTES_SHOWN]:
                d.text(t, INK2, mark=True)
            if len(notes) > NOTES_SHOWN:
                d.text(f"외 {len(notes) - NOTES_SHOWN}줄", INK3)
        self.observed(d, i)
        files = lines.item_files(i)
        if files:
            d.sec("증적 파일")
            for f in files[:FILES_SHOWN]:
                d.text(f"{f['path']} ({f.get('check') or '-'})", link=Link(lambda p=f["path"]: self.shell.copy(p, "경로"), "경로 복사", f["path"]))
            if len(files) > FILES_SHOWN:
                d.text(f"외 {len(files) - FILES_SHOWN}개", INK3)
        d.sec("점검한 파일")
        inputs = [(k, str(v)) for k in lines.INPUT_KEYS if (v := st.target.get(k)) and str(v).strip()]
        for k, v in inputs:
            d.line([seg(pad(k, 12), INK3), seg(v)], 12)
        if not inputs:
            d.text("없음, 정적 점검을 하지 않음 → target 의 source_dir, manifest, apk, ipa, app_dir 확인", INK2)
        if str(i.get("howto") or "").strip():
            d.sec("점검 절차")
            d.text(str(i["howto"]).strip())
        if self.own_note(i) and s.get("auto_summary"):                   # 비고가 자동 요약을 가리므로 함께 보임
            d.sec("자동 요약")
            d.text(s["auto_summary"], INK2, mark=True)
        d.sec("점검 시각")
        d.text(f"판정 {lines.stamp(s.get('updated_at'))} ({s.get('updated_by') or '-'})" + (f", 마지막 점검 {lines.stamp(s['evaluated_at'])}" if s.get("evaluated_at") else ""))
        if specs:
            left = st.remaining(i)
            d.text("주기 점검 보류 (판정 고정)" if st.locked(i) else f"다음 자동 점검 {left}초 뒤" if left is not None else "예약한 자동 점검 없음", INK2)
        history = [h for h in s.get("history") or [] if isinstance(h, dict)]
        if history:
            d.sec("이력")
        for h in history[::-1][:HISTORY_SHOWN]:
            now, kind = look(str(h.get("status") or "")), lines.HISTORY_KIND_KO.get(str(h.get("kind")), str(h.get("kind") or ""))
            d.line([seg(f"{lines.stamp(h.get('ts'))}  ", INK3), seg(now.name, now.fg, "", "b"), seg(f"  {kind + ', ' if kind else ''}{h.get('by') or '-'}", INK2), seg(f"  {lines.clip(h['note'], 80)}" if h.get("note") else "", INK3)], 21)
        d.sec("항목 정보")
        method, tags = str(i.get("method") or ""), [str(t) for t in i.get("tags") or [] if not str(t).startswith("covers:")]
        d.text(f"방식 {METHOD_KO.get(method, method or '-')}, 플랫폼 {', '.join(PLATFORM_KO.get(p, p) for p in i.get('platform') or []) or '-'}" + (f", 태그 {', '.join(tags)}" if tags else ""), INK2)

    def observed(self, d: Sheet, i: dict[str, Any]) -> None:
        """후킹과 트래픽에서 본 것. 서비스가 켜져 있거나 항목에 그 점검이 있을 때만 구역을 만들고, 비었으면 이유를 적는다."""
        st = self.state
        if st.hooks is not None or lines.specs_of(i, "hook."):
            seen = lines.hook_observation_lines(i, st.hook_events, st.hooks)
            d.sec("후킹 관찰")
            for t in seen:
                d.text(t, mark=True)
            if not seen:
                d.text(lines.hooks_empty(st.hooks), INK2)
        if st.traffic is not None or lines.specs_of(i, "flow."):
            seen = lines.flow_observation_lines(i)
            d.sec("트래픽 관찰")
            for t in seen:
                d.text(t, mark=True)
            if not seen:
                d.text("트래픽 점검 결과 없음, 캡처 세션에서 앱 기능을 실행한 뒤 확인" if st.traffic is not None else lines.flows_empty(None), INK2)
