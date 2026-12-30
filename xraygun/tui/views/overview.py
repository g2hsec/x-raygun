"""개요 탭: 대상과 기기, 판정 수, 분류별 결과, 먼저 고칠 취약점, 저장소별 저장된 값, 점검 환경.

판정 수는 결과에 있는 항목만 세고 수동 점검표의 항목은 따로 센다. 두 수를 더하면 전체 항목 수다. 분류별 결과는 분류마다 판정 수를 적은 표다. 고른 칸(분류와 판정)은 이름으로 기억하므로 판정이 바뀌거나 창 크기가 달라져도 그대로이고, Enter 로 그 항목의
목록을 연다.
"""
from __future__ import annotations

from typing import Any

from rich.cells import cell_len

from ...cli_views import SPOTS, area, severity
from ...findings import MANUAL as LISTED
from .. import lines
from ..overlays import Choice
from ..theme import ACCENT, CELL, CHECKLIST, FAIL, HEAD, INK, INK2, INK3, MANUAL, OTHERS, REVIEW, SEL, VERDICTS, look
from ..widgets import Canvas, Line, Menu, Sheet, cut, fit, flow, pad, seg, value, wrap
from .base import Page

ABOUT, MAP, FIRST, SHELF, ENV = range(5)
NAME = 14                                                                # 분류 이름의 폭
COLUMNS = (("취약", "fail", 6), ("확인필요", "review", 10), ("양호", "pass", 6), ("해당없음", "na", 10), ("미점검", "pending", 8))
VALUE_MAX = 48                                                           # 먼저 고칠 취약점 옆에 보일 값의 폭
SIDE_BY_SIDE = 100                                                       # 오른쪽 영역이 이보다 넓으면 아래 칸들을 좌우로


class Overview(Page):
    title = "개요"
    panes = 5
    leads = False
    stay = ("sel", "col", "about", "map", "top", "store")

    def __init__(self, shell: Any) -> None:
        super().__init__(shell)
        self.sel, self.col = "", 0                                       # 고른 분류, 고른 열 (0 은 분류 이름)
        self.about, self.map, self.top, self.store = Menu(), Menu(), Menu(), Menu()
        self.told: list[tuple[str, str, str]] = []                       # 점검 환경 칸에 보일 줄

    # ------------------------------------------------------------ 자료
    def groups(self) -> list[tuple[str, str, list[dict[str, Any]]]]:
        """분류의 번호, 이름, 항목."""
        by: dict[str, list[dict[str, Any]]] = {}
        for i in self.state.items.values():
            by.setdefault(str(i.get("group")), []).append(i)
        return [(g, area({"id": g, "title": items[0].get("group_title") or g}), items) for g, items in by.items()]

    def columns(self) -> list[tuple[str, str, int]]:
        """판정마다의 열. 오류와 수동 점검표는 있을 때만."""
        return [*COLUMNS, *((name, kind, size) for name, kind, size in ((look("error").name, "error", 6), ("점검표", LISTED, 8)) if self.state.count(kind))]

    def number(self, items: list[dict[str, Any]], status: str) -> int:
        """항목 수. 처음 점검하는 중인 항목은 아직 미점검에 넣어 줄의 합이 전체 수와 같게 한다."""
        return sum(any(self.state.inside(i, k) for k in ((status, "running") if status == "pending" else (status,))) for i in items)

    def urgent(self) -> list[dict[str, Any]]:
        return self.state.ordered(i for i in self.state.items.values() if self.state.status(i) == "fail")

    def summary(self, w: int) -> Line:
        """접힌 칸: 기기와 앱."""
        st = self.state
        short, ok = st.device_text(short=True)
        model = lines.environment_line(st.environment).split(",")[0] if ok and not st.simulated else ""
        name = st.package or str(st.snap.get("project") or "")
        out = [seg(model or short, INK if ok else FAIL, "", "" if ok else "b")] if model or short else []
        return [*out, *([seg(" → ", INK3)] if out and name else []), seg(name)] if out or name else [seg("점검 대상을 받는 중", INK2)]

    # ------------------------------------------------------------ 키
    def keys(self) -> list[tuple[str, str]]:
        first = [[("Enter", "열기")], [("Enter", "열기"), ("방향키", "고르기")], [("Enter", "항목 열기")], [("Enter", "열기")], [("Enter", "점검 환경 전체")]]
        return [*first[self.focus], ("R", "전체 점검"), ("m", "[수동] 목록")]

    def help(self) -> list[tuple[str, str]]:
        return [("방향키", "분류와 판정 고르기, 목록에서 줄 고르기"), ("Enter", "고른 항목들의 목록, 취약점, 저장소, 점검 환경 열기")]

    def commands(self) -> list[Choice]:
        return [Choice("점검 환경", "기기, 앱 파일, 후킹, 트래픽, 덤프, 증적 폴더", self.open_env, "doctor")]

    def on(self, key: str) -> bool:
        if self.focus == ENV:
            return key == "enter" and (self.open_env() or True)
        if self.focus == MAP and key in ("left", "right"):
            self.col = max(0, min(len(self.columns()), self.col + (1 if key == "right" else -1)))
            return True
        menu = (self.about, self.map, self.top, self.store)[self.focus]
        if key != "enter":
            done = menu.move(key)
            if self.focus == MAP and self.groups():
                self.sel = self.groups()[max(0, min(menu.at, len(self.groups()) - 1))][0]
            return done
        if self.focus == MAP:
            self.open_cell()
            return True
        rows = [[{"tab": "items", "status": k} for k in (*self.kinds(), LISTED) if k != LISTED or self.state.count(k)], [], [i["id"] for i in self.urgent()], [ref for _, ref in self.shelves(40) if ref is not None]][self.focus]
        if rows:
            self.open(rows[max(0, min(menu.at, len(rows) - 1))])
        return True

    def open(self, ref: Any) -> None:
        if ref == "read":
            self.shell.run(self.shell.client.read_stores(), fail="저장소 읽기 요청 실패")
        else:
            self.shell.jump({"tab": "items", "id": ref} if isinstance(ref, str) else ref)

    def open_cell(self) -> None:
        """고른 분류의 항목 가운데 고른 판정의 목록. 분류 이름을 고르면 모든 판정."""
        groups, columns = self.groups(), self.columns()
        if groups:
            g = next((g for g, *_ in groups if g == self.sel), groups[0][0])
            self.shell.jump({"tab": "items", "status": columns[self.col - 1][1] if 0 < self.col <= len(columns) else "all", "group": g})

    # ------------------------------------------------------------ 그리기
    def layout(self, w: int, h: int) -> list[tuple]:
        mh = min(len(self.groups()) + 4, max(6, h // 2 + 2))
        rest = h - mh
        if not self.small and w >= SIDE_BY_SIDE:
            rw = 56 if w >= 136 else 48
            wide = self.facts(rw - 14)
            self.told = wide if rest - len(wide) - 2 >= 8 else self.facts(0)
            eh = len(self.told) + 2 if rest - len(self.told) - 2 >= 5 else 0
            boxes = [(MAP, self.draw_map, 0, 0, w, mh), (FIRST, self.first, 0, mh, w - rw, rest), (SHELF, self.shelf, w - rw, mh, rw, rest - eh), (ENV, self.env, w - rw, h - eh, rw, eh)]
        else:
            self.told = self.facts(w - 14)
            eh = len(self.told) + 2 if self.small or rest - len(self.told) - 2 >= 16 else 0
            fh = max(4, min((rest - eh) // 2, max(1, len(self.urgent())) + 2))
            boxes = [(MAP, self.draw_map, 0, 0, w, mh), (FIRST, self.first, 0, mh, w, fh), (SHELF, self.shelf, 0, mh + fh, w, rest - eh - fh), (ENV, self.env, 0, h - eh, w, eh)]
        self.panes = 5 if eh else 4
        self.focus = min(self.focus, self.panes - 1)
        return boxes[:self.panes - 1]

    def kinds(self) -> list[str]:
        return [*VERDICTS, *(k for k in OTHERS if self.state.count(k))]

    def column(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        """대상과 기기, 판정마다의 수."""
        st, sh, s = self.state, self.shell, self.state.summary
        ox, oy, ow = x, y, w
        x, y, w, h = self.panel(c, x, y, w, h, self.title, sh.progress(), ABOUT)
        sh.runner(c, ox, oy, ow)
        room = w - 2 - 10
        items: list[tuple] = []

        def told(name: str, line: Line) -> None:
            parts = flow(line, room)
            if len(parts) > 4:
                parts = [*parts[:3], cut([p for part in parts[3:] for p in part], room)]
            items.append(([([seg(pad(name if not n else "", 10), INK2), *p], []) for n, p in enumerate(parts)], None))
        for text in [t for t in (sh.problem(), "대시보드 시작 실패" if sh.server_failed else "") if t]:
            items.append(([([seg(text, FAIL, "", "b")], [])], None))
        device, ok = st.device_text()
        art = st.artifact or {}
        if st.package or st.snap.get("project"):
            told("앱", [seg(st.package or st.snap.get("project")), *([seg(f"  {art['version']}", INK2)] if art.get("version") else [])])
        if device:
            told("기기", [seg(lines.environment_line(st.environment) if ok and st.environment and not st.simulated else device, INK if ok else FAIL, "", "" if ok else "b")])
        ran = [st.of(i) for i in st.items.values() if st.of(i).get("results")]          # 시작할 때 정해지는 해당없음의 시각은 점검이 아님
        last = max((t for a in ran if (t := lines.latest_check(a))), key=lines.ts_sort_key, default=None)
        if st.items:
            told("점검", [seg(lines.stamp(last, False) if last else "점검 전")])
            results = [i for i in st.items.values() if not st.listed(i)]                # 점검표의 항목은 아래에 따로 셈 (대시보드, status 와 같은 수)
            told("항목", [seg(f"{len(results)}개 중 {sum(st.status(i) != 'na' for i in results)}개 적용")])
            items.append(([([], [])], None))
        else:
            items.append(([([seg("점검 항목을 받는 중" if not sh.connected else "점검 항목 없음", INK2)], [])], None))
        for k in self.kinds() if st.items else []:
            n = st.count(k)
            fg = FAIL if k == "fail" and n else INK
            items.append(([([seg(pad(look(k).name, 20), fg, "", "b" if k == "fail" and n else ""), seg(f"{n:>4}", fg, "", "b" if k == "fail" and n else "")], [])], {"tab": "items", "status": k}))
            if k == "review" and n and "review_suspect" in s:
                items.append(([([seg(pad(name, 20), INK3), seg(f"{lines.number(s.get(key)):>4}", INK3)], []) for name, key in (("  의심 근거 있음", "review_suspect"), ("  직접 확인만 남음", "review_manual"))], None))
        listed = st.count(LISTED)
        if listed:
            items.append(([([], [])], None))
            head, left = [seg(pad(CHECKLIST, 20)), seg(f"{listed:>4}")], st.left()
            items.append(([([*head, seg(f"   {left}개 남음", INK3)], [])] if w >= 40 else [(head, []), ([seg(pad("  확인 남음", 20), INK3), seg(f"{left:>4}", INK3)], [])], {"tab": "items", "status": LISTED}))
            if found := st.hinted():
                items.append(([([seg(pad("  단서 있음", 20), INK3), seg(f"{found:>4}", INK3)], [])], None))
        self.about.draw(c, x, y, w, h, items, self.focus == ABOUT, lambda ref, again: (setattr(self, "focus", ABOUT), again and self.open(ref)))

    def draw_map(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        st, groups, columns = self.state, self.groups(), self.columns()
        listed = st.count(LISTED)
        x, y, w, h = self.panel(c, x, y, w, h, "분류별 결과", f"결과 {len(st.items) - listed}개" + (f", 점검표 {listed}개" if listed else "") if groups else "", MAP)
        if not groups:
            c.put(x + 1, y, "점검 항목을 받는 중" if not self.shell.connected else "점검 항목 없음", INK2)
            return
        ids, urgent = [g for g, *_ in groups], self.urgent()
        self.map.at = ids.index(self.sel) if self.sel in ids else 0
        self.col = min(self.col, len(columns))
        if NAME + sum(size for *_, size in columns) > w - 1:              # 열이 많고 좁으면 열 사이를 한 칸씩 줄임
            columns = [(name, k, size - 1) for name, k, size in columns]
        used = NAME + sum(size for *_, size in columns)
        worst = w - used - 6 if w - used >= 30 else 0

        def row(name: str, cells: list[tuple[str, str, str]], more: Line, at: int = -1, fg: str = INK, on: str = "") -> Line:
            out = [seg(pad(fit(name, NAME - 1), NAME), fg, on if at == 0 else "", "b" if at == 0 else "")]
            for k, ((text, tone, deco), (*_, size)) in enumerate(zip(cells, columns), 1):
                out += [seg(" " * (size - cell_len(text) - 1), tone, on if at == k else ""), seg(text, tone, on if at == k else "", deco), seg(" ", tone, on if at == k else "")]
            return [*out, seg("   "), *cut(more, worst)] if worst else out
        rows: list[tuple] = [([(row("분류", [(name, INK2, "") for name, *_ in columns], [seg("가장 심각한 취약점", INK2)], fg=INK2), [])], None)]
        on = CELL if self.focus == MAP else SEL
        for g, name, items in groups:
            top = next((i for i in urgent if i.get("group") == g), None)
            counts = [self.number(items, k) for _, k, _ in columns]
            cells = [(str(n), (FAIL if k == "fail" else INK) if n else INK3, "b" if n and k == "fail" else "") for n, (_, k, _) in zip(counts, columns)]
            more = [seg(f"{top['id']}  ", INK2), seg(top.get("headline") or top.get("title"))] if top else [seg("없음", INK3)]
            rows.append(([(row(name, cells, more, self.col if g == ids[self.map.at] else -1, on=on), [])], g))
        whole = [self.number(list(st.items.values()), k) for _, k, _ in columns]
        rows.append(([(row("합계", [(str(n), INK2, "") for n in whole], [], fg=INK2), [])], None))
        self.map.draw(c, x, y, w, h, rows, self.focus == MAP, lambda g, again: self.touch(g, 0, again and self.col == 0))
        for k, g in enumerate(ids):                                      # 칸마다 누를 자리
            yy, at = y + 1 + k - self.map.off, x + 1 + NAME
            if not y <= yy < y + h:
                continue
            for n, (*_, size) in enumerate(columns, 1):
                c.hit(at, yy, size, 1, lambda g=g, n=n, again=self.focus == MAP and k == self.map.at and n == self.col: self.touch(g, n, again))
                at += size
            top = next((i for i in urgent if i.get("group") == g), None)
            if worst and top:
                c.hit(at + 3, yy, worst, 1, lambda id_=top["id"]: self.shell.jump({"tab": "items", "id": id_}))

    def touch(self, group: str, col: int, again: bool) -> None:
        self.focus, self.sel, self.col = MAP, group, col
        if again:
            self.open_cell()

    def first(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        st, urgent = self.state, self.urgent()
        x, y, w, h = self.panel(c, x, y, w, h, f"먼저 고칠 취약점 {len(urgent)}건", "심각도, 새어 나가는 정보, 공격 난이도 순" if w > 72 else "", FIRST)
        if not urgent:
            left = sum(st.status(i) == "pending" for i in st.items.values())
            c.put(x + 1, y, "취약으로 판정한 항목 없음", HEAD, "", "b")
            c.put(x + 1, y + 1, fit(f"미점검 {left}건, R 로 전체 점검" if left else f"확인필요 {st.count('review')}건은 취약점 탭에서 직접 확인", w - 2), INK2)
            return
        items, wide, roomy = [], max(cell_len(i["id"]) for i in urgent) + 2, 2 * len(urgent) <= h
        for i in urgent:
            title = str(i.get("headline") or i.get("title") or "")
            span = w - wide - 6
            room = min(VALUE_MAX, max(span - cell_len(title) - 4, min(12, span // 3)))      # 제목이 길어도 드러난 값의 앞부분은 보이게
            row = next((r for r in st.rows(i) if r["exposed"]), None) if room >= 8 else None
            a, b = row["spans"][0] if row else (0, 0)                     # 긴 줄이면 드러난 부분만: 앞에서 자르면 정작 그 값이 안 보임
            mark = value(row["value"][a:b], [(0, b - a)], room) if row else []
            high = i.get("severity") == "high"
            body = [([seg(pad(i["id"], wide), INK2), seg(pad(severity(i), 4), HEAD if high else INK2, "", "b" if high else ""), seg(fit(title, span - (cell_len("".join(s[0] for s in mark)) + 2 if mark else 0)))], mark)]
            if roomy and i.get("risk"):
                body.append(([seg(" " * (wide + 4)), seg(fit(i["risk"], w - wide - 6), INK3)], []))
            items.append((body, i["id"]))
        self.top.draw(c, x, y, w, h, items, self.focus == FIRST, lambda id_, again: (setattr(self, "focus", FIRST), again and self.open(id_)))

    def shelves(self, w: int) -> list[tuple]:
        """저장소마다의 저장된 행 수와 표시된 값, [수동] 줄. 아직 읽지 않았거나 읽지 못했으면 그 사유와 할 일."""
        st, data = self.state, self.state.overview
        if not st.items:
            return [([([seg("저장소 목록을 받는 중", INK2)], [])], None)]
        if st.stores is None:
            return [([([seg("이 서버는 저장소 읽기를 제공하지 않음", INK2)], [])], None)]
        if data is None:
            text = f"읽지 못함: {st.overview_error}" if st.overview_error else "저장소 목록을 받는 중"
            return [([([seg(t, INK2)], []) for t in wrap(text, w - 4)], None)]
        out: list[tuple] = []
        state, progress = str(st.stores.get("state") or ""), st.stores.get("progress") or data.get("progress") or {}
        if state == "reading":
            out.append(([([seg("읽는 중", HEAD, "", "b")], [seg(f"파일 {progress['done']}/{progress['total']}", INK2)] if progress.get("total") else [])], None))
        elif state in ("idle", "error"):
            why = st.stores.get("error") or data.get("error")
            out += [([([seg(t, REVIEW)], []) for t in wrap(str(why), w - 4)], None)] if why else []
            out.append(([([seg("저장소 읽기", ACCENT, "", "u")], [seg("다시 읽기" if why else "아직 읽지 않음", INK2)])], "read"))
        stores = sorted(data.get("stores") or [], key=lambda s: -lines.number(s.get("exposed")))
        for s in stores:
            size, n, labels = lines.number(s.get("rows")), lines.number(s.get("exposed")), ", ".join(map(str, s.get("labels") or []))
            if not n and (s.get("manual") or not size + len(s.get("files") or [])):
                continue
            ref, count = {"tab": "stores", "store": s.get("id")}, [seg(f"{size:,}행", INK2), seg(f"{n}개" if n else "", HEAD, "", "b")]
            count.insert(1, seg(" " * (6 - cell_len(count[1][0]))))
            if not n:                                                    # 이름과 형식으로 알아보지 못한 곳이라 민감한 값이 없다고 적지 않음
                out.append(([([seg(pad(fit(s.get("name"), 17), 18)), seg("자동 표시 없음, 직접 확인" if w >= 60 else "", INK3)], count)], ref))
                continue
            if w < 50:                                                   # 좁으면 이름과 종류를 두 줄로
                rows = [([seg(s.get("name"))], count), *(([seg("  " + t, INK2)], []) for t in wrap(labels, w - 6) if t)]
            else:
                rows = [([seg(pad(s.get("name") if not k else "", 18)), seg(t, INK2)], count if not k else []) for k, t in enumerate(wrap(labels, w - 26))]
            out.append((rows, ref))
        tag = seg("[수동]  ", MANUAL)
        out += [([([tag, seg(s.get("name"))], [seg("도구가 열지 못함", INK2)])], {"tab": "manual", "id": s["manual"]}) for s in stores if s.get("manual")]
        for group, name in SPOTS.items():
            n = sum(m.get("group") == group and m.get("applies") is not False for m in data.get("manual") or [])
            if n:
                out.append(([([tag, seg(name)], [seg(str(n))])], {"tab": "manual", "group": group}))
        return out

    def shelf(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        rows = sum(lines.number(s.get("rows")) for s in (self.state.overview or {}).get("stores") or [])
        n = lines.number((self.state.stores or {}).get("exposed"))
        x, y, w, h = self.panel(c, x, y, w, h, "저장된 값", (f"{rows:,}행, " + (f"표시된 값 {n}개" if n else "자동 표시 없음")) if rows else "", SHELF)
        self.store.draw(c, x, y, w, h, self.shelves(w), self.focus == SHELF, lambda ref, again: (setattr(self, "focus", SHELF), again and self.open(ref)))

    # ------------------------------------------------------------ 점검 환경
    def facts(self, w: int) -> list[tuple[str, str, str]]:
        """점검 환경 칸의 줄 (이름, 글, 색). 폭을 넘는 글은 다음 줄로 넘기고, w 가 0 이면 넘기지 않는다. 쓰지 않는 기능은 줄을 만들지 않는다."""
        st, shell = self.state, self.shell
        device, ok = st.device_text()
        model = lines.environment_line(st.environment)
        out = [("기기", device if not ok or st.simulated else model or device or "정보 없음", INK if ok else FAIL)]
        art = lines.artifact_line(st.artifact)
        if art:
            out.append(("앱 파일", art, INK))
        if st.hooks is not None:
            h, on = st.hooks, lines.hook_scripts(st.hooks)[0]
            out.append(("후킹", lines.hook_state(h) + (f", 스크립트 {on}개, 이벤트 {lines.hook_event_total(h.get('counts')):,}건" if on else ""), {"error": FAIL, "detached": REVIEW}.get(str(st.hooks.get("state")), INK)))
        if st.traffic is not None:
            t = st.traffic
            parts = [f"요청 {lines.number(t.get('flows')):,}건", *(f"{name} {n:,}건" for name, n in (("평문", lines.number(t.get("cleartext"))), ("TLS 실패", lines.number(t.get("tls_failed")))) if n)]
            out.append(("트래픽", ", ".join(parts), REVIEW if lines.traffic_warning(st.traffic) else INK))
        if st.dumps is not None:
            out.append(("덤프", self.dump_text(), INK))
        if shell.server_failed or shell.dashboard_url:
            out.append(("대시보드", "시작 실패, 이 화면만 동작" if shell.server_failed else str(shell.dashboard_url), FAIL if shell.server_failed else INK))
        return [(name if not n else "", part, fg) for name, text, fg in out for n, part in enumerate(wrap(text, w) if w else [text])]

    def dump_text(self) -> str:
        d = self.state.dumps or {}
        run = d.get("run") or {}
        if run:
            word = {"running": "진행 중", "stopping": "중단하는 중", "done": "완료", "failed": "실패", "cancelled": "중단함"}.get(str(run.get("state")), str(run.get("state") or ""))
            return f"{run.get('label') or run.get('kind')} {word}"
        return "실행 기록 없음" if d.get("available") else str(d.get("reason") or "사용 불가").split(" → ")[0]

    def env(self, c: Canvas, x: int, y: int, w: int, h: int) -> None:
        x, y, w, h = self.panel(c, x, y, w, h, "점검 환경", "전체: Enter" if self.focus == ENV else "", ENV)
        for n, (name, text, fg) in enumerate(self.told[:h]):
            c.put(x + 1, y + n, name, INK2)
            c.put(x + 11, y + n, fit(text, w - 12), fg)
        c.hit(x, y, w, h, lambda: (setattr(self, "focus", ENV), self.open_env()))

    def open_env(self) -> None:
        self.shell.view("점검 환경", self.env_sheet)

    def env_sheet(self, w: int) -> Sheet:
        """점검 환경 전체. 줄인 글과 파일의 자리를 모두 적는다."""
        st, d = self.state, Sheet(w, 16)
        target, art, env = st.target, st.artifact or {}, st.environment or {}

        def part(name: str, rows: list[tuple[str, Any]]) -> None:
            rows = [(k, v) for k, v in rows if v not in (None, "", [], {})]
            if rows:
                d.sec(name)
                for k, v in rows:
                    d.line([seg(pad(k, 14), INK3), seg(v)], 14, mark=True)
        part("대상", [("앱", st.package), ("플랫폼", {"android": "Android", "ios": "iOS"}.get(st.platform, st.platform)), ("프로젝트", st.snap.get("project")), ("접속", self.shell.connection)])
        device, ok = st.device_text()
        part("기기", [("상태", device if ok else (st.device or {}).get("detail") or device), ("확인 시각", lines.stamp((st.device or {}).get("since")) if (st.device or {}).get("since") else ""), ("모델", lines.environment_line(env)),
                    ("접근 방식", st.snap.get("backend")), ("앱 pid", env.get("pid"))])
        part("앱 파일", [("이름", art.get("name") or art.get("path")), ("버전", art.get("version")), ("sha256", art.get("sha256"))])
        part("점검한 파일", [(k, target.get(k)) for k in lines.INPUT_KEYS])
        part("후킹", [("상태", lines.hooks_line(st.hooks)), ("상세", (st.hooks or {}).get("detail")), ("조치", (st.hooks or {}).get("diagnostic"))])
        part("트래픽", [("상태", lines.traffic_line(st.traffic)), ("주의", lines.traffic_warning(st.traffic))])
        part("덤프", [("상태", self.dump_text() if st.dumps is not None else ""), ("사유", (st.dumps or {}).get("reason"))])
        part("증적", [("폴더", target.get("evidence_dir"))])
        part("대시보드", [("주소", self.shell.dashboard_url), ("상태", "시작 실패, 이 화면만 동작" if self.shell.server_failed else "")])
        return d
