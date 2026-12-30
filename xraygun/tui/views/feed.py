"""후킹, 트래픽, 보고서, 기기 탭이 함께 쓰는 부분: 긴 목록 그리기, 증적 지정, 점검 항목 구역, 파일 저장."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterable, Sequence

from rich.cells import cell_len

from ...config import DEFAULT_HOST, DEFAULT_PORT
from ...report import PIN_KIND_KO
from .. import lines
from ..overlays import Choice
from ..theme import ACCENT, HEAD, INK2, look
from ..widgets import Canvas, Line, Link, Sheet, pad, seg, wrap

if TYPE_CHECKING:
    from ..app import Shell

DEFAULT_SERVER = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"
BLANK: list[tuple[Line, Line]] = [([], [])]


def windowed(rows: Sequence[Any], at: int, h: int, make: Callable[[Any], tuple[Line, Line]]) -> list[tuple[list[tuple[Line, Line]], Any]]:
    """한 줄짜리 항목이 수천 개인 목록. 고른 줄에서 한 화면 안쪽만 글을 만들고 나머지는 자리만 둔다 (Menu 는 고른 줄을 늘 보이게 하므로 충분하다)."""
    return [([make(r)] if abs(n - at) <= h else BLANK, r) for n, r in enumerate(rows)]


def nothing(c: Canvas, x: int, y: int, w: int, title: str, about: Iterable[str] = ()) -> None:
    """빈 목록: 무엇이 없는지와 다음에 할 일."""
    row = y
    for n, text in enumerate((title, *about)):
        for p in wrap(text, w - 2):
            c.put(x + 1, row, p, INK2 if n else HEAD, "", "" if n else "b")
            row += 1


def compact(x: Any) -> str:
    """사전이나 목록을 한 줄로. 글은 그대로."""
    return x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, default=str)


# ---------------------------------------------------------------- 점검 항목
def known(sh: "Shell", ids: Iterable[Any]) -> list[str]:
    """체크리스트에 있는 항목만, 나온 순서대로 한 번씩."""
    return [i for i in dict.fromkeys(map(str, ids)) if i in sh.state.items]


def open_item(sh: "Shell", ids: Iterable[Any]) -> None:
    """연결된 항목으로 이동. 여럿이면 고른다."""
    found = known(sh, ids)
    if not found:
        sh.say("연결된 점검 항목 없음", keep=False)
    elif len(found) == 1:
        sh.jump({"tab": "items", "id": found[0]})
    else:
        sh.pick("점검 항목", [item_choice(sh, i, lambda i=i: sh.jump({"tab": "items", "id": i})) for i in found])


def item_choice(sh: "Shell", iid: str, fn: Callable[[], Any]) -> Choice:
    item = sh.state.items[iid]
    return Choice(iid, f"{look(sh.state.phase(item)).name}, {item.get('headline') or item.get('title') or ''}", fn)


def item_rows(d: Sheet, sh: "Shell", ids: Iterable[Any]) -> bool:
    """항목마다 번호, 판정, 제목. Enter 로 연다. 연결된 항목이 없으면 False."""
    found = known(sh, ids)
    for iid in found:
        item = sh.state.items[iid]
        verdict = look(sh.state.phase(item))
        link = Link(lambda iid=iid: sh.jump({"tab": "items", "id": iid}), "항목 열기")
        left = 17 + cell_len(verdict.name)
        for n, p in enumerate(wrap(item.get("headline") or item.get("title") or "", max(12, d.body - left))):
            d.add([seg(pad(iid, 15), ACCENT), seg(verdict.name + "  ", verdict.fg, "", "b"), seg(p)] if not n else [seg(" " * left), seg(p)], link=link)
    return bool(found)


def pin(sh: "Shell", kind: str, ref: str, likely: Iterable[Any]) -> None:
    """고른 기록을 항목의 증적으로 지정한다. 기록이 가리키는 항목을 먼저 보이고, 메모를 물어 함께 남긴다."""
    def ask(iid: str) -> None:
        sh.ask("메모", "", lambda note: sh.run(
            sh.client.pin_evidence(iid, kind, ref, note.strip() or None),
            lambda p: (sh.put(p), sh.say(f"{iid} 증적 지정: {PIN_KIND_KO.get(kind, kind)} {ref}")), f"{iid} 증적 지정 실패"), "이 증적을 붙이는 이유 (비워도 됨)")
    first = known(sh, likely)
    sh.pick("증적을 붙일 항목", [item_choice(sh, i, lambda i=i: ask(i)) for i in [*first, *(i for i in sh.state.items if i not in first)]], "맞는 항목 없음")


def pinned(sh: "Shell", kind: str, ref: str) -> list[str]:
    """이 기록을 증적으로 지정한 항목."""
    return [iid for iid, item in sh.state.items.items() for p in sh.state.of(item).get("pinned") or [] if isinstance(p, dict) and p.get("kind") == kind and str(p.get("ref")) == ref]


def server_option(sh: "Shell") -> str | None:
    """화면에 보인 명령에 붙일 서버 주소. 기본 주소면 빈 글, 이 화면이 서버 없이 돌면 None (서버에 물어보는 명령은 쓸 수 없음)."""
    base = str(getattr(sh.client.raw, "base_url", "") or ("" if sh.server_failed else sh.dashboard_url or "")).rstrip("/")
    return None if not base else "" if base == DEFAULT_SERVER else f" --server {base}"


# ---------------------------------------------------------------- 파일
def save(sh: "Shell", name: str, make: Callable[[], Any], what: str) -> None:
    """이 PC 에 파일로 저장한다. 자리를 물어보고, 있는 파일이면 덮어쓰기 전에 다시 묻는다. make 는 저장할 때 부르는 코루틴 함수(글을 돌려줌)."""
    def write(path: Path) -> None:
        async def work() -> int:
            data = (await make()).encode("utf-8")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            return len(data)
        sh.run(work(), lambda size: sh.say(f"{what} 저장: {path} ({size:,} bytes). 원문 값 포함, 전달 전 받는 사람 확인"), f"{what} 저장 실패")

    def chosen(text: str) -> None:
        if not text.strip():
            return sh.say("저장할 파일 이름 필요", "warn", keep=False)
        path = Path(text.strip().strip('"')).expanduser().absolute()
        if path.is_dir():
            sh.say(f"파일이 아니라 폴더: {path}", "warn", keep=False)
        elif path.exists():
            sh.confirm("같은 이름의 파일을 덮어쓸까", str(path), "덮어쓰기", lambda: write(path))
        else:
            write(path)
    sh.ask("저장할 파일", name, chosen, "이 PC 의 경로")


def text_view(sh: "Shell", title: str, text: str, what: str = "내용", numbered: bool = False) -> None:
    """긴 글(증적 파일, 스크립트 원문)을 창으로. 드러난 값은 표시한다."""
    def build(w: int) -> Sheet:
        d = Sheet(w, 0)
        for n, line in enumerate(text.splitlines() or [""], 1):
            d.line([seg(f"{n:>5}  " if numbered else "", INK2), seg(line)], 7 if numbered else 2, mark=True)
        return d
    sh.view(title, build, text, what)


def when(ts: Any) -> str:
    """시각을 2026-12-29 09:09:23 으로. ISO 글, epoch 초(통신)와 밀리초(후킹)가 섞여 온다."""
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        try:
            return datetime.fromtimestamp(ts / 1000 if ts > 1e11 else ts).strftime("%Y-%m-%d %H:%M:%S")
        except (OverflowError, OSError, ValueError):
            return str(ts)
    return lines.stamp(ts)


def size_text(n: Any) -> str:
    """바이트 수를 읽기 쉬운 단위로."""
    size = lines.number(n)
    return f"{size} B" if size < 1024 else f"{size / 1024:.1f} KB" if size < 1024 ** 2 else f"{size / 1024 ** 2:.1f} MB"
