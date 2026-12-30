"""CLI 결과 화면(status, vulns, vuln, store, manual, dump, report --sections) 테스트.

실제 응답 형식이 바뀌면 함께 실패하도록 시뮬레이션 엔진을 켠 서버 하나를 모든 화면이 같이 쓴다.
시뮬레이션에 없는 값(아주 긴 값, 제어 문자, 새로 바뀐 행)은 가짜 응답으로 확인한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import csv
import errno
import io as textio
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
from rich.cells import cell_len

from tests.test_manual_list import filled
from xraygun import cli, cli_views
from xraygun.checks import list_checks
from xraygun.cli_views import Page
from xraygun.config import demo_project
from xraygun.dump.store import DumpStore
from xraygun.models import RAW_VALUES_WARNING
from xraygun.report import CONTROL_CHARS_RX, render_markdown
from xraygun.server import create_app, make_uvicorn_server

COPIED = ("xraygun ", "$ ", "위치: ", "저장 위치 ")          # 복사해 쓰는 명령과 경로는 폭을 넘어도 한 줄로 둔다


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    """자동 점검과 저장소 읽기가 끝난 시뮬레이션 서버 주소."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("demo")))
        engine = cli._build_engine(demo_project("android"), run_on_start=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = make_uvicorn_server(create_app(engine), "127.0.0.1", port)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        url, deadline, last, since = f"http://127.0.0.1:{port}", time.time() + 60, None, 0.0
        while time.time() < deadline:
            time.sleep(0.2)
            if server.started:
                summary = httpx.get(url + "/api/snapshot", timeout=10).json()["summary"]
                now = summary["counts"] if not summary["running"] and not summary["queued"] and summary["counts"]["fail"] else None
                if now != last:
                    last, since = now, time.time()
                elif now and time.time() - since > 3:                     # 후킹 기록이 바꾸던 판정이 더 바뀌지 않음
                    break
        else:
            raise RuntimeError("시뮬레이션 점검이 끝나지 않음")
        httpx.post(url + "/api/stores/refresh", timeout=10).raise_for_status()
        while time.time() < deadline and httpx.get(url + "/api/stores", timeout=10).json()["state"] != "ready":
            time.sleep(0.2)
        yield url
        server.should_exit = True
        thread.join(timeout=20)


@pytest.fixture
def run(demo, monkeypatch, capsys):
    """명령 하나를 실행하고 (종료 코드, stdout, stderr). width 가 없으면 파일로 넘길 때처럼 줄을 나누지 않는다."""
    def go(*argv: str, width: int | None = None, server: str = demo):
        monkeypatch.setenv("COLUMNS", str(width)) if width else monkeypatch.delenv("COLUMNS", raising=False)
        code = cli.main([*argv, "--server", server])
        out = capsys.readouterr()
        return code, out.out, out.err
    return go


@pytest.fixture(scope="module")
def answers():
    return {}


@pytest.fixture
def same_answers(answers, monkeypatch):
    """같은 조회는 처음 받은 응답을 다시 쓴다: 화면만 바꿔 그리는 시험이 빨라지고, 계속 쌓이는 로그가 비교에 섞이지 않는다."""
    ask = cli._request

    def request(server, method, path, **kw):
        key = (method, path, str(kw))
        if key not in answers:
            answers[key] = ask(server, method, path, **kw)
        return answers[key]
    monkeypatch.setattr(cli, "_request", request)


def _get(url: str, path: str, **params):
    return httpx.get(url + path, params=params, timeout=20).json()


# --------------------------------------------------------------------------- 화면 조립 (Page)

def test_wrapping_never_loses_a_character():
    text = "eyJhbGciOiJIUzI1NiJ9.가나다라마바사 공백  두 칸, 아주긴낱말" * 5
    page = Page(48)
    page.row(["  이름  "], text)
    assert all(cell_len("".join(t for t, _ in line)) <= 48 for line in page.lines)
    assert "".join(line.strip() for line in page.text.split("\n")).replace(" ", "").endswith(text.replace(" ", ""))


def test_a_long_title_wraps_together_with_the_text_after_it():
    path = "group.com.example.demoapp/Library/Preferences/group.com.example.demoapp.plist"
    page = Page(80)
    page.row([(path, "bold"), "  "], "110 bytes")
    assert len(page.lines) > 1 and all(cell_len("".join(t for t, _ in line)) <= 80 for line in page.lines)
    assert "".join(page.text.split()) == path + "110bytes" and page.lines[0][0][1] == "bold"


def test_long_values_say_how_much_is_left():
    text = "A" * 1500
    page = Page(100, plain=True)
    assert "".join(t for t, _ in page.value(text)) == "A" * cli_views.VALUE_LIMIT + f" … 나머지 {1500 - cli_views.VALUE_LIMIT:,}자, 전체는 --full"
    assert "에도 노출된 값" in "".join(t for t, _ in page.value(text, [(1200, 1300)]))
    assert "".join(t for t, _ in Page(100, plain=True, full=True).value(text)) == text


def test_exposed_values_are_marked_without_colour_and_highlighted_with_it():
    plain, colour = Page(80, plain=True), Page(80)
    assert plain.value("pw=hunter2", [(3, 10)])[0][0] == "! " and plain.marked
    assert [t for t, style in colour.value("pw=hunter2", [(3, 10)]) if style == cli_views.HI] == ["hunter2"]
    assert plain.value("보통 값") == [("보통 값", "")]


def test_app_values_cannot_send_control_characters_or_extra_lines_to_the_terminal():
    page = Page(None, plain=True)
    page.row(["값  "], *page.value("a\x1b]52;c;QUJD\x07\u202eb\r\n저장: 파일 999개"))
    assert not CONTROL_CHARS_RX.search(page.text) and "\n" not in page.text and "\\x1b" in page.text


def test_every_check_has_a_plain_name():
    ours = [c.name for c in list_checks() if c.fn.__module__.startswith("xraygun.")]          # 다른 시험 파일이 등록한 점검은 제외
    assert len(ours) > 40 and [name for name in ours if cli_views.found_by(name) == name] == []


# --------------------------------------------------------------------------- 표의 폭

WIDTHS = (80, 100, 110, 120, 160)
NOW = 1_798_500_000.0
CAPTURE = "cap-20261113-140102"
FLOWS = [
    {"id": "f-0217d9ea2b87", "ts": NOW, "kind": "tls_failed", "method": None, "host": "firebaseremoteconfig-staging.googleapis.example", "path": None, "tls_failed": True,
     "tls_version": "TLSv1.3", "attr": "strong", "tags": ["handshake_failed", "pinning"], "session": CAPTURE},
    {"id": "f-0217d9ea2b88", "ts": NOW, "kind": "http", "method": "OPTIONS", "host": "api.demo.test", "path": "/v2/accounts/transfer/history/2026/items?token=abcdefghijk", "status": 404,
     "tls_version": "TLSv1.2", "attr": "exact", "tags": ["decrypted", "jwt", "token_in_url", "pii"], "session": CAPTURE},
    {"id": "f-0217d9ea2b89", "ts": NOW, "kind": "websocket", "method": "GET", "host": "ws.demo.test", "path": "/ws", "status": 101, "attr": "probable", "tags": [], "session": CAPTURE}]
HOSTS = [{"host": host, "class": "third_party", "count": 1234, "decrypted": 12, "tls_failed": 3, "cleartext": 1, "sensitive": 4, "first_ts": NOW, "last_ts": NOW}
         for host in ("firebaseremoteconfig-staging.googleapis.example", "api.demo.test")]
SESSIONS = {"active": None, "sessions": [{"id": CAPTURE, "name": "로그인 단계 캡처 (시스템 저장소 CA, TLS 최소 버전 하향)", "started": "2026-12-29T03:01:07+00:00", "ended": "2026-12-29T03:02:07+00:00",
                                          "ca_trust": "system", "flows": 1300, "tls_failures": 12, "tweaks": ["pinning_bypass", "tls_floor_lowered"], "auto": False,
                                          "markers": [{"kind": "consent", "ts": NOW, "label": "동의 화면"}]}]}
HOOKS = {"state": "attached", "session_id": "hk-1", "counts": {}, "scripts": [
    {"name": "hook_detection_probe_android", "origin": "builtin", "mode": "probe", "state": "loaded", "stale": True, "events": 12345, "errors": 3, "items": ["RESILIENCE-03", "STORAGE-01", "STORAGE-02"]},
    {"name": "custom", "origin": "project", "mode": "observe", "state": "pending", "events": 0, "errors": 0, "items": []}]}


@pytest.fixture
def tables(monkeypatch):
    """긴 값이 든 응답과, 명령이 출력한 표의 기록."""
    answers = {"/api/flows": {"total": len(FLOWS), "flows": FLOWS}, "/api/flows/hosts": HOSTS, "/api/flows/sessions": SESSIONS, "/api/hooks": HOOKS}
    ask, draw, drawn = cli._request, cli.IO.table, []
    monkeypatch.setattr(cli, "_request", lambda server, method, path, **kw: SimpleNamespace(json=lambda: json.loads(json.dumps(answers[path]))) if path in answers
                        else ask(server, method, path, **kw))
    monkeypatch.setattr(cli.IO, "table", lambda self, table: (drawn.append(table), draw(self, table))[1])
    return drawn


TABLES = (["flows", "list"], ["flows", "hosts"], ["flows", "session", "status"], ["hooks", "status"], ["status", "--group", "STORAGE"], ["status", "--group", "RESILIENCE", "--wide"])
SERVERLESS_TABLES = (["hooks", "list", "--builtin"], ["items", "--group", "STORAGE"], ["checks"], ["checklists"], ["standards", "MASWE-0001", "MASTG-TEST-0200", "M1"])


@pytest.mark.parametrize("width", WIDTHS)
def test_no_table_loses_a_column(run, tables, capsys, width):
    """rich 는 모자란 폭을 모든 열에서 똑같이 빼서 짧은 열을 빈칸으로 만들었다. 짧은 값은 어느 폭에서나 그대로 보여야 한다."""
    for argv in (*TABLES, *SERVERLESS_TABLES):
        tables.clear()
        code, out = run(*argv, width=width)[:2] if argv in TABLES else (cli.main(argv), capsys.readouterr().out)
        assert code == 0 and tables, argv
        assert [line for table in tables for line in out.split("\n") if "━" in line and cell_len(line.rstrip()) > width] == [], argv
        for column in (c for table in tables for c in table.columns):
            cells = [cli._plain(cell) for cell in column.cells]
            short = max(map(cell_len, cells)) <= cli.SHORT_COLUMN and column.min_width is None
            lost = [cell for cell in cells if short and cell not in out] + [w for cell in cells if column.overflow == "fold" for w in cell.split() if cell_len(w) <= cli.LONG_COLUMN and w not in out]
            if any(cell.strip() not in ("", "-") for cell in cells):                               # 빈 열은 여러 줄 표에서 적지 않는다
                lost += [w for w in cli._plain(column.header).split() if w not in out]
            assert lost == [], (argv, cli._plain(column.header))


@pytest.mark.parametrize("width", WIDTHS)
def test_flow_list_starts_with_the_id_and_shows_every_short_value(run, tables, width):
    _code, out, _ = run("flows", "list", width=width)
    lines = out.split("\n")
    assert next(line for line in lines if "시각" in line).split()[0] == "ID"
    for row, shown in zip(FLOWS, (("TLS 실패", "실패", "TLSv1.3", "높음"), ("HTTP", "OPTIONS", "404", "TLSv1.2", "확정"), ("WebSocket", "GET", "101", "중간"))):
        at = next(n for n, line in enumerate(lines) if line.split()[:1] == [row["id"]])
        assert all(value in lines[at] for value in (cli._clock(NOW), *shown)), lines[at]
        block = "\n".join(lines[at:at + 4])
        assert row["host"] in block and CAPTURE in block and (row["path"] or "")[:4] in block and (row["tags"] or [""])[0][:4] in block
    assert max(map(cell_len, (line.rstrip() for line in lines))) <= width


@pytest.mark.parametrize("width", (124, 130, 140))
def test_flow_list_shrinks_only_the_path_and_the_marks_on_one_line(run, tables, monkeypatch, width):
    rows = [{**row, "host": "api.demo.test"} for row in FLOWS]
    monkeypatch.setattr(cli, "_request", lambda *_a, **_k: SimpleNamespace(json=lambda: {"total": len(rows), "flows": rows}))
    _code, out, _ = run("flows", "list", width=width)
    body = [line for line in out.split("\n") if line.startswith(" f-")]
    assert len(body) == 3 and all(CAPTURE in line and "api.demo.test" in line for line in body), out
    assert body[1].count("…") == 2 and "/v2/acc" in body[1] and "decry" in body[1] and " 경로 " in out and "플래그" in out


def test_long_columns_move_below_the_row_with_their_name():
    page = Page(40)
    page.stacked("표", [("ID", 4, False), ("설명", 90, True), ("상태", 4, False), ("비고", 30, True)],
                 [[[("a-01", "")], [("긴 설명 " * 12, "")], [("취약", "bold")], [("-", "")]], [[("a-02", "")], [("짧은 글", "")], [("양호", "")], [("메모", "")]]])
    lines = page.text.split("\n")
    assert lines[:4] == ["표", "", " ID    상태", " ━━━━━━━━━━"] and lines[4] == " a-01  취약" and lines[5].startswith("   설명 긴 설명") and lines[6].startswith("        긴 설명")
    assert lines[-2:] == [" a-02  양호", "   설명 짧은 글   비고 메모"] and "비고 -" not in page.text and max(map(cell_len, lines)) <= 40


def test_a_stacked_table_never_passes_the_terminal_width():
    """색을 쓰는 화면은 줄 끝의 빈칸도 단말에 보낸다. 폭을 한 칸이라도 넘으면 단말이 빈 줄을 만든다."""
    for size in range(1, 60):
        page = Page(60)
        page.stacked("표", [("경로", size + 10, True), ("상태", size, False), ("건수", 5, False)], [[[("p" * (size + 10), "")], [("s" * size, "")], [("12345", "")]]])
        assert max(sum(cell_len(t) for t, _ in line) for line in page.lines) <= 60, size
        assert (page.text.count("p"), page.text.count("s"), page.text.count("12345")) == (size + 10, size, 1), size
    page = Page(60)
    page.stacked("표", [("파일", 90, True), ("비고", 30, True)], [[[("f" * 90, "")], [("b" * 30, "")]]])          # 표에 첫 열만 남는 경우
    assert max(map(cell_len, page.text.split("\n"))) <= 60 and page.text.count("f") == 90 and page.text.count("b") == 30


@pytest.mark.parametrize("width", (60, 160))
def test_tables_accept_blank_names_blank_values_and_tabs(monkeypatch, capsys, width):
    monkeypatch.setenv("COLUMNS", str(width))
    table = cli._table("표", "", "이름", "값", "비고", "경로")
    table.columns[2].no_wrap = True
    table.add_row("a", " " * 30, "\t탭뒤", "긴 글 " * 6, "/data/user/0/com.example.app/files/a.txt")
    table.add_row("b", " " * 25, "앞", "끝", "-")
    cli.IO().table(table)
    out = capsys.readouterr().out
    assert all(value in out for value in ("앞", "탭뒤", "끝", "a.txt")) and out.count("긴 글") == 6 and max(cell_len(line.rstrip()) for line in out.split("\n")) <= width


@pytest.mark.parametrize("width", WIDTHS)
def test_dump_screens_keep_every_value(tmp_path, monkeypatch, capsys, width):
    monkeypatch.setenv("COLUMNS", str(width))
    squeeze = lambda text: "".join(text.split())
    kinds = [{"kind": k, "available": True, "method": "adb" if k == "files" else "frida"} for k in ("files", "memory", "dex", "module")]
    done = {"complete": True, "started": "2026-12-29T01:10:10+00:00", "files_total": 12, "total_bytes": 123456, "skipped_total": 3, "error": "디스크 공간 부족 (저장할 크기 7.0 MiB 이상)"}
    page = Page(width, plain=True)
    cli_views.dumps(page, None, {"platform": "android", "package": "com.example.app", "folder": "d"},
                    {"kinds": kinds, "reason": None, "dumps": [{"kind": "memory", **done}, {"kind": "dex", "complete": False, "files_total": 2}]})
    shown = squeeze(page.text)
    assert "실패,파일12개" in shown and squeeze(done["error"]) in shown and "그때까지저장한파일2개" in shown and "xraygundumpmodule" in shown
    assert [t for t, _ in cli_views._last({**done, "error": "사용자 중단"})] == [f"최근 {cli_views.clock(done['started'])} 중단, 파일 12개, 121 KB, 미수집 3건"]
    items = [{"class": "일반 비밀번호", "service": "com.example.login", "tag": None, "label": None, "account": "hong@example.com", "value": "S3cret-" + "v" * 60, "accessible": "잠금 해제 중"}]
    cli._print_dump(cli.IO(), tmp_path, {"kind": "keychain", "files": [{"file": "keychain.json", "size": 10}], "total_bytes": 10, "skipped": [], "keychain": {"items": items}})
    out = capsys.readouterr().out
    assert all(value in out for value in ("일반", "S3cret-", "접근", "값")) and max(cell_len(line) for line in out.split("\n") if not any(c in line for c in COPIED)) <= width


# --------------------------------------------------------------------------- 폭과 출력 방식

SCREENS = (["status"], ["vulns"], ["vulns", "review"], ["vulns", "all"], ["vuln", "STORAGE-01"], ["vuln", "AUTH-08"], ["vuln", "CODE-04"], ["vuln", "CODE-04", "--full"], ["store"],
           ["store", "prefs"], ["store", "db"], ["store", "log", "--full"], ["store", "--find", "demo"], ["store", "--all"], ["store", "--all", "--marked", "--full"], ["store", "key", "--all"],
           ["manual"], ["manual", "9"], ["manual", "CODE-04"])


@pytest.mark.parametrize("width", (60, 80, 100, 120, 200))
def test_screens_fit_the_width(run, demo, same_answers, width):
    scripts = {line.strip() for m in _get(demo, "/api/manual")["entries"] for step in m["steps"] for line in (step["cmd"] or "").split("\n")}
    for argv in SCREENS:
        code, out, _ = run(*argv, width=width)
        assert code == 0 and out.strip(), argv
        assert [line for line in out.split("\n") if cell_len(line) > width and line.strip() not in scripts and not any(c in line for c in COPIED)] == [], argv


@pytest.mark.parametrize("width", (60, 80, 100, 140, 200))
def test_coloured_status_fits_the_width_and_shows_every_item(demo, width):
    snap, page = _get(demo, "/api/snapshot"), Page(width)
    cli_views.status(page, snap, _get(demo, "/api/stores"))
    lines = ["".join(t for t, _ in line).rstrip() for line in page.lines]
    assert [line for line in lines if cell_len(line) > width and "xraygun " not in line] == []
    # 분류마다 취약 항목의 번호가 모두 나오고, 표의 합계가 서버의 수와 같음
    failed = [i["id"] for i in snap["items"] if i["state"]["status"] == "fail"]
    numbers = [t for line in page.lines for t, style in line if len(t) == 2 and t.isdigit() and style in ("", "bold")]
    assert sorted(numbers) == sorted(one.rpartition("-")[2] for one in failed)
    total = next(line.split() for line in lines if line.startswith("전체"))
    counts, listed = snap["summary"]["results"]["counts"], snap["summary"]["manual_list"]
    assert int(total[1]) == counts["fail"] and int(total[2]) == counts["review"] and int(total[-1]) == snap["summary"]["results"]["total"]
    assert int(total[-1]) + listed["total"] == len(snap["items"]) and any(f"수동 점검표 {listed['total']}개 중 {listed['left']}개 남음" in line for line in lines)


def test_colour_marks_only_failures_and_exposed_values(demo):
    """색은 취약(빨강)과 노출된 값(노란 표시)에만 쓰고, 나머지는 굵기와 흐린 글자로 구분한다."""
    page, snap, stores = Page(120), _get(demo, "/api/snapshot"), _get(demo, "/api/stores")
    entries, items = _get(demo, "/api/manual")["entries"], cli._manual_items(snap)
    cli_views.status(page, snap, stores)
    cli_views.stores(page, snap, stores, entries)
    cli_views.manuals(page, snap, entries, items, items[:1])
    cli_views.values(page, _get(demo, "/api/stores/values", limit=50), {}, "값", "")
    for item in ("STORAGE-01", "CRYPTO-01", "CODE-04"):
        cli_views.vuln(page, _get(demo, f"/api/items/{item}"), "", None)
    allowed = {"", "bold", cli_views.DIM, cli_views.RED, f"bold {cli_views.RED}", cli_views.HI}
    assert {style for line in page.lines for _, style in line} <= allowed
    # 노란 표시는 앱의 값에만, 빨강은 판정과 취약 항목의 번호, 취약한 이유에만
    red = {t.strip() for line in page.lines for t, style in line if cli_views.RED in style}
    assert all(t in ("취약", "왜 취약한가") or t.isdigit() or t.endswith("건") or re.fullmatch(r"[A-Z]+-\d+", t) for t in red), red


def test_warnings_and_errors_have_no_colour():
    """경고는 노랑, 오류는 빨강이어서 노출된 값과 취약의 색과 섞여 보이던 것."""
    assert {k for k, style in cli.STATUS_STYLE.items() if "#" in style and style != cli_views.DIM} == {"fail"}
    io = cli.IO()
    io.err = cli._Console(file=textio.StringIO(), force_terminal=True, color_system="truecolor", width=90, legacy_windows=False)
    io.error("없는 항목")
    io.warn("경고: 원문 포함")
    text = io.err.file.getvalue()
    assert "없는 항목" in text and "원문 포함" in text and set(re.findall(r"\x1b\[([\d;]*)m", text)) <= {"1", "0", ""}
    source = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "xraygun").glob("cli*.py"))
    assert not re.search(r"style=[^\n]*\"(?:bold )?(?:red|yellow|green|blue|cyan|magenta)\"", source)


def test_width_does_not_change_the_content(run, same_answers):
    """좁은 화면에서도 값은 모두 나온다 (줄만 나뉜다)."""
    squeeze = lambda text: "".join(text.split())
    token = next(i for i in json.loads(run("vulns", "--json")[1])["items"] if i["id"] == "STORAGE-01")["top"]["value"]
    for width in (80, 200, None):
        assert squeeze(token) in squeeze(run("vuln", "STORAGE-01", width=width)[1])


def test_colour_only_on_a_terminal_and_not_with_no_color(monkeypatch):
    def page(**env):
        for key in ("NO_COLOR", "COLUMNS"):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        out = cli._Console(file=textio.StringIO(), force_terminal=True, color_system="truecolor", width=90, legacy_windows=False)
        io = cli.IO()
        io.out = out
        page = io.new_page()
        page.line(("노출", cli_views.HI))
        monkeypatch.setattr(sys, "stdout", out.file)
        io.page(page)
        return page, out.file.getvalue()

    coloured, text = page()
    assert not coloured.plain and coloured.width == 90 and "\x1b[" in text
    bare, text = page(NO_COLOR="1")
    assert bare.plain and "\x1b" not in text


def test_legacy_code_page_output_is_utf8(demo):
    env = {**os.environ, "PYTHONIOENCODING": "cp949", "PYTHONUTF8": "0", "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-m", "xraygun", "status", "--server", demo], cwd=ROOT, env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    assert done.returncode == 0 and "먼저 고칠 취약점" in done.stdout.decode("utf-8")


def test_forced_colour_reaches_redirected_output(demo):
    """Windows 에서 FORCE_COLOR 로 파일에 저장할 때 색도 `! ` 표시도 빠져 노출된 값을 알아볼 수 없던 결함."""
    env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"} | {"FORCE_COLOR": "1", "TERM": "xterm-256color", "COLUMNS": "120", "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-m", "xraygun", "vuln", "STORAGE-01", "--server", demo], cwd=ROOT, env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    out = done.stdout.decode("utf-8")
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert "\x1b[" in out and re.search(r"\x1b\[[0-9;]*48;[0-9;]*m[^\x1b]*P@ssw0rd!", out)


def test_closed_pipe_is_not_an_error(monkeypatch):
    """Windows 는 닫힌 파이프를 EINVAL 로 알린다."""
    def refuse(_text):
        raise OSError(errno.EINVAL, "Invalid argument")
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(write=refuse, flush=lambda: None))
    with pytest.raises(BrokenPipeError):
        cli._write("x")


def test_reader_that_stops_early_leaves_no_error():
    """`xraygun items | head -1`: Windows 에서 종료 코드 120 과 `Exception ignored on flushing sys.stdout` 이 나오던 결함."""
    process = subprocess.Popen([sys.executable, "-m", "xraygun", "items"], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"})
    process.stdout.close()
    err = process.stderr.read().decode("utf-8", "replace")
    process.stderr.close()
    assert process.wait(60) == 0 and err == ""


def test_other_output_errors_are_not_hidden(monkeypatch):
    def full():
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(flush=full))
    with pytest.raises(OSError, match="No space left"):
        cli._stdout_closed()


# --------------------------------------------------------------------------- status / vulns / vuln

def test_status_shows_the_counts_of_the_snapshot(run, demo):
    """저장소가 먼저, 다음이 결과의 판정, 다음이 수동 점검표. 결과와 점검표의 수를 더하면 전체 항목 수이다."""
    summary = _get(demo, "/api/snapshot")["summary"]
    code, out, _ = run("status")
    assert code == 0
    results, listed = summary["results"], summary["manual_list"]
    assert f"취약 {results['counts']['fail']}건, 이 중 심각도 상 {summary['fail_high']}건" in out
    assert f"수동 점검표를 뺀 {results['total']}개 항목 중 {results['applicable']}개 적용. " in out
    assert f"의심 근거가 있어 확인할 항목 {summary['review_suspect']}개, 직접 확인만 남은 항목 {summary['review_manual']}개" in out
    assert summary["review_suspect"] + summary["review_manual"] == results["counts"]["review"]
    assert f"수동 점검표 {listed['total']}개 중 {listed['left']}개 남음" in out and listed["left"] > 0 and results["total"] + listed["total"] == 98
    titles = ["저장된 값  ", f"취약 {results['counts']['fail']}건", "\n저장소  ", "수동 점검표 ", "먼저 고칠 취약점"]
    at = [out.index(t) for t in titles[:2]]
    at += [out.index(t, at[1]) for t in titles[2:3]]
    at += [out.index(t, at[2]) for t in titles[3:]]
    assert at == sorted(at)
    assert f"xraygun vuln STORAGE-01 --server {demo}" in out and f"xraygun store --all --server {demo}" in out       # 안내한 명령을 그대로 복사해 쓸 수 있어야 한다


def test_status_starts_with_every_store_and_never_says_nothing_was_exposed(run, demo):
    """저장된 행의 수를 먼저 적고, 알아보지 못한 저장소도 빼지 않는다. 자동 표시가 없는 것은 안전하다는 뜻이 아니다."""
    stores = _get(demo, "/api/stores")["stores"]
    _code, out, _ = run("status")
    block = out[out.index("저장된 값  "):out.index("취약 ")]
    lines = {line.split("  ")[0]: line for line in block.split("\n")}
    kept = [s for s in stores if s["files"] and s["kind"] != "log"]
    assert len(kept) >= 7 and any(not s["exposed"] for s in kept)
    for s in kept:
        numbers = re.findall(r"\s([\d,]+)(?=\s|$)", lines[s["name"]])
        assert numbers == ([str(s["rows"]), str(s["exposed"])] if s["exposed"] else [str(s["rows"])]), lines[s["name"]]
        assert s["exposed"] or lines[s["name"]].endswith("  자동 표시 없음, 직접 확인")
    order = [block.index("\n" + s["name"]) for s in kept] + [block.index("\n로그 ")]
    assert order == sorted(order)                                       # 저장소 목록의 순서, 로그는 맨 뒤
    assert "노출된 값 없음" not in out and "노출 없음" not in out and "안전하다는 뜻은 아님" in block and "[수동]" in block


def test_commands_and_numbers_are_not_split_over_two_lines(run, demo):
    """좁은 화면에서 `xraygun` 과 `manual`, [수동] 안내의 번호가 두 줄로 나뉘어 복사할 수 없던 것. 저장소 경로도 한 줄에 둔다."""
    manual, stores = _get(demo, "/api/manual")["entries"], _get(demo, "/api/stores")["stores"]
    for width in (60, 80, 100, 104, 120):
        for argv in (["status"], ["vulns"]):
            assert "→ xraygun manual" in run(*argv, width=width)[1], (argv, width)
        words = run("manual", width=width)[1].split()
        assert [m["id"] for m in manual if m["id"] not in words] == [], width
        out = run("store", width=width)[1]
        app = [s for s in stores if s["group"] == "app"]
        short = "앱 내부  /data/data/com.example.demoapp/\n" in out
        assert short or all(s["path"] in out for s in app), width
        titles = next(line for line in out.split("\n") if line.startswith("  이름 "))
        assert "경로" not in titles or "마지막 변경  경로" in titles, width                 # 날짜 위에 `경로` 가 놓이던 것
        assert all(any(line.endswith((" " + s["path"].removeprefix("/data/data/com.example.demoapp/"), s["path"])) for line in out.split("\n")) for s in app), width
    assert "앱 내부\n" in out and "앱 내부\n" in run("store")[1] and all(s["path"] in run("store")[1] for s in stores)       # 넓거나 파일로 넘기면 전체 경로


def test_a_long_log_is_not_a_place_the_tool_cannot_read(demo):
    """로그가 5,000줄을 넘어 최근 것만 읽으면 표에 나온 로그가 [수동] 줄에도 나오던 것."""
    data = _get(demo, "/api/stores")
    log = next(s for s in data["stores"] if s["kind"] == "log")
    log.update(rows=5000, exposed=1290, labels=["토큰"], reason="최근 5,000줄만 표시")
    page = Page(110, plain=True)
    cli_views._stored(page, data)
    assert "토큰, 최근 5,000줄만 표시" in page.text and "읽지 못한 것 있음" not in page.text
    log.update(rows=0, exposed=0, files=[], reason="logcat 읽기 실패")
    page = Page(110, plain=True)
    cli_views._stored(page, data)
    assert "로그 (도구가 읽지 못한 것 있음)" in page.text


@pytest.mark.parametrize("width", (60, 70, 80, 200))
def test_the_verdict_table_adds_up_on_a_narrow_screen(demo, width):
    """좁은 화면에서 `해당없음` 열만 말없이 빠져 줄의 합이 전체와 맞지 않던 것. 열을 뺄 때는 뺀 수를 적는다."""
    snap = _get(demo, "/api/snapshot")
    for broken in (False, True):
        if broken:                                      # 미점검과 오류 열까지 있으면 60 칸에 다 들어가지 않는다
            for status in ("pending", "error"):
                next(i for i in snap["items"] if i["lane"] == "result" and i["state"]["status"] == "review")["state"]["status"] = status
        page = Page(width)
        cli_views._matrix(page, snap["checklist"]["groups"], [i for i in snap["items"] if i["lane"] == "result"])
        lines = page.text.split("\n")
        cut = next((line for line in lines if line.startswith("표에서 뺀 판정")), "")
        numbers = [int(n) for n in next(line for line in lines if line.startswith("전체")).split()[1:]]
        assert sum(numbers[:-1]) + sum(map(int, re.findall(r"(\d+)개", cut))) == numbers[-1] and all(cell_len(line) <= width for line in lines), page.text
        assert bool(cut) == (broken and width == 60), page.text


def test_long_labels_keep_a_space_before_the_text():
    """`자동 표시 없음, 직접 확인` 뒤에 빈칸 없이 저장소 이름이 이어지던 결함."""
    store = {"id": "a", "name": "긴 이름 저장소 하나", "path": "/", "group": "app", "kind": "file", "rows": 3, "exposed": 0, "labels": [], "reason": "", "files": [{"state": "ok"}]}
    data = {"state": "ready", "read_at": "2026-01-01T00:00:00+09:00", "exposed": 0, "stores": [store, {**store, "name": "빈 저장소", "rows": 0, "files": []}], "manual": []}
    for width in (60, 80, 200):
        page = Page(width, plain=True)
        cli_views._stored(page, data)
        lines = page.text.split("\n")
        assert any(re.search(r"저장소 하나 +3  자동 표시 없음, 직접 확인$", line) for line in lines) and any(re.match(r"저장된 것 없음 {2,}빈 저장소$", line) for line in lines), page.text


def test_an_item_checked_again_keeps_its_verdict_in_every_view(capsys):
    """주기 점검이 도는 동안 취약 항목이 vulns 목록과 status 건수에서 잠깐씩 빠지던 결함."""
    item = {"id": "STORAGE-01", "title": "저장", "group": "STORAGE", "severity": "high", "method": "auto", "platform": ["android"], "running": True,
            "state": {"status": "fail", "note": "평문"}}
    assert cli_views.status_of(item) == "fail" and cli_views.status_of({**item, "state": {"status": "running"}}) == "running"
    assert "점검중" in cli.format_event({"type": "item", "ts": "2026-01-01T00:00:00+09:00", "item": item})
    page = Page(100, plain=True)
    snap = {"items": [item], "checklist": {"groups": [{"id": "STORAGE", "title": "저장소"}]}, "summary": {"counts": {"fail": 1}, "fail_high": 1}}
    cli_views.status(page, snap, None)
    assert "취약 1건, 이 중 심각도 상 1건" in page.text and "점검 중" not in page.text


def test_vulns_lists_in_the_order_to_fix_and_filters(run, demo):
    code, out, err = run("vulns")
    assert code == 0 and RAW_VALUES_WARNING in err and out.index("심각도 상") < out.index("심각도 중")
    data = json.loads(run("vulns", "--json")[1])
    assert data["status"] == "fail" and data["count"] == len(data["items"]) == _get(demo, "/api/snapshot")["summary"]["counts"]["fail"] > 9
    assert set(data["items"][0]) == {*cli.VULNS_KEYS, "status", "locked", "note", "lane"} and all(i["id"] in out for i in data["items"])
    review = json.loads(run("vulns", "확인필요", "--json", "--group", "AUTH")[1])
    assert review["status"] == "review" and {i["group"] for i in review["items"]} == {"AUTH"} and {i["status"] for i in review["items"]} == {"review"}
    assert json.loads(run("vulns", "all", "--json")[1])["count"] == 98
    code, _, err = run("vulns", "없는판정")
    assert code == 1 and "없는판정" in err


def test_checklist_items_are_left_out_of_the_lists_but_not_out_of_the_json(run, same_answers):
    """목록에서 뺀 항목은 어디에 있는지 적는다. JSON 은 모두 싣고 lane 으로 구분한다."""
    for wanted in ("review", "all", "fail"):
        data = json.loads(run("vulns", wanted, "--json")[1])
        out = run("vulns", wanted)[1]
        here, there = ([i["id"] for i in data["items"] if i["lane"] == lane] for lane in ("result", "manual"))
        assert len(here) + len(there) == data["count"] and bool(there) == (wanted != "fail")
        assert all(f"\n{i} " in out for i in here) and not any(i in out for i in there)
        assert f" {len(here)}건" in out and re.search(r"수동 점검표 \d+개 중 \d+개 남음  이 목록에 없는 항목.* → xraygun manual", out)


def test_searches_that_found_nothing_are_folded_into_one_line(run, demo):
    """코드에서 찾아보았으나 나온 것이 없는 점검의 '흔적 없음' 은 근거로 적지 않는다. 내용은 --full 과 JSON 에 남는다."""
    items = {i["id"]: i for i in _get(demo, "/api/snapshot")["items"]}
    checked = 0
    for number in ("CODE-04", "RESILIENCE-05", "STORAGE-06", "NETWORK-04", "PLATFORM-12"):
        item = items[number]
        silent = [r for r in item["state"]["results"].values() if r.get("quiet")]
        out, full, data = (run("vuln", number, *more)[1] for more in ((), ("--full",), ("--json",)))
        head = lambda r: r["summary"].split(" → ")[0]
        assert not any(head(r) in out for r in silent)
        assert (f"찾았으나 나오지 않은 것 {len(silent)}개 (" in out) == bool(silent)
        if silent and item["state"]["status"] != "fail":
            assert all(head(r) in full for r in silent)
        assert json.loads(data)["state"]["results"].keys() == item["state"]["results"].keys()
        checked += bool(silent)
    assert checked >= 3


def test_an_item_of_the_checklist_tells_how_to_save_the_verdict(run, demo):
    _code, out, _ = run("vuln", "CODE-04")
    assert out.startswith("남음  CODE-04") and "수동 점검표" in out.split("\n")[0] and "확인할 것" in out and f'xraygun set CODE-04 pass --note "확인한 내용" --server {demo}' in out
    assert "수동 점검표" not in run("vuln", "STORAGE-01")[1]


def test_vuln_explains_one_item(run, demo):
    code, out, err = run("vuln", "storage-01")
    assert code == 0 and RAW_VALUES_WARNING in err
    for title in ("무슨 취약점인가", "왜 취약한가", "이 앱에서 찾은 근거", "어떻게 악용되나", "고치는 방법", "다시 확인하는 방법", "찾은 방법", "기준"):
        assert title in out
    assert "shared_prefs/auth.xml" in out and "! P@ssw0rd!" in out and "xraygun store prefs" in out
    data, item = json.loads(run("vuln", "STORAGE-01", "--json")[1]), _get(demo, "/api/items/STORAGE-01")
    assert data["explain"] == item["explain"] and data["findings"] == item["findings"]
    assert "확인할 것" in run("vuln", "AUTH-08")[1]


def test_repeated_evidence_of_one_place_is_counted_not_dropped():
    row = {"where": "GET a.test/feed", "spans": [], "status": "review", "exposed": False, "name": "요청"}
    rows = [{**row, "value": f"/feed?page={n}"} for n in range(30)] + [{**row, "value": "token=abc", "exposed": True, "spans": [[6, 9]]}]
    item = {"id": "AUTH-08", "title": "t", "severity": "high", "state": {"status": "review"}, "findings": rows, "finding_count": 31}
    short, full = Page(100, plain=True), Page(100, plain=True, full=True)
    cli_views.vuln(short, item, "로그인", None)
    cli_views.vuln(full, item, "로그인", None)
    assert f"나머지 {30 - cli_views.SAME_PLACE}건은 --full" in short.text and "! token=abc" in short.text      # 노출된 값은 줄이지 않는다
    assert all(r["value"] in full.text for r in rows) and "나머지" not in full.text


def test_unknown_item_lists_the_valid_numbers(run):
    code, _, err = run("vuln", "STORAGE-77")
    assert code == 1 and "STORAGE-01부터 STORAGE-09" in err
    assert "xraygun vulns all" in run("vuln", "없음")[2]


# --------------------------------------------------------------------------- store

def test_store_list_and_table(run, demo):
    code, out, _ = run("store")
    assert code == 0 and "SharedPreferences" in out and "구조상 볼 수 없는 곳" in out and "아직 자동으로 못 보는 곳" in out
    data = json.loads(run("store", "--json")[1])
    assert data["state"] == "ready" and {s["id"] for s in data["stores"]} >= {"prefs", "db", "log"}
    code, out, err = run("store", "db", "users")
    assert code == 0 and "app.db › users" in out and "sessions" not in out and "! P@ssw0rd!" in out and RAW_VALUES_WARNING in err
    assert "app.db › users" in run("store", "SQLite", "users")[1]                 # 화면에 보이는 이름으로도 찾는다
    table = json.loads(run("store", "db", "users", "--json")[1])
    assert set(table) == {"store", "find", "exposed", "tables"} and table["store"]["id"] == "db" and [t["table"] for t in table["tables"]] == ["users"]


def test_store_filters(run):
    code, out, _ = run("store", "prefs", "--exposed")
    assert code == 0 and "auth_token" in out and "user_id" not in out and "조건: 표시된 값이 있는 행만" in out
    code, out, _ = run("store", "--find", "wal_user")
    assert code == 0 and "'wal_user'" in out and "app.db › users" in out and "demo_user" not in out
    code, out, _ = run("store", "db", "--find", "없는 글자")
    assert code == 0 and "조건에 맞는 행 없음" in out
    data = json.loads(run("store", "--find", "wal_user", "--json")[1])
    assert data["store"] is None and data["find"] == "wal_user" and [t["total"] for t in data["tables"]] == [1]


def test_store_all_is_one_list_of_every_store(run, demo, monkeypatch):
    """저장소를 하나씩 열지 않고 모든 값을 본다. 파일로 넘기면 값마다 한 줄이라 한 줄만 골라내도 어디의 값인지 알 수 있다."""
    monkeypatch.setattr(cli, "STORE_ALL_ROWS", 40)
    code, out, err = run("store", "--all")
    assert code == 0 and RAW_VALUES_WARNING in err and re.search(r"행, 이 중 40행 표시. 나머지 [\d,]+행은 --full", out)
    lines = out.split("\n")
    assert sum(re.match(r"\w+ +\S", line) is not None and line.split()[0] in ("prefs", "ds", "db", "files", "ext", "pub", "key", "sdk", "log") for line in lines) == 40
    line = next(line for line in lines if "P@ssw0rd!" in line and line.startswith("prefs"))
    assert line.split()[:5] == ["prefs", "shared_prefs/auth.xml", "user_pw", "!", "P@ssw0rd!"]
    assert any(line.split()[:2] == ["db", "databases/app.db"] and "username: wal_user   password: ! WalPass#2024" in line for line in lines)
    assert next(n for n, line in enumerate(lines) if line.startswith("log ")) > max(n for n, line in enumerate(lines) if line.startswith(("prefs ", "db ", "sdk ")))
    screen = run("store", "db", "--all", width=100)[1]
    assert "db  databases/app.db › users  SQLite, Room" in screen and "prefs" not in screen and "SQLite, Room  5행" in screen
    assert f"xraygun values mark --path 경로 --name 이름 --server {demo}" in screen


def test_only_the_exposed_part_of_a_value_is_marked_as_on_the_other_screens():
    """로그 한 줄 전체를 칠해 대시보드와 터미널 화면이 칠한 부분과 다르던 것. 이름으로만 알 수 있는 값은 그 열이나 키의 이름으로 찾고, 부분을 정할 수 없으면 전체."""
    page = cli_views.Page(120)
    lit = lambda segs: [t for t, style in segs if style == cli_views.HI]
    cell = lambda v, x=True, n="": {"n": n, "v": v, "x": x, "t": "비밀번호" if x else "", "m": False, "cut": False}
    line = "login request user=demo_user password=P@ssw0rd!"
    head = lambda *names: [{"name": n, "type": ""} for n in names]
    assert [lit(c) for c in cli_views._cells(page, {"cells": [cell("08:00:00", False), cell(line)]}, head("시각", "내용"))] == [[], ["P@ssw0rd!"]]
    assert [lit(c) for c in cli_views._cells(page, {"cells": [cell("user_pw", False), cell("hunter2!x")]}, head("이름", "값"))] == [[], ["hunter2!x"]]
    assert [lit(c) for c in cli_views._cells(page, {"cells": [cell("x9 점검자가 표시한 값")]}, head("c1"))] == [["x9 점검자가 표시한 값"]]
    row = {"store": "log", "table": "", "name": "3행", "ref": {"row": 3}, "cells": [cell("08:00:00", False, "시각"), cell(line, n="내용")]}
    assert [lit(segs) for _, segs in cli_views._named_cells(page, row, {"log": "log"})] == [[], ["P@ssw0rd!"]]
    assert "".join(t for t, _ in cli_views._named_cells(page, row, {"log": "log"})[1][1]) == line


def test_store_all_filters_and_json(run, demo):
    data = json.loads(run("store", "--all", "--json")[1])
    assert set(data) == {"store", "find", "exposed", "total", "rev", "note", "rows"} and data["store"] is None and len(data["rows"]) >= data["total"] - 5
    marked = json.loads(run("store", "--all", "--marked", "--json")[1])
    assert marked["exposed"] is True and 0 < marked["total"] < data["total"] and all(any(c["x"] for c in r["cells"]) for r in marked["rows"])
    assert "조건: 표시된 값이 있는 행만" in run("store", "--all", "--exposed")[1]
    found = json.loads(run("store", "--all", "--find", "wal_user", "--json")[1])
    assert [(r["store"], r["name"]) for r in found["rows"]] == [("db", "users 2행")]
    assert [c["mark"] for c in found["rows"][0]["cells"]] == ["users.id", "users.username", "users.password", "users.card_number"]
    code, out, _ = run("store", "--all", "--find", "없는 글자")
    assert code == 0 and "조건에 맞는 행 없음" in out


def test_the_names_of_the_list_can_be_marked(run, demo):
    """목록에 보이는 경로와 이름을 그대로 넣으면 그 자리가 강조되고, 지우면 돌아온다."""
    rows = json.loads(run("store", "--all", "--json")[1])["rows"]
    picked = [next((r, c) for r in rows for c in r["cells"] if r["store"] == store and c["v"] and not c["x"] and not c["m"]) for store in ("prefs", "db", "ext")]
    for row, cell in picked:
        assert run("values", "mark", "--path", row["path"], "--name", cell["mark"])[0] == 0
        saved = json.loads(run("values", "list", "--json")[1])["marks"]
        try:
            assert [(m["path"], m["name"]) for m in saved] == [(row["path"], cell["mark"])] and saved[0]["count"] >= 1, cell["mark"]
            line = next(line for line in run("store", row["store"], "--all", "--marked")[1].split("\n") if line.startswith(row["store"] + " ") and f"! {cell['v']}" in line)
            assert "민감 표시" in line
        finally:
            assert run("values", "remove", saved[0]["id"])[0] == 0
    assert json.loads(run("values", "list", "--json")[1])["marks"] == []


def test_store_csv(run, demo, tmp_path):
    path = tmp_path / "새 폴더" / "users.csv"
    code, out, _ = run("store", "db", "users", "--csv", str(path))
    table = json.loads(run("store", "db", "users", "--json")[1])["tables"][0]
    assert code == 0 and "2행" in out and path.read_bytes() == httpx.get(demo + "/api/stores/export", params={"id": table["id"]}, timeout=20).content
    assert run("store", "db", "users", "--find", "wal_user", "--csv", str(path))[0] == 0
    rows = list(csv.reader(textio.StringIO(path.read_text(encoding="utf-8-sig"))))
    assert rows[0] == ["id", "username", "password", "card_number"] and [r[1] for r in rows[1:]] == ["wal_user"]


@pytest.mark.parametrize(("argv", "fragment"), [
    (["store", "nope"], "쓸 수 있는 이름: prefs"), (["store", "db", "nope"], "app.db › users"), (["store", "db", "--csv", "x.csv"], "표 하나 지정"),
    (["store", "--csv", "x.csv"], "저장소 지정"), (["store", "db", "--csv", "x.csv", "--json"], "함께 지정 불가"), (["store", "--find", " "], "빈 검색어"),
    (["store", "db", "users", "--all"], "--all"), (["store", "--all", "--csv", "x.csv"], "--all"), (["store", "--all", "--watch"], "--all"),
    (["store", "--timeout", "3"], "--watch"), (["store", "--watch", "--timeout", "nan"], "'nan'"), (["store", "--watch", "--timeout", "inf"], "0 이상의 시간"),
    (["vuln", ""], "(빈 번호)"), (["vuln", "."], "vulns all"), (["vuln", "STORAGE-99"], "STORAGE-01부터"), (["vulns", "--group", "STORAGE,NOPE"], "없는 분류: NOPE → 쓸 수 있는 분류: STORAGE(저장소)"),
    (["vulns", "--group", " "], "없는 분류"), (["manual", "99"], "1부터"), (["manual", "--result", "fail"], "번호 필요"), (["manual", "CODE-99"], "CODE-01부터"),
    (["manual", "code-04", "--result", "fail"], "xraygun set CODE-04 fail --note"),
    (["report", "--sections", "nope"], "summary"), (["report", "--format", "json", "--sections", "summary"], "Markdown"),
])
def test_wrong_arguments_say_what_to_use(run, argv, fragment, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out, err = run(*argv)
    assert code == 1 and out == "" and fragment in err and not list(tmp_path.iterdir())


class FakeStores:
    """저장소 표 하나를 내주는 가짜 서버. 서버처럼 2,000자에서 값을 자르고, 내보내기에는 전체를 싣는다."""

    def __init__(self, rows: list[list[str]]) -> None:
        self.rows, self.fresh, self.watch, self.exports, self.posts = rows, set(), False, 0, []

    def overview(self) -> dict:
        table = {"id": "t1", "name": "", "rows": len(self.rows), "shown": len(self.rows), "exposed": 0, "fresh": len(self.fresh)}
        file = {"name": "a.xml", "path": "shared_prefs/a.xml", "size": 10, "mtime": None, "state": "ok", "reason": "", "tables": [table]}
        info = {"id": "prefs", "name": "SharedPreferences", "path": "/data/", "group": "app", "kind": "kv", "items": [], "backup": "", "note": "", "reason": "",
                "exposed": 0, "rows": len(self.rows), "fresh": 0, "labels": [], "manual": None, "files": [file]}
        return {"state": "ready", "rev": 4, "watch": self.watch, "interval": 3, "progress": None, "stores": [info]}

    def request(self, _server, method, path, params=None, json=None, **_kw):
        if method == "POST":
            self.posts.append((path, json))
            self.watch = json["on"]
            return httpx.Response(200, json=self.overview())
        if path == "/api/stores":
            return httpx.Response(200, json=self.overview())
        if path == "/api/manual":
            return httpx.Response(200, json={"entries": [], "tools": []})
        if path == "/api/stores/export":
            self.exports += 1
            out = textio.StringIO(newline="")
            csv.writer(out).writerows([["이름", "값"], *([("'" + v if v[:1] in "=+-@" else v) for v in r] for r in self.rows)])
            return httpx.Response(200, content=out.getvalue().encode("utf-8-sig"))
        assert path == "/api/stores/table"
        rows = [{"n": n, "fresh": n in self.fresh, "cells": [{"v": v[:2000], "x": False, "t": "", "cut": len(v) > 2000} for v in r]} for n, r in enumerate(self.rows, 1)]
        rows = rows[::-1] if params["desc"] == "true" else rows
        return httpx.Response(200, json={"id": "t1", "store": "prefs", "table": "", "total": len(rows), "note": "", "cols": [{"name": "이름", "type": ""}, {"name": "값", "type": ""}],
                                         "rows": rows[params["offset"]:params["offset"] + params["limit"]]})


@pytest.fixture
def fake(monkeypatch):
    monkeypatch.setenv("COLUMNS", "100")
    server = FakeStores([["a", "1"], ["b", "=" + "x" * 5000], ["c", "y" * 3000 + "\x1b[2J끝"]])
    monkeypatch.setattr(cli, "_request", server.request)
    return server


def test_values_cut_by_the_server_are_completed(fake, capsys):
    assert cli.main(["store", "prefs"]) == 0
    out = capsys.readouterr().out
    assert "4,601자" in out and "--full" in out and "뒤에 더 있음" not in out and fake.exports == 1
    assert cli.main(["store", "prefs", "--full"]) == 0
    out = "".join(capsys.readouterr().out.split())
    assert "x" * 5000 in out and "y" * 3000 + "\\x1b[2J끝" in out
    assert cli.main(["store", "prefs", "--json"]) == 0
    cells = [r["cells"][1] for r in json.loads(capsys.readouterr().out)["tables"][0]["rows"]]
    assert [c["v"] for c in cells] == [r[1] for r in fake.rows] and not any(c["cut"] for c in cells)


def test_flat_list_asks_again_when_the_stores_change_between_pages(fake, monkeypatch, capsys):
    """쪽을 나누어 받는 사이 저장소가 바뀌면 자리가 밀려 행이 겹치거나 빠진다 → 처음부터 다시 받고, 계속 바뀌면 알린다. 잘린 값은 채운다."""
    fake.rows = [[f"k{n}", "v" * (3000 if n == 1200 else 3)] for n in range(2500)]
    asked, revs = [], []

    def request(server, method, path, params=None, **kw):
        if path != "/api/stores/values":
            return fake.request(server, method, path, params=params, **kw)
        asked.append(params["offset"])
        rows = [{"store": "prefs", "store_name": "SharedPreferences", "file": "a.xml", "path": "shared_prefs/a.xml", "table": "", "name": name,
                 "cells": [{"n": "값", "col": 1, "v": v[:2000], "x": False, "t": "", "m": False, "cut": len(v) > 2000}], "ref": {"table": "t1", "row": n, "col": 1}}
                for n, (name, v) in enumerate(fake.rows, 1)]
        return httpx.Response(200, json={"total": len(rows), "offset": params["offset"], "limit": params["limit"], "rev": revs.pop(0) if revs else 9, "note": "",
                                         "rows": rows[params["offset"]:params["offset"] + params["limit"]]})

    monkeypatch.setattr(cli, "_request", request)
    revs += [4, 5]                                                      # 둘째 쪽에서 바뀜
    assert cli.main(["store", "--all", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert asked == [0, 1000, 0, 1000, 2000] and [r["name"] for r in data["rows"]] == [f"k{n}" for n in range(2500)] and data["note"] == ""
    assert data["rows"][1200]["cells"][0]["v"] == "v" * 3000 and data["rows"][1200]["cells"][0]["cut"] is False and fake.exports == 1
    asked.clear()
    revs += [1, 2, 3, 4, 5, 6, 7]
    assert cli.main(["store", "--all", "--full"]) == 0
    out = capsys.readouterr().out
    assert asked == [0, 1000, 0, 1000, 0, 1000, 2000] and "겹치거나 빠진 행이 있을 수 있음" in out and "k2499" in out
    asked.clear()
    assert cli.main(["store", "--all"]) == 0
    out = capsys.readouterr().out
    assert asked == [0] and f"2,500행, 이 중 {cli.STORE_ALL_ROWS}행 표시" in out and "k199 " in out and "k200 " not in out


def test_store_waits_for_the_read_to_finish(fake, monkeypatch, capsys):
    states = [("idle", 0), ("idle", 0), ("reading", 1), ("ready", 2)]           # 첫 조회, 새로 읽기 요청의 응답, 그 뒤의 조회

    def request(server, method, path, **kw):
        if path not in ("/api/stores", "/api/stores/refresh"):
            return fake.request(server, method, path, **kw)
        state, rev = states.pop(0)
        return httpx.Response(200, json={**fake.overview(), "state": state, "rev": rev})

    monkeypatch.setattr(cli, "_request", request)
    monkeypatch.setattr(cli, "STORE_POLL", 0)
    assert cli.main(["store", "prefs"]) == 0
    out = capsys.readouterr()
    assert not states and "저장소 읽는 중" in out.err and "a.xml" in out.out
    states += [("ready", 8), ("ready", 8), ("ready", 9), ("reading", 10), ("ready", 11)]    # 변경 확인이 먼저 끝나도 요청한 읽기를 기다린다
    assert cli.main(["store", "prefs", "--refresh"]) == 0 and not states
    capsys.readouterr()


@pytest.mark.parametrize("rev", (8, 0))
def test_store_stops_waiting_when_the_server_restarts(fake, monkeypatch, capsys, rev):
    states = [("ready", rev), ("ready", rev), ("reading", rev + 1), *[("idle", 0)] * 3]

    def request(server, method, path, **kw):
        state, now = states.pop(0)
        return httpx.Response(200, json={**fake.overview(), "state": state, "rev": now})

    monkeypatch.setattr(cli, "_request", request)
    monkeypatch.setattr(cli, "STORE_POLL", 0)
    assert cli.main(["store", "prefs", "--refresh"]) == 1 and "다시 시작됨" in capsys.readouterr().err


def test_long_tables_say_how_many_rows_are_left(fake, capsys):
    fake.rows = [[f"k{n}", str(n)] for n in range(2500)]
    assert cli.main(["store", "prefs"]) == 0
    out = capsys.readouterr().out
    assert "2,500행, 이 중 100행 표시. 나머지 2,400행은 --full" in out and "k99 " in out and "k100 " not in out
    assert cli.main(["store", "prefs", "--full"]) == 0
    assert "k2499" in capsys.readouterr().out


@pytest.mark.parametrize("as_json", (False, True))
def test_watch_prints_only_new_and_changed_rows(fake, monkeypatch, capsys, as_json):
    fake.fresh = {1}                                                    # 시작하기 전부터 새 행으로 표시된 것

    def follow(_server, *, want, timeout, printer, io):
        assert "stores" in want and fake.watch
        fake.rows += [["d", "새 값"], ["d", "새 값"]]
        fake.fresh |= {4, 5}
        printer({"type": "stores", "state": "ready"})
        printer({"type": "stores", "state": "ready"})                   # 바뀐 것이 없으면 다시 적지 않는다
        fake.rows[0][1], fake.watch = "2", False                        # 값이 바뀌었고, 다른 화면에서 변경 확인을 끔
        printer({"type": "stores", "state": "ready"})
        assert fake.watch
        return 0

    monkeypatch.setattr(cli, "_run_follow", follow)
    assert cli.main(["store", "--watch", *(["--json"] if as_json else [])]) == 0
    out = capsys.readouterr()
    assert RAW_VALUES_WARNING in out.err and "바뀐 행을 이어서 출력" in out.err and "Ctrl+C" in out.err and "다시 켬" in out.err
    if as_json:
        rows = [json.loads(line) for line in out.out.splitlines()]
        assert [(r["n"], r["cells"][1]["v"]) for r in rows] == [(4, "새 값"), (5, "새 값"), (1, "2")] and set(rows[0]) == {"at", "store", "path", "table", "n", "cells"}
    else:
        assert out.out.count("새 값") == 2 and out.out.count("a.xml") == 2
    assert [p[1] for p in fake.posts] == [{"on": True}, {"on": True}, {"on": False}]


def test_watch_left_on_by_someone_else_stays_on(fake, monkeypatch, capsys):
    fake.watch = True
    monkeypatch.setattr(cli, "_run_follow", lambda *_a, **_kw: 0)
    assert cli.main(["store", "prefs", "--watch"]) == 0 and fake.posts == []


def test_watch_follows_a_real_server(run):
    code, out, _ = run("store", "log", "--watch", "--timeout", "8", "--json")      # 시뮬레이션 로그는 계속 쌓인다
    rows = [json.loads(line) for line in out.splitlines()]
    assert code == 0 and rows and {r["store"] for r in rows} == {"log"} and len({r["n"] for r in rows}) == len(rows)


# --------------------------------------------------------------------------- manual

def test_manual_starts_with_the_checklist(run, demo):
    """점검표의 항목과 확인 방법이 먼저, 도구가 읽지 못하는 저장소가 다음. 남은 것을 먼저 놓고, 확인을 마친 항목도 빼지 않는다. 시험할 항목은 점검표에서 고른다."""
    snap = _get(demo, "/api/snapshot")
    listed = [i for i in snap["items"] if i["lane"] == "manual"]
    _code, out, _ = run("manual")
    count = snap["summary"]["manual_list"]
    assert f"수동 점검표  {count['total']}개 중 {count['left']}개 남음" in out and out.index("수동 점검표") < out.index("구조상 볼 수 없는 곳")
    assert all(out.count(f"\n    {i['id']} ") == 1 for i in listed)
    assert all(i["how"] in out for i in cli._manual_items(snap) if not cli_views.checked(i))      # 확인 방법
    moved = [i["id"] for i in snap["items"] if i["manual_list"] and i["lane"] == "result"]
    assert (f"결과로 옮긴 점검표 항목 {len(moved)}개: {', '.join(moved)}" in out) is bool(moved) and len(moved) + len(listed) == sum(i["manual_list"] for i in snap["items"])
    data = json.loads(run("manual", "--json")[1])
    assert data["checklist"]["total"] == count["total"] and data["checklist"]["left"] == count["left"] and [i["id"] for i in data["checklist"]["items"]] == [i["id"] for i in listed]
    assert all(i["how"] for i in data["checklist"]["items"]) and {"platform", "entries", "tools"} <= set(data)
    assert [i["finding_count"] for i in data["checklist"]["items"]] == [i["finding_count"] for i in listed]

    one = next(i["id"] for i in listed if not cli_views.checked(i) and not i["finding_count"])
    assert run("manual", one.lower(), width=80)[1] == run("vuln", one, width=80)[1]
    try:
        assert run("set", one, "pass", "--note", "직접 확인함")[0] == 0
        _code, out, _ = run("manual")
        assert f"{count['total']}개 중 {count['left'] - 1}개 남음" in out and "양호 (점검자)" in out
        assert run("set", one, "fail")[0] == 0                                      # 취약이면 결과로 옮긴다
        out = run("manual")[1]
        assert f"\n    {one} " not in out and f"\n{one} " in run("vulns")[1]
        assert one in out.partition("결과로 옮긴 점검표 항목")[2].partition("\n")[0] and "근거가 나와" not in out      # 점검자가 정한 항목도 있음
    finally:
        assert run("set", one, "review")[0] == 0


@pytest.fixture
def long_list(run, monkeypatch):
    """점검 항목의 스냅샷만 64개를 점검표에 둔 것으로 바꾼다."""
    snap, ask = filled(), cli._request
    monkeypatch.setattr(cli, "_request", lambda server, method, path, **kw: httpx.Response(200, json=snap) if path == "/api/snapshot" else ask(server, method, path, **kw))
    return snap


@pytest.mark.parametrize("width", [None, 80, 140])
def test_64_items_are_grouped_and_those_with_leads_come_first(run, long_list, width):
    """단서가 있는 항목, 분류별 항목, 확인한 항목의 차례. 묶음의 수를 더하면 점검표 전체이고 좁은 화면에서도 줄이 넘치지 않는다."""
    listed = [i for i in long_list["items"] if i["lane"] == "manual"]
    out = run("manual", width=width)[1].partition("구조상 볼 수 없는 곳")[0]
    groups: dict[str, list[str]] = {}
    for line in out.splitlines():
        if head := re.fullmatch(r"  (\S.*?)  (\d+)개", line):
            groups[head[1]] = [head[2]]
        elif row := re.match(r"    ([A-Z]+-\d\d) ", line):
            groups[next(reversed(groups))].append(row[1])
    assert all(int(n) == len(ids) for n, *ids in groups.values()) and sorted(i for _, *ids in groups.values() for i in ids) == sorted(i["id"] for i in listed)
    names, open_items = list(groups), [i for i in listed if not cli_views.checked(i)]
    assert names[0] == "자동으로 찾은 단서 있음" and names[-1] == "확인함" and len(names) > 5
    assert groups[names[0]][1:] == [i["id"] for i in open_items if i["finding_count"]]
    assert [i for name in names[1:-1] for i in groups[name][1:]] == [i["id"] for i in open_items if not i["finding_count"]]
    flat = re.sub(r"\s+", " ", out)
    assert all(re.search(rf"{i['id']} [^가-힣]*{re.escape(re.sub(r'\s+', ' ', i['headline']))} 심각도 . 단서 {i['finding_count']}건", flat) for i in open_items if i["finding_count"])
    assert width is None or all(cell_len(line) <= width for line in out.splitlines())


def test_64_items_leave_the_other_screens_right(run, long_list):
    results, listed = long_list["summary"]["results"], long_list["summary"]["manual_list"]
    hinted = sum(i["finding_count"] > 0 for i in long_list["items"] if i["lane"] == "manual" and not cli_views.checked(i))
    out = run("status")[1]
    assert results["total"] + listed["total"] == len(long_list["items"]) and f"수동 점검표를 뺀 {results['total']}개 항목 중 {results['applicable']}개 적용" in out
    for text in (out, run("vulns", "review")[1]):
        assert re.search(rf"수동 점검표 {listed['total']}개 중 {listed['left']}개 남음 .*단서 있음 {hinted}개", text)
    data = json.loads(run("manual", "--json")[1])["checklist"]
    assert (data["total"], data["left"]) == (listed["total"], listed["left"]) and sum(i["finding_count"] > 0 and i["status"] not in ("pass", "na") for i in data["items"]) == hinted


def test_leads_of_a_checklist_item_can_be_read(run, demo):
    """점검표 항목의 근거 행도 취약 항목처럼 vuln 에서 읽는다. 제목은 취약의 근거가 아니라 단서이다."""
    item = next(i for i in _get(demo, "/api/snapshot")["items"] if i["lane"] == "manual" and i["finding_count"] and not cli_views.checked(i))
    detail = _get(demo, f"/api/items/{item['id']}")
    out = run("vuln", item["id"])[1]
    assert re.search(rf"\n자동으로 찾은 단서 +{item['finding_count']}건", out)
    assert all(re.sub(r"\s+", "", str(r["value"]))[:30] in re.sub(r"\s+", "", out) for r in detail["findings"][:3] if r.get("value"))


def test_manual_without_a_checklist_shows_only_the_stores(run, demo, monkeypatch):
    """점검자가 만든 체크리스트에는 수동 점검표로 지정한 항목이 없을 수 있다."""
    ask = cli._request

    def request(server, method, path, **kw):
        answer = ask(server, method, path, **kw)
        if path != "/api/snapshot":
            return answer
        snap = answer.json()
        snap["items"] = [{**i, "lane": "result", "manual_list": False} for i in snap["items"]]
        return httpx.Response(200, json=snap)

    monkeypatch.setattr(cli, "_request", request)
    for argv in (["manual"], ["status"], ["vulns"]):
        code, out, _ = run(*argv)
        assert code == 0 and "점검표" not in out.replace("수동 점검표, 도구가 읽지 못하는 저장소", ""), argv


def test_status_table_keeps_the_checklist_apart(run, demo):
    """--group 표: 결과의 진행률과 점검표의 수를 따로 적고, 점검표의 항목은 맨 뒤의 표에 둔다. 표시한 상태 필터가 아닌 마지막 행의 상태를 적던 결함도 함께 확인한다."""
    summary = _get(demo, "/api/snapshot")["summary"]
    _code, out, _ = run("status", "--group", "CRYPTO")
    results, listed = summary["results"], summary["manual_list"]
    assert f"({results['done']}/{results['applicable']})" in out and f"수동 점검표 {listed['total']}개 중 {listed['left']}개 남음" in out
    group = {lane: [i["id"] for i in _get(demo, "/api/snapshot")["items"] if i["group"] == "CRYPTO" and i["lane"] == lane] for lane in ("result", "manual")}
    first, _, second = out.partition("수동 점검표 (")
    assert all(f"{i} " in first for i in group["result"]) and all(f"{i} " in second for i in group["manual"]) and group["result"] and group["manual"]
    assert not any(f"{i} " in first for i in group["manual"]) and "항목 13개 표시 (그룹 CRYPTO)\n" in out
    assert "(상태 취약)" in run("status", "--status", "fail")[1]


def test_manual_list_detail_and_result(run, demo):
    entries = _get(demo, "/api/manual")["entries"]
    code, out, _ = run("manual")
    assert code == 0 and all(m["name"] in out for m in entries)
    data = json.loads(run("manual", "--json")[1])
    assert [m["no"] for m in data["entries"]] == list(range(1, len(entries) + 1)) and "tools" in data
    number = next(n for n, m in enumerate(entries, 1) if m["id"] == "and-sqlcipher")
    code, out, _ = run("manual", str(number), width=80)
    assert code == 0 and "판정 기준" in out and "필요한 도구" in out
    commands = [line for step in entries[number - 1]["steps"] for line in (step["cmd"] or "").split("\n") if line]
    assert all(line in out for line in commands)                                    # 좁은 화면에서도 명령은 나누지 않는다
    assert run("manual", "and-sqlcipher", width=80)[1] == out

    code, out, _ = run("manual", str(number), "--result", "fail", "--note", "키 고정")
    assert code == 0 and "취약" in out and "판정은 바뀌지 않음" in out
    assert run("manual", str(number), "--note", "키가 코드에 있음")[0] == 0           # 비고만 바꾸면 결과는 그대로
    saved = json.loads(run("manual", str(number), "--json")[1])
    assert (saved["result"], saved["note"], saved["no"]) == ("fail", "키가 코드에 있음", number)
    assert "저장한 결과" in run("manual", str(number))[1]
    assert json.loads(run("manual", str(number), "--result", "none", "--note", "", "--json")[1])["result"] is None


# --------------------------------------------------------------------------- report / dump / 서버 없음

@pytest.mark.parametrize("argv", (["status"], ["vulns"], ["vulns", "all", "--json"], ["vuln", "STORAGE-01"], ["store"], ["store", "--watch"], ["manual"]))
def test_an_older_server_is_named_instead_of_showing_items_without_evidence(demo, monkeypatch, capsys, argv):
    """이전 버전 서버는 근거를 정리해 보내지 않는다. 그대로 그리면 취약 항목에 '찾은 근거 없음' 이 적힌다."""
    ask, new = cli._request, {"stores", "suspect", "finding_count", "exposed_count", "top", "order", "headline", "risk", "findings", "findings_total", "explain", "lane", "manual_list"}

    def request(server, method, path, **kw):
        body = ask(server, method, path, **kw).json()
        for row in body["items"] if path == "/api/snapshot" else [body]:
            for key in new:
                row.pop(key, None)
        return httpx.Response(200, json=body)

    if argv[0] in ("store", "manual"):
        monkeypatch.setattr("xraygun.client.sync_client", lambda _url: httpx.Client(base_url="http://old", transport=httpx.MockTransport(lambda _r: httpx.Response(404, json={"detail": "Not Found"}))))
    else:
        monkeypatch.setattr(cli, "_request", request)
    assert cli.main([*argv, "--server", demo]) == 1
    out = capsys.readouterr()
    assert out.out == "" and "지원하지 않는 버전" in out.err and "xraygun serve" in out.err


def test_report_sections_are_asked_for_and_checked(demo, monkeypatch, capsys):
    """서버가 고른 절만 보내면 그대로 쓰고, 절을 모르는 이전 버전 서버가 전체를 보내면 알린다."""
    snap, asked = _get(demo, "/api/snapshot"), []

    def server(knows: bool):
        def request(_server, _method, path, params=None, **_kw):
            asked.append((path, params))
            return httpx.Response(200, text=render_markdown(snap, (params or {}).get("sections") if knows else None))
        return request

    monkeypatch.setattr(cli, "_request", server(True))
    assert cli.main(["report"]) == 0
    full = capsys.readouterr().out
    assert cli.main(["report", "--sections", "pass,summary"]) == 0
    part = capsys.readouterr().out
    assert asked == [("/api/report.md", {}), ("/api/report.md", {"sections": "summary,pass"})]
    assert part.startswith("# ") and len(part) < len(full) and RAW_VALUES_WARNING in part
    monkeypatch.setattr(cli, "_request", server(False))
    assert cli.main(["report", "--sections", "summary"]) == 1
    out = capsys.readouterr()
    assert out.out == "" and "지원하지 않는 버전" in out.err


def test_json_report_has_the_testers_own_results(run, demo):
    httpx.post(demo + "/api/manual/and-memory", json={"result": "pass", "note": "직접 확인"}, timeout=20).raise_for_status()
    code, out, _ = run("report", "--format", "json")
    assert code == 0 and [(m["id"], m["note"]) for m in json.loads(out)["manual"] if m["id"] == "and-memory"] == [("and-memory", "직접 확인")]


def test_dump_overview_reads_the_evidence_folder(tmp_path, monkeypatch, capsys):
    project = tmp_path / "xraygun.yaml"
    project.write_text("target:\n  platform: ios\n  package: com.example.app\n", encoding="utf-8")
    monkeypatch.setenv("COLUMNS", "120")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["dump", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {"platform", "package", "folder", "kinds", "reason", "dumps"} and data["dumps"] == []
    store = DumpStore(Path(data["folder"]).parent, "keychain", package="com.example.app", max_bytes=1 << 20)
    store.write("keychain.json", b"{}")
    store.finish()
    assert cli.main(["dump"]) == 0
    out = capsys.readouterr().out
    assert "xraygun dump keychain" in out and "파일 1개" in out and "덤프한 적 없음" in out and "xraygun dump dex" not in out
    assert cli.main(["dump", "-p", str(project), "--json"]) == 0
    assert [d["kind"] for d in json.loads(capsys.readouterr().out)["dumps"]] == ["keychain"]


def test_dump_result_marks_what_is_left_out(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "100")
    manifest = {"kind": "files", "files": [{"file": f"data/{n}.db", "size": 10} for n in range(30)], "total_bytes": 300,
                "skipped": [{"source": f"data/x{n}", "reason": "읽기 실패"} for n in range(12)]}
    cli._print_dump(cli.IO(), tmp_path, manifest)
    out = capsys.readouterr()
    assert "저장: 파일 30개" in out.out and f"위치: {tmp_path}" in out.out and "나머지 10개는 manifest.json" in out.out and "앞의 10건" in out.out and "점검 종료 후 삭제" in out.err
    cli._print_dump(cli.IO(), tmp_path, manifest, SimpleNamespace(full=True))
    assert "data/29.db" in capsys.readouterr().out


@pytest.mark.parametrize("argv", (["status"], ["vuln", "STORAGE-01"], ["store", "--watch"]))
def test_without_a_server_the_next_step_is_named(run, argv):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        code, out, err = run(*argv, server=f"http://127.0.0.1:{port}")
    assert code == 1 and out == "" and "서버 연결 실패" in err and "xraygun serve" in err
