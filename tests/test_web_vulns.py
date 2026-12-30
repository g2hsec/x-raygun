"""대시보드의 취약점 탭과 보고서 탭 시험.

- node: 목록 거르기와 묶음, 점검 절차 나누기, 값 자르기, 이름 표, 보고서 Markdown 읽기
- 헤드리스 Chrome: 근거 표, 판정·비고·되돌리기·다시 점검, 지정한 증적, 악의적인 값, 보고서 미리보기와 저장
"""

from __future__ import annotations

import json
import random
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from test_web_shell import WEB, needs_node, page, run_node, start_server, stop  # noqa: F401  (page 는 fixture)
from xraygun import cli_views, report
from xraygun.checklist import load_checklist
from xraygun.config import DEFAULT_PORT
from xraygun.models import RAW_VALUES_WARNING, single_line

# 취약점 목록(vulns)과, 수동 점검표와 함께 쓰는 항목 내용(item)
VULNS = f"const vulns = {{ ...await import({json.dumps((WEB / 'js/item.js').as_uri())}), ...await import({json.dumps((WEB / 'js/tabs/vulns.js').as_uri())}) }}, checklist = await import({json.dumps((WEB / 'js/tabs/checklist.js').as_uri())});"
REPORT = f"const report = await import({json.dumps((WEB / 'js/tabs/report.js').as_uri())});"
MAKE = """const make = (id, status, more = {}, state = {}) => ({ id, title: `${id} 제목`, headline: `${id} 화면 제목`, group: id.split('-')[0], severity: 'high', order: [1, id], platform: ['android', 'ios'], suspect: status === 'fail', checks: [{ name: 'source.grep' }], ...more,
  state: { status, note: '', auto_summary: '', results: {}, evidence: [], history: [], pinned: [], ...state } });
const all = { status: 'all', words: [], group: '', severity: '' };"""


# ---------------------------------------------------------------------------- 취약점 탭의 계산
@needs_node
def test_list_groups_follow_the_fix_order_and_quiet_reviews_come_last():
    got = run_node(VULNS + MAKE + """
      const items = [make('STORAGE-02', 'fail', { severity: 'medium', order: [2] }), make('STORAGE-01', 'fail', { order: [1, 5] }), make('AUTH-01', 'fail', { order: [1, 2] }), make('CODE-01', 'review', { order: [1] }),
        make('CODE-02', 'review', { suspect: true, severity: 'low', order: [3] }), make('CODE-03', 'na')];
      const show = (status) => vulns.arrange(items, { ...all, status }).groups.map((group) => [group.name, group.count, group.items.map((item) => item.id)]);
      result = [show('fail'), show('review'), show('all').map(([name]) => name), vulns.arrange(items, all).counts];""")
    assert got[0] == [["심각도 상", 2, ["AUTH-01", "STORAGE-01"]], ["심각도 중", 1, ["STORAGE-02"]]]
    assert got[1] == [["심각도 하", 1, ["CODE-02"]], [cli_views.NO_SUSPICION, 1, ["CODE-01"]]]
    assert got[2] == ["저장소", "로그인·권한", "코드"] and got[3] == {"all": 6, "fail": 3, "review": 2, "na": 1}


@needs_node
def test_search_covers_evidence_notes_and_platform_and_needs_every_word():
    got = run_node(VULNS + MAKE + """
      const items = [make('STORAGE-01', 'fail', {}, { results: { 'source.grep': { status: 'fail', summary: '요약', evidence: ['com/a/Login.java:3: putString("user_pw", P@ss)'] } } }),
        make('STORAGE-02', 'review', { platform: ['ios'] }, { note: '내부망에서만 사용', note_manual: true }), make('AUTH-01', 'fail', { severity: 'low' })];
      const find = (text, more = {}) => vulns.arrange(items, { ...all, words: text.toLowerCase().split(' ').filter(Boolean), ...more }).order;
      result = [find('p@SS'), find('login.java user_pw'), find('login.java 없음'), find('내부망'), find('ios 전용'), find('', { group: 'AUTH' }), find('', { severity: 'low', group: 'STORAGE' }), find('소스 코드 검색')];""")
    assert got == [["STORAGE-01"], ["STORAGE-01"], [], ["STORAGE-02"], ["STORAGE-02"], ["AUTH-01"], [], ["STORAGE-01"]]


@needs_node
def test_judged_item_keeps_its_place_until_another_one_is_selected():
    got = run_node(VULNS + MAKE + """
      const old = make('AUTH-01', 'fail', { order: [1, 1] }), items = [make('AUTH-01', 'pass', { order: [9], suspect: false }), make('STORAGE-01', 'fail', { order: [1, 5] })];
      const view = (kept) => { const { groups, counts, order } = vulns.arrange(items, { ...all, status: 'fail' }, kept); return [order, groups[0].count, counts.fail]; };
      result = [view(old), view(null)];""")
    assert got == [[["AUTH-01", "STORAGE-01"], 1, 1], [["STORAGE-01"], 1, 1]]


@needs_node
def test_check_steps_keep_every_sentence_of_the_checklist_for_the_platform():
    items = load_checklist("mobile_masvs_ko").items
    texts = [item.howto for item in items]
    got = run_node(VULNS + f"const texts = {json.dumps(texts)}; result = texts.map((text) => ['android', 'ios'].map((one) => vulns.procedure(text, one)));")
    squeeze = lambda text: re.sub(r"\s+", "", text)  # noqa: E731
    for item, pair in zip(items, got):
        for mine, other, blocks in (("Android", "iOS", pair[0]), ("iOS", "Android", pair[1])):
            lines = [line.strip() for line in item.howto.splitlines() if line.strip() and not line.strip().startswith(f"[{other}]")]
            want = squeeze("".join(re.sub(r"^\[[^\]\n]{1,30}\]\s*", "", line) for line in lines))
            assert squeeze("".join(step for block in blocks for step in block["steps"])) == want, (item.id, mine)
            assert other not in [block["name"] for block in blocks]
    split = run_node(VULNS + "result = [vulns.sentences('a.b.Class 에서 .. 로 나가는 경로 확인. 다음 단계 확인.'), vulns.sentences(''), vulns.sentences(null)];")
    assert split == [["a.b.Class 에서 .. 로 나가는 경로 확인.", "다음 단계 확인."], [], []]


@needs_node
def test_long_values_are_cut_around_the_exposed_part_without_changing_letters():
    got = run_node(VULNS + "const { pieces } = format;" + """
      const mark = (value, spans, limit) => { const cut = vulns.clip(value, spans, limit); return [pieces(cut.text, cut.spans).filter((part) => part.hit).map((part) => part.text), cut.cut, cut.size, cut.text.length < 80]; };
      const value = `${'a'.repeat(300)}SECRET${'b'.repeat(300)}`, wide = `${'\\u{1F512}'.repeat(300)}SECRET${'b'.repeat(300)}`;
      result = [mark(value, [[300, 306]], 60), mark(wide, [[300, 306]], 60)[0], mark('짧은 값', [[0, 2]], 60), mark(value, [], 60), mark(null, null, 60)];""")
    assert got == [[["SECRET"], True, 606, True], ["SECRET"], [["짧은"], False, 4, True], [[], True, 606, True], [[], False, 0, True]]


@needs_node
def test_items_for_people_stay_out_of_the_results_and_are_listed_by_area():
    """도구가 판단할 수 없는 항목(lane manual)은 취약점 목록과 그 수에서 빠지고, 점검표에 분류별로 나옴. 단서가 있는 항목은 분류와 상관없이 맨 앞."""
    got = run_node(VULNS + MAKE + """
      const manual = { lane: 'manual', checks: [] }, items = [make('STORAGE-01', 'fail'), make('CODE-01', 'review', { suspect: true }), make('CRYPTO-01', 'review', manual), make('CRYPTO-02', 'pass', manual), make('CODE-02', 'pending', manual), make('AUTH-01', 'na', manual)];
      const review = vulns.arrange(items, { ...all, status: 'review' });
      result = [review.order, vulns.arrange(items, all).counts, checklist.groupsOf(items).map((group) => [group.name, group.left, group.items.map((item) => item.id)]), checklist.groupsOf(items, 'STORAGE-01')[0].items.map((item) => item.id)];""")
    assert got[:2] == [["CODE-01"], {"all": 2, "fail": 1, "review": 1}]
    assert got[2] == [["암호화", 1, ["CRYPTO-01", "CRYPTO-02"]], ["코드", 1, ["CODE-02"]], ["로그인·권한", 0, ["AUTH-01"]]]
    assert got[3] == ["STORAGE-01"]          # 보는 동안 취약점으로 옮겨진 항목은 다른 항목을 고를 때까지 제자리
    got = run_node(VULNS + MAKE + """
      const manual = (n = 0) => ({ lane: 'manual', checks: [], finding_count: n }), items = [make('STORAGE-01', 'review', manual()), make('STORAGE-02', 'review', manual(3)), make('CRYPTO-01', 'pass', manual(1)), make('CODE-01', 'review', { suspect: true, finding_count: 5 }), make('CODE-02', 'pending', manual())];
      result = checklist.groupsOf(items).map((group) => [group.name, group.left, group.items.map((item) => item.id)]);""")
    assert got == [["자동으로 찾은 단서 있음", 1, ["STORAGE-02", "CRYPTO-01"]], ["저장소", 1, ["STORAGE-01"]], ["코드", 1, ["CODE-02"]]]


@needs_node
def test_checks_that_found_nothing_are_kept_apart_from_the_results():
    got = run_node(VULNS + """const item = { state: { results: { 'source.grep': { status: 'review', quiet: false }, 'hook.observe': { status: 'review', quiet: true }, 'adb.sqlite_scan': { status: 'pass' }, 'flow.pinning': { status: 'review', quiet: true } } } };
      const { told, none } = vulns.splitResults(item); result = [told, none].map((rows) => rows.map(([name]) => name));""")
    assert got == [["source.grep", "adb.sqlite_scan"], ["hook.observe", "flow.pinning"]]


@needs_node
def test_own_note_tool_verdict_and_postposition():
    got = run_node(VULNS + MAKE + """
      const auto = make('A-1', 'fail', {}, { note: '도구 요약', auto_summary: '도구 요약' }), mine = make('A-2', 'pass', {}, { note: '도구 요약', auto_summary: '도구 요약', note_manual: true, history: [{ kind: 'auto', status: 'fail' }, { kind: 'manual', status: 'pass' }] });
      result = [vulns.ownNote(auto), vulns.ownNote(mine), vulns.toolVerdict(auto), vulns.toolVerdict(mine), ['취약', '양호', '확인필요', '해당없음', '미점검', '상', '하'].map(vulns.toward)];""")
    assert got == ["", "도구 요약", "", "fail", ["취약으로", "양호로", "확인필요로", "해당없음으로", "미점검으로", "상으로", "하로"]]


@needs_node
def test_same_file_items_share_a_source_file_and_are_still_open():
    got = run_node(VULNS + MAKE + """
      const proof = (path) => ({ results: { 'source.grep': { status: 'fail', evidence: [`${path}:7: code`] } } }), here = make('A-1', 'fail');
      const items = [here, make('A-2', 'fail', { order: [2] }, proof('com/a/Login.java')), make('A-3', 'fail', { order: [1] }, proof('com/a/Login.java')), make('A-4', 'pass', {}, proof('com/a/Login.java')), make('A-5', 'fail', {}, proof('com/a/Other.java'))];
      result = [vulns.sameFile(here, [{ ref: { tab: 'code', file: 'com/a/Login.java', line: 3 } }, { ref: null }], items).map((item) => item.id), vulns.sameFile(here, [{ ref: { tab: 'stores', path: 'a' } }], items)];""")
    assert got == [["A-3", "A-2"], []]


@needs_node
def test_names_match_the_other_screens():
    got = run_node(VULNS + REPORT + "result = [vulns.FOUND_BY, vulns.foundBy('flow.cleartext'), vulns.foundBy('unknown.check'), report.SECTIONS];")
    assert got[0] == cli_views.FOUND_BY
    assert got[1:] == ["통신 기록", "unknown.check", report.SECTIONS]
    source = (WEB / "js/tabs/report.js").read_text(encoding="utf-8")
    assert f"DEFAULT_PORT = '{DEFAULT_PORT}'" in source


# ---------------------------------------------------------------------------- 보고서 Markdown 읽기
PLAIN = """const plain = (parts) => parts.map((p) => typeof p === 'string' ? p : p.br ? '\\n' : p.code !== undefined ? p.code : p.href !== undefined ? `<LINK ${plain(p.text)}>` : `<B ${plain(p.bold)}>`).join('');"""


@needs_node
def test_values_come_back_letter_for_letter_from_the_markdown():
    rng = random.Random(7)
    parts = [*"`|*_\\[](){}<>#+-=~!&;:.1 a가 ", "**", "``", "```", "\\|", "[x](http://a)", "<img src=x>", "&amp;", "# ", "- ", "1. ", "> ", "|---|", "\n", "\t", "\u202e", "~~~"]
    values = ["".join(rng.choice(parts) for _ in range(rng.randint(1, 24))) for _ in range(1500)]
    lines = [[report._line(value), " ".join(report._lines(value)).strip()] for value in values]
    rows = [[f"| {report._code(value, True)} | {report._md_cell(value)} |", [single_line(value), " ".join(report._lines(value)).strip()]] for value in values if single_line(value)]
    blocks = [["\n".join(report.code_block([single_line(value)], "java")), single_line(value)] for value in values]
    got = run_node(REPORT + PLAIN + f"const [lines, rows, blocks] = {json.dumps([lines, rows, blocks])};" + """
      result = [lines.filter(([md, want]) => { const got = report.parse(md); return want ? got.length !== 1 || got[0].type !== 'text' || plain(got[0].parts) !== want : got.length > 0; }),
        rows.filter(([md, want]) => { const got = report.parse(['| a | b |', '|---|---|', md]); return got.length !== 1 || got[0].rows.length !== 1 || JSON.stringify(got[0].rows[0].map(plain)) !== JSON.stringify(want); }),
        blocks.filter(([md, want]) => { const got = report.parse(md); return got.length !== 1 || got[0].text !== want || got[0].lang !== 'java'; })];""")
    assert got == [[], [], []]


@needs_node
def test_report_shapes():
    text = "# 제목\n\n- 비고:\n  > 첫 줄  \n  > 둘째 줄\n  >\n  > 넷째 줄\n- 목록\n  - 안쪽\n\n3. 셋\n4. 넷\n\n| 이름 | 값 |\n|---|---|\n| a | `refresh=`**`rt_1`** |\n이어진 줄\n\n[M1](https://a.example/x) (설명); **굵게**\n끝 ** 표시"
    got = run_node(REPORT + f"result = report.parse({json.dumps(text)});")
    assert [block["type"] for block in got] == ["heading", "list", "list", "table", "text"]
    assert got[1]["items"][0]["blocks"] == [{"type": "quote", "blocks": [{"type": "text", "parts": ["첫 줄", {"br": True}, "둘째 줄"]}, {"type": "text", "parts": ["넷째 줄"]}]}]
    assert got[1]["items"][1]["blocks"][0]["items"][0]["parts"] == ["안쪽"] and got[2]["first"] == 3
    assert got[3]["rows"] == [[["a"], [{"code": "refresh="}, {"bold": [{"code": "rt_1"}]}]], [["이어진 줄"]]]
    assert got[4]["parts"] == [{"href": "https://a.example/x", "text": ["M1"]}, " (설명); ", {"bold": ["굵게"]}, " ", "끝 ** 표시"]
    assert run_node(REPORT + "result = report.changed(new Map([['a', '1'], ['b', '2']]), new Map([['a', '1'], ['b', '3'], ['c', '']]));") == 2


@needs_node
def test_evidence_keeps_its_order_and_names_the_store():
    """기기 로그는 점검할 때마다 차례와 시각이 바뀜. 같은 근거면 읽던 차례를 따르고 원문만 새것으로 바꿈."""
    got = run_node(VULNS + """
      const row = (name, raw, value = 'v') => ({ check: 'adb.logcat_sensitive', where: '기기 로그', name, value, raw });
      const before = [row('a', '1'), row('b', '1')], names = (rows) => rows.map((one) => one.name + one.raw);
      const from = { platform: 'android', package: 'com.example.app', stores: [{ id: 'files', name: '내부 파일', path: '/data/data/com.example.app/files/', files: [{ path: 'files/a.txt', name: 'a.txt' }] },
        { id: 'ds', name: 'DataStore', path: '/data/data/com.example.app/files/datastore/', files: [] }, { id: 'ext', name: '외부 저장소', path: '/sdcard/Android/data/com.example.app/files/', files: [{ path: 'external/data/files/b.csv', name: 'b.csv' }] }] };
      const store = (path) => (vulns.storeOf(from, path) || {}).id || null;
      result = [names(vulns.keepOrder([row('b', '2'), row('a', '2')], before)), names(vulns.keepOrder([row('c', '2'), row('a', '2')], before)), names(vulns.keepOrder([row('b', '2')], before)),
        store('/sdcard/Android/data/com.example.app/files/b.csv'), store('files/datastore/x.preferences_pb'), store('files/a.txt'), store('/data/data/com.example.app/files/new.txt'), store('/system/x'), vulns.storeOf(null, 'files/a.txt')];""")
    assert got[:3] == [["a2", "b2"], ["c2", "a2"], ["b2"]]
    assert got[3:] == ["ext", "ds", "files", "files", None, None]
    # 확인필요로 끝난 점검은 관찰하지 못한 때도 있으므로 발견 없음으로 적지 않음
    assert run_node(VULNS + """const item = { state: { results: { 'source.grep': { status: 'pass' }, 'hook.observe': { status: 'review' }, 'adb.sqlite_scan': { status: 'error' }, 'adb.prefs_plaintext': { status: 'review' }, 'flow.pinning': { status: 'skip' } } } };
      const { hit, ...rest } = vulns.methodsOf(item, [{ check: 'adb.prefs_plaintext' }]); result = [[...hit.keys()], rest];""") == [["기기 저장 파일 읽기"], {"miss": ["소스 코드 검색"], "open": ["실행 중 함수 감시"], "broken": ["기기 DB 읽기"]}]
    # 저장소에서만 확인된 노출: 이 항목의 저장소이고 값이 노출됐으며 근거에 아직 없는 것만
    assert run_node(VULNS + """const stores = [{ id: 'ud', exposed: 3, items: ['STORAGE-01'] }, { id: 'kc', exposed: 1, items: ['STORAGE-05'] }, { id: 'sql', exposed: 2, items: ['STORAGE-01'] }, { id: 'doc', exposed: 0, items: ['STORAGE-01'] }, { id: 'tmp', exposed: 1 }];
      result = [vulns.exposedElsewhere({ stores }, 'STORAGE-01', new Map([['sql', 1]])).map((one) => one.id), vulns.exposedElsewhere(null, 'STORAGE-01', new Map())];""") == [["ud"], []]


# ---------------------------------------------------------------------------- 실제 브라우저
def item(page: Any, key: str) -> dict[str, Any]:
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/items/{key}", timeout=10) as reply:
        return json.loads(reply.read())


def ready(page: Any) -> None:
    """시작 점검이 끝나고, 후킹 기록이 바꾸던 판정도 2초 동안 그대로일 때까지 기다림."""
    page.until("""(() => { const { store } = window.xraygun, now = store.run.left ? '' : [...store.items.values()].map((one) => one.state.status).join();
      if (now !== window.seen || !now.includes('fail')) { window.seen = now; window.since = Date.now(); }
      return Date.now() - window.since > 2000; })()""", "시작 점검 완료", 60)


def resize(page: Any, width: int, height: int) -> None:
    page.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
    time.sleep(0.2)


def open_item(page: Any, key: str) -> None:
    """항목을 엶. 수동 점검표의 항목이면 화면이 점검표 탭으로 옮겨 감."""
    page.js(f"location.hash = '#/vulns/{key}'; true")
    page.until(f"document.querySelector('#vl [aria-current], #cl [aria-current]')?.dataset.id === '{key}' && document.querySelector('#vd .top')?.innerText.includes('{key}') && !document.querySelector('#vd-body .load')", f"{key} 열기")


TEXT = "((selector) => document.querySelector(selector)?.innerText || '')"
SERVER = "(key) => fetch(`/api/items/${key}`).then((r) => r.json()).then((one) => one.state)"


def test_findings_and_verdicts_in_a_real_browser(page):  # noqa: F811
    js = page.js
    ready(page)
    # 1. 목록: 주소는 그대로 두고 첫 항목을 고름, 서버와 같은 수, 고칠 순서
    page.key("3", "Digit3")
    page.until("document.querySelector('#vl [aria-current]') && document.querySelector('#vd-body .ev')", "목록과 근거")
    assert js("location.hash") == "#/vulns" and js("document.querySelectorAll('#vl .li').length") == js("[...window.xraygun.store.items.values()].filter((one) => one.state.status === 'fail').length")
    assert js("document.querySelector('#vl .grp').innerText.startsWith('심각도 상')") and js("document.querySelector('#vl .li').getAttribute('aria-current')") == "true"
    # 2. 근거 표: 서버가 준 근거가 순서대로, 값은 원문 그대로, 노출된 부분만 노란색
    open_item(page, "STORAGE-01")
    page.until("document.querySelector('#vd-body [data-key=rows]')", "나머지 보기 단추")
    js("document.querySelector('#vd-body [data-key=rows]').click(); true")
    for _ in range(20):          # 두 번 읽는 사이에 다시 점검이 끝나면 잠깐 다를 수 있음
        found = item(page, "STORAGE-01")["findings"]
        rows = js("[...document.querySelectorAll('#vd-body .ev tbody tr:not(.sub)')].map((row) => [row.children[1].innerText, [...row.children[2].childNodes].filter((node) => !node.classList?.contains('by')).map((node) => node.textContent).join(''), row.querySelectorAll('mark').length > 0, row.querySelector('a.link')?.getAttribute('href') || ''])")
        want = {(one["name"], one["value"], bool(one["exposed"])) for one in found if len(one["value"]) <= 400}
        if {tuple(row[:3]) for row in rows} & want == want:
            break
        time.sleep(0.2)
    assert len(rows) >= 12 and {tuple(row[:3]) for row in rows} & want == want
    assert any(row[3].startswith("#/stores?path=shared_prefs%2Fauth.xml&key=user_pw") for row in rows) and any(row[3].startswith("#/hooks/hk-") for row in rows)
    for heading in ("무슨 취약점인가", "왜 취약한가", "이 앱에서 찾은 근거", "어떻게 악용되나", "예상 피해", "고치는 방법", "다시 확인하는 방법"):
        assert heading in js(f"{TEXT}('#vd')"), heading
    js("document.querySelector('#vd-body .tg').click(); true")
    assert js("document.querySelector('#vd-body .tg').getAttribute('aria-expanded')") == "true" and "점검이 남긴 줄" in js(f"{TEXT}('#vd-body tr.sub:not([hidden])')")
    # 3. 찾기: 증적의 값으로 찾음, 없으면 다른 판정에서 보기
    page.key("/", "Slash")
    assert js("document.activeElement.matches('[data-search]')")
    page.call("Input.insertText", text="P@ssw0rd!")
    page.until("[...document.querySelectorAll('#vl .li')].some((row) => row.dataset.id === 'STORAGE-01') && document.querySelectorAll('#vl .li').length < 20", "값으로 찾기")
    page.key("Escape")
    other, listed = (js(f"[...window.xraygun.store.items.values()].find((one) => one.lane === '{lane}' && one.state.status !== 'fail').id") for lane in ("result", "manual"))
    page.call("Input.insertText", text=listed)
    page.until("document.querySelector('#vl-none button')?.innerText === '수동 점검표에서 보기'", "수동 점검표에 있는 항목")
    page.key("Escape")
    page.call("Input.insertText", text=other)
    page.until("document.querySelector('#vl-none button') && document.querySelector('#vl-none button').innerText !== '수동 점검표에서 보기'", "맞는 항목 없음")
    js("document.querySelector('#vl-none button').focus(); document.activeElement.click(); true")
    page.until(f"document.querySelector('#vl [aria-current]')?.dataset.id === '{other}'", "전체에서 보기")
    assert js("document.querySelector('.t-vulns .sel').hidden") is True          # 분류와 심각도 조건은 누를 때 펼침
    js("document.querySelector('#vl-narrow').click(); true")
    assert js("[document.querySelector('.t-vulns .sel').hidden, document.querySelector('#vl-narrow').getAttribute('aria-expanded')]") == [False, "true"]
    js("document.querySelector('#vl-narrow').click(); true")
    # 4. 비고: 쓰는 중에 새 결과가 와도 글과 초점이 남고, 다른 항목을 보고 와도 남음
    open_item(page, "STORAGE-03")
    assert js("[document.querySelector('#note-box').hidden, document.querySelector('#note-open').hidden]") == [True, False]
    page.key("e", "KeyE")
    page.call("Input.insertText", text="시험용 비고")
    js("import('/static/js/state.js').then(({ applyEvent, store }) => { const one = store.items.get('STORAGE-03'); applyEvent({ type: 'item', item: { ...one, headline: '새로 바뀐 제목' } }); })")
    page.until("document.querySelector('#vl [aria-current]').innerText.includes('새로 바뀐 제목') && document.querySelector('#vd h1').innerText === '새로 바뀐 제목'", "새 결과 반영")
    assert js("[document.activeElement.id, document.querySelector('#note').value, document.querySelector('#note-acts').hidden]") == ["note", "시험용 비고", False]
    page.key("Escape")
    page.key("ArrowDown")
    assert js("document.querySelector('#note').value") == "" and js("location.hash") != "#/vulns/STORAGE-03"
    page.key("ArrowUp")
    assert js("[document.querySelector('#note').value, location.hash]") == ["시험용 비고", "#/vulns/STORAGE-03"]
    # 5. 판정: 쓰던 비고도 함께 저장, 목록의 자리는 유지, 도구 판정을 나란히 표시
    page.key("g", "KeyG")
    page.until(f"({SERVER})('STORAGE-03').then((state) => state.status === 'pass' && state.locked && state.note === '시험용 비고')", "판정 저장")
    page.until("document.querySelector('#vd .jn')", "두 판정 표시")
    assert js("document.querySelector('#vl [aria-current]').dataset.id") == "STORAGE-03" and "도구 판정" in js(f"{TEXT}('#vd .jn')") and "시험용 비고" in js(f"{TEXT}('#vd .jn')")
    assert "이 앱에서 찾은 근거" in js(f"{TEXT}('#vd')")          # 직접 양호로 바꿔도 도구가 찾은 근거는 남음
    assert item(page, "STORAGE-03")["state"]["history"][-1]["by"] == "dashboard" and js(f"{TEXT}('#vr-next')") == "고정한 동안 자동 점검 멈춤"
    # 6. 되돌리기: 고정하지 않았던 항목은 고정도 풀림
    page.key("z", "KeyZ", modifiers=2)
    page.until(f"({SERVER})('STORAGE-03').then((state) => state.status === 'fail' && !state.locked && !state.note_manual)", "되돌리기")
    page.until("document.querySelector('#note').value === '시험용 비고' && !document.querySelector('#vd .jn')", "비고는 저장 전 글로 돌아옴")
    js("[...document.querySelectorAll('#note-acts .link')].at(-1).click(); true")
    assert js("[document.activeElement.id, document.querySelector('#note').value]") == ["note", ""]
    page.key("Escape")
    # 7. 고정한 항목 다시 점검: 확인을 받고 풂
    page.key("v", "KeyV")
    page.until(f"({SERVER})('STORAGE-03').then((state) => state.locked)", "같은 판정으로 고정")
    page.until("((one) => one.state.locked && !one.running && !one.queued)(window.xraygun.store.items.get('STORAGE-03'))", "고정 표시")
    page.key("r", "KeyR")
    page.until("document.querySelector('dialog[open]')", "고정 해제 확인")
    assert js(f"({SERVER})('STORAGE-03').then((state) => state.locked)") is True
    js("document.querySelector('dialog .pri').click(); true")
    page.until(f"({SERVER})('STORAGE-03').then((state) => !state.locked && state.status === 'fail')", "고정 해제 후 다시 점검")
    # 다음 점검 안내: 점검 중, 차례 대기, 기기 대기, 남은 시간 순서로 우선
    js("import('/static/js/state.js').then((state) => { window.put = (more) => { const one = state.store.items.get('STORAGE-03'); state.applyEvent({ type: 'item', item: { ...one, running: false, queued: false, device_wait: false, next_run: 90, ...more } }); }; return true; })")
    for more, words in (("{ running: true, queued: true }", "점검 중"), ("{ queued: true, device_wait: true }", "앞선 점검이 끝나기를 기다리는 중"), ("{ device_wait: true }", "기기를 연결하면 이어서 점검"),
                        ("{}", "초 뒤 자동으로 다시 점검"), ("{ next_run: null }", "주기적으로 다시 점검하지는 않음")):
        page.until(f"(put({more}), new Promise((done) => setTimeout(done, 1100)).then(() => document.querySelector('#vr-next').innerText.endsWith('{words}')))", words, 10)
    # 8. 자동 점검이 없는 항목
    open_item(page, js("[...window.xraygun.store.items.values()].find((one) => !one.checks.length && one.state.status !== 'na').id"))
    assert "다시 점검" not in js(f"{TEXT}('#vr-judge')") and "확인할 것" in js(f"{TEXT}('#vd')")
    # 9. 결과 지우기: 취소가 처음 초점
    open_item(page, "PLATFORM-01")
    js("document.querySelector('[data-key=wipe]').click(); true")
    assert js("document.activeElement.innerText") == "취소"
    js("document.querySelector('dialog .bad').click(); true")
    page.until(f"({SERVER})('PLATFORM-01').then((state) => state.history.some((one) => one.kind === 'manual' && one.status === 'pending'))", "결과 지움")
    assert page.problems == []


def test_checklist_shows_how_to_check_and_moves_findings_to_the_results(page):  # noqa: F811
    js = page.js
    ready(page)
    tally = lambda: js("(() => { const items = [...window.xraygun.store.items.values()].filter((one) => one.lane === 'manual'); return [items.length, items.filter((one) => !['pass', 'na'].includes(one.state.status)).length]; })()")  # noqa: E731
    total, left = tally()
    assert total > 15 and left > 10
    hinted = js("[...window.xraygun.store.items.values()].filter((one) => one.lane === 'manual' && one.finding_count > 0 && !['pass', 'na'].includes(one.state.status)).map((one) => one.id)")
    # 1. 개요의 줄과 옆의 수, 분류별 표
    page.key("2", "Digit2")
    page.until(f"document.querySelector('#ov-hand a')?.innerText.includes('{left}개 남음')", "개요의 수동 점검표")
    js("document.querySelector('#ov-hand a').click(); true")
    page.until("location.hash.startsWith('#/checklist') && document.querySelector('#cl [aria-current]') && document.querySelector('#vd-body h2')", "수동 점검표")
    assert js("document.querySelector('#tab-checklist .n').innerText") == str(left) and f"{left}개 남음" in js(f"{TEXT}('#cl-head')") and f"전체 {total}개" in js(f"{TEXT}('#cl-head')")
    rows = js("[...document.querySelectorAll('#cl .li')].map((row) => [row.dataset.id, row.querySelector('b').innerText.length > 4, row.querySelector('.res').innerText])")
    assert len(rows) == total and all(named for _, named, _ in rows) and {result.partition("\n")[0] for *_, result in rows} <= {"남음", "양호", "해당없음"}
    assert js("document.querySelectorAll('#cl h3').length") >= 4
    # 단서가 있는 항목: 맨 앞의 묶음에 모으고 개수를 적으며, 처음 여는 항목도 여기에서 고름. 내용 칸에서 근거 행을 펼칠 수 있음
    assert hinted and [key for key, _, result in rows if "단서" in result and result.startswith("남음")] == hinted == [key for key, *_ in rows if key in hinted][:len(hinted)]
    assert js("document.querySelector('#cl h3').innerText").startswith("자동으로 찾은 단서 있음") and f"단서 있음 {len(hinted)}" in js(f"{TEXT}('#cl-head')")
    assert js("document.querySelector('#cl [aria-current]').dataset.id") == rows[0][0] == hinted[0]
    page.until("document.querySelector('#vd-body').innerText.includes('자동으로 찾은 단서')", "단서의 근거 표")
    # 2. 확인 방법과 판정: 내용 칸은 취약점 탭과 같은 것. 단서가 없고 다음 항목도 남아 있는 항목을 고름
    one = next(key for (key, _, result), (_, _, after) in zip(rows, rows[1:]) if result == after == "남음")
    page.js(f"location.hash = '#/checklist/{one}'; true")
    page.until(f"document.querySelector('#cl [aria-current]').dataset.id === '{one}' && document.querySelector('#vd .top').innerText.includes('{one}') && !document.querySelector('#vd-body .load')", "고른 항목")
    assert js("document.querySelectorAll('#vd ol li, #vd .steps li').length") > 1 and "확인할 것" in js(f"{TEXT}('#vd')")
    assert js("[...document.querySelectorAll('#vr-judge .judge button')].map((one) => [one.innerText, one.getAttribute('aria-pressed')])") == [["취약", "false"], ["남음", "true"], ["양호", "false"], ["해당없음", "false"]]
    page.key("e", "KeyE")
    page.call("Input.insertText", text="직접 확인한 내용")
    page.key("Escape")
    page.key("g", "KeyG")
    page.until(f"({SERVER})('{one}').then((state) => state.status === 'pass' && state.note === '직접 확인한 내용')", "양호로 저장")
    page.until(f"document.querySelector('#tab-checklist .n').innerText === '{left - 1}' && document.querySelector('#cl [data-id={one}] .res').innerText === '양호'", "남은 수가 줄어듦")
    # 3. 취약으로 판정하면 취약점 목록으로 옮기고, 보는 동안은 제자리에 남김. 다시 열면 취약점 탭
    page.key("ArrowDown")
    moved, fails = js("document.querySelector('#cl [aria-current]').dataset.id"), js("Number(document.querySelector('#tab-vulns .n').innerText)")
    page.key("v", "KeyV")
    page.until(f"document.querySelector('#tab-vulns .n').innerText === '{fails + 1}' && document.querySelector('#cl [data-id={moved}] .res')?.innerText.includes('취약점으로 옮김')", "취약점으로 옮김")
    assert tally() == [total - 1, left - 2] and js("document.querySelector('#cl [aria-current]').dataset.id") == moved
    page.key("ArrowUp")
    page.until(f"!document.querySelector('#cl [data-id={moved}]')", "다른 항목을 고르면 목록에서 빠짐")
    js(f"location.hash = '#/checklist/{moved}'; true")
    page.until(f"location.hash === '#/vulns/{moved}' && document.querySelector('#vl [aria-current]')?.dataset.id === '{moved}'", "옮긴 항목의 주소는 취약점 탭으로")
    js(f"location.hash = '#/vulns/{one}'; true")
    page.until(f"location.hash === '#/checklist/{one}' && document.querySelector('#cl [aria-current]')?.dataset.id === '{one}'", "점검표 항목의 주소는 점검표로")
    # 4. 취약점 탭의 확인필요에는 점검표의 항목이 없음
    page.key("3", "Digit3")
    page.until("document.querySelector('#vl .li')", "취약점 탭")
    js("[...document.querySelectorAll('.t-vulns .seg button')].find((node) => node.innerText.startsWith('전체')).click(); true")
    listed = js("[...document.querySelectorAll('#vl .li')].map((row) => row.dataset.id)")
    assert len(listed) == 98 - total + 1 and moved in listed and one not in listed
    # 5. 도구가 읽지 못하는 저장소는 저장소 탭의 확인 방법으로 이어짐
    page.key("4", "Digit4")
    page.until("document.querySelectorAll('#cl-stores .li').length > 5", "읽지 못하는 저장소")
    assert js("document.querySelectorAll('#cl-stores .li').length") == js("window.xraygun.store.stores.manual.filter((one) => one.applies !== false).length")
    js("document.querySelector('#cl-stores .li').click(); true")
    page.until("location.hash.startsWith('#/stores/manual/') && document.querySelector('.t-stores .way h1')", "저장소의 확인 방법")
    for width, height in ((1366, 768), (1000, 800), (760, 900), (400, 800)):
        resize(page, width, height)
        js("location.hash = '#/checklist'; true")
        page.until("document.querySelector('#cl .li')", "점검표")
        assert js("document.documentElement.scrollWidth <= innerWidth && document.documentElement.scrollHeight <= innerHeight && document.querySelector('#cl-s').scrollWidth <= document.querySelector('#cl-s').clientWidth + 1"), width
        js("location.hash = '#/overview'; true")
        page.until("document.querySelector('#ov-map')", "개요")
    assert page.problems == []


def test_checks_without_a_trace_are_one_folded_line(page):  # noqa: F811
    """관찰했으나 나오지 않은 점검은 결과로 늘어놓지 않고, 안전하다고 적지도 않음."""
    js = page.js
    ready(page)
    found = js("(() => { const one = [...window.xraygun.store.items.values()].find((item) => item.lane !== 'manual' && Object.values(item.state.results).filter((r) => r.quiet).length > 0); return one && [one.id, Object.values(one.state.results).filter((r) => r.quiet).length]; })()")
    assert found, "나오지 않은 점검이 있는 항목"
    open_item(page, found[0])
    line = "[...document.querySelectorAll('#vd-tail details')].find((node) => node.querySelector('summary').innerText.includes('찾았으나 나오지 않은 것'))"
    page.until(line, "접은 한 줄")
    said = js(f"[{line}.open, {line}.querySelector('summary').innerText.replace(/\\s+/g, ' ')]")
    assert said[0] is False and f"찾았으나 나오지 않은 것 {found[1]}개" in said[1] and "문제가 없다는 뜻이 아님" in said[1]
    assert page.problems == []


HOSTILE = """(async () => {
  const bad = '<img src=x onerror=alert(1)>', real = window.fetch, long = 'A'.repeat(1000000);
  const data = await (await real('/api/items/STORAGE-06')).json();
  const row = (more) => ({ where: bad, name: bad, value: bad, exposed: true, spans: [[0, 4]], kind: 'store', check: bad, status: 'fail', ref: { tab: 'stores', path: `"><script>${bad}`, key: bad }, raw: bad, frame: bad, ...more });
  data.findings = [row({}), row({ value: long, name: 'long', spans: [[999990, 1000000]] }), ...Array.from({ length: 198 }, (_, i) => row({ name: `row ${i}`, value: long.slice(0, 5000) }))];
  data.findings_total = 5000; data.notes = [bad];
  data.explain = { ...data.explain, what: bad, why: `\\`${bad}\\``, attack: [bad, bad], fix: [bad], code: { lang: bad, bad, good: bad } };
  window.fetch = (url, options) => String(url).endsWith('/api/items/STORAGE-06') ? Promise.resolve(new Response(JSON.stringify(data), { headers: { 'Content-Type': 'application/json' } })) : real(url, options);
  window.real = real;
  const { applyEvent, store } = await import('/static/js/state.js'), one = store.items.get('STORAGE-06');
  applyEvent({ type: 'item', item: { ...one, headline: bad, tags: [bad], refs: ['javascript:alert(1)', 'https://a.example/'], files: [{ check: bad, path: '../../x.png' }, { check: 'a', path: 'hooks/<b>.png' }], checks: [{ name: bad, params: {} }],
    state: { ...one.state, evaluated_at: '2030-01-01T00:00:00+09:00', evidence: [long], results: { [bad]: { status: 'fail', summary: bad, evidence: [long], data: { files: [bad], [bad]: { a: bad } } } }, history: [{ ts: 1, kind: bad, by: bad, status: bad, note: bad }],
      pinned: [{ kind: 'flow', ref: 'flow-gone', label: bad, ts: '2026-12-29T10:00:00+09:00', note: bad }, { kind: 'hook', ref: 'hk-old:3', label: bad }] } } });
})()"""


def test_hostile_values_pins_files_and_sizes(page):  # noqa: F811
    js = page.js
    ready(page)
    # 1. 지정한 증적: 실제 후킹 기록과 요청을 지정하고 해제
    page.until("window.xraygun.store.hookEvents.length && window.xraygun.store.flows.length", "후킹과 통신 기록", 60)
    pins = js("""(async () => { const { eventRef } = await import('/static/js/format.js'), { store } = window.xraygun, pins = [['hook', eventRef(store.hookEvents.at(-1))], ['flow', store.flows[0].id]];
      for (const [kind, ref] of pins) await fetch('/api/items/STORAGE-03/pins', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'pin', kind, ref, note: '확인함' }) }).then((r) => r.json()); return pins; })()""")
    open_item(page, "STORAGE-03")
    page.until("document.querySelectorAll('#vd .pins li').length === 2 && document.querySelectorAll('#vd .pins a').length === 2", "지정한 증적")
    assert js("[...document.querySelectorAll('#vd .pins a')].map((link) => link.getAttribute('href')).sort()") == sorted([f"#/hooks/{urllib.parse.quote(pins[0][1], safe='')}", f"#/traffic/{pins[1][1]}"])
    js("document.querySelector('#vd .pins button').click(); true")
    page.until("document.querySelector('dialog[open]')", "해제 확인")
    js("document.querySelector('dialog .pri').click(); true")
    page.until("document.querySelectorAll('#vd .pins li').length === 1", "지정 해제")
    assert len(item(page, "STORAGE-03")["state"]["pinned"]) == 1
    # 2. 화면 캡처 미리보기: 없는 파일은 없다고 알림
    open_item(page, "PLATFORM-13")
    page.until("document.querySelector('#vd .shot img')?.naturalWidth > 0", "그림 미리보기")
    # 3. 앱이 정한 글자는 글자로만 표시, 긴 값과 많은 근거에도 바로 반응
    js("window.xraygun.go('vulns', ['STORAGE-06']); true")
    js(HOSTILE)
    page.until("document.querySelector('#vd h1').innerText.includes('<img src=x onerror=alert(1)>') && document.querySelectorAll('#vd .ev tr').length > 10", "글자 그대로 표시")
    js("[...document.querySelectorAll('#vd details')].forEach((node) => { node.open = true; }); true")
    page.until("document.querySelectorAll('#vd .ck').length > 0", "점검별 결과")
    js("[...document.querySelectorAll('#vd details')].forEach((node) => { node.open = true; }); true")
    page.until("[...document.querySelectorAll('#vd .gone')].filter((node) => node.innerText.includes('화면에서 열 수 없음')).length === 2", "사라진 증적 안내")
    js("document.querySelector('#vd .shot').scrollIntoView(); true")
    page.until("document.querySelector('#vd .shot .gone')", "없는 그림 안내")
    assert js("[...document.querySelectorAll('#main script, #main iframe, #main img:not(.shot img), #main a[href^=\"javascript\" i], #main [onerror]')].length") == 0
    assert js("[...document.querySelectorAll('#main a[target]')].every((link) => link.rel === 'noopener noreferrer')") is True
    assert js("[...document.querySelectorAll('#vd .val mark')].at(1).textContent.length") == 10 and "5,000건 가운데 앞의 200건" in js(f"{TEXT}('#vd-body')")
    took = js("(() => { const start = performance.now(); document.querySelector('#vd-body [data-key=rows]').click(); document.querySelector('#vd').scrollHeight; return performance.now() - start; })()")
    assert js("document.querySelectorAll('#vd .ev tbody tr:not(.sub)').length") == 200 and took < 1500
    # 4. 창 크기: 가로로 넘치지 않고, 판정 단추는 늘 보임
    for width, height in ((1366, 768), (1180, 800), (800, 500)):
        resize(page, width, height)
        assert js("document.documentElement.scrollWidth <= innerWidth"), width
        js("document.querySelector('#vl [aria-current]').scrollIntoView({ block: 'nearest' }); true")          # 목록에서의 차례는 다른 항목의 판정에 따라 달라짐
        assert js("[...document.querySelectorAll('.judge button, #vl [aria-current]')].every((node) => { const box = node.getBoundingClientRect(); return box.width > 0 && box.right <= innerWidth && box.top < innerHeight; })"), width
        assert js("(() => { const pane = document.querySelector('#vd'); return pane.scrollWidth <= pane.clientWidth + 1; })()"), width
    assert [text for text in page.problems if "flow-gone" not in text and "Failed to load resource" not in text and ".png" not in text] == []


def test_reading_place_survives_moves_and_rechecks(page):  # noqa: F811
    js = page.js
    ready(page)
    page.until("window.xraygun.store.stores?.read_at", "저장소 읽기", 60)
    # 1. 판정 목록을 바꿔 다른 항목이 골라지면 주소도 따라감. 앞서 보던 항목의 줄과 방향키가 다시 들음
    open_item(page, "STORAGE-07")
    for name in ("확인필요", "취약"):
        js(f"[...document.querySelectorAll('.t-vulns .seg button')].find((node) => node.innerText.startsWith('{name}')).click(); true")
    first = js("document.querySelector('#vl [aria-current]').dataset.id")
    assert first != "STORAGE-07" and js("location.hash") == f"#/vulns/{first}"
    js("document.querySelector('#vl [data-id=STORAGE-07]').click(); true")
    page.until("document.querySelector('#vd .top').innerText.includes('STORAGE-07') && document.querySelector('#vd-body .ev')", "앞서 보던 항목")
    # 2. 기기 로그의 근거는 저장소 탭의 로그로 이어짐
    assert js("[...document.querySelectorAll('#vd-body tbody tr:not(.sub)')].filter((row) => row.innerText.startsWith('기기 로그')).map((row) => row.querySelector('a.link')?.getAttribute('href') || '').every((href) => href.startsWith('#/stores?path=log%2F'))") is True
    # 3. 다시 점검해 차례와 원문의 시각, 점검 범위만 달라지면 다시 그리지 않아 고른 글자가 남음
    js("""(async () => { const real = window.fetch, data = await (await real('/api/items/STORAGE-07')).json(); window.read = 0;
      window.fetch = (url, options) => { if (!String(url).endsWith('/api/items/STORAGE-07')) return real(url, options); window.read += 1;
        return Promise.resolve(new Response(JSON.stringify({ ...data, notes: [`바뀐 범위 ${window.read}`], findings: data.findings.toReversed().map((one) => ({ ...one, raw: `새 원문 ${window.read}` })) }), { headers: { 'Content-Type': 'application/json' } })); };
      window.names = () => [...document.querySelectorAll('#vd-body tbody tr:not(.sub)')].map((row) => row.innerText); window.first = names(); getSelection().selectAllChildren(document.querySelector('#vd-body .two p'));
      const { applyEvent, store } = await import('/static/js/state.js'), one = store.items.get('STORAGE-07'); applyEvent({ type: 'item', item: { ...one, state: { ...one.state, evaluated_at: '2030-01-01T00:00:00+09:00' } } }); })()""")
    page.until("window.read > 0 && document.querySelector('#vd-tail').innerText.includes('점검 범위와 조건')", "다시 읽음")
    time.sleep(0.5)
    assert js("[JSON.stringify(names()) === JSON.stringify(first), String(getSelection()).length > 10]") == [True, True]
    js("document.querySelector('#vd-body .tg').click(); true")
    assert "새 원문" in js(f"{TEXT}('#vd-body tr.sub:not([hidden])')")
    open_item(page, "NETWORK-05")
    assert js("[...document.querySelectorAll('#vd-tail .row')].every((part) => part.querySelector('h2'))") and js("document.querySelector('#vd-tail .near .rl')") is None
    open_item(page, "PRIVACY-09")
    page.until("document.querySelector('#vd-tail .near .rl')", "함께 볼 곳")
    js("document.querySelector('#vd-tail .near .rl').click(); true")
    page.until("location.hash.startsWith('#/stores/sdk') && document.querySelector('#main.t-stores')", "값이 노출된 저장소")
    open_item(page, "STORAGE-07")
    # 4. 다른 탭에서 새 항목을 열면 처음부터, 뒤로 가면 읽던 자리부터 보임
    js("document.querySelector('#vd').scrollTop = 400; true")
    js("location.hash = '#/hooks'; true")
    page.until("document.querySelector('#main.t-hooks')", "후킹 탭")
    page.js("history.back(); true")
    page.until("document.querySelector('#vd')?.scrollTop === 400", "읽던 자리")
    js("location.hash = '#/hooks'; true")
    page.until("document.querySelector('#main.t-hooks')", "후킹 탭")
    open_item(page, "STORAGE-01")
    assert js("document.querySelector('#vd').scrollTop") == 0
    # 5. 개요: [수동] 수는 저장소 탭과 같고, 짧은 설정값은 이름과 함께 표시. 분류의 수는 판정이 바뀌면 함께 바뀜
    js("location.hash = '#/overview'; true")
    page.until("document.querySelector('#ov-stores [data-key=manual] .c')", "저장소별 노출된 값")
    assert js("Number(document.querySelector('#ov-stores [data-key=manual] .c').innerText)") == js("window.xraygun.store.stores.manual.filter((one) => one.applies !== false).length") > 0
    page.until("""(async () => { const { applyEvent, store } = await import('/static/js/state.js');         /* 다시 점검한 결과가 판정을 되돌릴 수 있어 바꾸고 바로 읽음 */
      for (const one of [...store.items.values()].filter((item) => item.group === 'STORAGE' && item.state.status === 'fail')) applyEvent({ type: 'item', item: { ...one, state: { ...one.state, status: 'review' } } });
      await new Promise((done) => setTimeout(done, 100)); const [fail, review] = [...document.querySelectorAll('#ov-map [data-group=STORAGE] .c')].map((node) => Number(node.innerText)); return fail === 0 && review > 0; })()""", "취약이 없는 분류")
    page.until("""(async () => { const { applyEvent, store } = await import('/static/js/state.js'), link = document.querySelector('#ov-first a.cover'), one = store.items.get(link.dataset.key.slice(4));
      applyEvent({ type: 'item', item: { ...one, top: { name: 'usesCleartextTraffic', value: 'true', exposed: false } } });
      await new Promise((done) => setTimeout(done, 100)); return document.querySelector('#ov-first').innerText.includes('usesCleartextTraffic true'); })()""", "설정값의 이름")
    # 6. 보고서의 명령: 줄이 바뀌어도 옵션과 값이 갈라지지 않음
    js("location.hash = '#/report'; true")
    page.until("document.querySelectorAll('#rp-cmd .op').length > 2", "명령")
    assert js("[...document.querySelectorAll('#rp-cmd .op')].slice(0, 3).map((node) => [node.innerText, node.offsetHeight < 30])") == [["xraygun report", True], ["--format md", True], ["-o xraygun-report.md", True]]
    assert page.problems == []


SAVE = """(() => { window.saved = []; URL.createObjectURL = (blob) => { window.blob = blob; return 'blob:none'; };
  HTMLAnchorElement.prototype.click = function click() { window.saved.push(this.download); }; return true; })()"""


def test_report_preview_and_download(page):  # noqa: F811
    js = page.js
    ready(page)
    js("location.hash = '#/report'; true")
    page.until("document.querySelectorAll('.paper h2').length > 10 && document.querySelectorAll('.paper h2').length === document.querySelectorAll('#rp-bar option').length - 1", "전체 보고서")
    assert js("[...document.querySelectorAll('.t-report .chk')].map((node) => [node.textContent, node.querySelector('input').checked])") == [[label, True] for label in report.SECTIONS.values()]
    assert "원문으로 들어감" in js(f"{TEXT}('.warn-t')") and RAW_VALUES_WARNING.split(" →")[0].split(": ")[-1][:6] in js(f"{TEXT}('.paper blockquote')")
    # 1. 넣을 내용: 하나는 남고, 고른 내용만 서버에 요청
    js("[...document.querySelectorAll('.t-report .chk input')].forEach((box) => { if (box.dataset.key !== 'fail') box.click(); }); true")
    page.until("document.querySelector('.paper')?.innerText.includes('실은 내용: 취약점 설명과 근거') && document.querySelectorAll('.paper h2').length === 1", "고른 내용만")
    js("document.querySelector('.t-report .chk input:checked').click(); true")
    assert js("[...document.querySelectorAll('.t-report .chk input:checked')].map((box) => box.dataset.key)") == ["fail"]
    assert f"--sections fail --server http://127.0.0.1:{page.port}" in js(f"{TEXT}('#rp-cmd')")
    # 2. 미리보기의 표는 Markdown 의 표와 같은 수, 굵은 값은 노란색
    page.until("document.querySelector('#rp-w').getAttribute('aria-busy') === 'false'", "그리기 끝")
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}/api/report.md?sections=fail", timeout=20) as reply:
        text = reply.read().decode()
    page.until(f"document.querySelectorAll('.paper h3').length === {len(re.findall('^### ', text, re.M))}", "취약점 수")
    assert js("document.querySelectorAll('.paper table').length") == len(re.findall(r"^\|---", text, re.M)) and js("document.querySelectorAll('.paper mark').length") > 5
    # 3. 저장: 파일 이름, 저장한 글과 미리보기가 같음
    js(SAVE)
    page.key("s", "KeyS")
    page.until("window.saved.length === 1", "저장")
    assert js("window.saved[0]") == "xraygun-report.md" and js("window.blob.text()").startswith("# 모바일 앱 취약점 점검 보고서")
    stamp = re.search(r"생성 시각: (\S+)", js("window.blob.text()"))[1]
    page.until(f"document.querySelector('.paper').innerText.includes('{stamp}')", "저장한 내용으로 미리보기 교체")
    # 4. 판정이 바뀌면 알리고, 다시 만들면 사라짐
    js("fetch('/api/items/PRIVACY-06/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: 'pass', note: null, by: 'dashboard' }) }).then((r) => r.ok)")
    page.until("document.querySelector('#rp-bar.old')?.innerText.includes('바뀜')", "바뀐 판정 안내")
    page.key("r", "KeyR")
    page.until("!document.querySelector('#rp-bar.old') && document.querySelector('.paper h2')", "다시 만듦")
    # 5. 고른 내용은 다른 탭을 보고 와도 남음. JSON 은 상태 전체
    page.key("1", "Digit1")
    page.key("8", "Digit8")
    page.until("document.querySelector('.paper h2')", "돌아옴")
    assert js("document.querySelectorAll('.t-report .chk input:checked').length") == 1
    js("[...document.querySelectorAll('.rp-s .seg button')].at(-1).click(); true")
    page.until("document.querySelector('.paper.json pre')?.textContent.startsWith('{')", "JSON 미리보기")
    page.key("s", "KeyS")
    page.until("window.saved.length === 2", "JSON 저장")
    assert js("window.saved[1]") == "xraygun-snapshot.json" and len(json.loads(js("window.blob.text()"))["items"]) == 98
    for width, height in ((1366, 768), (1180, 800), (800, 500)):
        resize(page, width, height)
        assert js("document.documentElement.scrollWidth <= innerWidth"), width
    assert page.problems == []
    # 6. 서버가 꺼지면 이유를 보이고, 다시 연결되면 스스로 만듦
    stop(page.server)
    js("document.querySelector('[data-key=make]').click(); true")
    page.until("document.querySelector('#rp-w .err')?.innerText.includes('서버에 연결할 수 없음')", "오류 안내")
    page.server = start_server(page.port, Path(page.folder))
    try:
        js("(document.querySelector('#band .btn') || { click() {} }).click()")
        page.until("document.querySelector('.paper.json pre')", "다시 연결 뒤 미리보기", 40)
    finally:
        stop(page.server)
