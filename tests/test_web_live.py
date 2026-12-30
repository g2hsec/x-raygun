"""대시보드의 후킹 탭과 트래픽 탭, 증적 지정 창 시험.

- 정적/node: 서버와 같은 문구와 이름 사전, 끌 수 있는 스크립트, 드러난 값의 구간, JSON 줄 나누기, 앱이 보낸 요청이라는 근거
- 헤드리스 Chrome: 표와 자세한 내용, 거르기, 멈춤, 실행 단추와 확인 창, 증적 지정, 많은 기록과 긴 값, 악의적인 값, 상태별 화면, 창 크기
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from test_web_shell import WEB, needs_node, page, run_node  # noqa: F401  (page 는 fixture)
from tests.test_fp_hooks import GOOGLE_KEY
from tests.test_value_parity import ANON, MAP_PUBLIC
from xraygun import exposure, report
from xraygun.hooks.service import DETACH_REASON_KO
from xraygun.tui import names
from xraygun.tui.theme import FAIL, REVIEW

ROOT = Path(__file__).resolve().parent.parent


def load(name: str, *parts: str) -> str:
    return f"const {{ {', '.join(parts)} }} = await import({json.dumps((WEB / 'js' / name).as_uri())});\n"


# ---------------------------------------------------------------------------- 서버와 같은 문구와 이름
@needs_node
def test_empty_state_texts_are_the_ones_of_the_report():
    assert run_node(load("tabs/hooks.js", "HOOK_EMPTY_KO") + "result = HOOK_EMPTY_KO;") == report.HOOK_EMPTY_KO
    states: list[Any] = [None, {}, {"state": "bogus"}, *({"state": state} for state in ("idle", "waiting", "connecting", "spawned", "attached")),
                         *({"state": "detached", "detached": {"reason": reason}} for reason in (*DETACH_REASON_KO, "처음 보는 사유", "")), {"state": "detached", "detail": "세부"}, {"state": "detached", "detached": {"reason": "x", "reason_ko": "서버 문구"}},
                         {"state": "error", "diagnostic": "진단 " + "가" * 200}, {"state": "error", "detail": "줄\n바꿈"}, {"state": "error"}]
    got = run_node(load("tabs/hooks.js", "hookEmptyText") + f"result = {json.dumps(states)}.map((one) => hookEmptyText(one && Object.keys(one).length ? one : null));")
    assert got == [report.hook_empty_text(one) for one in states]


@needs_node
def test_names_are_the_ones_of_the_terminal_screen():
    got = run_node(load("names.js", "SCRIPTS", "WEAK", "CHECK", "SAFE", "FACT", "FLOWS") + "result = { SCRIPTS, WEAK, CHECK, SAFE, FACT, FLOWS };")
    assert {key: got[key] for key in ("SCRIPTS", "WEAK", "CHECK", "SAFE", "FACT")} == {key: getattr(names, key) for key in ("SCRIPTS", "WEAK", "CHECK", "SAFE", "FACT")}
    tones = {FAIL: "bad", REVIEW: "check"}
    assert got["FLOWS"] == {key: [name, tones.get(tone, ""), about] for key, (name, tone, about) in names.FLOWS.items()}


@needs_node
def test_every_builtin_script_has_a_purpose_and_project_scripts_stand_apart():
    built = [{"name": path.stem, "origin": "builtin"} for path in sorted((ROOT / "xraygun/hooks/builtin").glob("*.js")) if not path.stem.startswith("_")]
    got = run_node(load("tabs/hooks.js", "groupScripts") + f"result = groupScripts([...{json.dumps(built)}, {{ name: 'storage_writes_mine', origin: 'project' }}, {{ name: '새 스크립트', origin: 'builtin' }}, null, {{}}]).map((group) => [group.name, group.scripts.map((one) => one.name)]);")
    groups = dict(got)
    assert groups["직접 추가"] == ["storage_writes_mine"] and groups["기타"] == ["새 스크립트"]
    assert sorted(name for group, found in got if group not in ("직접 추가", "기타") for name in found) == sorted(one["name"] for one in built)


@needs_node
def test_switch_says_what_can_be_done_or_why_not():
    got = run_node(load("tabs/hooks.js", "switchOf", "unloadableScripts") + """
      const scripts = [{ name: 'a', mode: 'observe', state: 'loaded', load_seq: 1 }, { name: 'b', mode: 'observe', state: 'loaded', load_seq: 3 }, { name: 'c', mode: 'custom', state: 'loaded', load_seq: 2 },
        { name: 'd', mode: 'technique', state: 'pending' }, { name: 'e', mode: 'probe', state: 'loading' }, { name: 'f', mode: 'observe', state: 'pending', disabled: true, disabled_reason: '설정에서 끔' }];
      const at = (state) => scripts.map((one) => { const { action, why } = switchOf(one, { state, scripts }); return action || why; });
      result = [at('attached'), at('idle'), unloadableScripts([{ name: 'x', mode: 'observe', state: 'loaded', load_seq: 0 }]).length, unloadableScripts(null).length];""")
    assert got[0][1:4] == ["unload", "unload", "load"] and "마지막에 적용한 하나만" in got[0][0] and got[0][4:] == ["적용하는 중", "설정에서 끔"]
    assert set(got[1][:5]) == {"앱에 연결한 뒤 켤 수 있음"} and got[2:] == [0, 0]


# ---------------------------------------------------------------------------- 드러난 값
VALUES: list[tuple[str, str]] = [
    ("", '{"id":"kim","password":"P@ssw0rd!"}'), ("", "password=?"), ("", "password: ********"), ("", "token_type=Bearer"), ("", "비밀번호: letmein99"), ("", "pw=abcd1234&id=kim"), ("", "user_pw=hunter2!x"),
    ("", '{"accessToken":"abcDEF123456789xyz","refreshToken":null}'), ("", "phone=01012345678"), ("", '{"card_number":"1234-5678-9012-3456"}'), ("", '{"ssn":"900101-1234567"}'), ("", "order 1234567890123"), ("", "2026-12-29 10:00:00"),
    ("", "https://a.test/x?token=abcdef1234567890&x=1"), ("", "https://a.test/x?page_token=abc"), ("", "a.b@example.com"), ("", "git@github.com"), ("", "password_hash=5f4dcc3b5aa765d61d8327deb882cf99"), ("", '{"password":null}'), ("", "passwordChanged=true"),
    ("", "😀 password=hunter2!x 010-1234-5678"), ("", "secretKey = demo-secret-key1"), ("", "token expired"), ("", '{"name":"홍길동"}'), ("Authorization", "Basic dXNlcjpwYXNzd29yZDEyMw=="), ("Set-Cookie", "sid=9f8e7d6c5b4a39281706f5e4d3c2b1a0; Path=/"),
    ("Content-Type", "application/json"), ("user_pw", "hunter2!x"), ("auth_token", "true"), ("", ""), ("", "a=1, b=2"),
    # 암호화·해시 이름에 적은 읽을 수 있는 값과 암호문·해시
    ("", "enc_pin=123456"), ("", '{"encPassword":"Summer2026!"}'), ("", "password_hash=Summer2026!"), ("", "encrypted_card_no=4539-1488-0343-6467"), ("", "암호화_비밀번호=Hong!234"), ("enc_pin", "123456"), ("encPassword", "Summer2026!"),
    ("", "enc_pin=Zk3J9x0aQLc="), ("", "enc_password=yMnKy8zNzs/Q0dLTH0D8ktokFpR1CXnubPWC8tXX0o4="), ("", "password_hash=SHA-256"), ("", "password_hash=PBKDF2"), ("", "비밀번호_해시=afwiKY3RxoMmLkuRW1l7QsPZTJPwDS2pdDROQjXw8ig="),
    ("", "enc_password=ENC(ab12cd34ef)"), ("", "token_hash=f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7"), ("", "enc_password=success"), ("", "password_hash=-1861353340"), ("password_hash", "5f4dcc3b5aa765d61d8327deb882cf99"), ("enc_password", "success"),
    # 같은 번호의 다른 표기, 나누지 않은 카드번호, 확인할 공개 키
    *(("", f"phone={text}") for text in ("010.1234.5678", "010 1234 5678", "+82 10-1234-5678", "821012345678")), ("", "tel +82-10-1234-5678 ok"), ("", "memo 4539148803436467"), ("", "memo 4539148803436468"),
    ("maps_api_key", GOOGLE_KEY), ("", f"maps_api_key={GOOGLE_KEY}"), ("mapbox_token", MAP_PUBLIC), ("", f"token={MAP_PUBLIC}"), ("supabase_anon_key", ANON), ("", f"memo {ANON}"),
    # 알고리즘 이름으로 시작하는 비밀번호와 알고리즘·설정, 발급한 토큰의 이름
    ("", "enc_password=shadow123"), ("", "enc_password=design2026"), ("", "enc_password=aria2026"), ("", "password_md5=Summer2026!"), ("", "password_sha256=Summer2026!"), ("", "password_digest=Summer2026!"), ("", "enc_access_token=x7Kq2mPz9vRt4wLs8nYb"),
    ("", "enc_password=AES256GCM"), ("", "enc_password=cost=12"), ("", "enc_password=KEY_ALIAS_1"), ("", "password_hash=180ms"), ("", "access_token_enc=AES256"), ("password_hash", "SHA-256"), ("enc_password", "AES256"), ("enc_password", "cost=12"), ("pin_hash", "482913")]


@needs_node
def test_exposed_values_are_marked_like_the_server_does():
    expected = [[[a, b] for a, b, _ in (exposure.parts(name, text)[1] if name else [])] or [[a, b] for a, b, _ in exposure.spans(text)] for name, text in VALUES]
    got = run_node(load("exposed.js", "exposedSpans") + f"result = {json.dumps(VALUES)}.map(([name, text]) => exposedSpans(text, name));")
    assert [(value, mine) for value, mine in zip(VALUES, got)] == [(value, theirs) for value, theirs in zip(VALUES, expected)]


@needs_node
def test_hostile_text_is_scanned_quickly_and_never_changed():
    got = run_node(load("exposed.js", "exposedSpans") + """
      const all = ['a='.repeat(131072), `password${' '.repeat(262144)}`, '"'.repeat(262144), 'token='.repeat(43690), '@'.repeat(262144), 'a@'.repeat(131072), '1-'.repeat(131072), '\\\\'.repeat(262144), '{"password":"'.repeat(20000), `password=${'x'.repeat(5000000)}`];
      result = all.map((text) => { const from = performance.now(); exposedSpans(text); exposedSpans(text, 'password'); return performance.now() - from; });""")
    assert max(got) < 1000, got


@needs_node
def test_call_values_use_the_name_given_next_to_the_value():
    got = run_node(load("tabs/hooks.js", "callValues", "shortApi", "describe") + """
      const show = (api, args, tags = []) => callValues({ api, args, tags }).map(({ text, spans }) => spans.map(([a, b]) => text.slice(a, b)).join('|'));
      result = [show('android.app.SharedPreferencesImpl$EditorImpl.putString', ['user_pw', 'hunter2!x']), show('a.B.getString', ['user_pw', 'hunter2!x']), show('a.B.setPrimaryClip', ['label=otp', '482913x!']), show('-[UIPasteboard setString:]', ['general', 'text=mango river'], ['sensitive']),
        show('x.log', [{ password: 'P@ssw0rd!' }, 3, null]), shortApi('android.app.SharedPreferencesImpl$EditorImpl.putString'), shortApi('-[NSFileManager fileExistsAtPath:]'), describe({ kind: 'progress', extra: { phase: 'native', hooked: 3, failed: 1 } }), describe({ kind: 'log', level: 'warn', msg: '<b>x</b>' })[0], describe({})];""")
    assert got[0] == ["", "hunter2!x"] and got[1] == ["", ""] and got[3] == ["", "mango river"] and got[4][0] == "P@ssw0rd!"
    assert got[5:7] == ["SharedPreferencesImpl$EditorImpl.putString", "-[NSFileManager fileExistsAtPath:]"]
    assert got[7] == ["적용 진행", [{"text": "native, 함수 3개, 실패 1개", "spans": []}]] and got[8] == "로그: 주의" and got[9] == ["send", []]


# ---------------------------------------------------------------------------- 통신 기록의 계산
@needs_node
def test_json_is_only_split_into_lines():
    texts = ['{"a":"b, c: {d}","n":1.50,"e":[],"o":{},"l":[1,{"x":"\\"q\\\\"}]}', '{"cut":"abc', '[1,2', "not json", '{"a":1}\n{"b":2}', "[" * 5000, '{"a" 1}']
    got = run_node(load("tabs/traffic.js", "laidOut") + f"result = {json.dumps(texts)}.map((text) => laidOut(text, 'application/json'));")
    assert json.loads(got[0]) == json.loads(texts[0]) and '"b, c: {d}"' in got[0] and "1.50" in got[0] and "[]" in got[0] and got[0].count("\n") > 8
    assert got[1] == '{\n  "cut": "abc' and got[2] == "[\n  1,\n  2" and got[3:6] == texts[3:6]
    assert run_node(load("tabs/traffic.js", "laidOut") + "result = [laidOut('{\"a\" 1}', 'text/plain'), laidOut('{\"a\":1}', 'text/plain')];") == ['{"a" 1}', '{\n  "a": 1\n}']


@needs_node
def test_rows_say_what_was_seen_and_filters_follow_the_facts():
    got = run_node(load("tabs/traffic.js", "cipher", "said", "failed", "kindTest") + """
      const rows = { plain: { scheme: 'http', path: '/a' }, tls: { scheme: 'https', tls_version: 'TLSv1.3', path: '/b?token=abcdef123456' }, old: { scheme: 'https', tls_version: 'TLSv1', tags: ['tls_legacy'] }, bad: { kind: 'tls_failed', tls_version: 'TLSv1.3' }, met: { kind: 'tls_ok' }, tcp: { kind: 'tcp', port: 8081, tags: ['cleartext'] },
        sdk: { scheme: 'https', host_class: 'tracker' }, pii: { scheme: 'https', sensitive: true } };
      const names = (kind) => Object.keys(rows).filter((key) => kindTest(kind)(rows[key]));
      result = [Object.values(rows).map(cipher), Object.values(rows).map((row) => said(row).text), said(rows.tls).spans.length, names('all').length, names('plain'), names('pii'), names('sdk'), names('failed')];""")
    assert got[0][:6] == [["없음", True], ["TLS 1.3", False], ["TLS 1.0", True], ["실패", True], ["TLS", False], ["없음", True]]
    assert got[1][3:6] == ["암호화 연결이 맺어지지 않음", "암호화 연결만 확인됨", "소켓 통신, 포트 8081"] and got[2] == 1
    assert got[3:] == [8, ["plain", "tcp"], ["pii"], ["sdk"], ["bad"]]


@needs_node
def test_sender_reasons_show_which_facts_do_not_count():
    got = run_node(load("tabs/traffic.js", "senderLines") + """
      const lines = (value) => senderLines(value).map(({ text, verdict = '', weak = false }) => [text, verdict, weak]);
      result = [lines({ level: 'exact', score: 1, methods: ['session', '모름'], socket_owner: { match: 'app', uid: 10234, packages: ['com.a'], remote: '1.2.3.4:443' }, foreground_app: 'com.a' }),
        lines({ level: 'weak', socket_owner: { match: 'other', uid: 1000 }, wireguard: { match: 'app', peer: 'phone', apps: ['com.a'] }, hook_match: { script: 'network_apis_android', target: 'a.test:443', delta_ms: 12 } }), lines({ level: 'strong', hook_match: { target: 'a.test', delta_ms: -3 } }), lines(null)];""")
    assert got[0] == [["대상 앱: 확정 (점수 1)", "", False], ["캡처 세션 중에 기록됨", "", False], ["소켓 소유자: uid 10234, com.a, 서버 1.2.3.4:443", "대상 앱의 연결", False], ["그때 화면에 떠 있던 앱: com.a", "", False]]
    assert got[1][0] == ["대상 앱: 가능성 낮음", "", True] and [line[1] for line in got[1][1:]] == ["다른 앱의 연결, 판단에는 쓰지 않음", "소켓 소유자와 맞지 않음, 판단에는 쓰지 않음", "소켓 소유자나 터널과 맞지 않음, 판단에는 쓰지 않음"]
    assert got[1][3][0] == "후킹에서 본 접속: 네트워크 접속, a.test:443, 시각 차이 +12 ms" and got[2][1][1].startswith("서버와 시각이 일치") and got[3] == []


@needs_node
def test_older_events_read_later_do_not_push_out_newer_ones():
    got = run_node("""
      state.addHookEvents(Array.from({ length: 1990 }, (_, i) => ({ session: 's', seq: 100 + i, ts: 100000 + i })));
      state.addHookEvents(Array.from({ length: 50 }, (_, i) => ({ session: 's', seq: i + 1, ts: 1000 + i, last_ts: i < 10 ? 900000 + i : null })));
      const { hookEvents } = state.store;
      result = [hookEvents.length, hookEvents.at(-1).seq, hookEvents.filter((event) => event.seq >= 100).length, hookEvents.filter((event) => event.seq <= 10).length];""")
    assert got == [2000, 10, 1990, 10]


# ---------------------------------------------------------------------------- 실제 브라우저
def quiet(tab: Any, name: str) -> None:
    """시작할 때 몰려오는 기록이 그칠 때까지 기다린다. 줄의 자리를 재고 누르는 사이에 줄이 밀리지 않게 한다."""
    seen, since = None, time.monotonic()
    while time.monotonic() - since < 1.2:
        now = tab.js(f"document.querySelector('.t-{name} .grid').getAttribute('aria-rowcount')")
        if now != seen:
            seen, since = now, time.monotonic()
        time.sleep(0.1)


def settled(tab: Any) -> None:
    """서버의 시작 점검이 끝날 때까지 대기. 점검 중에는 항목의 판정이 바뀌어 화면도 바뀌는 것이 맞음."""
    tab.until("window.xraygun.store.run.left === 0 && [...window.xraygun.store.items.values()].filter((one) => one.state.status === 'fail').length > 20", "시작 점검 완료", 60)


def go(tab: Any, name: str) -> None:
    tab.js(f"window.xraygun.go({json.dumps(name)})")
    tab.until(f"document.querySelector('#main.t-{name} .grid tr[data-i]')", f"{name} 표", 30)


def click(tab: Any, selector: str) -> None:
    tab.until(f"document.querySelector({json.dumps(selector)})", selector)
    tab.js(f"(() => {{ const node = document.querySelector({json.dumps(selector)}); node.focus(); node.click(); }})()")


def press(tab: Any, name: str) -> None:
    """화면에 보이는 글자로 단추를 누름. 창이 열려 있으면 사용자처럼 창 안의 단추만 누를 수 있음."""
    code = f"[...(document.querySelector('dialog[open]') || document.querySelector('#main')).querySelectorAll('button')].find((node) => node.textContent.trim().startsWith({json.dumps(name)}) && node.offsetParent)"
    tab.until(f"{code} && !{code}.disabled", f"단추 {name}")
    tab.js(f"(() => {{ const node = {code}; node.focus(); node.click(); }})()")


def write(tab: Any, selector: str, text: str) -> None:
    tab.js(f"(() => {{ const node = document.querySelector({json.dumps(selector)}); node.focus(); node.value = {json.dumps(text)}; node.dispatchEvent(new Event('input', {{ bubbles: true }})); node.dispatchEvent(new Event('change', {{ bubbles: true }})); }})()")


def escape(tab: Any) -> None:
    """창을 닫는 Esc. 브라우저가 창을 닫으려면 가상 키 번호가 있어야 함."""
    for kind in ("rawKeyDown", "keyUp"):
        tab.call("Input.dispatchKeyEvent", type=kind, key="Escape", code="Escape", windowsVirtualKeyCode=27)


OPEN = {"hooks": "document.querySelector('#hk-side').offsetHeight > 0", "traffic": "document.querySelector('.t-traffic .rr').offsetHeight > 0"}


def show_detail(tab: Any, name: str) -> None:
    """고른 줄의 내용은 닫힌 채 시작하므로 사용자처럼 고른 줄을 눌러 엶."""
    tab.until(f"document.querySelector('.t-{name} tr[aria-selected=true] td')", "고른 줄")
    tab.js(f"document.querySelector('.t-{name} tr[aria-selected=true] td').click()")
    tab.until(OPEN[name], "고른 줄의 내용")


def words(tab: Any, selector: str) -> str:
    return tab.js(f"(document.querySelector({json.dumps(selector)}) || {{ innerText: '' }}).innerText")


HELPERS = """(async () => {
  window.S = await import('/static/js/state.js');
  window.made = 100000;
  const session = window.S.store.hooks.session_id, from = Date.now();
  window.event_ = (more = {}) => { const i = window.made += 1; return { seq: i, ts: from + i, script: ['storage_writes_android', 'logging_android'][i % 2], kind: 'evidence', api: 'a.b.Prefs.putString', args: ['user_pw', `hunter2!${i}`], ret: null, tags: ['prefs'], items: ['STORAGE-01'], backtrace: [], extra: {}, count: 1, session, ...more }; };
  window.flow_ = (more = {}) => { const i = window.made += 1; return { id: `t-${i}`, ts: (from + i) / 1000, kind: 'http', method: 'GET', scheme: 'https', host: `api${i % 5}.demo.test`, port: 443, path: `/v1/${i}`, status: 200, tls_version: 'TLSv1.3', tls_failed: false, host_class: 'first_party', attr: 'strong', session: 'cap-demo', tags: [], size: i, ...more }; };
  window.many = (n, make) => Array.from({ length: n }, () => make());
  window.wait = (ms) => new Promise((done) => setTimeout(done, ms));
  window.topRow = (name) => { const g = document.querySelector(`.t-${name} .grid`), y = g.getBoundingClientRect().top + 33, tr = [...g.querySelectorAll('tr[data-i]')].find((one) => one.getBoundingClientRect().bottom > y); return [tr.innerText.split(/\\s+/).slice(0, 6).join(' '), Math.round(tr.getBoundingClientRect().top)]; };
  window.frames = async (work) => { let run = true, last = performance.now(), worst = 0; (function next() { const now = performance.now(); worst = Math.max(worst, now - last); last = now; if (run) requestAnimationFrame(next); })(); await work(); run = false; return Math.round(worst); };
  return true;
})()"""


def test_hooks_tab_shows_calls_and_runs_the_actions(page):
    js = page.js
    go(page, "hooks")
    # 1. 표는 서버의 기록과 같고, 고른 호출의 값과 부른 위치가 오른쪽에 보임
    page.until("fetch('/api/hooks/events?kind=evidence&limit=1000').then((r) => r.json()).then((s) => Number(document.querySelector('#hk-count').innerText.replace(/\\D/g, '')) >= s.events.length && s.events.length > 40)", "호출 전부")
    assert js("document.querySelectorAll('#hk-scripts .tg').length") == js("window.xraygun.store.hooks.scripts.length")
    write(page, ".t-hooks [data-search]", "user_pw putString")
    page.until("document.querySelector('#hk-count').innerText === '1건' && document.querySelector('#hk-side mark')", "찾기")
    assert js("document.querySelector('#hk-side .args mark').innerText") == "hunter2!x" and "직접 부른 코드" in words(page, "#hk-side")
    assert js("document.activeElement.matches('[data-search]')") and js("document.querySelector('.t-hooks .grid td mark').innerText") == "hunter2!x"
    # 2. 키보드: 찾기에서 표로, 방향키로 이동하면 주소도 따라감. P 로 증적 지정 창
    write(page, ".t-hooks [data-search]", "")
    page.until("document.querySelectorAll('.t-hooks tr[data-i]').length > 5", "모두 보기")
    page.key("ArrowDown")
    page.until("document.activeElement.matches('.t-hooks .grid')", "표로 이동")
    page.key("ArrowDown")
    page.key("ArrowDown")
    page.until("location.hash.startsWith('#/hooks/hk-')", "주소")
    chosen = js("decodeURIComponent(location.hash.slice(8))")
    page.key("p", "KeyP")
    page.until("document.querySelector('dialog[open] select[name=item]') === document.activeElement", "지정 창")
    item = js("document.querySelector('dialog[open] select[name=item]').value")
    assert item in js(f"window.xraygun.store.hookEvents.find((event) => `${{event.session}}:${{event.seq}}` === {json.dumps(chosen)}).items")          # 그 호출의 항목이 먼저 골라져 있음
    write(page, "dialog[open] input[name=note]", "<img src=x onerror=1> 메모")
    press(page, "지정")
    page.until(f"window.xraygun.store.items.get({json.dumps(item)}).state.pinned.some((pin) => pin.ref === {json.dumps(chosen)})", "지정 반영")
    page.until("document.querySelector('#hk-side .pinned')", "지정 표시")
    assert "<img src=x onerror=1> 메모" in words(page, "#hk-side .pinned") and js("document.querySelectorAll('#main img').length") == 0
    show_detail(page, "hooks")
    press(page, "해제")
    page.until("!document.querySelector('#hk-side .pinned')", "지정 해제")
    # 3. 스크립트: 관측은 까닭을 알리고, 우회와 시험은 확인을 거침. 원문은 줄 번호와 함께
    click(page, "#hk-scripts [data-name=storage_writes_android] .nm")
    page.until("document.querySelector('#hk-side h2').innerText === '저장소에 쓴 값'", "스크립트 정보")
    assert js("[...document.querySelectorAll('.t-hooks tr[data-i] td .sub')].some((node) => node.innerText.includes('로그 출력'))") is False
    assert js("document.querySelector('#hk-scripts [data-name=storage_writes_android] .tg').getAttribute('aria-disabled')") == "true"
    press(page, "원문 보기")
    page.until("document.querySelectorAll('.source .code li').length > 50", "원문")
    assert "@xraygun name: storage_writes_android" in js("document.querySelector('.source li').innerText")
    js("window.opener_ = document.querySelector('#hk-side [data-key=source]')")
    js("""(async () => { const S = await import('/static/js/state.js'), hook = structuredClone(S.store.hooks); hook.scripts.find((one) => one.name === 'storage_writes_android').error = '시험 문구'; S.applyEvent({ type: 'hook', hook }); })()""")
    page.until("!opener_.isConnected", "창이 열린 동안 단추를 다시 그림")
    escape(page)
    page.until("!document.querySelector('.source') && document.activeElement.dataset.key === 'source'", "초점 복귀")
    press(page, "탐지 시험")
    page.until("document.querySelector('dialog[open]')", "확인 창")
    assert "종료될 수 있음" in words(page, "dialog[open]") and js("document.activeElement.innerText") == "취소"
    press(page, "취소")
    # 4. 파일 추가: 서버가 거부한 까닭이 창 안에 남음
    click(page, "#hk-add")
    write(page, "dialog[open] input[name=file]", "없는 파일.js")
    press(page, "적용")
    page.until("document.querySelector('dialog[open] .dialog-e') && !document.querySelector('dialog[open] .dialog-e').hidden", "거부 문구")
    assert "없는 파일.js" in words(page, "dialog[open] .dialog-e")
    press(page, "취소")
    # 5. 다시 시작, 끊기, 연결
    before = js("window.xraygun.store.hooks.session_id")
    press(page, "앱 다시 시작")
    page.until("document.querySelector('dialog[open] input[value=spawn]').checked", "시작 방법")
    press(page, "다시 시작")
    page.until(f"window.xraygun.store.hooks.session_id !== {json.dumps(before)} && window.xraygun.store.hooks.state === 'attached'", "새 세션", 40)
    press(page, "연결 끊기")
    page.until("document.querySelector('dialog[open]')", "확인 창")
    js("[...document.querySelectorAll('dialog[open] button')].find((node) => node.innerText === '연결 끊기').click()")
    page.until("['detached', 'idle'].includes(window.xraygun.store.hooks.state)", "끊김", 30)
    page.until("document.querySelector('#hk-acts [data-key=connect]')", "연결 단추")
    assert "연결한 뒤" in js("document.querySelector('#hk-scripts [data-name=storage_writes_android] .tg').dataset.tip")
    click(page, "#hk-acts [data-key=connect]")
    page.until("window.xraygun.store.hooks.state === 'attached' && document.querySelector('#hk-acts [data-key=detach]')", "다시 연결", 40)
    assert [one for one in page.problems if "404" not in one] == []


def test_opening_the_hooks_tab_selects_the_call_on_top(page):
    """반복된 호출은 다시 읽은 뒤에야 마지막 시각을 알 수 있어 순서가 바뀐다. 직접 고르기 전에는 맨 위의 줄과 오른쪽 내용이 같아야 한다."""
    js = page.js
    js("""(async () => {
      const S = await import('/static/js/state.js'), hook = structuredClone(S.store.hooks), real = window.fetch.bind(window), from = Date.now(), call = (seq, more) => ({ seq, session: 's', ts: from + seq, script: 'logging_android', kind: 'evidence', api: `a.B.call${seq}`, args: [], tags: [], items: [], backtrace: [], count: 1, ...more });
      window.reads = 0;
      window.fetch = async (url, options) => { if (!String(url).startsWith('/api/hooks/events?')) return real(url, options); await new Promise((done) => setTimeout(done, 400)); window.reads += 1; return new Response(JSON.stringify({ events: [call(1, { count: 9, last_ts: from + 1e6 })] })); };
      const only = [call(1), call(2), call(3)];
      Object.defineProperty(S.store, 'hookEvents', { configurable: true, get: () => only, set: (next) => { only.splice(0, only.length, ...next.filter((one) => one.session === 's')); } });
      S.applyEvent({ type: 'hook', hook });
    })()""")
    js("window.xraygun.go('hooks')")
    first = "document.querySelector('.t-hooks tr[data-i=\"0\"]').innerText"
    page.until(f"document.querySelector('.t-hooks tr[data-i]') && {first}.includes('call3') && document.querySelector('#hk-side').innerText.includes('call3')", "다시 읽기 전")
    page.until(f"window.reads >= 2 && {first}.includes('call1')", "다시 읽은 뒤")
    page.until("document.querySelector('#hk-side').innerText.includes('a.B.call1') && document.querySelector('.t-hooks tr[data-i=\"0\"]').getAttribute('aria-selected') === 'true'", "맨 위의 호출")
    assert page.problems == []


def test_a_rejected_script_names_the_lines_to_fix(page):
    """서버가 스크립트를 거부하면(422) 고칠 줄과 까닭이 스크립트 정보, 원문, 파일 추가 창에 보인다. 우회 스크립트는 켜기 전에 영향을 알린다."""
    js = page.js
    js("""(async () => {
      const S = await import('/static/js/state.js'), real = window.fetch.bind(window);
      const refused = { detail: '스크립트 검사 실패: 오류 1건', issues: [{ level: 'error', line: 2, message: 'Java.perform 없음 <img src=x>' }, { level: 'warning', line: null, message: '설명 없음' }] };
      window.sent = [];
      window.fetch = async (url, options = {}) => { if (options.method !== 'POST' || !String(url).endsWith('/load')) return real(url, options); window.sent.push(url); return new Response(JSON.stringify(refused), { status: 422 }); };
      window.apply = S.applyEvent;
      const turn = () => { const hook = structuredClone(S.store.hooks), one = hook.scripts.find((script) => script.name === 'custom_demo'); one.mode = 'technique'; one.state = 'pending'; S.applyEvent({ type: 'hook', hook }); };
      turn();
    })()""")
    go(page, "hooks")
    switch = "#hk-scripts [data-name=custom_demo] .tg"
    page.until(f"document.querySelector('{switch}').getAttribute('aria-checked') === 'false'", "꺼진 우회 스크립트")
    click(page, switch)
    page.until("document.querySelector('dialog[open]')", "확인 창")
    assert "자동 판정은 보류됨" in words(page, "dialog[open]") and js("document.activeElement.innerText") == "취소" and js("window.sent.length") == 0
    press(page, "켜기")
    page.until("document.querySelectorAll('#hk-side .issues li').length === 2", "거부된 까닭")
    lines = js("[...document.querySelectorAll('#hk-side .issues li')].map((node) => [node.className, node.innerText.trim()])")
    assert lines == [["error", "오류 2번째 줄: Java.perform 없음 <img src=x>"], ["warning", "주의 설명 없음"]] and js("window.sent[0]") == "/api/hooks/scripts/custom_demo/load"
    press(page, "원문 보기")
    page.until("document.querySelector('.source li.error em')", "원문의 줄")
    assert js("[...document.querySelectorAll('.source ol li')].indexOf(document.querySelector('.source li.error'))") == 1 and "Java.perform 없음" in words(page, ".source li.error em")
    escape(page)
    page.until("!document.querySelector('.source')", "닫기")
    click(page, "#hk-add")
    write(page, "dialog[open] input[name=file]", "하위\\내 것.js")
    press(page, "적용")
    page.until("document.querySelector('dialog[open] .dialog-e') && document.querySelector('dialog[open] .dialog-e').innerText.includes('2번째 줄')", "창 안의 까닭")
    assert "스크립트 검사 실패" in words(page, "dialog[open] .dialog-e") and js("window.sent.at(-1)") == "/api/hooks/scripts/%ED%95%98%EC%9C%84/%EB%82%B4%20%EA%B2%83.js/load"
    press(page, "취소")
    assert js("document.querySelectorAll('#main img').length") == 0 and page.problems == []


def test_hooks_tab_stays_put_while_calls_arrive(page):
    js = page.js
    settled(page)
    go(page, "hooks")
    js(HELPERS)
    js("window.S.applyEvent({ type: 'hook_events', events: many(2000, () => event_()) })")
    page.until("document.querySelector('#hk-count').innerText === '2,000건'", "2,000건")
    # 1. 내려 보는 중에 새 호출이 와도 보던 줄, 초점, 적던 글, 오른쪽 스크롤이 그대로
    got = js("""(async () => {
      const grid = document.querySelector('.t-hooks .grid'), input = document.querySelector('.t-hooks [data-search]');
      grid.scrollTop = 30000; await wait(400); input.focus();
      const before = topRow('hooks'), side = document.querySelector('#hk-side').innerText;
      const worst = await frames(async () => { for (let k = 0; k < 40; k += 1) { S.applyEvent({ type: 'hook_events', events: many(5, () => event_()) }); await wait(40); } await wait(500); });
      return { before, after: topRow('hooks'), focus: document.activeElement === input, side: side === document.querySelector('#hk-side').innerText, worst };
    })()""")
    assert got["before"] == got["after"] and got["focus"] and got["side"] and got["worst"] < 400, got
    # 2. 새 호출이 오는 순간에 찾아도 표에 고른 줄과 자세한 내용이 같은 호출
    for word in ("First.a", "Second.b", "First.a"):
        js(f"document.querySelector('.t-hooks .grid').scrollTop = 0; S.applyEvent({{ type: 'hook_events', events: [event_({{ api: 'x.First.a' }}), event_({{ api: 'x.Second.b' }}), event_()] }})")
        js(f"(async () => {{ await new Promise(requestAnimationFrame); S.applyEvent({{ type: 'hook_events', events: [event_()] }}); await wait(30); const input = document.querySelector('.t-hooks [data-search]'); input.value = {json.dumps(word)}; input.dispatchEvent(new Event('input', {{ bubbles: true }})); await wait(700); }})()")
        assert word in words(page, "#hk-side") and js("document.querySelector('.t-hooks .grid [aria-selected=true]').innerText.includes(" + json.dumps(word) + ")"), word
    write(page, ".t-hooks [data-search]", "")
    page.until("document.querySelectorAll('.t-hooks tr[data-i]').length > 5", "모두 보기")
    # 3. 멈춤: 목록은 그대로, 새 기록 수만 알림. 이어 보면 최신이 맨 위
    js("document.querySelector('.t-hooks .grid').focus()")
    page.key("s", "KeyS")
    page.until("document.querySelector('#hk-pause').getAttribute('aria-pressed') === 'true'", "멈춤")
    js("document.querySelector('.t-hooks .grid').scrollTop = 0; S.applyEvent({ type: 'hook_events', events: many(7, () => event_({ api: 'late.Call.one' })) })")
    page.until("/^멈춤, 새로 바뀐 기록 \\d+건/.test(document.querySelector('#hk-count').innerText)", "멈춤 안내")
    assert js("document.querySelector('.t-hooks tr[data-i=\"0\"]').innerText.includes('Call.one')") is False
    click(page, "#hk-pause")
    page.until("document.querySelector('.t-hooks tr[data-i=\"0\"]').innerText.includes('Call.one')", "이어 보기")
    # 4. 악의적인 값은 글자로만, 1 MB 값은 앞부분만
    js("S.applyEvent({ type: 'hook_events', events: [event_({ ts: Date.now() + 1e9, api: '<script>alert(1)</script>.<img src=x>', args: ['<b onclick=1>', 'x y '.repeat(262144)], tags: ['<i>'], backtrace: ['<svg onload=1>'], extra: { '<u>': { a: 1 } }, script: '<h1>' })] })")
    page.until("document.querySelector('.t-hooks tr[data-i=\"0\"]').innerText.includes('<img src=x>')", "악의적인 값")
    js("document.querySelector('.t-hooks tr[data-i=\"0\"] td').click()")
    page.until("document.querySelector('#hk-side').innerText.includes('<svg onload=1>')", "자세한 내용")
    assert js("document.querySelector('#main').querySelectorAll('img, svg[onload], script, b[onclick], h1').length") == 0 and js("document.querySelector('#hk-side').innerText.length") < 20000
    # 5. 가득 찬 목록에서 밀려난 호출은 계속 읽을 수 있고, 목록이 바뀌면 남기지 않음
    js("S.applyEvent({ type: 'hook_events', events: [event_({ api: 'read.Me.first' })] })")
    page.until("[...document.querySelectorAll('.t-hooks tr[data-i]')].some((tr) => tr.innerText.includes('Me.first'))", "읽을 호출")
    js("[...document.querySelectorAll('.t-hooks tr[data-i]')].find((tr) => tr.innerText.includes('Me.first')).firstChild.click()")
    page.until("document.querySelector('#hk-side').innerText.includes('read.Me.first')", "읽는 중")
    js("S.applyEvent({ type: 'hook_events', events: many(2100, () => event_()) })")
    time.sleep(1)
    assert js("window.xraygun.store.hookEvents.some((event) => event.api === 'read.Me.first')") is False and "read.Me.first" in words(page, "#hk-side")
    js("S.store.hookEvents = []; S.applyEvent({ type: 'hook_events', events: many(30, () => event_()) })")
    page.until("!document.querySelector('#hk-side').innerText.includes('read.Me.first')", "바뀐 목록")
    # 6. 고른 글자가 있으면 표를 바꾸지 않음
    assert js("""(async () => { const td = document.querySelector('.t-hooks tr[data-i="2"] td'), text = td.innerText; getSelection().selectAllChildren(td); S.applyEvent({ type: 'hook_events', events: many(3, () => event_()) }); await wait(500); const kept = !getSelection().isCollapsed && td.isConnected && td.innerText === text; getSelection().removeAllRanges(); return kept; })()""")
    assert page.problems == []


def test_hooks_tab_explains_every_state(page):
    js = page.js
    go(page, "hooks")
    js(HELPERS)
    base = js("window.S.store.hooks")
    stop_socket = "(async () => { const ws = await import('/static/js/state.js'); window.push = (hook) => { S.store.hookEvents = []; S.touch('events'); S.applyEvent({ type: 'hook', hook }); }; return true; })()"
    js(stop_socket)
    page.server.terminate()                                                # 서버가 보내는 상태에 덮이지 않게 연결을 끊음
    page.server.wait(10)
    page.until("document.querySelector('#states').innerText.includes('서버 연결 끊김')", "연결 끊김")
    for hook, button in (({"state": "idle"}, "연결"), ({"state": "waiting"}, None), ({"state": "connecting"}, None), ({"state": "spawned"}, None), ({"state": "attached"}, None),
                         ({"state": "detached", "detached": {"reason": "device-lost"}}, "연결"), ({"state": "error", "diagnostic": "<b>응답 없음</b>"}, "연결")):
        status = {**base, "detached": None, "diagnostic": None, "session_id": None, **hook}
        head, about = report.hook_empty_text(status).split(" → ")
        js(f"window.push({json.dumps(status)})")
        page.until(f"document.querySelector('.grid-none').innerText.includes({json.dumps(about)})", hook["state"])
        text = words(page, ".grid-none")
        assert text.startswith(head) and ("\n연결" in text) == (button is not None), text
    js(f"window.push({json.dumps({**base, 'state': 'attached', 'bypass_active': ['pinning_bypass_android'], 'skew_ms': -4200, 'frida': {'host': '17.1', 'server': '16.0', 'version_match': False}})})")
    page.until("document.querySelectorAll('#hk-notes .note').length === 3", "안내")
    notes = words(page, "#hk-notes")
    assert "우회 적용 중" in notes and "PC 17.1, 기기 16.0" in notes and "4.2초" in notes
    js(f"window.push({json.dumps({**base, 'state': 'attached', 'diagnostic': '로드된 스크립트 없음', 'frida': {'host': '17.1', 'server': '17.1', 'version_match': True, 'policy': 'warn', 'runtime': 'qjs'}})})")
    page.until("document.querySelector('#hk-notes').innerText.includes('로드된 스크립트 없음')", "연결된 동안의 진단")
    click(page, "#hk-link [data-key=info]")
    page.until("document.querySelector('#hk-side').innerText.includes('정책 warn, 런타임 qjs')", "Frida 설정")
    js("window.push({ enabled: false })")
    page.until("document.querySelector('.grid-none').innerText.includes('hooks.enabled: false')", "사용 안 함")
    assert js("document.querySelectorAll('#hk-acts button').length") == 0 and js("document.querySelector('.t-hooks .pane-l').offsetHeight") == 0


def test_traffic_tab_shows_requests_and_their_reasons(page):
    js = page.js
    settled(page)
    go(page, "traffic")
    total = js("fetch('/api/flows?limit=1').then((r) => r.json()).then((s) => s.total)")
    page.until(f"Number(document.querySelector('#tr-count').innerText.replace(/\\D/g, '')) >= {total}", "요청 전부")
    # 1. 찾기, 자세한 내용: 드러난 값 표시, 헤더, 줄을 나눈 JSON, 항목, 앱이 보냈다는 근거
    write(page, ".t-traffic [data-search]", "POST login")
    page.until("document.querySelector('#tr-count').innerText === '1건' && document.querySelector('#tr-response mark')", "로그인 요청")
    request, response, info = words(page, "#tr-request"), words(page, "#tr-response"), words(page, "#tr-info")
    assert "POST /v1/login" in request and "Demo-Pass-2026" in js("[...document.querySelectorAll('#tr-request mark')].map((node) => node.innerText).join()")
    assert '"access_token": "' in response and "200" in response and "보낸 앱" in info and "토큰 내용" in info and "쿠키 Secure 없음" in info
    assert js("document.querySelector('#tr-bar .link').innerText") in js("[...document.querySelectorAll('#tr-info .item-l .link')].map((node) => node.innerText).join()")
    # 2. 종류별 수는 표와 같고, 연결 실패는 까닭을 적음
    write(page, ".t-traffic [data-search]", "")
    press(page, "연결 실패")
    page.until("[...document.querySelectorAll('.t-traffic tr[data-i]')].every((tr) => tr.innerText.includes('실패')) && document.querySelector('#tr-response').innerText.includes('인증서 고정')", "연결 실패")
    assert js("Number([...document.querySelectorAll('.tb.two .seg button')].at(-1).lastElementChild.innerText)") == js("Number(document.querySelector('#tr-count').innerText.replace(/\\D/g, ''))")
    # 3. 지정과 해제. 지정한 증적은 기록 정보에 있음
    show_detail(page, "traffic")
    click(page, "#tr-bar [data-key=pin]")
    page.until("document.querySelector('dialog[open] select[name=item]')", "지정 창")
    press(page, "지정")
    page.until("document.querySelector('#tr-info .pinned')", "지정 표시")
    assert js("document.querySelector('#tr-info').offsetHeight") == 0
    press(page, "지정한 증적 1건")
    press(page, "해제")
    page.until("!document.querySelector('#tr-info .pinned')", "지정 해제")
    # 4. 서버와 캡처 세션
    press(page, "서버")
    page.until("fetch('/api/flows/hosts').then((r) => r.json()).then((s) => document.querySelectorAll('.t-traffic tr[data-i]').length === s.length)", "서버 목록")
    js("document.querySelector('.t-traffic .grid').focus()")
    page.key("Enter")
    page.until("!document.querySelector('#tr-host').hidden && document.querySelector('.t-traffic tr[data-i]')", "서버의 요청")
    assert js("new Set([...document.querySelectorAll('.t-traffic tr[data-i] td:nth-child(2)')].map((td) => td.innerText.split(':')[0])).size") == 1
    click(page, "#tr-host")
    press(page, "캡처 세션1")
    page.until("document.querySelector('#tr-bar [data-key=edit]')", "세션")
    press(page, "점검 단계 표시")
    write(page, "dialog[open] input[name=label]", "<b>로그인</b>")
    press(page, "표시")
    page.until("document.querySelector('#tr-response').innerText.includes('<b>로그인</b>')", "단계 표시")
    press(page, "정보 바꾸기")
    write(page, "dialog[open] input[name=name]", "바꾼 이름")
    js("document.querySelector('dialog[open] input[value=user]').click(); document.querySelector('dialog[open] input[name=retag]').click()")
    js("(() => { const real = window.fetch.bind(window); window.asked_ = []; window.fetch = (url, options = {}) => { if (options.method === 'POST') window.asked_.push([String(url), JSON.parse(options.body || '{}')]); return real(url, options); }; })()")
    press(page, "바꾸기")
    page.until("document.querySelector('#tr-bar').innerText.startsWith('바꾼 이름') && document.querySelector('#tr-request').innerText.includes('사용자 저장소')", "세션 변경")
    (url, asked), = js("window.asked_")
    assert url == "/api/flows/session" and [asked[key] for key in ("action", "ca_trust", "retag", "name")] == ["update", "user", True, "바꾼 이름"]
    # 5. 끝내면 안내가 보이고, 이름을 비우면 CA 상태로 이름을 정함
    click(page, "#tr-acts [data-key=stop]")
    page.until("document.querySelector('dialog[open]')", "확인 창")
    press(page, "종료")
    page.until("document.querySelector('#tr-notes').innerText.includes('캡처 세션 없음')", "세션 없음 안내", 30)
    click(page, "#tr-acts [data-key=start]")
    js("document.querySelector('dialog[open] input[value=system]').click()")
    press(page, "시작")
    page.until("document.querySelector('#tr-cap').innerText.startsWith('시스템 저장소 단계')", "새 세션", 30)
    # 6. 파일 가져오기: 서버가 읽을 수 없는 경로는 까닭을 창에 표시
    click(page, "#tr-acts [data-key=bring]")
    write(page, "dialog[open] input[name=path]", "C:/없는 폴더/a.har" if (ROOT.drive) else "/없는 폴더/a.har")
    press(page, "가져오기")
    page.until("document.querySelector('dialog[open] .dialog-e') && document.querySelector('dialog[open] .dialog-e').innerText.length > 10", "거부 문구")
    press(page, "취소")
    assert [one for one in page.problems if "400" not in one] == []


BIG = """(async () => {
  const real = window.fetch.bind(window), body = JSON.stringify({ list: Array.from({ length: 16000 }, (_, i) => ({ id: i, phone: '010-1234-5678', note: `<img src=x> ${i}` })) });
  window.asked = [];
  window.fetch = (url, options) => {
    if (!String(url).includes('/api/flows/t-')) return real(url, options);
    asked.push(String(url));
    if (String(url).includes('t-gone')) return Promise.resolve(new Response(JSON.stringify({ detail: '알 수 없는 플로우: t-gone' }), { status: 404, headers: { 'content-type': 'application/json' } }));
    const got = { id: 't', kind: 'http', request: { method: 'GET', path: '/x', headers: [['X-<b>', '<script>1</script>']], body: { present: false } }, tags: ['<i>'],
      response: { status: 200, headers: [], body: { present: true, size: body.length, content_type: 'application/json', preview: body.slice(0, 4096), ...(String(url).includes('full') ? { text: body } : {}) } } };
    return Promise.resolve(new Response(JSON.stringify(got), { status: 200, headers: { 'content-type': 'application/json' } }));
  };
  return body.length;
})()"""


def test_traffic_tab_stays_put_and_opens_large_bodies_in_parts(page):
    js = page.js
    settled(page)
    go(page, "traffic")
    js(HELPERS)
    assert js(BIG) > 1_000_000
    js("S.applyEvent({ type: 'flows', added: many(2000, () => flow_()), stats: {} })")
    page.until("document.querySelector('#tr-count').innerText.startsWith('2,000건')", "2,000건")
    got = js("""(async () => {
      const grid = document.querySelector('.t-traffic .grid'); grid.scrollTop = 20000; await wait(400);
      const before = topRow('traffic');
      const worst = await frames(async () => { for (let k = 0; k < 40; k += 1) { S.applyEvent({ type: 'flows', added: many(5, () => flow_()), stats: {} }); await wait(40); } await wait(500); });
      return { before, after: topRow('traffic'), worst };
    })()""")
    assert got["before"] == got["after"] and got["worst"] < 400, got
    # 큰 본문: 앞부분만 받고, 전체는 눌렀을 때 나누어 그림
    js("(async () => { document.querySelector('.t-traffic .grid').scrollTop = 0; await wait(300); [...document.querySelectorAll('.t-traffic tr[data-i]')].find((tr) => /api\\d/.test(tr.innerText)).firstChild.click(); })()")
    page.until("document.querySelector('#tr-response [data-key=whole]')", "앞부분")
    assert "<script>1</script>" in words(page, "#tr-request") and js("document.querySelectorAll('#main img, #main script').length") == 0
    worst = js("frames(async () => { document.querySelector('#tr-response [data-key=whole]').click(); while (!document.querySelector('#tr-response [data-key=more]:not([hidden])') || document.querySelector('#tr-response [data-key=whole]')) await wait(50); await wait(300); })")
    first = js("document.querySelector('#tr-response .long').innerText.length")
    click(page, "#tr-response [data-key=more]")
    page.until(f"document.querySelector('#tr-response .long').innerText.length > {first} + 50000", "이어서 보기")
    assert worst < 1500 and first < 30000 and js("document.querySelector('#tr-response mark').innerText") == "010-1234-5678"
    # 빠르게 지나간 줄은 묻지 않음
    js("asked.length = 0; document.querySelector('.t-traffic .grid').focus()")
    for _ in range(12):
        page.key("ArrowDown")
    page.until("asked.length > 0", "내용 요청")
    time.sleep(0.4)
    assert js("asked.length") <= 4
    # 목록에 없는 번호
    js("window.location.hash = '#/traffic/t-gone'")
    page.until("document.querySelector('#tr-request').innerText.includes('목록에서 찾지 못함')", "없는 요청")
    assert "flows/flows.jsonl" in words(page, "#tr-request")


def test_traffic_tab_explains_empty_and_switched_off(page):
    js = page.js
    go(page, "traffic")
    js(HELPERS)
    page.server.terminate()
    page.server.wait(10)
    js("S.store.flows = []; S.applyEvent({ type: 'flows', added: [], stats: { flows: 0, in_memory: 0, active_session: null, warning: '캡처 세션 없음 → xraygun flows session start' } })")
    page.until("document.querySelector('.grid-none').innerText.includes('받은 요청 없음')", "빈 목록")
    assert "캡처 세션 없음" in words(page, "#tr-notes") and js("document.querySelector('.t-traffic .rr').offsetHeight") == 0
    js("S.applyEvent({ type: 'flows', added: [], stats: { active_session: { id: 'a', name: 'x', ca_trust: 'unknown', proxy_reachable: false }, warning: null } })")
    page.until("document.querySelectorAll('#tr-notes .note').length === 2", "프록시와 CA 안내")
    js("S.applyEvent({ type: 'flows', added: [flow_({ id: 'only', session: null, attr: 'weak' })], stats: { in_memory: 1, unsessioned: 1 } })")
    # 서버를 끈 순간 읽던 요청이 있으면 숨은 칸에 같은 안내가 이미 있으므로 새 줄이 그려진 것도 확인
    page.until("document.querySelector('.t-traffic .grid [aria-selected=true]') && document.querySelector('.tf').dataset.shown.includes('only') && document.querySelector('#tr-request').innerText.includes('요청 내용을 읽지 못함')", "읽기 실패")
    js("S.applyEvent({ type: 'flows', added: [flow_({ id: 'in-session', session: 'a' })], stats: { in_memory: 2, unsessioned: 1 } })")
    page.until("document.querySelectorAll('.t-traffic tr[data-i]').length === 2", "세션이 있는 요청과 없는 요청")
    assert js("[...document.querySelector('#tr-session').options].at(-1).innerText") == "세션 없음"
    press(page, "조건")
    page.until("document.querySelector('#tr-session').offsetParent", "펼친 조건")
    write(page, "#tr-session", "unsessioned")
    page.until("document.querySelectorAll('.t-traffic tr[data-i]').length === 1", "세션 없는 요청만")
    write(page, "#tr-session", "")
    js("S.store.flows = S.store.flows.filter((row) => row.id === 'only'); S.touch('flows')")
    page.until("document.querySelectorAll('.t-traffic tr[data-i]').length === 1", "처음 목록")
    write(page, ".t-traffic [data-search]", "없는 말")
    page.until("document.querySelector('.grid-none').innerText.includes('조건에 맞는 것 없음')", "찾은 것 없음")
    press(page, "조건 지우기")
    page.until("document.querySelectorAll('.t-traffic tr[data-i]').length === 1 && document.querySelector('.t-traffic [data-search]').value === ''", "조건 지우기")
    js("S.store.traffic = null; S.touch('flows')")
    page.until("document.querySelector('.grid-none').innerText.includes('traffic.enabled')", "사용 안 함")
    assert js("document.querySelector('.t-traffic .tb').offsetHeight") == 0


CHOSEN = """(name) => { const grid = document.querySelector(`.t-${name} .grid`), row = grid.querySelector('tr[aria-selected=true]'); if (!row) return 'none'; const box = row.getBoundingClientRect(), area = grid.getBoundingClientRect(); return box.top >= area.top && box.top < area.bottom - 20 ? 'seen' : 'hidden'; }"""


def test_links_keep_the_row_the_filters_and_the_pause(page):
    js = page.js
    settled(page)
    go(page, "hooks")
    js(HELPERS)
    # 1. 근거에서 연 호출은 표에서도 보임. 새 호출이 와도 화면 밖으로 밀리지 않음
    js("S.applyEvent({ type: 'hook_events', events: many(300, () => event_()) })")
    ref = js("(() => { const one = S.store.hookEvents[S.store.hookEvents.length - 200]; return `${one.session}:${one.seq}`; })()")
    link = f"window.xraygun.go('hooks', [{json.dumps(ref)}]); true"
    js("window.xraygun.go('overview'); true")
    page.until("document.querySelector('#main.t-overview')", "개요")
    js(link)
    page.until(f"document.querySelector('.t-hooks .grid') && ({CHOSEN})('hooks') === 'seen'", "고른 줄")
    js("(async () => { const grid = document.querySelector('.t-hooks .grid'); grid.scrollTop = 0; await wait(200); grid.querySelector('tr[data-i=\"4\"] td').click(); })()")
    call = "document.querySelector('#hk-side .args')?.innerText"             # 인자는 호출마다 다름. 항목의 판정은 그 사이 다시 점검하면 바뀌므로 비교하지 않음
    chosen = js(call)
    assert "hunter2!" in chosen
    js("(async () => { for (let k = 0; k < 10; k += 1) { S.applyEvent({ type: 'hook_events', events: many(5, () => event_()) }); await wait(120); } })()")
    assert js(f"({CHOSEN})('hooks')") == "seen" and js(call) == chosen
    js(link)
    page.until(f"({call} || {json.dumps(chosen)}) !== {json.dumps(chosen)}", "근거의 호출")
    # 화면의 목록에서 밀려난 호출은 서버에서 다시 읽고, 서버에도 없으면 찾을 곳을 알림
    old = js("(async () => { const got = await (await fetch('/api/hooks/events?kind=evidence&limit=1')).json(), one = got.events[0]; S.store.hookEvents = S.store.hookEvents.filter((event) => event.seq !== one.seq); S.touch('events'); return [`${one.session}:${one.seq}`, one.api, one.seq]; })()")
    js(f"window.xraygun.go('hooks', [{json.dumps(old[0])}]); true")
    page.until(f"S.store.hookEvents.some((event) => event.seq === {old[2]}) && document.querySelector('#hk-side').innerText.includes({json.dumps(old[1])})", "다시 읽은 호출")
    js("window.xraygun.go('hooks', ['hk-gone:7']); true")
    page.until("document.querySelector('#hk-side').innerText.includes('이전 세션의 기록은 증적 폴더 hooks/hk-gone에 있음')", "없는 호출")
    js(link)
    page.until("document.querySelector('#hk-when')", "근거로 돌아옴")
    # 2. 연결 정보를 보다가 같은 근거를 다시 열면 그 호출의 내용으로 돌아옴. Enter 는 내용으로 이동
    click(page, "#hk-link [data-key=info]")
    page.until("!document.querySelector('#hk-when')", "연결 정보")
    js("history.pushState(null, '', '#/hooks'); true")
    js(link)
    page.until("document.querySelector('#hk-when')", "호출의 내용")
    js("document.querySelector('.t-hooks .grid').focus()")
    page.key("Enter")
    assert js("document.activeElement.id") == "hk-side"
    # 3. 항목 링크를 따라갔다 돌아와도 찾던 말과 멈춤이 남음
    shown = {"hooks": "document.querySelector('#hk-count')", "traffic": "document.querySelector('#tr-count')"}
    for name, word in (("hooks", "putString"), ("traffic", "POST")):
        go(page, name)
        js({"hooks": "S.applyEvent({ type: 'hook_events', events: [event_({ ts: Date.now() + 1e9, api: 'x.First.a' })] })", "traffic": "S.applyEvent({ type: 'flows', added: many(3, () => flow_({ ts: Date.now() })), stats: {} })"}[name])
        js(f"(async () => {{ await wait(700); const grid = document.querySelector('.t-{name} .grid'); grid.scrollTop = 0; await wait(200); grid.querySelector('tr[data-i=\"0\"] td').click(); }})()")
        page.until(f"location.hash.startsWith('#/{name}/')", "조건에 맞지 않을 줄의 주소")
        write(page, f".t-{name} [data-search]", word)
        press(page, "멈춤")
        page.until("document.querySelector('.tb [aria-pressed=true].btn')", "멈춤")
        count = js(f"{shown[name]}.innerText.match(/[\\d,]+건$/)[0]")
        js("window.xraygun.go('vulns', ['STORAGE-01']); true")
        page.until("document.querySelector('#main.t-vulns')", "취약점")
        js("history.back(); true")
        page.until(f"document.querySelector('.t-{name} tr[data-i]')", "돌아옴")
        assert js(f"[document.querySelector('.t-{name} [data-search]').value, {shown[name]}.innerText.match(/[\\d,]+건$/)[0], Boolean(document.querySelector('.tb [aria-pressed=true].btn'))]") == [word, count, True], name
    # 4. 트래픽: 표에 없는 요청은 지정하지 않음. 요청 수는 표의 수보다 작지 않음
    press(page, "이어 보기")
    write(page, ".t-traffic [data-search]", "없는 말")
    page.until("document.querySelector('.grid-none')?.innerText.includes('조건에 맞는 것 없음')", "빈 표")
    js("document.activeElement.blur(); true")
    page.key("p", "KeyP")
    assert js("document.querySelector('dialog[open]')") is None
    press(page, "조건 지우기")
    got = js("""(async () => { const number = (selector) => Number(document.querySelector(selector).innerText.replace(/\\D/g, '')), before = number('.tb.two .seg button'); let least = Infinity;
      S.applyEvent({ type: 'flows', added: many(40, () => flow_()), stats: { in_memory: 3 } });
      for (let k = 0; k < 30; k += 1) { await wait(40); least = Math.min(least, number('.t-traffic .seg button') - number('.tb.two .seg button')); } return { grown: number('.tb.two .seg button') - before, least }; })()""")
    assert got["grown"] >= 40 and got["least"] >= 0, got
    # 5. 글 방향을 뒤집는 글자는 코드로 보임: txt.exe 가 exe.txt 로 보이지 않음
    go(page, "hooks")
    write(page, ".t-hooks [data-search]", "")
    if js("document.querySelector('#hk-pause').getAttribute('aria-pressed')") == "true":
        click(page, "#hk-pause")
    js("S.applyEvent({ type: 'hook_events', events: [event_({ ts: Date.now() + 1e9, args: ['a\\u202etxt.exe'] })] }); document.querySelector('.t-hooks .grid').scrollTop = 0; true")
    page.until("document.querySelector('.t-hooks .grid').innerText.includes('a[U+202E]txt.exe')", "방향을 바꾸는 글자")
    # 6. 서버와 끊기면 연결됨 표시가 꺼지고 실행 단추를 누를 수 없음
    page.server.terminate()
    page.server.wait(10)
    page.until("document.querySelector('#hk-link .dot.off') && [...document.querySelectorAll('#hk-acts button')].every((node) => node.disabled)", "후킹 끊김")
    js("window.xraygun.go('traffic'); true")
    page.until("document.querySelector('#tr-cap .dot.off') && [...document.querySelectorAll('#tr-acts button')].every((node) => node.disabled)", "트래픽 끊김")


def heads(tab: Any, name: str) -> list[str]:
    return tab.js(f"[...document.querySelectorAll('.t-{name} .grid th')].map((node) => node.innerText.trim())")


@pytest.mark.parametrize("name, close", [("hooks", ".t-hooks .shut"), ("traffic", ".t-traffic .rr-h > .x")])
def test_the_chosen_row_opens_only_when_asked(page, name, close):
    """고른 줄의 내용은 닫힌 채 시작한다. 줄을 누르거나 Enter 로 열고, 단추와 Esc 로 닫으면 표가 넓어지고 고른 줄과 초점이 남는다."""
    js, grid = page.js, f"document.querySelector('.t-{name} .grid')"
    page.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
    settled(page)
    go(page, name)
    area = f"(() => {{ const box = {grid}.getBoundingClientRect(); return Math.round(box.width * box.height); }})()"
    # 열이 좁아지면 이름 앞의 클래스가 숨으므로, 이름이 있는 줄은 보이는 글자 대신 전체 이름으로 비교
    chosen = f"(() => {{ const tr = {grid}.querySelector('tr[aria-selected=true]'), api = tr && tr.querySelector('.api'); return api ? api.title : tr ? tr.innerText.split(/\\s+/).slice(0, 3).join(' ') : ''; }})()"
    assert js(OPEN[name]) is False and js(f"{grid}.querySelector('tr[aria-selected=true]') !== null")
    wide = js(area)
    # 1. 이미 골라져 있는 줄을 눌러도 열림. 방향키로 옮기는 동안에는 열린 채로 내용만 바뀜
    show_detail(page, name)
    assert js(area) < wide
    js(f"{grid}.focus()")
    page.key("ArrowDown")
    page.key("ArrowDown")
    page.until(f"location.hash.startsWith('#/{name}/')", "주소")
    assert js(OPEN[name]) is True
    # 2. 닫기 단추와 Esc. 고른 줄은 그대로
    for shut in (lambda: click(page, close), lambda: escape(page)):
        row = js(chosen)
        shut()
        page.until(f"!({OPEN[name]})", "닫힘")
        assert js(area) == wide and js(chosen) == row and js(f"document.activeElement === {grid}")
        page.key("ArrowDown")
        assert js(OPEN[name]) is False
        page.key("Enter")
        page.until(OPEN[name], "Enter 로 열기")
    # 3. 근거에서 온 주소는 연 채로 시작하고, 탭을 새로 열면 닫힌 채로 시작
    ref = js("location.hash.split('/')[2]")
    js("window.xraygun.go('overview'); true")
    page.until("document.querySelector('#main.t-overview')", "개요")
    go(page, name)
    assert js(OPEN[name]) is False
    js(f"location.hash = '#/{name}/{ref}'; true")
    page.until(OPEN[name], "근거의 내용")
    assert page.problems == []


def test_a_double_click_stays_on_its_row_and_the_row_stays_in_sight(page):
    """칸이 열리면 후킹의 표는 아래로 밀리고 트래픽의 표는 낮아진다. 두 번 누르기의 둘째 누름이 다른 줄이나 단추에 닿지 않고, 맨 아래 줄을 열어도 그 줄이 가려지지 않는다."""
    js = page.js
    page.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
    settled(page)
    label = r"((tr) => (tr.querySelector('.api') || {}).title || tr.innerText.split(/\s+/).slice(0, 2).join(' '))"          # 칸이 좁아지면 클래스 이름을 줄이므로 전체 이름으로 비교
    for name, tab in (("hooks", ""), ("traffic", "요청"), ("traffic", "서버")):
        go(page, name)
        quiet(page, name)
        if tab:
            press(page, tab)
        time.sleep(0.8)
        rows = f"[...document.querySelectorAll('.t-{name} tr[data-i]')].filter((tr) => {{ const box = document.querySelector('.t-{name} .grid').getBoundingClientRect(), row = tr.getBoundingClientRect(); return row.top >= box.top + 41 && row.bottom <= Math.min(box.bottom, innerHeight) + 1; }})"
        for turn in (0, 1, -1):         # 맨 위, 그다음, 맨 아래에 보이는 줄
            x, y, want = js(f"(() => {{ const tr = {rows}.at({turn}), row = tr.getBoundingClientRect(); return [row.left + 60, row.top + row.height / 2, {label}(tr)]; }})()")
            for clicks in (1,) if tab == "서버" else (1, 2):         # 서버의 줄은 두 번 누르면 그 서버의 요청만 보이므로 한 번만 누름
                for kind in ("mousePressed", "mouseReleased"):
                    page.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=clicks)
            time.sleep(0.3)
            got = js(f"((tr) => tr ? {label}(tr) : '')({rows}.find((tr) => tr.getAttribute('aria-selected') === 'true'))")
            assert got == want and js(OPEN[name]) is True, (name, tab, turn, want, got)
            assert js("document.querySelector('dialog[open], .tb .btn[aria-pressed=true]')") is None and js("getSelection().isCollapsed"), (name, tab, turn)
            escape(page)
            page.until(f"!({OPEN[name]})", "닫힘")
    assert page.problems == []


def test_a_press_is_kept_when_new_rows_arrive_before_the_release(page):
    """누르는 사이에 새 호출이 와서 줄이 다시 그려지고 한 줄 밀려도, 처음 누른 줄이 골라지고 내용이 열린다."""
    js = page.js
    page.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
    settled(page)
    go(page, "hooks")
    quiet(page, "hooks")
    js(HELPERS)
    chosen = "(document.querySelector('.t-hooks tr[aria-selected=true] .api') || { title: '' }).title"           # 열이 좁아져도 바뀌지 않는 전체 이름
    for turn, api in ((3, "com.example.Late.first"), (5, "com.example.Late.second")):
        x, y, want = js(f"(() => {{ const rows = [...document.querySelectorAll('.t-hooks tr[data-i]')].filter((one) => one.getBoundingClientRect().bottom < innerHeight - 8 && one.querySelector('.api').title !== {chosen}); const tr = rows[Math.min({turn}, rows.length - 1)], row = tr.getBoundingClientRect(); window.PRESSED = tr; return [row.left + 60, row.top + row.height / 2, tr.querySelector('.api').title]; }})()")
        assert js(chosen) != want
        page.call("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)
        js(f"S.applyEvent({{ type: 'hook_events', events: [event_({{ ts: Date.now() + 1e9 + {turn}, api: '{api}', args: ['x'], tags: ['prefs'] }})] }})")
        page.until("!PRESSED.isConnected", "누르는 사이에 줄을 다시 그림")
        page.call("Input.dispatchMouseEvent", type="mouseReleased", x=x, y=y, button="left", clickCount=1)
        page.until(f"{chosen} === {json.dumps(want)} && {OPEN['hooks']}", f"{want} 줄이 골라지고 열림")
        escape(page)
        page.until(f"!({OPEN['hooks']})", "닫힘")
    assert page.problems == []


def test_hooks_table_keeps_to_two_lines_and_the_order(page):
    """표의 열은 다섯 개, 한 줄의 높이는 글 두 줄까지. 오른쪽 칸을 여닫아 열이 바뀌어도 고른 정렬이 남는다. 점검 항목과 긴 값의 전체는 오른쪽 칸에 있다."""
    js = page.js
    page.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
    settled(page)
    go(page, "hooks")
    js(HELPERS)
    assert heads(page, "hooks") == ["불린 기능", "넘긴 값", "주의할 점", "횟수", "시각"]
    js("S.applyEvent({ type: 'hook_events', events: [event_({ ts: Date.now() + 1e9, api: `com.example.${'Long'.repeat(30)}.putString`, args: ['첫째 '.repeat(300), '끝의 값'], tags: ['prefs', 'plaintext', 'sensitive'] })] })")
    page.until("document.querySelector('.t-hooks tr[data-i=\"0\"]').innerText.includes('첫째')", "긴 값")
    tall = "Math.max(...[...document.querySelectorAll('.t-hooks tr[data-i]')].map((tr) => tr.offsetHeight))"
    assert js(tall) <= 62 and "외" in js("document.querySelector('.t-hooks tr[data-i=\"0\"] td:nth-child(3)').innerText")
    js("[...document.querySelectorAll('.t-hooks th button')].find((node) => node.innerText.trim() === '횟수').click()")
    page.until("document.querySelector('.t-hooks th[aria-sort]')", "정렬")
    write(page, ".t-hooks [data-search]", "끝의 값")
    page.until("document.querySelector('#hk-count').innerText === '1건'", "긴 값의 호출")
    show_detail(page, "hooks")
    assert "끝의 값" in words(page, "#hk-side .args") and "STORAGE-01" in words(page, "#hk-side")
    kept = "[...document.querySelectorAll('.t-hooks th[aria-sort]')].map((node) => node.innerText.trim())"
    assert js(tall) <= 62 and js(kept) == ["횟수"]
    js("document.querySelector('.t-hooks .grid').focus()")
    escape(page)
    page.until(f"!({OPEN['hooks']})", "닫힘")
    assert js(tall) <= 62 and js(kept) == ["횟수"]
    # 스크립트를 고르면 표만 거르고, 정보와 원문은 표 위의 줄에서 엶
    write(page, ".t-hooks [data-search]", "")
    click(page, "#hk-scripts [data-name=storage_writes_android] .nm")
    page.until("document.querySelector('#hk-about').innerText.includes('저장소에 쓴 값')", "고른 스크립트")
    assert js(OPEN["hooks"]) is False
    click(page, "#hk-about [data-key=about]")
    page.until(f"{OPEN['hooks']} && document.querySelector('#hk-side h2').innerText === '저장소에 쓴 값'", "스크립트 정보")
    escape(page)
    page.until(f"!({OPEN['hooks']}) && document.activeElement.dataset.key === 'about'", "초점 복귀")
    assert page.problems == []


def test_traffic_conditions_fold_and_stay_in_sight(page):
    """고르는 칸은 조건 단추로 펼친다. 접어도 쓰는 중인 조건은 이름이 보이고 눌러서 지울 수 있다. 표에서 뺀 크기와 암호화, 점검 항목은 자세한 내용에 있다."""
    js = page.js
    page.call("Emulation.setDeviceMetricsOverride", width=1600, height=1000, deviceScaleFactor=1, mobile=False)
    settled(page)
    go(page, "traffic")
    assert heads(page, "traffic") == ["방식", "서버", "경로", "응답", "주의할 점", "시각"]
    assert js("Math.max(...[...document.querySelectorAll('.t-traffic tr[data-i]')].map((tr) => tr.offsetHeight))") <= 64
    folded = "!document.querySelector('#tr-tag').offsetParent"
    assert js(folded) is True and js("document.querySelector('#tr-narrow').getAttribute('aria-expanded')") == "false"
    press(page, "조건")
    page.until("document.querySelector('#tr-tag').offsetParent", "펼친 조건")
    write(page, "#tr-tag", "개인정보")
    page.until("document.querySelector('#tr-used').innerText.includes('개인정보')", "쓰는 중인 조건")
    few = js("document.querySelector('#tr-count').innerText")
    press(page, "조건")
    page.until(folded, "접힌 조건")
    assert words(page, "#tr-narrow").split() == ["조건", "1"] and js("document.querySelector('#tr-count').innerText") == few and js("document.querySelector('#tr-used .chip').offsetHeight") > 0
    write(page, ".t-traffic [data-search]", "POST login")
    page.until("document.querySelector('#tr-count').innerText === '1건' && document.querySelector('#tr-response mark')", "로그인 요청")
    show_detail(page, "traffic")
    assert "api.demo.test, TLS" in words(page, "#tr-request h2") and "200, 235 B" in words(page, "#tr-response h2")
    press(page, "기록 정보")
    page.until("document.querySelector('#tr-info').offsetHeight && !document.querySelector('#tr-request').offsetHeight", "기록 정보")
    info = words(page, "#tr-info")
    assert all(word in info for word in ("점검 항목", "PRIVACY-09", "암호화", "응답 크기", "235 B")), info
    write(page, ".t-traffic [data-search]", "")
    click(page, "#tr-used .chip")
    page.until("!document.querySelector('#tr-used .chip') && document.querySelector('#tr-tag').value === ''", "지운 조건")
    page.until(f"document.querySelector('#tr-count').innerText !== {json.dumps(few)}", "모든 요청")
    assert js("document.activeElement.id") == "tr-narrow" and page.problems == []


def test_both_tabs_fit_every_window_size(page):
    js = page.js
    seen = "(name) => { const box = document.querySelector(`.t-${name} .grid`).getBoundingClientRect(); return [...document.querySelectorAll(`.t-${name} tr[data-i]`)].filter((tr) => { const row = tr.getBoundingClientRect(); return row.top >= box.top + 40 && row.bottom <= Math.min(box.bottom, innerHeight) + 1; }).length; }"
    for width, height in ((1920, 1080), (1600, 1000), (1366, 768), (1180, 800), (1000, 800), (800, 500), (760, 900), (400, 800)):
        page.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)
        for name in ("hooks", "traffic"):
            go(page, name)
            time.sleep(0.5)
            for one in ("서버", "캡처 세션", "요청") if name == "traffic" else ("",):
                if one:
                    press(page, one)
                    time.sleep(0.3)
                assert js(f"(() => {{ const grid = document.querySelector('.t-{name} .grid'); return grid.scrollWidth <= grid.clientWidth + 1 && [...grid.querySelectorAll('th')].every((node) => node.offsetWidth >= 60); }})()"), (name, one, width)
            if (width, height) == (1366, 768):
                assert js(f"({seen})({json.dumps(name)})") >= 5, name
                show_detail(page, name)
                assert js(f"({seen})({json.dumps(name)})") >= 5, (name, "연 채로")
            else:
                show_detail(page, name)
            detail = {"hooks": "#hk-side", "traffic": ".t-traffic .rr"}[name]
            assert js(f"(() => {{ const box = document.querySelector('{detail}').getBoundingClientRect(); return box.left >= 0 && box.right <= innerWidth && box.height > 100 && box.top < innerHeight - 100; }})()"), (name, width)
            assert js("document.documentElement.scrollWidth <= innerWidth && document.documentElement.scrollHeight <= innerHeight"), (name, width)
            assert js(f"document.querySelector('.t-{name} .grid').clientHeight") > 120 and js(f"[...document.querySelectorAll('.t-{name} .tb')].every((node) => node.scrollWidth <= node.clientWidth + 1)"), (name, width)
            assert js(f"[...document.querySelectorAll('.t-{name} button, .t-{name} select, .t-{name} input')].filter((node) => node.offsetParent && !(node.textContent || node.getAttribute('aria-label') || '').trim()).length") == 0, (name, width)
    assert page.problems == []
