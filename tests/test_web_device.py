"""기기 탭: iOS SSH 계정 등록과 시험 값 등록을 실제 브라우저와 시험용 SSH 서버로 확인. 계정 파일은 시험 폴더에만 만든다."""
from __future__ import annotations

import json
import urllib.request

import pytest

from tests.fakes.ssh_server import SshServer, find_sh, find_ssh
from tests.test_web_shell import page  # noqa: F401

PASSWORD = "test-only-9f2c"


def api(page, path: str):  # noqa: F811
    with urllib.request.urlopen(f"http://127.0.0.1:{page.port}{path}", timeout=30) as reply:
        return json.load(reply)


def put(page, **fields: str) -> None:  # noqa: F811
    """입력칸에 사람이 친 것처럼 값을 넣음"""
    for name, value in fields.items():
        page.js(f"(() => {{ const box = document.getElementById({json.dumps(name.replace('_', '-'))}); box.value = {json.dumps(value)}; box.dispatchEvent(new Event('input', {{ bubbles: true }})); return true; }})()")


def press(page, text: str, inside: str = "#dv-ssh") -> None:  # noqa: F811
    button = f"[...document.querySelectorAll({json.dumps(inside)} + ' button')].find((one) => one.innerText.trim() === {json.dumps(text)} && !one.disabled)"
    page.until(f"Boolean({button})", f"누를 수 있는 {text} 버튼")            # 앞의 일이 끝날 때까지는 꺼져 있음
    page.js(f"{button}.click(); true")


def told(page, selector: str) -> str:  # noqa: F811
    return page.js(f"(document.querySelector({json.dumps(selector)}) || {{ innerText: '' }}).innerText")


@pytest.mark.skipif(not find_ssh() or not find_sh(), reason="ssh 또는 sh 없음")
def test_ssh_account_needs_a_confirmed_fingerprint_and_the_password_leaves_the_page(page):  # noqa: F811
    with SshServer(PASSWORD) as server:
        page.js("location.hash = '#/device/ssh'; true")
        page.until("document.querySelector('#ssh-list')?.innerText.includes('등록한 SSH 계정 없음')", "빈 계정 목록")
        press(page, "네트워크")
        press(page, "비밀번호")
        assert page.js("[document.querySelector('#ssh-host').required, document.querySelector('#ssh-key').required, document.querySelector('#ssh-password').type]") == [True, False, "password"]
        put(page, ssh_name="lab-iphone", ssh_host="127.0.0.1", ssh_port=str(server.port), ssh_password=PASSWORD)

        # 1. 지문을 보여 주고, 취소하면 아무것도 저장하지 않음
        press(page, "등록")
        page.until("document.querySelector('.dialog .print')", "지문 확인 창")
        assert told(page, ".dialog .print") == server.fingerprint
        press(page, "취소", ".dialog")
        page.until("!document.querySelector('.dialog') && !document.querySelector('#dv-ssh button[type=submit]').disabled", "창 닫힘")
        assert api(page, "/api/ssh")["accounts"] == [] and server.attempts == 0

        # 2. 지문을 확인하면 등록. 입력한 비밀번호는 화면과 응답에 남지 않음
        press(page, "등록")
        page.until("document.querySelector('.dialog .print')", "지문 확인 창")
        press(page, "지문이 맞음, 등록", ".dialog")
        page.until("document.querySelector('#ssh-list table')", "등록한 계정")
        saved = api(page, "/api/ssh")["accounts"]
        assert [(one["name"], one["host_key"]["fingerprint"]) for one in saved] == [("lab-iphone", server.fingerprint)]
        assert page.js("document.querySelector('#ssh-password').value") == ""
        assert PASSWORD not in json.dumps(saved) and PASSWORD not in page.js("document.documentElement.outerHTML")

        # 3. 연결 확인
        press(page, "연결 확인")
        page.until("document.querySelector('#ssh-list').innerText.includes('연결됨')", "연결 확인", 40)
        assert server.connections >= 1

        # 4. 호스트 키가 바뀌면 연결하지 않고 이유와 새 지문 확인을 보임
        server.new_host_key()
        server.drop()
        press(page, "연결 확인")
        page.until("document.querySelector('#ssh-list').innerText.includes('새 지문 확인')", "바뀐 호스트 키", 40)
        before = server.connections
        press(page, "새 지문 확인")
        page.until("document.querySelector('.dialog .print')", "바뀐 지문 창")
        assert told(page, ".dialog h2") == "호스트 키가 전과 다름" and told(page, ".dialog .print") == server.fingerprint and saved[0]["host_key"]["fingerprint"] in told(page, ".dialog")
        press(page, "취소", ".dialog")
        page.until("!document.querySelector('.dialog')", "창 닫힘")
        assert api(page, "/api/ssh")["accounts"][0]["host_key"]["fingerprint"] == saved[0]["host_key"]["fingerprint"] and server.connections == before

        # 5. 삭제
        press(page, "삭제")
        page.until("document.querySelector('.dialog')", "삭제 확인")
        press(page, "삭제", ".dialog")
        page.until("document.querySelector('#ssh-list').innerText.includes('등록한 SSH 계정 없음')", "빈 계정 목록")
        assert api(page, "/api/ssh")["accounts"] == []
    assert page.problems == []


def test_registered_value_is_listed_with_the_items_that_found_it(page):  # noqa: F811
    page.js("location.hash = '#/device/values'; true")
    page.until("document.querySelector('#val-value')", "시험 값 양식")
    mine = lambda: [one["value"] for one in api(page, "/api/values")["values"] if one["source"] == "registered"]  # noqa: E731
    # 통신과 후킹 기록에서 분명한 이름으로 주고받은 값은 등록하지 않아도 알게 된 곳과 함께 나옴
    page.until("document.querySelector('#dv-values table')?.innerText.includes('로그인 요청의 password')", "자동으로 알게 된 값", 60)
    assert mine() == []
    # demo_user 는 시뮬레이션 앱의 저장소에 있지만 이름만으로는 민감한 값인지 알 수 없는 값
    put(page, val_value="demo_user", val_label="아이디")
    press(page, "등록", "#dv-values")
    page.until("[...document.querySelectorAll('#dv-values tbody tr')].some((row) => row.innerText.includes('demo_user'))", "등록한 값")
    assert mine() == ["demo_user"] and page.js("document.querySelector('#val-value').value") == ""
    page.until("[...document.querySelectorAll('#dv-values tbody tr')].find((row) => row.innerText.includes('demo_user')).querySelector('a.link')", "찾은 곳", 60)
    # 너무 짧은 값은 등록하지 않고 이유를 알림
    put(page, val_value="abc")
    press(page, "등록", "#dv-values")
    page.until("document.querySelector('#dv-values .why').innerText.length > 5", "거절한 이유")
    assert mine() == ["demo_user"]
    page.problems[:] = [one for one in page.problems if "/api/values" not in one and "400" not in one]          # 거절 응답을 브라우저가 적은 줄
    assert page.problems == []


def test_values_and_names_marked_in_the_stores_are_listed_and_released(page):  # noqa: F811
    """저장소 탭에서 민감 표시한 값은 시험 값과 한 표에, 이름은 그 아래 표에 나옴."""
    page.until("window.xraygun.store.stores?.read_at", "저장소 읽기", 60)
    done = page.js("""(async () => { const row = (await (await fetch('/api/stores/values?q=user_id')).json()).rows.find((one) => one.path.endsWith('auth.xml')), send = (body) => fetch('/api/stores/mark', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ table: row.ref.table, row: row.ref.row, col: row.ref.col, ...body }) }).then((reply) => reply.status);
      return [await send({ scope: 'value', label: '아이디' }), await send({ scope: 'name', label: '회원번호' })]; })()""")
    assert done == [200, 200]
    page.js("location.hash = '#/device/values'; true")
    page.until("[...document.querySelectorAll('#dv-values tbody tr')].some((row) => row.innerText.includes('demo_user') && row.innerText.includes('저장소에서 민감 표시'))", "표시한 값", 30)
    marks = "[...document.querySelectorAll('#dv-values table[aria-label=\"이름으로 표시한 곳\"] tbody tr')].map((row) => [...row.cells].map((cell) => cell.innerText))"
    assert page.js(marks) == [["user_id", "회원번호", "shared_prefs/auth.xml", "1개", "해제"]]
    page.js("document.querySelector('#dv-values table[aria-label=\"이름으로 표시한 곳\"] tbody button').click(); true")
    page.until(f"({marks}).length === 0", "이름 표시 해제")
    assert api(page, "/api/values")["marks"] == [] and page.problems == []


def test_leaving_a_section_while_it_loads_leaves_no_error(page):  # noqa: F811
    """점검 환경이 도구 목록을 읽는 동안 다른 구역이나 탭으로 옮겨도 사라진 자리에 그리지 않음"""
    page.js("""(() => { const real = window.fetch; window.held = []; window.fetch = (...args) => String(args[0]).includes('/api/manual')
      ? new Promise((done) => window.held.push(() => done(real(...args)))) : real(...args); return true; })()""")
    for leave, ready in (("#/device/ssh", "#ssh-list"), ("#/overview", "#ov-map a")):
        page.js("location.hash = '#/device/setup'; true")
        page.until("window.held.length === 1", "도구 목록 요청")
        page.js(f"location.hash = '{leave}'; true")
        page.until(f"document.querySelector('{ready}')", leave)
        page.js("window.held.pop()(); new Promise((done) => setTimeout(done, 600)).then(() => true)")
    page.js("location.hash = '#/device/setup'; true")
    page.until("window.held.length === 1", "도구 목록 요청")
    page.js("window.held.pop()(); true")
    page.until("document.querySelector('#dv-tools table')", "다시 열면 도구 목록 표시")
    assert page.problems == []
