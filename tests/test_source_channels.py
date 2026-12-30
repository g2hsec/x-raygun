"""source.grep 회귀: 값이 어디로 가는지에 따라 답하는 항목과 판정이 정해진다.

외부 저장소에 쓴 비밀번호(STORAGE-03)와 앱 내부에 쓴 비밀번호(STORAGE-01), 바로 부른 로거(STORAGE-07), 평문일 수 있는 전송 수단(NETWORK-01),
고정되지 않은 주소를 여는 WebView(PLATFORM-09)를 두 방향에서 확인한다. 코드·이름·주소는 모두 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import j, k
from tests.test_gap_round4_engine import grows_linearly
from tests.test_source_logs_net import TYPED, grep_item, ios, java, row, verdicts
from xraygun.checks import source_grep as sg
from xraygun.checks import typed_values

EXTERNAL = "Environment.getExternalStorageDirectory()"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- 입력한 비밀번호를 쓴 파일의 위치 -----------------------------------------------------------------------

SHARED = [
    ("공용 저장소", java(f'new FileWriter(new File({EXTERNAL}, "a.txt")).write({TYPED});')),
    ("앱의 외부 저장소", java(f'File d = getExternalFilesDir(null); File x = new File(d, "a.txt"); FileWriter w = new FileWriter(x); w.write({TYPED});')),
    ("외부 캐시", java(f'FileWriter w = new FileWriter(new File(getExternalCacheDir(), "a.txt")); w.write({TYPED});')),
    ("공용 문서 폴더", java(f'FileWriter w = new FileWriter(new File(Environment.getExternalStoragePublicDirectory("Documents"), "a")); w.write({TYPED});')),
    ("경로 문자열", java(f'FileWriter w = new FileWriter("/sdcard/a.txt"); w.write({TYPED});')),
    ("Kotlin", k('fun f() {\n  File(getExternalFilesDir(null), "a.txt").writeText(passwordEdit.text.toString())\n}')),
]
INTERNAL = [
    ("내부 파일", java(f'FileWriter w = new FileWriter(new File(getFilesDir(), "a.txt")); w.write({TYPED});')),
    ("설정 파일", java(f'getSharedPreferences("u", 0).edit().putString("password", {TYPED}).apply();')),
    ("외부 저장소를 읽기만 함", java(f'File d = {EXTERNAL}; list(d); FileWriter w = new FileWriter(new File(getFilesDir(), "a.txt")); w.write({TYPED});')),
]


@pytest.mark.parametrize("files", [f for _, f in SHARED], ids=[n for n, _ in SHARED])
def test_a_password_written_to_shared_storage_is_reported_by_the_shared_storage_item(tmp_path, files):
    result = grep_item(tmp_path / "3", "STORAGE-03", files)
    assert result.status == "fail" and "외부 저장소" in result.summary and any("[입력값" in line for line in result.evidence), (result.summary, result.evidence)
    assert verdicts(tmp_path / "1", "STORAGE-01", files) != "fail"


@pytest.mark.parametrize("files", [f for _, f in INTERNAL], ids=[n for n, _ in INTERNAL])
def test_a_password_kept_inside_the_app_stays_with_the_local_storage_item(tmp_path, files):
    assert verdicts(tmp_path / "1", "STORAGE-01", files) == "fail"
    assert verdicts(tmp_path / "3", "STORAGE-03", files) != "fail"


def test_other_values_in_shared_storage_stay_open(tmp_path):
    files = java(f'FileWriter w = new FileWriter(new File({EXTERNAL}, "a.txt")); w.write(etNote.getText().toString());')
    assert verdicts(tmp_path, "STORAGE-03", files) == "review"


SWIFT = [
    ("let", "  let pw = passwordField.text\n  UserDefaults.standard.set(pw, forKey: \"password\")", "fail"),
    ("if let", "  if let pw = passwordField.text {\n    UserDefaults.standard.set(pw, forKey: \"password\")\n  }", "fail"),
    ("guard let", "  guard let pw = passwordField.text else { return }\n  UserDefaults.standard.set(pw, forKey: \"password\")", "fail"),
    ("다른 입력 칸", "  let pw = nicknameField.text\n  UserDefaults.standard.set(pw, forKey: \"nickname\")", "open"),
    ("다시 선언한 이름", "  let pw = passwordField.text\n  use(pw)\n  do {\n    let pw = nicknameField.text\n    UserDefaults.standard.set(pw, forKey: \"nickname\")\n  }", "open"),
    ("닫힌 블록의 이름", "  if let pw = passwordField.text {\n    use(pw)\n  }\n  UserDefaults.standard.set(pw, forKey: \"nickname\")", "open"),
    *((f"바깥 이름을 가린 {kind}", f"  let pw = passwordField.text\n  use(pw)\n  {opened}\n    UserDefaults.standard.set(pw, forKey: \"nickname\")\n  }}", "open") for kind, opened in (
        ("클로저의 인자", "names.forEach { pw in"), ("형식을 적은 클로저의 인자", "names.forEach { [weak self] (i: Int, pw: String) -> Void in"), ("안쪽 함수의 인자", "func keep(_ pw: String) {"), ("for 의 변수", "for pw in names {"))),
    ("바깥 이름을 쓰는 클로저", "  let pw = passwordField.text\n  queue.async { [weak self] in\n    UserDefaults.standard.set(pw, forKey: \"password\")\n  }", "fail"),
    ("암호화한 값", "  let pw = seal(passwordField.text)\n  UserDefaults.standard.set(pw, forKey: \"blob\")", "open"),
]


@pytest.mark.parametrize("body, want", [(b, w) for _, b, w in SWIFT], ids=[n for n, _, _ in SWIFT])
def test_a_swift_local_carries_the_password_field_within_its_function(tmp_path, body, want):
    result = ios(tmp_path, "STORAGE-01", f"class A {{\n func a() {{\n{body}\n }}\n}}\n")
    assert (result.status == "fail") is (want == "fail"), (result.summary, result.evidence)


def test_a_swift_local_of_another_function_is_not_the_value(tmp_path):
    source = ('class A {\n func a() {\n  let pw = passwordField.text\n  use(pw)\n }\n func b(pw: String) {\n  UserDefaults.standard.set(pw, forKey: "x")\n }\n}\n')
    assert ios(tmp_path, "STORAGE-01", source).status != "fail"


# --- 로그 -------------------------------------------------------------------------------------------

LOGS = [
    ("사용자의 pin", java('Log.d("x", "pin " + user.pin);', "User user"), "fail"),
    ("회원의 pin", java('Log.d("x", "pin " + getMember().pin);'), "fail"),
    ("지도 표시의 pin", java('Log.d("x", "pin " + marker.pin);', "Marker marker"), "review"),
    ("주인이 없는 pin", java('Log.d("x", "pin " + pin);'), "review"),
    ("비밀번호 라벨", java('Log.d("x", "password is " + et.getText());'), "fail"),
    ("비밀번호 입력값 라벨", java('Log.d("x", "비밀번호 입력값: " + et.getText());'), "fail"),
    ("비밀번호 힌트", java('Log.d("x", "password hint: " + hintEdit.getText());'), "review"),
    ("비밀번호 힌트 한글", java('Log.d("x", "비밀번호 힌트: " + et.getText());'), "review"),
    *[(f"{word} 토큰", java(f'Log.i("x", "{word} 토큰: " + token);', "String token"), want) for word, want in
      (("로그인", "fail"), ("액세스", "fail"), ("인증", "fail"), ("리프레시", "fail"), ("푸시", "review"), ("디바이스", "review"))],
    ("바로 부른 로거", java('java.util.logging.Logger.getLogger("a").info(password);', "String password"), "fail"),
    ("클래스 이름을 준 로거", java('LoggerFactory.getLogger(Box.class.getName()).debug("pw " + password);', "String password"), "fail"),
    ("severe", java('Logger.getLogger("a").severe("pw=" + password);', "String password"), "fail"),
    ("입력 칸을 남긴 로거", java('Logger.getLogger("a").fine(etPassword.getText().toString());'), "fail"),
    ("값을 알 수 없는 로거", java('Logger.getLogger("a").warning("n " + n);', "int n"), "review"),
    ("줄을 나눈 로거", java('Logger.getLogger("a")\n        .config(state);', "String state"), "review"),
    ("고정 문구 로거", java('Logger.getLogger("a").info("password changed");'), "pass"),
    ("수준과 고정 문구", java('Logger.getLogger("a").log(Level.INFO, "started");'), "pass"),
    ("로거 설정", java('Logger.getLogger("a").setLevel(level);', "Level level"), "pass"),
]


@pytest.mark.parametrize("files, want", [(f, w) for _, f, w in LOGS], ids=[n for n, _, _ in LOGS])
def test_a_logged_value_is_a_weakness_only_when_the_code_says_what_it_is(tmp_path, files, want):
    result = grep_item(tmp_path, "STORAGE-07", files)
    assert result.status == want, (result.summary, result.evidence)


def test_a_logger_kept_in_a_field_is_at_least_reviewed(tmp_path):
    """이름이 LOG 인 필드는 로거인지 이름으로만 보이므로 취약으로 단정하지 않되, 양호로 넘기지도 않는다."""
    files = j('  static final java.util.logging.Logger LOG = java.util.logging.Logger.getLogger("a");\n  void f(String password) { LOG.info("pw=" + password); }')
    assert verdicts(tmp_path, "STORAGE-07", files) in ("review", "fail")


def test_a_hint_written_to_a_file_is_not_the_password(tmp_path):
    files = java('FileWriter w = new FileWriter(new File(getFilesDir(), "a")); w.write("password hint: " + hintEdit.getText().toString());')
    assert verdicts(tmp_path, "STORAGE-01", files) != "fail"


# --- 평문일 수 있는 전송 수단 ------------------------------------------------------------------------------

CHANNELS = [
    ("ftp", java("FTPClient c = new FTPClient(); c.connect(h);", "String h")),
    ("rtmp", java('p.setDataSource("rtmp://live.example.com/a");', "MediaPlayer p")),
    ("rtsp", java('p.setDataSource("rtsp://live.example.com/a");', "MediaPlayer p")),
    ("smtp 설정", java('Properties q = new Properties(); q.put("mail.smtp.port", "25");')),
    ("smtp 전송", {k_: "import javax.mail.Transport;\n" + v for k_, v in java("Transport.send(m);", "Message m").items()}),
    ("Wi-Fi Direct", java("WifiP2pManager m = get(); m.connect(ch, conf, null);")),
    ("Nearby", java("Nearby.getConnectionsClient(c).sendPayload(id, p);", "Context c, String id, Payload p")),
    ("로컬 서버", java("ServerSocket s = new ServerSocket(8080); s.accept();")),
    ("Netty", java("new Bootstrap().group(g).channel(NioSocketChannel.class);", "EventLoopGroup g")),
    ("NanoHTTPD", java("NanoHTTPD w = make(); w.start();")),
    ("Ktor", java("Object c = aSocket(selector).tcp().connect(h, 80);", "String h")),
    ("telnet", java("TelnetClient t = new TelnetClient(); t.connect(h);", "String h")),
    *((scheme, java(f'open("{scheme}://live.example.com/a");')) for scheme in ("udp", "mms", "telnet")),
    ("블루투스 소켓", java("s.getOutputStream().write(d);", "BluetoothSocket s, byte[] d")),
]
NOT_CHANNELS = [
    ("import 만 있음", {k_: v.replace(";\n", ";\nimport android.bluetooth.BluetoothSocket;\nimport org.apache.commons.net.ftp.FTPClient;\n", 1) for k_, v in java("x = 1;").items()}),
    ("메일과 무관한 Transport", java("Transport.send(m);", "Message m")),
    ("TLS 서버 소켓", java("SSLServerSocket s = make(); s.accept();")),
    ("이름만 비슷함", java("NearbyStores s = Nearby.stores(c); SFTPClientPool q = pool();", "Context c")),
]


@pytest.mark.parametrize("files", [f for _, f in CHANNELS], ids=[n for n, _ in CHANNELS])
def test_a_channel_that_may_be_unencrypted_is_shown_for_review(tmp_path, files):
    result = grep_item(tmp_path, "NETWORK-01", files)
    assert result.status == "review" and any("Box.java" in line for line in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("files", [f for _, f in NOT_CHANNELS], ids=[n for n, _ in NOT_CHANNELS])
def test_names_that_are_not_such_a_channel_are_left_alone(tmp_path, files):
    result = grep_item(tmp_path, "NETWORK-01", files)
    assert result.status == "pass", (result.summary, result.evidence)


# --- WebView 가 여는 주소 --------------------------------------------------------------------------------

OFF = "w.getSettings().setAllowContentAccess(false); w.getSettings().setAllowFileAccess(false);"
LOADS = [
    ("인텐트의 주소", java("w.loadUrl(i.getDataString());", "WebView w, Intent i"), "review"),
    ("인자로 받은 주소", java("w.loadUrl(u);", "WebView w, String u"), "review"),
    ("고정 https", java('w.loadUrl("https://www.example.com/");', "WebView w"), "pass"),
    ("앱에 든 문서", java('w.loadUrl("file:///android_asset/a.html");', "WebView w"), "pass"),
    ("두 접근을 모두 끔", java(f"{OFF} w.loadUrl(u);", "WebView w, String u"), "pass"),
    ("파일 접근만 끔", java("w.getSettings().setAllowFileAccess(false); w.loadUrl(u);", "WebView w, String u"), "review"),
    ("WebView 가 아닌 객체", java("imageLoader.loadUrl(u, v);", "String u"), "pass"),
]


@pytest.mark.parametrize("files, want", [(f, w) for _, f, w in LOADS], ids=[n for n, _, _ in LOADS])
def test_a_web_view_that_opens_an_address_from_outside_is_reviewed(tmp_path, files, want):
    result = grep_item(tmp_path, "PLATFORM-09", files)
    assert result.status == want, (result.summary, result.evidence)


@pytest.mark.parametrize("iid", ["STORAGE-01", "STORAGE-03", "STORAGE-07", "NETWORK-01", "PLATFORM-09", "CRYPTO-01", "CODE-11"])
def test_no_find_is_supporting_evidence_only(iid):
    assert row(iid)["support_only"] is True


# --- 시간 -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("make", [
    lambda n: "Logger.getLogger(" * n, lambda n: "getLogger(a)" * n, lambda n: "x.getLogger((a)).info(" * n + "password" * n,
    lambda n: "Nearby . " * n, lambda n: "BluetoothSocket FTPClient " * n, lambda n: '"mail.smtp.' * n, lambda n: "WebView w; w.loadUrl(" * n,
], ids=["열린 괄호", "부르지 않은 로거", "이어진 로거", "Nearby", "소켓 이름", "메일 설정", "WebView 로드"])
def test_the_new_patterns_run_in_linear_time(make):
    rules = [p for iid in ("STORAGE-07", "NETWORK-01", "PLATFORM-09") for key in ("patterns", "usage_patterns", "review_patterns") for p in row(iid).get(key) or []]
    picked = [re.compile(p[f], re.M) for p in rules if isinstance(p, dict) for f in ("regex", "safe", "requires") if p.get(f)
              and re.search(r"getLogger|FTPClient|BluetoothSocket|WifiP2p|Nearby|mail|loadUrl|(?i:webview)", p[f])]
    assert len(picked) >= 12 and grows_linearly(lambda n: [rx.findall(make(n)) for rx in picked], 1000)


@pytest.mark.parametrize("name, make", [
    ("A.java", lambda n: "class A { void a() { File v0 = getExternalFilesDir(null); " + "".join(f"File v{i} = new File(v{i - 1}); " for i in range(1, n))
     + f"new FileWriter(v{n - 1}).write({TYPED}); }} }}"),
    ("A.swift", lambda n: "func a() { " + "let pw = passwordField.text\n UserDefaults.standard.set(pw, forKey: \"password\")\n" * n + "}"),
    ("A.swift", lambda n: "func a() { " + "if let pw = pw { " * n + "UserDefaults.standard.set(pw, forKey: \"password\")" + " }" * n + " }"),
], ids=["파일 변수 사슬", "Swift 저장", "Swift 겹친 if let"])
def test_following_a_value_runs_in_linear_time(name, make):
    origins = list(sg._Rules(row("STORAGE-01")["patterns"]).origins.values())

    def work(n: int) -> None:
        content = make(n)
        for shared in (False, True):
            list(typed_values.plain_stores(content, sg._bare_code(content, name), name, origins, shared))
    assert grows_linearly(work, 300)
