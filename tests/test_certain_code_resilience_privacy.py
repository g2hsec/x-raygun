"""CODE·RESILIENCE·PRIVACY 항목의 취약 판정은 직접 본 근거에서만 난다.

추정으로 취약이 되던 규칙마다 두 쪽을 함께 본다: 해롭지 않은 표본은 더 이상 취약이 아니고, 실제 약점은 그대로 취약이다.
체크리스트 행은 배포되는 params 를 그대로 넣어 실행한다. 기기·네트워크 불필요.
"""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

from tests import test_android_checks as droid
from tests import test_ios_checks as apple
from tests import test_phone_recheck_scripts_b as hooks
from tests.test_checklist_b_patterns import VALIDATOR, binstr, check_params, grep, item, part
from tests.test_core_source_grep import obf
from tests.test_unproven_flow import https, make_flow
from tests.test_unproven_flow import run as flow_run
from xraygun.checks import sca

CODE, RESILIENCE, PRIVACY = "06_code.yaml", "07_resilience.yaml", "08_privacy.yaml"
HANDED_OVER = {CODE: ["CODE-01", "CODE-07", "CODE-08", "CODE-09", "CODE-10", "CODE-12"],
               RESILIENCE: ["RESILIENCE-01", "RESILIENCE-02", "RESILIENCE-07", "RESILIENCE-08", "RESILIENCE-09", "RESILIENCE-19"],
               PRIVACY: ["PRIVACY-01", "PRIVACY-02", "PRIVACY-04", "PRIVACY-05", "PRIVACY-06", "PRIVACY-09", "PRIVACY-13", "PRIVACY-14"]}


@pytest.mark.parametrize("name", sorted(HANDED_OVER))
def test_items_a_person_decides_are_on_the_manual_list_and_end_with_a_verdict_rule(name):
    """자동 점검이 확정할 수 없는 항목은 수동 점검표에 두고, 점검 방법의 마지막 줄에 취약·양호를 가르는 기준을 적는다."""
    assert set(HANDED_OVER[name]) <= {it["id"] for it in part(name)["items"] if it.get("manual_list")}
    for iid in HANDED_OVER[name]:
        last = item(name, iid)["howto"].strip().splitlines()[-1]
        assert last.startswith("[판정] ") and "취약" in last and "양호" in last, (iid, last)


# ---------------------------------------------------------------------------- 루팅·계측 도구·탈옥: 프로세스가 살아 있다는 사실

PS = "USER PID PPID VSZ RSS WCHAN ADDR S NAME\n"
APP_LINE = f"u0_a1 100 1 1 1 0 0 S {droid.PKG}\n"


def adb_run(name: str, **shell):
    return droid.run(name, droid.make_ctx(droid.android_target(), adb=droid.FakeAdb(shell={k.replace("__", " "): v for k, v in shell.items()})))


@pytest.mark.parametrize("alive", [True, False])
def test_a_live_process_on_a_rooted_phone_is_a_fact_and_not_a_verdict(alive):
    res = adb_run("adb.root_detection", which__su="/system/xbin/su", ps=PS + (APP_LINE if alive else ""), pidof="100" if alive else "")
    assert res.status == "review" and any("su 바이너리" in e for e in res.evidence)
    assert ("실행 중 → 경고·차단·기능 제한" in res.summary) is alive, res.summary


def test_a_live_process_next_to_frida_is_a_fact_and_not_a_verdict():
    res = adb_run("adb.frida_detection", ps=PS + "root 7 1 1 1 0 0 S frida-server\n" + APP_LINE, pidof="100")
    assert res.status == "review" and "앱에 부착한 뒤" in res.summary and any("frida-server" in e for e in res.evidence)


def test_the_usb_gadget_service_of_android_is_not_frida():
    res = adb_run("adb.frida_detection", ps=PS + "system 9 1 1 1 0 0 S android.hardware.usb.gadget-service\n" + APP_LINE, pidof="100")
    assert "frida-server/Xposed 흔적 없음" in res.summary and not any("gadget" in e for e in res.evidence), res.evidence
    named = adb_run("adb.frida_detection", ps=PS + "u0_a1 9 1 1 1 0 0 S re.frida.Gadget\n" + APP_LINE, pidof="100")
    assert any("re.frida.Gadget" in e for e in named.evidence)


# ---------------------------------------------------------------------------- WebView 원격 디버깅: 기기 빌드에 따라 뜻이 다른 소켓

@pytest.mark.parametrize("props, status", [({"ro.debuggable": "0"}, "fail"), ({"ro.build.type": "user"}, "fail"), ({"ro.debuggable": "1"}, "review"),
                                           ({"ro.build.type": "userdebug"}, "review"), ({}, "review")])
def test_the_devtools_socket_is_a_weakness_only_on_a_user_build(props, status):
    unix = "0: 00000002 00000000 00010000 0001 01 1 @webview_devtools_remote_100\n"
    adb = droid.FakeAdb(shell={**{f"getprop {k}": v for k, v in props.items()}, "getprop": "", "ps": PS + APP_LINE, "/proc/net/unix": unix})
    res = droid.run("adb.webview_debug", droid.make_ctx(droid.android_target(), adb=adb))
    assert res.status == status and res.data["sockets"] == ["webview_devtools_remote_100"], res.summary
    assert ("user 빌드 기기에서 재점검" in res.summary) is (status == "review")


# ---------------------------------------------------------------------------- iOS 정적: 빌드 SDK, 카나리, 선언 파일

def ios_check(tmp_path: Path, plugin: str, params: dict | None = None, **app):
    built = apple.make_clean_app(tmp_path, **app)
    return apple.run(plugin, apple.target_for(built, tmp_path), params)


@pytest.mark.parametrize("sdk, status", [("iphoneos18.5", "fail"), ("iphoneos26.0", "pass"), ("iphoneos27.1", "pass"), ("iphonesimulator26.0", "review"), (None, "review")])
def test_the_build_sdk_is_compared_with_the_store_requirement(tmp_path, sdk, status):
    params = check_params(item(CODE, "CODE-03"), "ios.bundle_inventory")
    res = ios_check(tmp_path, "ios.bundle_inventory", params, info_extra={"DTSDKName": sdk} if sdk else {})
    assert params == {"min_sdk": 26} and res.status == status and f"DTSDKName={sdk or '없음'}" in res.evidence[0], res.summary


def test_a_missing_canary_symbol_is_a_question_and_a_missing_pie_flag_is_a_weakness(tmp_path):
    small = ios_check(tmp_path / "a", "ios.binary_protections", binary=apple.clean_binary(canary=False))
    assert small.status == "review" and "보호할 스택 배열이 없는 코드" in small.summary
    fixed = ios_check(tmp_path / "b", "ios.binary_protections", binary=apple.clean_binary(pie=False))
    assert fixed.status == "fail" and "PIE 미적용" in fixed.summary


USER_DEFAULTS = "NSPrivacyAccessedAPICategoryUserDefaults"


def privacy_app(tmp_path: Path, bundles: dict[str, list[str]]) -> Path:
    app = apple.make_clean_app(tmp_path, with_manifest=False, binary=apple.clean_binary(symbols=("_main", "_objc_msgSend", "_OBJC_CLASS_$_NSUserDefaults")))
    for name, categories in bundles.items():
        apple.write_plist(app / name / "PrivacyInfo.xcprivacy", {"NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType": c, "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]} for c in categories]})
    return app


@pytest.mark.parametrize("bundles, status", [({}, "fail"), ({"App_Core.bundle": [USER_DEFAULTS]}, "review"), ({"App_Core.bundle": ["NSPrivacyAccessedAPICategoryDiskSpace"]}, "fail")],
                         ids=["none", "declared-in-a-resource-bundle", "declared-nowhere"])
def test_a_declaration_in_a_resource_bundle_counts_for_the_code_linked_into_the_app(tmp_path, bundles, status):
    app = privacy_app(tmp_path, bundles)
    res = apple.run("ios.privacy_manifest", apple.target_for(app, tmp_path))
    assert res.status == status, (res.summary, res.evidence)
    assert any("App_Core.bundle/PrivacyInfo.xcprivacy" in e for e in res.evidence) is bool(bundles)


def test_an_unreadable_declaration_in_a_resource_bundle_is_a_question(tmp_path):
    app = privacy_app(tmp_path, {"App_Core.bundle": []})
    (app / "App_Core.bundle" / "PrivacyInfo.xcprivacy").write_bytes(b"broken")
    res = apple.run("ios.privacy_manifest", apple.target_for(app, tmp_path))
    assert res.status == "review" and "해석 실패" in res.summary


# ---------------------------------------------------------------------------- 로그에 남은 식별자 (PRIVACY-04)

def test_an_identifier_in_the_system_log_is_evidence_and_not_the_tracking_verdict(tmp_path):
    log = "Dec 30 10:00:00 iphone CleanApp[412] <Notice>: device_id=AB12CD34EF56\n"
    target = apple.target_for(apple.make_clean_app(tmp_path), tmp_path)
    params = check_params(item(PRIVACY, "PRIVACY-04"), "ios.syslog_sensitive")
    res = apple.run("ios.syslog_sensitive", target, {**params, "seconds": 1}, ios=apple.StubIos(syslog=log))
    assert res.status == "review" and any("device_id=AB12CD34EF56" in e for e in res.evidence), res.summary
    judged = apple.run("ios.syslog_sensitive", target, {**params, "seconds": 1, "evidence_only": False}, ios=apple.StubIos(syslog=log))
    assert judged.status == "fail"


# ---------------------------------------------------------------------------- SQL (CODE-11)

def java(body: str, rel: str = "com/acme/app/Db.java") -> dict[str, str]:
    return {rel: f"package {rel.rsplit('/', 1)[0].replace('/', '.')};\npublic class Db {{\n{body}\n}}\n"}


@pytest.mark.parametrize("files", [
    java('  void a(String t) { db.rawQuery("SELECT name FROM sqlite_master WHERE type=\'table\' AND name=\'" + t + "\'", null); }'),
    java('  void a(int id) { db.rawQuery("SELECT * FROM notes WHERE id=\'" + id + "\'", null); }'),
    java('  void a(long at) { db.execSQL("DELETE FROM cache WHERE at < \'" + at + "\'"); }'),
    java('  void a(String id) { db.rawQuery("SELECT * FROM ev WHERE id=\'" + id + "\'", null); }', "com/google/firebase/events/Db.java"),
], ids=["table-list", "int", "long", "library"])
def test_joined_sql_that_no_outside_text_reaches_is_a_question(tmp_path, files):
    assert grep(tmp_path, CODE, "CODE-11", files).status == "review"


@pytest.mark.parametrize("files", [
    java('  void a(String id) { db.rawQuery("SELECT * FROM notes WHERE id=\'" + id + "\'", null); }'),
    java('  void a(int page, String q) { db.rawQuery("SELECT * FROM notes WHERE page=" + page + " AND t=\'" + q + "\'", null); }'),
    java('  void a(String t, String q) { use(db.rawQuery("SELECT name FROM sqlite_master WHERE name=\'" + t + "\'", null), db.rawQuery("SELECT * FROM notes WHERE t=\'" + q + "\'", null)); }'),
    java('  void a() { db.rawQuery("SELECT * FROM sqlite_master WHERE name=\'" + getIntent().getStringExtra("t") + "\'", null); }'),
    {**java('  void a(String id) { db.rawQuery("SELECT * FROM ev WHERE id=\'" + id + "\'", null); }', "com/google/firebase/events/Db.java"),
     **java('  void a(String id) { db.rawQuery("SELECT * FROM notes WHERE id=\'" + id + "\'", null); }')},
], ids=["text", "number-and-text", "table-list-and-text", "table-list-from-an-intent", "library-and-app"])
def test_joined_sql_with_text_still_fails(tmp_path, files):
    assert grep(tmp_path, CODE, "CODE-11", files).status == "fail"


# ---------------------------------------------------------------------------- 난독화 (RESILIENCE-11)

def classes(root: Path, names: list[str], folder: str = "com/bank/app") -> Path:
    where = root / "sources" / folder
    where.mkdir(parents=True, exist_ok=True)
    for name in names:
        (where / f"{name}.java").write_text(f"class {name} {{}}\n", encoding="utf-8")
    return root


PLAIN = [f"LoginManager{i}" for i in range(30)]


@pytest.mark.parametrize("names", [[f"a{a}{b}" for a in "abcde" for b in "abcdef"], [f"C{i:04d}a" for i in range(30)], [f"InterfaceC{i:04d}b" for i in range(30)]],
                         ids=["three-letters", "jadx-deobf", "jadx-deobf-interface"])
def test_names_that_are_not_original_names_are_a_question(tmp_path, names):
    res = obf(classes(tmp_path, names))
    assert res.status == "review" and "--deobf 없이" in res.summary, res.summary


def test_classes_moved_out_of_the_app_package_are_a_question(tmp_path):
    moved = classes(classes(tmp_path, PLAIN), [f"{a}{b}" for a in "ab" for b in "abcdefgh"], "defpackage")
    res = obf(moved)
    assert res.status == "review" and "재배치" in res.summary, res.summary


def test_an_app_written_in_dart_is_not_judged_by_its_java_names(tmp_path):
    root = classes(tmp_path, PLAIN)
    (root / "resources" / "assets" / "flutter_assets").mkdir(parents=True)
    (root / "resources" / "assets" / "flutter_assets" / "AssetManifest.json").write_text("{}", encoding="utf-8")
    (root / "resources" / "lib" / "arm64-v8a").mkdir(parents=True)
    (root / "resources" / "lib" / "arm64-v8a" / "libapp.so").write_bytes(b"\x7fELF")
    res = obf(root)
    assert res.status == "review" and "앱 로직은" in res.summary, res.summary


def test_readable_classes_outside_the_app_package_are_a_question_and_inside_it_a_weakness(tmp_path):
    outside = obf(classes(classes(tmp_path / "a", PLAIN, "com/bankgroup/core"), PLAIN[:3]))
    assert outside.status == "review" and "앱 클래스가 놓인 패키지" in outside.summary, outside.summary
    inside = obf(classes(tmp_path / "b", PLAIN))
    assert inside.status == "fail" and "난독화 미적용 추정" in inside.summary and any("LoginManager" in e for e in inside.evidence)


# ---------------------------------------------------------------------------- 앱에 배포되지 않는 의존성 (CODE-05)

def lock(*rows: tuple[str, str]) -> set[str]:
    return {c.name.partition(":")[2] for c in sca.parse_gradle_lockfile("".join(f"demo:{name}:1.0={configs}\n" for name, configs in rows))}


def test_only_the_configurations_that_ship_are_queried():
    rows = [("test", "debugUnitTestRuntimeClasspath,testCompileClasspath"), ("compiler", "kotlinCompilerPluginClasspath,kotlinCompilerClasspath"),
            ("processor", "kaptDebug,releaseAnnotationProcessorRuntimeClasspath"), ("debug", "debugCompileClasspath,debugRuntimeClasspath"),
            ("shipped", "debugRuntimeClasspath,releaseRuntimeClasspath"), ("mixed", "testRuntimeClasspath,releaseCompileClasspath"), ("unknown", "acmeBundle")]
    assert lock(*rows) == {"shipped", "mixed", "unknown"}


def test_debug_only_rows_stay_when_the_file_locks_no_release():
    assert lock(("debug", "debugRuntimeClasspath"), ("test", "debugUnitTestRuntimeClasspath")) == {"debug"}


# ---------------------------------------------------------------------------- 추적 도메인 (PRIVACY-10)

@pytest.mark.parametrize("params, status, words", [({"declared_domains": []}, "review", "NSPrivacyTrackingDomains 미선언"), ({}, "review", "앱의 선언 파일 미확인"),
                                                   ({"declared_domains": ["tracker.other.test"]}, "pass", "→")], ids=["undeclared", "unread", "declared"])
def test_a_listed_domain_is_a_question_until_its_use_is_known(tmp_path, params, status, words):
    listed = tmp_path / "trackers.txt"
    listed.write_text("tracker.other.test\n", encoding="utf-8")
    flows = https(30) + [make_flow(host="tracker.other.test", host_class="tracker")]
    res = flow_run("flow.hosts", "PRIVACY-10", flows, {"tracker_list": str(listed), **params}, platform="ios")
    assert res.status == status and words in res.summary, res.summary


# ---------------------------------------------------------------------------- 디버그 아티팩트 (RESILIENCE-13)

LOG_RULES = check_params(item(RESILIENCE, "RESILIENCE-13"), "adb.logcat_sensitive")["patterns"]


@pytest.mark.parametrize("line, found", [
    ("12-30 10:00:00.000  100  100 W com.acme.bank: Accessing hidden method Landroid/os/StrictMode;->disableDeathOnFileUriExposure()V", False),
    ("12-30 10:00:00.000  100  100 D TestAdLoader: request ok", False),
    ("12-30 10:00:00.000  100  100 D DebugProbesKt: kotlinx", False),
    ("12-30 10:00:00.000  100  100 I okhttp.OkHttpClient: connection pool ready", False),
    ("12-30 10:00:00.000  100  100 D StrictMode: StrictMode policy violation; duration=12 ms: android.os.strictmode.DiskReadViolation", True),
    ("12-30 10:00:00.000  100  100 I okhttp.OkHttpClient: --> GET https://api.demo.test/v1/me", True),
    ("12-30 10:00:00.000  100  100 I okhttp.OkHttpClient: <-- 200 https://api.demo.test/v1/me (31ms)", True),
    ("12-30 10:00:00.000  100  100 I okhttp.OkHttpClient: --> END POST (12-byte body)", True),
    # 인터셉터에 앱이 정한 태그
    ("12-30 10:00:00.000  100  100 D HttpLoggingInterceptor: --> POST https://api.demo.test/login", True),
    ("12-30 10:00:00.000  100  100 D ApiLogger: OkHttp --> POST https://api.demo.test/login (12-byte body)", True),
    ("12-30 10:00:00.000  100  100 D ApiLogger: <-- 200 OK https://api.demo.test/v1/me (31ms)", True),
    ("12-30 10:00:00.000  100  100 D Retrofit: <-- 404 http://10.0.2.2/x (31ms, unknown-length body)", True),
    ("12-30 10:00:00.000  100  100 D Nav: Home --> Settings", False),
    ("12-30 10:00:00.000  100  100 D Nav: open https://api.demo.test/ --> GET ready", False),
    ("12-30 10:00:00.000  100  100 D Web: loading https://api.demo.test/v1/me", False),
    ("12-30 10:00:00.000  100  100 D Cart: <-- 200 items left", False),
])
def test_only_logs_that_a_debug_setting_writes_are_debug_artifacts(line, found):
    assert any(re.search(p["regex"], line) for p in LOG_RULES) is found


def test_a_debug_library_in_the_package_is_shown_and_the_logs_of_other_libraries_are_not_counted(tmp_path):
    tool = grep(tmp_path, RESILIENCE, "RESILIENCE-13", {**java("  int a;"), "com/facebook/stetho/Stetho.java": "package com.facebook.stetho;\npublic class Stetho { }\n"})
    assert tool.status == "review" and "디버그 전용 라이브러리" in tool.summary, tool.summary
    other = grep(tmp_path, RESILIENCE, "RESILIENCE-13", {**java("  int a;"), "com/google/firebase/Fb.java": 'package com.google.firebase;\nclass Fb { void a() { Log.d("t", "m"); } }\n'})
    assert other.status == "pass" and other.data["support_only"] is True, other.summary
    own = grep(tmp_path, RESILIENCE, "RESILIENCE-13", java('  void a() { Log.d("t", "m"); }'))
    assert own.status == "review"


def test_the_absence_of_the_inspectable_selector_is_only_supporting_evidence(tmp_path):
    """Safari 의 웹 인스펙터를 여는 코드는 프레임워크나 원격 설정에도 있을 수 있다."""
    assert binstr(tmp_path, RESILIENCE, "RESILIENCE-16", ["Hello"]).status == "pass"
    assert check_params(item(RESILIENCE, "RESILIENCE-16"), "ios.binary_strings")["support_only"] is True               # 엔진이 이 행의 양호를 보조 근거로 낮춘다


# ---------------------------------------------------------------------------- 후킹 스크립트

AT = ["at com.example.demoapp.App.onCreate(App.java:12)"]
STRICT = "android.os.StrictMode"


@pytest.mark.skipif(hooks.droid.NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
@pytest.mark.parametrize("hook, args, tag, status", [
    (f"{STRICT}.setVmPolicy", [{"__obj__": {"toString": "[StrictMode.VmPolicy; mask=0]"}}], "strictmode-policy", "review"),
    (f"{STRICT}$VmPolicy$Builder.penaltyLog", [], "strictmode", "fail"),
    (f"{STRICT}.enableDefaults", [], "strictmode", "fail"),
], ids=["set-policy", "penalty-log", "enable-defaults"])
def test_only_calls_that_turn_reporting_on_are_debug_artifacts(tmp_path, hook, args, tag, status):
    """FileUriExposed 예외를 피하려는 setVmPolicy(new Builder().build()) 는 운영 앱에도 흔하고 검사를 끄는 쪽이다."""
    out = hooks.run(tmp_path, "strictmode_android", [{"hook": hook, "args": args, "bt": [f"at {hook}(Native Method)", *AT]}], warnings=1)       # attach 모드 안내
    assert hooks.tags(out) == [[tag]] and hooks.row(out, "strictmode_android", "RESILIENCE-13").status == status


FILES = "/data/user/0/com.example.demoapp/files/"


def picked(name: str, *opened: dict) -> list[dict]:
    """다른 앱이 고른 문서의 이름을 읽고, 그 이름으로 파일을 여는 흐름."""
    uri = {"__obj__": {"toString": "content://docs.demo.test/1"}}
    return [{"hook": "android.app.Activity.dispatchActivityResult", "args": ["who", 7, -1, hooks.droid.intent("content://docs.demo.test/1")]},
            {"hook": "android.content.ContentResolver.query", "args": [uri, ["_display_name"]], "ret": {"__obj__": {"hashCode": 7}}},
            {"hook": "android.database.CursorWrapper.getColumnIndex", "args": ["_display_name"], "ret": 0, "self": {"hashCode": 7}},
            {"hook": "android.database.CursorWrapper.getString", "args": [0], "ret": name, "self": {"hashCode": 7}}, *opened]


def write_to(path: str) -> dict:
    return {"hook": "java.io.FileOutputStream.$init", "args": [path]}


def built(path: str) -> dict:
    return {"hook": "java.io.File.$init", "args": [path]}


@pytest.mark.skipif(hooks.droid.NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
@pytest.mark.parametrize("name, opened, sink", [
    ("report..final.pdf", write_to(FILES + "report..final.pdf"), False), ("a.png", write_to(FILES + "img_a.png"), False),
    ("sub/a.png", write_to(FILES + "sub/a.png"), False), ("../../shared_prefs/x.xml", built(FILES + "in/../../shared_prefs/x.xml"), False),
    ("../../shared_prefs/x.xml", write_to(FILES + "in/../../shared_prefs/x.xml"), True), ("../a.png", write_to(FILES + "in/../a.png"), True),
    (FILES + "session.db", write_to(FILES + "session.db"), True),
], ids=["dots-in-the-name", "prefix", "sub-folder", "path-object-only", "two-up", "one-up", "whole-path"])
def test_a_written_file_outside_the_chosen_folder_is_the_only_path_traversal(tmp_path, name, opened, sink):
    out = hooks.run(tmp_path, "intent_results_android", picked(name, opened))
    last = hooks.events(out)[-1]
    assert last["api"].endswith("$init") and ("path-traversal-sink" in last["tags"]) is sink, last
    assert ("dotdot" in last["tags"]) is ("../" in name)
    assert hooks.row(out, "intent_results_android", "CODE-12").status == ("fail" if sink else "review")


# ---------------------------------------------------------------------------- 검증기

def load_validator():
    spec = importlib.util.spec_from_file_location("validate_checklist_certain", VALIDATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_validator_knows_the_new_parameters():
    vc = load_validator()

    def problems(iid: str, name: str, plugin: str, **change) -> list[str]:
        it = json.loads(json.dumps(item(name, iid)))
        for spec in it["checks"]:
            if spec["name"] == plugin:
                spec["params"] = {**spec["params"], **change}
        return vc.validate({"items": [it]}, part=True)

    assert problems("CODE-11", CODE, "source.grep") == [] and problems("CODE-03", CODE, "ios.bundle_inventory") == []
    assert problems("CODE-11", CODE, "source.grep", library_review="yes") and problems("CODE-11", CODE, "source.grep", mode="match_is_review", harmless=None)
    assert problems("CODE-03", CODE, "ios.bundle_inventory", min_sdk="26") and problems("CODE-03", CODE, "ios.bundle_inventory", min_sdk=0)
    assert problems("PRIVACY-04", PRIVACY, "ios.syslog_sensitive", evidence_only="on")
