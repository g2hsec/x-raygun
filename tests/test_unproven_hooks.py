"""근거 없는 양호의 회귀 시험 — 후킹 계층 (hook.observe·hook.probe·내장 관측 스크립트·HookService).

시험 이름의 번호(rh01 …, i1)는 점검 지적 번호다. 지적마다 '근거가 부족한 경우 → 확인필요 또는 보조 근거' 와 '근거가 충분한 경우 → 양호 유지' 를
함께 고정한다. 보조 근거(support_only) 행만으로는 항목이 양호가 되지 않는다 (집계는 xraygun/engine.py).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import json
import subprocess

import pytest
import yaml

from xraygun.checks import CheckContext, get_check
from xraygun.models import CheckItem, CheckSpec, Target
from tests import test_builtin_scripts_android as droid
from tests import test_builtin_scripts_ios as ios
from tests.fakes import FakeHooksService

OBSERVE, PROBE = get_check("hook.observe").fn, get_check("hook.probe").fn
SUPPORT = "support_only"
node_only = pytest.mark.skipif(droid.NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")
CHECKLIST = yaml.safe_load((ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml").read_text(encoding="utf-8"))
SPECS = {i["id"]: c.get("params") or {} for i in CHECKLIST["items"] for c in i.get("checks") or [] if c["name"] == "hook.observe"}
HOOKED = {"phase": "hooked", "hooked": 5, "failed": 0}
APP_LIB = "/data/app/~~demo==/com.example.demoapp-1/lib/arm64/"
APP_STACK = ["at com.example.demoapp.guard.Checks.run(Checks.java:20)"]
SDK_STACK = ["at com.google.firebase.crashlytics.internal.common.CommonUtils.isRooted(CommonUtils.java:200)"]


# ---------------------------------------------------------------------------- 도우미

def script(name: str, progress: dict | None = HOOKED, state: str = "loaded") -> dict:
    return {"name": name, "state": state, "progress": dict(progress) if progress else None}


def service(*scripts: dict, platform: str = "android", seconds: int = 300, other_event: bool = True, load_states: dict | None = None) -> FakeHooksService:
    """부착된 세션. other_event: 관계없는 스크립트의 앱 이벤트 1건 (앱이 살아 있다는 것 외에는 아무것도 말해 주지 않는다)."""
    svc = FakeHooksService(scripts=list(scripts), platform=platform, attached_seconds=seconds, load_states=load_states or {})
    if other_event:
        svc.add_event(script="other_script", api="demo.other", args=[], tags=[])
    return svc


def judge(svc, params: dict, item: str = "STORAGE-01", platform: str = "android", fn=OBSERVE):
    ctx = CheckContext(target=Target(platform=platform, package="com.example.demoapp", device="demo"),
                       item=CheckItem(id=item, group=item.split("-")[0], title=item), state={}, hooks=svc)
    return fn(ctx, dict(params))


def is_support(result) -> bool:
    return result.status == "pass" and result.data.get(SUPPORT) is True


def is_proof(result) -> bool:
    return result.status == "pass" and not result.data.get(SUPPORT)


def replay(sent: list[dict], name: str, item: str, platform: str, params: dict | None = None):
    """스크립트가 node 에서 보낸 메시지(마지막 progress·evidence)를 배포 체크리스트의 규칙으로 판정한다."""
    progress = [m for m in sent if m.get("kind") == "progress"][-1]
    svc = service(script(name, {k: progress[k] for k in ("phase", "hooked", "failed", "partial", "detail") if k in progress}), platform=platform)
    for m in sent:
        if m.get("kind") == "evidence":
            svc.add_event(script=name, api=m["api"], args=m.get("args") or [], ret=m.get("ret"), tags=m.get("tags") or [], items=m.get("items") or [])
    return judge(svc, {**SPECS[item], "scripts": [name], **(params or {})}, item, platform)


def droid_run(tmp_path: Path, name: str, calls: list[dict] | None = None, **kw) -> list[dict]:
    return droid.run_with_stubs(tmp_path, name, calls or [], mask="off", **kw)


def ios_run(tmp_path: Path, name: str, run: str = "", cfg: str = "return {};", wait: float = 1.0, **params) -> list[dict]:
    sent = ios.run_in_node(tmp_path, name, dict(stage="late", wait=wait, run=run, cfg=cfg, params=params), "off")
    assert not [m for m in sent if m.get("stub")], sent
    return sent


def coverage(sent: list[dict]) -> tuple[bool, str]:
    last = [m for m in sent if m.get("kind") == "progress"][-1]
    assert last["phase"] == "hooked", last
    return last.get("partial") is True, str(last.get("detail") or "")


def tags_of(sent: list[dict]) -> list[list[str]]:
    return [m["tags"] for m in sent if m.get("kind") == "evidence"]


ABSENT_PASS = {"scripts": ["storage_writes_android"], "fail_tags": ["plaintext-sensitive"], "other_status": "ignore", "absent_status": "pass"}


# ---------------------------------------------------------------------------- RH-01: 미관측에서 나온 양호

@pytest.mark.parametrize("item", sorted(i for i, p in SPECS.items() if p.get("absent_status") == "pass"))
def test_rh01_absence_is_only_supporting_evidence_in_every_shipped_row(item):
    """기능을 수행하지 않아도 관계없는 이벤트 1건과 120초면 '미관측' 이 된다 → 모든 배포 행에서 보조 근거까지만."""
    params = SPECS[item]
    platform = "ios" if all(s.endswith("_ios") for s in params["scripts"]) else "android"
    names = [s for s in params["scripts"] if s.endswith("_" + platform)]
    result = judge(service(*(script(n) for n in names), platform=platform), params, item, platform)
    assert is_support(result) or (params.get("evidence_only") and result.status == "review"), (item, result.status, result.data)


def test_rh01_a_presence_row_that_saw_the_logic_stays_a_real_pass():
    svc = service(script("root_detection_android"))
    svc.add_event(script="root_detection_android", api="java.io.File.exists", args=["/system/xbin/su"], tags=["root-check", "root-check-file"], items=["RESILIENCE-01"])
    assert is_proof(judge(svc, SPECS["RESILIENCE-01"], "RESILIENCE-01"))


def test_rh01_a_script_verdict_stays_a_real_pass():
    """사용자 스크립트가 스스로 내린 양호 판정은 규칙의 미관측이 아니다."""
    svc = service(script("my_check"))
    svc.set_verdict("my_check", "STORAGE-01", "pass", "저장 경로 전수 확인 → 이상 없음")
    assert is_proof(judge(svc, {"scripts": ["my_check"], "absent_status": "pass"}))


# ---------------------------------------------------------------------------- RH-02: 적용되지 않은 스크립트

@pytest.mark.parametrize("state, label", [("error", "오류"), ("loading", "로드 중"), ("pending", "대기"), ("unloaded", "해제"), ("disabled", "비활성")])
def test_rh02_one_script_that_is_not_loaded_blocks_the_absence(state, label):
    """저장 스크립트가 죽어 있어도 키체인 스크립트만 올라와 있으면 양호가 되던 결함: 이름과 상태를 밝히고 확인필요."""
    params = {**ABSENT_PASS, "scripts": ["storage_writes_ios", "keychain_access_ios"]}
    svc = service(script("storage_writes_ios", None, state), script("keychain_access_ios"), platform="ios", load_states={"storage_writes_ios": state})
    result = judge(svc, params, platform="ios")
    assert result.status == "review" and "storage_writes_ios" in result.summary and label in result.summary, result.summary


def test_rh02_a_script_that_never_reported_its_hooks_blocks_the_absence():
    params = {**ABSENT_PASS, "scripts": ["storage_writes_ios", "keychain_access_ios"]}
    silent = judge(service(script("storage_writes_ios", None), script("keychain_access_ios"), platform="ios"), params, platform="ios")
    assert silent.status == "review" and "storage_writes_ios" in silent.summary, silent.summary
    assert is_support(judge(service(script("storage_writes_ios"), script("keychain_access_ios"), platform="ios"), params, platform="ios"))


# ---------------------------------------------------------------------------- RH-03: 일부 훅을 걸지 못한 스크립트

def test_rh03_a_partial_report_is_named_in_the_evidence_and_blocks_the_absence():
    partial = {**HOOKED, "partial": True, "detail": "훅 미적용: SharedPreferencesImpl$EditorImpl.putString"}
    result = judge(service(script("storage_writes_android", partial)), ABSENT_PASS)
    assert result.status == "review" and "EditorImpl.putString" in result.summary + "\n".join(result.evidence)
    assert is_support(judge(service(script("storage_writes_android", {**HOOKED, "failed": 2})), ABSENT_PASS))       # 선택 대상의 실패는 범위를 줄이지 않는다


@node_only
@pytest.mark.parametrize("name, item, lost", [
    ("storage_writes_android", "STORAGE-01", "android.database.sqlite.SQLiteDatabase.execSQL"),
    ("crypto_params_android", "CRYPTO-01", "javax.crypto.Cipher.getInstance"),
    ("logging_android", "STORAGE-07", "android.util.Log.d"),
    ("clipboard_android", "PLATFORM-03", "android.content.ClipboardManager.setPrimaryClip"),
])
def test_rh03_android_scripts_report_the_targets_they_could_not_hook(tmp_path, name, item, lost):
    """progress.failed 는 판정에 쓰이지 않아 훅 하나 없이 '미관측 → 양호' 가 되던 결함."""
    whole = droid_run(tmp_path, name)
    assert coverage(whole) == (False, "") and is_support(replay(whole, name, item, "android"))
    partial, detail = coverage(droid_run(tmp_path, name, missing=[lost]))
    assert partial and lost.rsplit(".", 1)[1] in detail, detail
    assert replay(droid_run(tmp_path, name, missing=[lost]), name, item, "android").status == "review"


@node_only
def test_rh03_optional_android_libraries_do_not_make_every_run_partial(tmp_path):
    """앱이 쓰지 않는 라이브러리와 OS 버전에 따라 없는 클래스는 부분 관측의 이유가 아니다."""
    optional = ["androidx.security.crypto.EncryptedSharedPreferences$Editor", "androidx.security.crypto.EncryptedSharedPreferences"]
    assert coverage(droid_run(tmp_path, "storage_writes_android", missing=optional)) == (False, "")
    assert coverage(droid_run(tmp_path, "biometric_android", missing=["androidx.biometric.BiometricPrompt"])) == (False, "")


@node_only
@pytest.mark.parametrize("name, cfg, lost", [
    ("storage_writes_ios", 'return { missingClasses: { NSUserDefaults: true, MMKV: true, WCTDatabase: true } };', "NSUserDefaults"),
    ("storage_writes_ios", 'return { missingSelectors: { "NSUserDefaults|- setObject:forKey:": true }, missingClasses: { MMKV: true, WCTDatabase: true } };', "setObject:forKey:"),
    ("storage_writes_ios", 'return { nullExports: { open: true }, missingClasses: { MMKV: true, WCTDatabase: true } };', "open"),
    ("crypto_params_ios", "return { nullExports: { CCCrypt: true } };", "CCCrypt"),
    ("backup_eligible_ios", 'return { missingClasses: { NSUserDefaults: true } };', "NSUserDefaults"),
    ("keychain_access_ios", "return { nullExports: { SecItemUpdate: true } };", "SecItemUpdate"),
])
def test_rh03_ios_scripts_report_missing_classes_selectors_and_exports(tmp_path, name, cfg, lost):
    """iOS 스크립트는 클래스·셀렉터·C 함수가 없어도 failed 0 으로 보고했다."""
    partial, detail = coverage(ios_run(tmp_path, name, cfg=cfg, wait=40))
    assert partial and lost in detail, detail


@node_only
@pytest.mark.parametrize("name", ["storage_writes_ios", "crypto_params_ios", "backup_eligible_ios", "keychain_access_ios", "random_ios", "deeplink_ios"])
def test_rh03_a_complete_ios_run_is_not_partial(tmp_path, name):
    assert coverage(ios_run(tmp_path, name, cfg="return { missingClasses: { MMKV: true, WCTDatabase: true } };", wait=40)) == (False, "")


# ---------------------------------------------------------------------------- RH-04: 앱이 계속 종료되는 세션

def patched(svc: FakeHooksService, *, terminations: list[dict] | None = None, spans: dict[str, tuple[int, int]] | None = None) -> FakeHooksService:
    """실제 서비스의 종료 기록(terminations)과 스크립트별 관측 시간(observing_s 지금, observed_s 최장)을 덧붙인다."""
    status, scripts = svc.status, svc.scripts
    svc.status = lambda: {**status(), "terminations": list(terminations or [])}
    svc.scripts = lambda: [{**s, **({"observing_s": spans[s["name"]][0], "observed_s": spans[s["name"]][1]} if spans and s["name"] in spans else {})} for s in scripts()]
    return svc


def test_rh04_short_fragments_do_not_add_up_to_an_observation():
    """부착 12초마다 종료되는 앱: 합계 300초여도 끊김 없이 본 시간은 12초 → 확인필요, 종료 횟수 표시."""
    deaths = [{"seconds": 12.0, "probe": False}] * 13
    svc = patched(service(script("storage_writes_android")), terminations=deaths, spans={"storage_writes_android": (3, 12)})
    result = judge(svc, ABSENT_PASS)
    assert result.status == "review" and "13회" in result.summary and "12초" in result.summary, result.summary


def test_rh04_a_late_loaded_script_counts_only_its_own_time():
    svc = patched(service(script("storage_writes_android")), spans={"storage_writes_android": (20, 20)})
    result = judge(svc, ABSENT_PASS)
    assert result.status == "review" and "20초" in result.summary, result.summary


def test_rh04_one_uninterrupted_span_is_enough():
    svc = patched(service(script("storage_writes_android")), terminations=[{"seconds": 150.0, "probe": False}], spans={"storage_writes_android": (140, 150)})
    assert is_support(judge(svc, ABSENT_PASS))


@pytest.mark.parametrize("crashing", [True, False])
def test_rh04_the_real_service_reports_the_longest_uninterrupted_span(tmp_path, crashing):
    """실제 HookService(가짜 드라이버·가상 시간): 7초마다 종료 → 합계가 기준 20초를 넘겨도 확인필요, 끊김 없는 22초 → 보조 근거."""
    from tests import test_hooks_service as sv
    for name in ("storage_a", "other_c"):
        sv.write_script(tmp_path, name, mode="observe", platforms="android")
    progress = {"schema": sv.P.SCHEMA, "kind": "progress", "script": "storage_a", "seq": 2, "ts": 1, "tid": 1, "phase": "hooked", "hooked": 29, "failed": 0}
    steps = [("message", "storage_a", sv.hello("storage_a"), None, 0.1), ("message", "storage_a", progress, None, 0.2),
             ("message", "other_c", sv.evidence("other_c", api="android.util.Log.d", tags=["log"]), None, 0.5)]
    steps += [("detach", "process-terminated", None, 7.0)] * 4 if crashing else []

    async def main():
        h = await sv.Harness(tmp_path, steps, cfg={"reconnect_delay": 1}).start(1.0)
        for _ in range(60):
            await h.vt.advance(1.0)
            if h.svc.attached_seconds() >= 22 and h.svc.status()["state"] == "attached" and h.script("storage_a").state == "loaded":
                break
        if crashing:                                                       # 가짜 드라이버는 첫 로드에서만 메시지를 보낸다 → 지금 인스턴스의 결과 재현
            h.drv.fire_message(h.drv.scripts["storage_a"], {"type": "send", "payload": progress}, None)
            await h.vt.advance(0.5)
        params = {**ABSENT_PASS, "scripts": ["storage_a"], "min_session_seconds": 20}
        item = CheckItem(id="STORAGE-01", group="STORAGE", title="t", checks=[CheckSpec("hook.observe", params)])
        assert h.svc.attached_seconds() >= 20, h.svc.status()
        result = await asyncio.to_thread(OBSERVE, CheckContext(target=h.target, item=item, state={}, hooks=h.svc), params)
        await h.stop()
        return result

    result = asyncio.run(main())
    assert (result.status == "review" and "종료" in result.summary) if crashing else is_support(result), result.summary


@pytest.mark.parametrize("progress, shown", [
    ({**HOOKED, "partial": True, "detail": "관측 불가 구현: LAContext(늦은 로드)"}, "LAContext(늦은 로드)"),
    ({"phase": "unsupported", "detail": "대상 API 미발견"}, "대상 API 미발견"),
    (None, "적용 결과 미수신"),
], ids=["부분 관측", "대상 없음", "결과 미수신"])
def test_rh03_rh04_a_long_session_names_the_coverage_reason_instead_of_waiting(progress, shown):
    """absent_status: review 행이 600초 세션에도 '관찰 0초 → 세션 지속 후 재평가' 라고만 해, 기다려도 바뀌지 않는 사유(관측 범위)가 가려지던 결함."""
    params = {**SPECS["CRYPTO-13"], "scripts": ["screen_lock_android"]}
    result = judge(patched(service(script("screen_lock_android", progress), seconds=600), spans={"screen_lock_android": (0, 0)}), params, "CRYPTO-13")
    assert result.status == "review" and shown in result.summary and "세션 지속" not in result.summary, result.summary
    early = judge(patched(service(script("screen_lock_android", progress), seconds=30), spans={"screen_lock_android": (0, 0)}), params, "CRYPTO-13")
    assert early.status == "review" and "세션 지속 후 재평가" in early.summary, early.summary          # 아직 짧은 세션은 기다리는 것이 맞다


# ---------------------------------------------------------------------------- RH-05·RH-07: Android 의 앱 포함 저장 라이브러리

@node_only
@pytest.mark.parametrize("library", ["libsqlcipher.so", "libsqliteJni.so", "libmmkv.so", "librealm-jni.so", "libflutter.so", "libreactnative.so"])
def test_rh05_rh07_a_bundled_storage_library_makes_the_observation_partial(tmp_path, library):
    """앱에 포함된 SQLite·SQLCipher(RH-05), mmap 으로 기록하는 MMKV(RH-07) 등은 프레임워크 훅에 나타나지 않는다."""
    sent = droid_run(tmp_path, "storage_writes_android", modules=[{"name": library, "path": APP_LIB + library}])
    partial, detail = coverage(sent)
    assert partial and library in detail, detail
    assert replay(sent, "storage_writes_android", "STORAGE-01", "android").status == "review"


@node_only
def test_rh05_rh07_system_and_foreign_libraries_do_not_count(tmp_path):
    modules = [{"name": "libsqlite.so", "path": "/system/lib64/libsqlite.so"}, {"name": "libmmkv.so", "path": "/data/app/~~x==/com.vendor.other-1/lib/arm64/libmmkv.so"},
               {"name": "libdemo.so", "path": APP_LIB + "libdemo.so"}]
    sent = droid_run(tmp_path, "storage_writes_android", modules=modules)
    assert coverage(sent) == (False, "") and is_support(replay(sent, "storage_writes_android", "STORAGE-01", "android"))


# ---------------------------------------------------------------------------- RH-09·RH-17: iOS 의 앱 포함·늦은 라이브러리, 관측 불가 암호 구현

def ios_modules(*entries: str, late: str = "") -> str:
    """Process.enumerateModules 를 바꾸는 cfg. entries: JS 객체, late: 5초 뒤에 나타나는 객체. 심볼 주소는 모듈 범위 안(base 0x5000000)."""
    first = ", ".join(entries)
    return """
const own = function (names) { return function (n) { return names.indexOf(n) >= 0 ? ptr(0x5000100) : null; }; };
const APPDIR = "/private/var/containers/Bundle/Application/DEMO-APP/DemoApp.app/";
const mod = function (name, path, names, imports) { return { name: name, path: path, base: ptr(0x5000000), size: 0x1000, findExportByName: own(names || []),
  enumerateImports: function () { return imports || []; }, enumerateExports: function () { return (names || []).map(function (n) { return { name: n, type: "function", address: ptr(0x5000100) }; }); } }; };
const list = [%s]; const t0 = Date.now();
Process.enumerateModules = function () { return Date.now() - t0 > 5000 ? list.concat([%s]) : list; };
return { missingClasses: { MMKV: true, WCTDatabase: true } };
""" % (first, late)


CIPHER_LIB = 'mod("SQLCipher", APPDIR + "Frameworks/SQLCipher.framework/SQLCipher", ["sqlite3_open_v2", "sqlite3_key"])'
SYSTEM_SQLITE = 'mod("libsqlite3.dylib", "/usr/lib/libsqlite3.dylib", ["sqlite3_open_v2"])'


@node_only
@pytest.mark.parametrize("late", [False, True])
def test_rh09_an_embedded_or_late_sqlite_makes_the_observation_partial(tmp_path, late):
    """훅은 시스템 libsqlite3 의 것이다: 앱에 포함된 SQLCipher 와 나중에 올라온 사본의 호출은 보이지 않는다."""
    cfg = ios_modules(SYSTEM_SQLITE, late=CIPHER_LIB) if late else ios_modules(SYSTEM_SQLITE, CIPHER_LIB)
    sent = ios_run(tmp_path, "storage_writes_ios", cfg=cfg, wait=40)
    partial, detail = coverage(sent)
    assert partial and "SQLCipher" in detail, detail
    assert replay(sent, "storage_writes_ios", "STORAGE-01", "ios").status == "review"


@node_only
def test_rh09_the_system_sqlite_alone_is_fully_observed(tmp_path):
    sent = ios_run(tmp_path, "storage_writes_ios", cfg=ios_modules(SYSTEM_SQLITE), wait=40)
    assert coverage(sent) == (False, "") and is_support(replay(sent, "storage_writes_ios", "STORAGE-01", "ios"))


@node_only
@pytest.mark.parametrize("library", ["libcrypto.so", "libssl.so", "libsodium.so", "libmbedcrypto.so", "libflutter.so"])
def test_rh17_android_native_crypto_makes_the_observation_partial(tmp_path, library):
    """JCA 훅은 앱에 포함된 OpenSSL·BoringSSL·libsodium·Dart 암호를 보지 못한다."""
    sent = droid_run(tmp_path, "crypto_params_android", modules=[{"name": library, "path": APP_LIB + library}])
    partial, detail = coverage(sent)
    assert partial and library in detail, detail
    for item in ("CRYPTO-01", "CRYPTO-02", "CRYPTO-03"):
        assert replay(sent, "crypto_params_android", item, "android").status == "review", item


@node_only
def test_rh17_android_system_crypto_does_not_count(tmp_path):
    modules = [{"name": "libcrypto.so", "path": "/apex/com.android.conscrypt/lib64/libcrypto.so"}, {"name": "libssl.so", "path": "/system/lib64/libssl.so"}]
    sent = droid_run(tmp_path, "crypto_params_android", modules=modules)
    assert coverage(sent) == (False, "") and is_support(replay(sent, "crypto_params_android", "CRYPTO-01", "android"))


@node_only
@pytest.mark.parametrize("module, shown", [
    ('mod("DemoApp", APPDIR + "DemoApp", [], [{ name: "x", module: "/System/Library/Frameworks/CryptoKit.framework/CryptoKit" }])', "CryptoKit"),
    ('mod("OpenSSL", APPDIR + "Frameworks/OpenSSL.framework/OpenSSL", ["EVP_EncryptInit_ex"])', "OpenSSL"),
    ('mod("Sodium", APPDIR + "Frameworks/Sodium.framework/Sodium", ["crypto_secretbox_easy"])', "Sodium"),
])
def test_rh17_ios_cryptokit_and_bundled_crypto_make_the_observation_partial(tmp_path, module, shown):
    """안내 로그만 남기고 partial 을 알리지 않아 '런타임 대칭 암호 미사용 추정' 으로 양호가 되던 결함."""
    sent = ios_run(tmp_path, "crypto_params_ios", cfg=ios_modules(module), wait=40)
    partial, detail = coverage(sent)
    assert partial and shown in detail, detail
    assert replay(sent, "crypto_params_ios", "CRYPTO-01", "ios").status == "review"


@node_only
def test_rh17_ios_app_without_other_crypto_is_fully_observed(tmp_path):
    sent = ios_run(tmp_path, "crypto_params_ios", cfg=ios_modules('mod("DemoApp", APPDIR + "DemoApp", [], [{ name: "x", module: "/usr/lib/libSystem.B.dylib" }])'), wait=40)
    assert coverage(sent) == (False, "") and is_support(replay(sent, "crypto_params_ios", "CRYPTO-01", "ios"))


# ---------------------------------------------------------------------------- RH-13·RH-14: iOS 의 다른 저장 경로

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"      # 지어낸 값


@node_only
@pytest.mark.parametrize("call", [
    '__c("CFPreferencesSetAppValue", ["auth_token", "%s", "com.example.demoapp"], 0);' % JWT,
    '__c("CFPreferencesSetValue", ["auth_token", "%s", "com.example.demoapp", "kCFPreferencesCurrentUser", "kCFPreferencesAnyHost"], 0);' % JWT,
    '__objc("NSUserDefaults", "- setPersistentDomain:forName:", {cls: "NSUserDefaults"}, [{cls: "NSDictionary", dict: {auth_token: "%s"}}, "com.example.demoapp"], 0);' % JWT,
])
def test_rh13_other_preference_paths_are_observed(tmp_path, call):
    """CFPreferences*·setPersistentDomain 으로 저장한 토큰은 이벤트가 없어 '미관측 → 양호' 였다 → 직접 저장과 같은 취약 판정."""
    sent = ios_run(tmp_path, "storage_writes_ios", "__run(function () { %s });" % call)
    assert any("plaintext-sensitive" in t for t in tags_of(sent)), tags_of(sent)
    assert replay(sent, "storage_writes_ios", "STORAGE-01", "ios").status == "fail"


@node_only
def test_rh13_harmless_preferences_are_not_called_a_secret(tmp_path):
    sent = ios_run(tmp_path, "storage_writes_ios", '__run(function () { __c("CFPreferencesSetAppValue", ["theme", "dark", "com.example.demoapp"], 0); });')
    assert tags_of(sent) and not any("plaintext-sensitive" in t for t in tags_of(sent))


DOMAIN_WRITES = ['__objc("NSUserDefaults", "- setPersistentDomain:forName:", {cls: "NSUserDefaults"}, [%s, "com.example.demoapp"], 0);',
                 '__c("CFPreferencesSetMultiple", [%s, null, "com.example.demoapp", "kCFPreferencesCurrentUser", "kCFPreferencesAnyHost"], 0);']


@node_only
@pytest.mark.parametrize("write", DOMAIN_WRITES, ids=["setPersistentDomain", "CFPreferencesSetMultiple"])
def test_rh13_a_domain_write_is_judged_key_by_key(tmp_path, write):
    """사전 설명 전체에 자유 텍스트 규칙을 적용해 sessionCount·tokenEndpoint 만 있어도 취약으로 보던 결함: 키별 기록과 같은 규칙으로 판정한다."""
    def run(entries: dict) -> list[dict]:
        return ios_run(tmp_path, "storage_writes_ios", "__run(function () { %s });" % (write % ('{cls: "__NSDictionaryI", dict: %s}' % json.dumps(entries))))
    harmless = {"sessionCount": "5", "tokenEndpoint": "https://api.example.com/oauth2/token", "theme": "dark"}
    sent = run(harmless)
    assert len(tags_of(sent)) == 3 and not any("plaintext-sensitive" in t for t in tags_of(sent)), tags_of(sent)
    assert replay(sent, "storage_writes_ios", "STORAGE-01", "ios").status == "review"
    sent = run({**{f"flag_{i}": "on" for i in range(30)}, "auth_token": JWT})                              # 빈도 제한에 걸려도 비밀 값은 남는다
    assert any("plaintext-sensitive" in t for t in tags_of(sent))
    assert replay(sent, "storage_writes_ios", "STORAGE-01", "ios").status == "fail"


@node_only
def test_rh14_replace_item_is_visible(tmp_path):
    """replaceItemAtURL 로 바꿔 넣은 파일은 이벤트가 없었다 → 파일 기록 이벤트, 항목은 확인필요."""
    call = ('__objc("NSFileManager", "- replaceItemAtURL:withItemAtURL:backupItemName:options:resultingItemURL:error:", {cls: "NSFileManager"}, '
            '[{cls: "NSURL", url: "file://" + __HOME + "/Documents/access_token.txt"}, {cls: "NSURL", url: "file://" + __HOME + "/tmp/new.txt"}, null, 0, null, null], 1);')
    sent = ios_run(tmp_path, "storage_writes_ios", "__run(function () { %s });" % call)
    assert any("file-write" in t for t in tags_of(sent)), sent
    assert replay(sent, "storage_writes_ios", "STORAGE-01", "ios").status in ("review", "fail")


# ---------------------------------------------------------------------------- RH-16: 양호 사례 몇 건과 키체인 접근성

@pytest.mark.parametrize("item, tag", [("STORAGE-05", "this-device-only"), ("CRYPTO-08", "secure-random")])
def test_rh16_good_examples_are_only_supporting_evidence(item, tag):
    """pass_tags 는 '좋은 호출을 하나 보았다' 는 뜻이다: 보지 못한 나머지 호출을 대신하지 않는다."""
    params = SPECS[item]
    platform = "ios" if any(s.endswith("_ios") for s in params["scripts"]) and item == "STORAGE-05" else "android"
    name = next(s for s in params["scripts"] if s.endswith("_" + platform))
    assert tag in params["pass_tags"], params["pass_tags"]
    names = [s for s in params["scripts"] if s.endswith("_" + platform)]
    svc = service(*(script(n) for n in names), platform=platform)
    svc.add_event(script=name, api="demo.api", args=[], tags=[tag], items=[item])
    assert is_support(judge(svc, params, item, platform))
    broken = service(*(script(n, {**HOOKED, "partial": True, "detail": "훅 미적용: demo"}) for n in names), platform=platform)
    broken.add_event(script=name, api="demo.api", args=[], tags=[tag], items=[item])
    assert judge(broken, params, item, platform).status == "review"                      # 일부만 보고 있으면 보조 근거도 아니다


GOOD_ADD = '__c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.session", acct: "main", pdmn: "aku"}}, null], %d);'


def keychain(tmp_path: Path, *calls: str):
    sent = ios_run(tmp_path, "keychain_access_ios", "__run(function () { %s });" % " ".join(calls))
    return sent, replay(sent, "keychain_access_ios", "STORAGE-05", "ios")


@node_only
def test_rh16_a_failed_keychain_add_is_not_a_good_example(tmp_path):
    sent, result = keychain(tmp_path, GOOD_ADD % -25299)                                 # errSecDuplicateItem: 이미 있는 항목의 클래스는 모른다
    assert tags_of(sent) and not any("this-device-only" in t for t in tags_of(sent)) and result.status == "review", result.summary
    sent, result = keychain(tmp_path, GOOD_ADD % 0)
    assert any("this-device-only" in t for t in tags_of(sent)) and is_support(result), result.summary


@node_only
@pytest.mark.parametrize("call", [
    '__c("SecItemUpdate", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.legacy", acct: "old"}}, {cls: "NSDictionary", dict: {v_Data: {cls: "NSData", text: "x"}}}], 0);',
    '__c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.acl", acct: "a", accc: {cls: "SecAccessControl"}}}, null], 0);',
    '__c("SecItemCopyMatching", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.legacy", acct: "old"}}, null], 0);',
], ids=["클래스 없는 갱신", "접근 제어만 있는 추가", "이전 항목 읽기"])
def test_rh16_keychain_calls_with_an_unknown_class_lead_to_review(tmp_path, call):
    """좋은 추가 1건이 있어도 보호 클래스를 알 수 없는 항목이 보이면 양호가 아니다 (이전에는 other_status ignore 로 버려졌다).
    보지 못한 약점(ThisDeviceOnly 미적용 …)을 관측한 것처럼 적지 않고 '미확인' 으로 적는다."""
    _sent, result = keychain(tmp_path, GOOD_ADD % 0, call)
    assert result.status == "review" and "미확인" in result.summary and "ThisDeviceOnly 미적용" not in result.summary, result.summary


@node_only
def test_rh16_a_seen_weakness_is_still_named_and_counted_without_the_unknown_items(tmp_path):
    weak = '__c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.weak", acct: "w", pdmn: "ak"}}, null], 0);'
    unknown = '__c("SecItemCopyMatching", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.legacy", acct: "old"}}, null], 0);'
    _sent, result = keychain(tmp_path, weak, unknown)
    assert result.status == "review" and "ThisDeviceOnly 미적용" in result.summary and " 1건" in result.summary, result.summary


@node_only
@pytest.mark.parametrize("last, status", [("akpu", "pass"), ("unknown", "review")])
def test_rh16_the_access_control_class_is_the_one_of_the_last_object_at_the_address(tmp_path, last, status):
    """접근 제어 객체의 주소가 다시 쓰이면 이전 객체의 보호 클래스를 이어받지 않는다."""
    create = '__c("SecAccessControlCreateWithFlags", [null, "%s", 1, null], acl);'
    add = '__c("SecItemAdd", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.acl", acct: "a", accc: acl}}, null], 0);'
    _sent, result = keychain(tmp_path, 'const acl = {cls: "SecAccessControl"};', GOOD_ADD % 0, create % "akpu", create % last, add)
    assert result.status == status, result.summary


@node_only
def test_rh16_reading_and_updating_the_item_added_in_this_session_keeps_the_pass(tmp_path):
    query = '{cls: "NSDictionary", dict: {class: "genp", svce: "demo.session", acct: "main"}}'
    _sent, result = keychain(tmp_path, GOOD_ADD % 0, '__c("SecItemCopyMatching", [%s, null], 0);' % query,
                             '__c("SecItemUpdate", [%s, {cls: "NSDictionary", dict: {v_Data: {cls: "NSData", text: "y"}}}], 0);' % query,
                             '__c("SecItemCopyMatching", [{cls: "NSDictionary", dict: {class: "genp", svce: "demo.none"}}, null], -25300);')   # 없는 항목 조회
    assert is_support(result), result.summary


# ---------------------------------------------------------------------------- I1: 백업 대상 파일

BACKUP_CFG = """
const EX = globalThis.__EX = { value: 1 };
return { classMethods: { NSURL: { fileURLWithPath_: function (p) {
  return { cls: "NSURL", url: "file://" + p, m: { getResourceValue_forKey_error_: function (out) { out.writePointer(__obj({ cls: "__NSCFBoolean", num: EX.value })); return 1; } } }; } } } };
"""
WRITE = '__objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: "plain"}, [%s, 1], 1);'
EXCLUDE = '__objc("NSURL", "- setResourceValue:forKey:error:", {cls: "NSURL", url: "file://" + __HOME + "/Documents/data.db"}, [{cls: "__NSCFBoolean", num: 1}, "NSURLIsExcludedFromBackupKey", null], 1);'


def backup(tmp_path: Path, run: str, wait: float = 6.0):
    sent = ios_run(tmp_path, "backup_eligible_ios", run, cfg=BACKUP_CFG, wait=wait, settle_ms=100)
    return sent, replay(sent, "backup_eligible_ios", "STORAGE-09", "ios")


@node_only
def test_i1_an_app_group_file_is_backup_eligible(tmp_path):
    path = '"/private/var/mobile/Containers/Shared/AppGroup/DEMO-GROUP/%s"'
    sent, result = backup(tmp_path, "__run(function () { __EX.value = 0; %s });" % (WRITE % (path % "store.json")))
    assert any("backup-eligible" in t for t in tags_of(sent)) and result.status in ("review", "fail"), sent
    sent, _result = backup(tmp_path, "__run(function () { __EX.value = 0; %s });" % (WRITE % (path % "Library/Caches/tmp.json")))
    assert tags_of(sent) == []                                                          # 캐시 디렉터리는 공유 컨테이너에서도 백업되지 않는다


@node_only
def test_i1_user_defaults_are_backup_eligible(tmp_path):
    """Library/Preferences 의 plist 는 cfprefsd 가 대신 기록해 파일 훅에 나타나지 않는다."""
    call = '__objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, ["%s", "%s"]);'
    sent, result = backup(tmp_path, "__run(function () { %s });" % (call % ("v", "last_screen")))
    assert any("backup-eligible" in t for t in tags_of(sent)) and result.status in ("review", "fail"), sent
    sent, _result = backup(tmp_path, "__run(function () { %s });" % (call % ("v", "AppleLanguages")))
    assert tags_of(sent) == []                                                          # 시스템 프레임워크의 키


@node_only
def test_i1_a_file_recreated_after_the_exclusion_is_checked_again(tmp_path):
    """제외 속성을 30초 동안 기억해, 속성 없이 다시 만들어진 파일도 '제외됨' 으로 보고하던 결함."""
    path = '__HOME + "/Documents/data.db"'
    run = "__run(function () { %s %s }); __later(1500, function () { __EX.value = 0; %s });" % (WRITE % path, EXCLUDE, WRITE % path)
    sent, result = backup(tmp_path, run)
    assert any("excluded" in t for t in tags_of(sent)) and any("backup-eligible" in t for t in tags_of(sent)), sent
    assert result.status in ("review", "fail"), result.summary
    kept = "__run(function () { %s %s }); __later(1500, function () { %s });" % (WRITE % path, EXCLUDE, WRITE % path)
    sent, result = backup(tmp_path, kept)
    assert not any("backup-eligible" in t for t in tags_of(sent)) and is_support(result), (sent, result.summary)


# ---------------------------------------------------------------------------- hook.probe

PROBE_ITEM = "RESILIENCE-10"


def probe_result(terminations: int, others: tuple[int, ...] = (), crash: str | None = None, **signals):
    """프로브를 적용한 세션의 판정. terminations: 프로브 유예 안에서 앱이 종료된 횟수 (서비스의 종료 기록), others: 프로브 없이 종료된 구간(초),
    crash: 프로브 종료 때의 크래시 요약."""
    svc = FakeHooksService(scripts=[{"name": "hook_detection_probe_android", "mode": "probe", "progress": dict(HOOKED)}], attached_seconds=40)
    asyncio.run(svc.command("probe"))
    svc.set_signal(**signals)
    ends = [{"seconds": s, "probe": False, "crash": None} for s in others] + [{"seconds": 30.0, "probe": True, "crash": crash}] * terminations
    return judge(patched(svc, terminations=ends), {}, PROBE_ITEM, fn=PROBE)


KILLED = {"probe_outcome": "terminated", "probe_loaded_at": "2026-01-01T00:00:00+09:00",
          "last_detach": {"reason": "process-terminated", "crash_summary": None, "ts": "2026-01-01T00:00:03+09:00"}}


def test_probe_one_exit_is_supporting_and_a_reproduced_exit_is_proof():
    """프로브 적용 직후 종료 1회는 스크립트 충돌·우연한 크래시와 구분되지 않는다; 다시 적용해도 종료되면 방어 대응으로 확정."""
    once, twice = probe_result(1, **KILLED), probe_result(2, **KILLED)
    assert is_support(once) and any("재현 여부 확인" in line for line in once.evidence), once.evidence
    assert is_proof(twice), twice.data


def test_probe_an_exit_right_after_the_attach_is_supporting_evidence():
    """프로브 전에 부착 직후 종료된 것도 원인을 모른다 (훅 충돌일 수 있다)."""
    assert is_support(probe_result(0, startup_terminated=True))


def killed(crash: str | None) -> dict:
    return {**KILLED, "last_detach": {**KILLED["last_detach"], "crash_summary": crash}}


def test_probe_an_app_that_also_dies_without_the_probe_is_review():
    """프로브 없이도 7~9초마다 종료되는 앱: 프로브 유예 안의 종료 2회는 우연히 겹친 것일 수 있다."""
    result = probe_result(2, others=(7, 9, 8, 8), **KILLED)
    assert result.status == "review" and "프로브 없이도" in result.summary and "4회" in result.summary, result.summary
    assert probe_result(1, others=(7,), **KILLED).status == "review"
    assert is_proof(probe_result(2, others=(600,), **KILLED))                          # 훨씬 오래 살아 있던 구간의 종료(수동 종료 등)는 비교 대상이 아니다


@pytest.mark.parametrize("crash", ["SIGSEGV SEGV_MAPERR at 0x18 in frida-agent-64.so (gum_interceptor)", "Bad access due to invalid address", "SIGABRT",
                                   "java.lang.NullPointerException: demo"])
def test_probe_a_reproduced_crash_is_not_a_defence(crash):
    """훅 충돌은 다시 적용해도 똑같이 재현된다: 크래시로 끝난 종료는 몇 번 반복돼도 방어 대응의 근거가 아니다."""
    for result in (probe_result(2, **killed(crash)), probe_result(1, **killed(crash)), probe_result(2, crash=crash, **KILLED),
                   probe_result(0, startup_terminated=True, last_detach=killed(crash)["last_detach"])):
        assert result.status == "review" and "크래시" in result.summary and "구분 불가" in result.summary, result.summary


def test_probe_a_detection_message_in_the_crash_report_keeps_the_defence_reading():
    assert is_proof(probe_result(2, crash="demo RASP: hook detected", **killed("demo RASP: hook detected")))


def test_probe_the_real_service_keeps_the_crash_summary_of_every_exit(tmp_path):
    """마지막 분리의 요약만으로는 앞선 프로브 종료가 크래시였는지 알 수 없다."""
    from tests import test_hooks_service as sv

    async def main():
        h = await sv.Harness(tmp_path, [("detach", "process-terminated", sv.FakeCrash(summary="SIGSEGV demo"), 2.0)]).start(1.0)
        await h.vt.advance(4.0)
        ends = h.svc.status()["terminations"]
        await h.stop()
        return ends

    ends = asyncio.run(main())
    assert ends and ends[0]["crash"] == "SIGSEGV demo" and ends[0]["probe"] is False, ends


@pytest.mark.parametrize("outcome", ["pending", "silent"])
def test_probe_without_a_reaction_is_review(outcome):
    assert probe_result(0, probe_outcome=outcome).status == "review"


# ---------------------------------------------------------------------------- *_detection 행: 다른 용도로도 쓰이는 호출

def droid_event(hook: str, args: list, ret=None, bt: list[str] | None = None, **kw) -> dict:
    return {"hook": hook, "args": args, "ret": ret, "bt": APP_STACK if bt is None else bt, **kw}


# 난독화된 이름(크래시 SDK 의 모양을 흉내 낸 지어낸 스택)과 목록에 없는 SDK: 앱 코드인지 알 수 없다
R8_STACK = ["at java.io.File.exists(File.java:831)", "at f6.i.r(SourceFile:12)", "at h6.p.i(SourceFile:40)", "at java.util.concurrent.ThreadPoolExecutor.runWorker(ThreadPoolExecutor.java:1145)"]
VENDOR_LIB = {"from": "/vendor/lib64/libOpenglSystemCommon.so"}
NATIVE_FRAMES = ["0x7b1c2d3e4c libOpenglSystemCommon.so!qemu_pipe_open+0x2c", "0x7b1c2d9000 libEGL_emulation.so!eglMakeCurrent+0x1c0"]
AX_BIOMETRIC = "androidx.biometric.BiometricManager.canAuthenticate"
FINGER_BUTTON = ["at androidx.biometric.BiometricManager.canAuthenticate(BiometricManager.java:1)", "at com.example.demoapp.login.LoginFragment.showFingerButton(LoginFragment.kt:20)"]
SU_FILE = {"self": {"getPath": "/system/xbin/su"}}


def su_check(stack: list[str]) -> dict:
    return droid_event("java.io.File.exists", [], False, stack, **SU_FILE)


def exec_event(command: str) -> dict:
    return droid_event("impl:java.lang.Runtime.exec", [command])


GENERAL = [
    ("root_detection_android", "RESILIENCE-01", su_check(R8_STACK), "난독화된 호출자"),
    ("root_detection_android", "RESILIENCE-01", su_check(["at com.onesignal.common.RootToolsInternalMethods.isRooted(RootToolsInternalMethods.kt:22)"]), "목록에 없는 SDK 1"),
    ("root_detection_android", "RESILIENCE-01", su_check(["at com.flurry.sdk.ah.a(SourceFile:12)", "at com.example.demoapp.App.onCreate(App.kt:9)"]), "앱이 시작한 SDK"),
    ("root_detection_android", "RESILIENCE-01", su_check([]), "호출자를 알 수 없음"),
    *[("root_detection_android", "RESILIENCE-01", exec_event(cmd), cmd) for cmd in (
        "getprop ro.miui.ui.version.name", "getprop ro.build.version.emui", "getprop ro.product.cpu.abi", "getprop ro.build.type", "getprop", "mount", "id")],
    ("root_detection_android", "RESILIENCE-01", droid_event("android.os.SystemProperties.get", ["ro.build.type"], "user"), "빌드 유형"),
    ("root_detection_android", "RESILIENCE-01", droid_event("libc:access", ["/system/xbin/su"], -1, NATIVE_FRAMES, **{"from": "/system/lib64/libdemo.so"}), "시스템 모듈의 네이티브 스택"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("libc:open", ["/dev/goldfish_pipe"], 5, NATIVE_FRAMES, **VENDOR_LIB), "VM 에 부착되지 않은 그래픽 스레드"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("libc:open", ["/dev/goldfish_pipe"], 5, APP_STACK, **VENDOR_LIB), "앱 스레드의 그래픽 라이브러리"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("android.os.SystemProperties.get", ["ro.hardware"], "demo"), "칩셋 이름"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("impl:android.os.Build.getRadioVersion", [], "demo-1.0"), "모뎀 버전"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("java.io.File.exists", [], True, self={"getPath": "/proc/tty/drivers"}), "직렬 포트 목록"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("android.os.Debug.isDebuggerConnected", [], False, R8_STACK[1:]), "난독화된 호출자"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("java.io.File.$init", ["/proc/self/status"], None, ["at com.example.demoapp.perf.MemoryMonitor.vmRss(MemoryMonitor.kt:12)"]), "메모리 통계"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:fopen", ["/proc/self/status", "r"], "0x55", [], **{"from": APP_LIB + "libengine.so"}), "네이티브 메모리 통계"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:prctl", [4, 1], 0, [], **{"from": APP_LIB + "libguard.so"}), "덤프 허용"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:prctl", [4, 0], 0, [], **{"from": "/system/lib64/libandroid_runtime.so"}), "시스템의 덤프 차단"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:ptrace", [16, 4300], 0, [], **{"from": "/system/lib64/libbacktrace.so"}), "시스템의 ptrace"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:ptrace", [16, 4300], 0, [], **{"from": APP_LIB + "libsentry.so"}), "크래시 SDK 의 ptrace"),
    ("screen_lock_android", "CRYPTO-13", droid_event(AX_BIOMETRIC, [15], 0, FINGER_BUTTON), "강한 생체 인증 가능 여부"),
    ("screen_lock_android", "CRYPTO-13", droid_event(AX_BIOMETRIC, [255], 0, FINGER_BUTTON), "약한 생체 인증 가능 여부"),
    ("screen_lock_android", "CRYPTO-13", droid_event(AX_BIOMETRIC, [], 0, FINGER_BUTTON), "인자 없는 오버로드"),
    ("screen_lock_android", "CRYPTO-13", droid_event("android.hardware.biometrics.BiometricManager.canAuthenticate", [0, 15], 0), "플랫폼 (userId, 15)"),
    ("screen_lock_android", "CRYPTO-13", droid_event("android.hardware.fingerprint.FingerprintManager.hasEnrolledFingerprints", [], True), "지문 등록 여부"),
    ("screen_lock_android", "CRYPTO-13", droid_event("android.app.KeyguardManager.isDeviceSecure", [], True, ["at android.app.KeyguardManager.isDeviceSecure(Native Method)",
                                                     "at androidx.biometric.KeyguardUtils$Api23Impl.isDeviceSecure(KeyguardUtils.java:90)", *FINGER_BUTTON]), "androidx 내부 조회"),
    ("root_detection_android", "RESILIENCE-01", droid_event("java.io.File.exists", [], True, SDK_STACK, self={"getPath": "/system/xbin/su"}), "크래시 SDK 의 루팅 확인"),
    ("root_detection_android", "RESILIENCE-01", droid_event("libc:__system_property_get", ["ro.debuggable", "0"], 1), "시스템 라이브러리의 속성 조회"),
    ("root_detection_android", "RESILIENCE-01", droid_event("impl:java.lang.Runtime.exec", ["getprop persist.sys.locale"]), "일반 getprop"),
    ("root_detection_android", "RESILIENCE-01", droid_event("android.app.ApplicationPackageManager.getInstalledPackages", [0], {"__obj__": {"size": 90}}), "설치 앱 목록"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("java.io.File.exists", [], True, self={"getPath": "/proc/cpuinfo"}), "CPU 정보"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("libc:open", ["/dev/qemu_pipe"], 3, []), "에뮬레이터의 시스템 그래픽 라이브러리"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("android.opengl.GLES20.glGetString", [0x1F01], "Demo GPU"), "그래픽 코드"),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("impl:android.os.Build.getSerial", [], "DEMO0001"), "기기 식별값 수집"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("android.os.Debug.isDebuggerConnected", [], False, SDK_STACK), "크래시 SDK 의 디버거 확인"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("android.os.Debug.isDebuggerConnected", [], False, ["at android.app.ActivityThread.handleBindApplication(ActivityThread.java:1)"]), "프레임워크"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:fork", [], 4300), "크래시 수집기의 fork"),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("android.os.Debug.threadCpuTimeNanos", [], 1000), "실행 시간 측정"),
    ("screen_lock_android", "CRYPTO-13", droid_event("android.app.KeyguardManager.isKeyguardLocked", [], False), "화면이 지금 잠겨 있는지"),
    ("enforced_update_android", "CODE-04", droid_event("impl:android.app.ContextImpl.startActivity", [droid.intent("market://details?id=com.example.demoapp"), None]), "평가 요청의 스토어 이동"),
]
SPECIFIC = [
    ("root_detection_android", "RESILIENCE-01", droid_event("java.io.File.exists", [], False, self={"getPath": "/system/xbin/su"})),
    ("root_detection_android", "RESILIENCE-01", droid_event("libc:access", ["/system/xbin/su"], -1, [], **{"from": APP_LIB + "libguard.so"})),
    ("root_detection_android", "RESILIENCE-01", droid_event("libc:access", ["/system/xbin/su"], -1, APP_STACK, **{"from": "/apex/com.android.art/lib64/libopenjdk.so"})),      # java.nio.file.Files
    ("root_detection_android", "RESILIENCE-01", su_check(["at java.io.File.exists(File.java:831)", "at com.example.common.guard.RootCheck.run(RootCheck.kt:7)"])),               # 같은 조직의 공용 모듈
    ("root_detection_android", "RESILIENCE-01", su_check(["at com.scottyab.rootbeer.RootBeer.checkForSuBinary(RootBeer.java:1)", "at f6.i.r(SourceFile:12)"])),
    *[("root_detection_android", "RESILIENCE-01", exec_event(cmd)) for cmd in ("su -c id", "/system/xbin/which su", "getprop ro.debuggable", "getprop ro.build.tags", "mount -o remount,rw /system")],
    ("root_detection_android", "RESILIENCE-01", droid_event("android.os.SystemProperties.get", ["ro.build.tags"], "release-keys")),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("android.os.SystemProperties.get", ["ro.kernel.qemu"], "0")),
    ("emulator_detection_android", "RESILIENCE-04", droid_event("libc:open", ["/dev/qemu_pipe"], -1, [], **{"from": APP_LIB + "libguard.so"})),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("android.os.Debug.isDebuggerConnected", [], False)),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:ptrace", [0, 0], 0, [], **{"from": APP_LIB + "libguard.so"})),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("libc:prctl", [4, 0], 0, [], **{"from": APP_LIB + "libguard.so"})),
    ("debugger_detection_android", "RESILIENCE-18", droid_event("java.io.File.$init", ["/proc/self/wchan"])),
    ("screen_lock_android", "CRYPTO-13", droid_event("android.app.KeyguardManager.isDeviceSecure", [], True)),
    ("screen_lock_android", "CRYPTO-13", droid_event(AX_BIOMETRIC, [32768], 0, FINGER_BUTTON)),
    ("screen_lock_android", "CRYPTO-13", droid_event(AX_BIOMETRIC, [33023], 0, FINGER_BUTTON)),
    ("screen_lock_android", "CRYPTO-13", droid_event("android.hardware.biometrics.BiometricManager.canAuthenticate", [0, 33023], 0)),
]


@node_only
@pytest.mark.parametrize("name, item, call", [g[:3] for g in GENERAL], ids=[f"{g[0]}:{g[3]}" for g in GENERAL])
def test_detection_rows_do_not_pass_on_general_purpose_calls_android(tmp_path, name, item, call):
    """증적은 남지만 탐지·검사 로직의 존재를 증명하지 않는 호출 → 확인필요."""
    sent = droid_run(tmp_path, name, [call])
    assert tags_of(sent) and all("undetermined" in t for t in tags_of(sent)), sent
    result = replay(sent, name, item, "android")
    assert result.status == "review" and "→" in result.summary, result.summary


@node_only
@pytest.mark.parametrize("name, item, call", SPECIFIC, ids=[f"{s[0]}:{s[2]['hook']}:{i}" for i, s in enumerate(SPECIFIC)])
def test_detection_rows_still_pass_on_a_specific_indicator_android(tmp_path, name, item, call):
    assert is_proof(replay(droid_run(tmp_path, name, [call]), name, item, "android"))


@node_only
def test_detection_rows_tracerpid_counts_only_when_the_reader_stops_at_that_line(tmp_path):
    """상태 파일을 끝까지 읽는 메모리 통계도 TracerPid 행을 지나간다: 그 행에서 읽기를 멈춘 코드만 TracerPid 를 찾던 코드다."""
    lib = {"from": APP_LIB + "libdemo.so"}
    opened = droid_event("libc:fopen", ["/proc/self/status", "r"], "0x55", [], **lib)
    lines = {k: droid_event("libc:fgets", [v, 512, "0x55"], 1, [], **lib) for k, v in (("name", "Name:\tdemo\n"), ("tracer", "TracerPid:\t0\n"), ("rss", "VmRSS:\t1000 kB\n"))}
    closed = droid_event("libc:fclose", ["0x55"], 0, [], **lib)
    name, item = "debugger_detection_android", "RESILIENCE-18"
    stopped = droid_run(tmp_path, name, [opened, lines["name"], lines["tracer"], closed])
    assert is_proof(replay(stopped, name, item, "android")), tags_of(stopped)
    passed_by = droid_run(tmp_path, name, [opened, lines["name"], lines["tracer"], lines["rss"], closed])
    assert replay(passed_by, name, item, "android").status == "review", tags_of(passed_by)


@node_only
def test_detection_rows_java_caller_is_the_app_only_under_its_own_package_or_organisation(tmp_path):
    """xr.generalCaller: 앱 패키지, 같은 조직 접두, 알려진 탐지 라이브러리만 앱의 호출. 여럿이 쓰는 접두(kr.co, io.github)는 조직으로 보지 않는다."""
    table = [
        ("com.example.demoapp", "com.example.demoapp.Guard.run", False), ("com.example.demoapp.dev", "com.example.demoapp.Guard.run", False),
        ("com.example.demoapp", "com.examples.lib.Guard.run", True), ("com.example.demoapp", "a.b.c", True), ("com.example.demoapp", "kotlin.io.FilesKt.readText", True),
        ("kr.co.demo.bank", "kr.co.demo.common.Guard.run", False), ("kr.co.demo.bank", "kr.co.vendor.sdk.Guard.run", True), ("kr.co.demo", "kr.co.vendor.sdk.Guard.run", True),
        ("io.github.demo.app", "io.github.vendor.lib.Guard.run", True), ("com.google.demo", "com.google.firebase.crashlytics.a.b", True),
        ("com.example.demoapp", "com.gantix.JailMonkey.Rooted.CheckMultipleTimes.run", False), ("", "com.example.demoapp.Guard.run", True),
    ]
    runner = tmp_path / "caller.js"
    runner.write_text("""
const fs = require("fs"), [prelude, table] = process.argv.slice(2);
Object.assign(globalThis, { send: function () {}, recv: function () {}, Frida: { version: "17" }, Script: { runtime: "QJS" }, Process: { id: 1, arch: "arm64", platform: "linux", getCurrentThreadId: function () { return 1; } } });
globalThis.__XRAYGUN__ = { script: "demo", platform: "android" };
(0, eval)(fs.readFileSync(prelude, "utf8"));
process.stdout.write(JSON.stringify(JSON.parse(table).map(function (row) { xr.package = row[0]; return xr.generalCaller(["at java.io.File.exists(File.java:1)", "at " + row[1] + "(Demo.java:1)"]); })));
""", encoding="utf-8")
    proc = subprocess.run([droid.NODE, str(runner), str(droid.BUILTIN / "_prelude.js"), json.dumps(table)], capture_output=True, encoding="utf-8", timeout=60)
    assert proc.returncode == 0, proc.stderr[:500]
    assert [(p, f, got) for (p, f, _w), got in zip(table, json.loads(proc.stdout))] == table


def test_detection_rows_count_only_the_specific_calls_in_the_pass_summary():
    """탐지 호출 1건과 일반 호출 5건이 함께 보이면 양호 문구의 건수는 1건이다."""
    svc = service(script("root_detection_android"))
    svc.add_event(script="root_detection_android", api="java.io.File.exists", args=["/system/xbin/su"], tags=["root-check", "root-check-file"], items=["RESILIENCE-01"])
    svc.add_event(script="root_detection_android", api="libc.__system_property_get", args=["ro.debuggable"], tags=["root-check", "root-check-native", "undetermined"],
                  items=["RESILIENCE-01"], count=5)
    result = judge(svc, SPECS["RESILIENCE-01"], "RESILIENCE-01")
    assert is_proof(result) and "1건" in result.summary and "6건" not in result.summary, result.summary


def symbol(name: str, module: str = "DemoApp") -> str:
    """호출 지점의 심볼 이름을 정한다 (기본 스텁은 심볼이 지워진 배포 빌드와 같다)."""
    return 'globalThis.DebugSymbol = { fromAddress: function () { return { name: "%s", moduleName: "%s" }; } }; ' % (name, module)


P_TRACED = ('const mib = Memory.alloc(16); mib.writeS32(1); mib.add(4).writeS32(14); mib.add(8).writeS32(1); mib.add(12).writeS32(Process.id); '
            '__c("sysctl", [mib, 4, Memory.alloc(648), Memory.alloc(8), null, 0], 0);')
CYDIA_STAT = '__c("stat", [__cstr("/Applications/Cydia.app"), Memory.alloc(256)], -1);'
VIRTUAL_PATH = '__c("stat", [__cstr("/usr/libexec/corelliumd"), Memory.alloc(256)], -1);'
CRASHLYTICS_MODULE = 'Process.findModuleByAddress = function () { return { name: "FirebaseCrashlytics", path: Process.mainModule.path.replace("DemoApp.app/DemoApp", "DemoApp.app/Frameworks/FirebaseCrashlytics.framework/FirebaseCrashlytics") }; }; '
JB_PATHS = ['__c("stat", [__cstr("%s"), Memory.alloc(256)], -1);' % p for p in ("/Applications/Cydia.app", "/usr/sbin/sshd", "/var/jb")]

IOS_GENERAL = [
    ("debugger_detection_ios", "RESILIENCE-18", P_TRACED),                                                  # 심볼이 지워진 호출자: 정적으로 링크된 크래시 리포터일 수 있다
    ("debugger_detection_ios", "RESILIENCE-18", symbol("_mh_execute_header") + P_TRACED),
    ("debugger_detection_ios", "RESILIENCE-18", symbol("FlutterDebuggerCheck") + P_TRACED),
    ("debugger_detection_ios", "RESILIENCE-18", '__c("getppid", [], 1);'),
    ("debugger_detection_ios", "RESILIENCE-18", '__c("dlsym", [ptr(1), __cstr("sysctl")], 1);'),
    ("jailbreak_detection_ios", "RESILIENCE-02", CYDIA_STAT),                                               # 심볼이 지워진 호출 1건
    ("jailbreak_detection_ios", "RESILIENCE-02", "".join(JB_PATHS)),                                       # 정적으로 링크된 SDK 도 여러 경로를 조회한다
    ("jailbreak_detection_ios", "RESILIENCE-02", '__objc("NSFileManager", "- fileExistsAtPath:", {cls: "NSFileManager"}, ["/Applications/Cydia.app"], 0); '
                                                 '__objc("UIApplication", "- canOpenURL:", {cls: "UIApplication"}, [{cls: "NSURL", url: "cydia://package/com.example.package"}], 0);'),
    ("jailbreak_detection_ios", "RESILIENCE-02", CRASHLYTICS_MODULE + "".join(JB_PATHS)),
    ("jailbreak_detection_ios", "RESILIENCE-02", symbol("FIRCLSHostIsJailbroken") + "".join(JB_PATHS)),
    ("jailbreak_detection_ios", "RESILIENCE-02", 'globalThis.__callerKind = "system"; ' + "".join(JB_PATHS)),       # 시스템 프레임워크·트윅 로더
    ("jailbreak_detection_ios", "RESILIENCE-02", 'globalThis.__callerKind = "system"; __c("dlopen", [__cstr("/var/jb/usr/lib/TweakInject/Demo.dylib"), 1], 1); __c("dlsym", [ptr(1), __cstr("MSHookFunction")], 1);'),
    ("jailbreak_detection_ios", "RESILIENCE-02", '["a", "b", "c"].forEach(function (n) { __c("open", [__cstr("/private/var/tmp/demo_" + n + ".lock"), 0x201, 0], -1); });'),
    ("jailbreak_detection_ios", "RESILIENCE-02", '__c("connect", [5, __bytes([16, 2, 0x69, 0xa2, 127, 0, 0, 1, 0,0,0,0,0,0,0,0]), 16], -1);'),
    ("virtual_device_ios", "RESILIENCE-04", CRASHLYTICS_MODULE + '__c("getenv", [__cstr("SIMULATOR_DEVICE_NAME")], 0);'),
    ("virtual_device_ios", "RESILIENCE-04", '__c("getenv", [__cstr("SIMULATOR_MODEL_IDENTIFIER")], 0);'),
    ("virtual_device_ios", "RESILIENCE-04", symbol("$s7DemoApp6DeviceC9modelNameSSvg") + '__c("getenv", [__cstr("SIMULATOR_MODEL_IDENTIFIER")], 0);'),      # 기기 모델 이름을 구하는 앱 함수
    ("virtual_device_ios", "RESILIENCE-04", VIRTUAL_PATH),
    ("jailbreak_detection_ios", "RESILIENCE-02", 'globalThis.__callerKind = "system"; __c("stat", [__cstr("/bin/sh"), Memory.alloc(256)], 0);'),
    ("jailbreak_detection_ios", "RESILIENCE-02", 'globalThis.__callerKind = "system"; __c("open", [__cstr("/private/var/db/demo.lock"), 0x201, 0], -1);'),
    ("jailbreak_detection_ios", "RESILIENCE-02", '__c("_dyld_image_count", [], 300);'),
    ("virtual_device_ios", "RESILIENCE-04", '__objc("DCAppAttestService", "- isSupported", {cls: "DCAppAttestService"}, [], 1);'),
    ("virtual_device_ios", "RESILIENCE-04", '__objc("NFCNDEFReaderSession", "+ readingAvailable", {cls: "NFCNDEFReaderSession"}, [], 1);'),
    ("virtual_device_ios", "RESILIENCE-04", 'const n = Memory.alloc(8); n.writeU64(16); ["hw.machine", "hw.model", "kern.osversion"].forEach(function (k) { __c("sysctlbyname", [__cstr(k), __cstr("iPhone15,2"), n, null, 0], 0); });'),
    ("debugger_detection_ios", "RESILIENCE-18", '__c("task_get_exception_ports", [1, 0x1e, null, null, null, null, null], 0);'),
    ("debugger_detection_ios", "RESILIENCE-18", '__c("isatty", [0], 0);'),
    ("screen_lock_ios", "CRYPTO-13", '__objc("LAContext", "- canEvaluatePolicy:error:", {cls: "LAContext"}, [1, Memory.alloc(8)], 1);'),
    ("enforced_update_ios", "CODE-04", '__objc("UIApplication", "- openURL:options:completionHandler:", {cls: "UIApplication"}, [{cls: "NSURL", url: "itms-apps://apps.apple.com/app/id1234567890"}, null, null]);'),
]
LOCK_QUERY = '__objc("LAContext", "- canEvaluatePolicy:error:", {cls: "LAContext"}, [2, Memory.alloc(8)], 1); '
LOCK_ITEM = '__c("SecItemAdd", [{cls: "NSDictionary", dict: {pdmn: "akpu", svce: "lock"}}, null], 0); '
LOCK_CALLERS = {"system framework": 'globalThis.__callerKind = "system"; ', "listed SDK module": CRASHLYTICS_MODULE, "listed SDK symbol": symbol("FIRCLSHostHasPasscode"),
                "unlisted framework": 'globalThis.__callerKind = "sdk"; ', "unknown module": "Process.findModuleByAddress = function () { return null; }; "}
IOS_GENERAL += [("screen_lock_ios", "CRYPTO-13", caller + call) for caller in LOCK_CALLERS.values() for call in (LOCK_QUERY, LOCK_ITEM)]      # 앱 실행 파일 밖의 잠금 조회
IOS_SPECIFIC = [
    ("jailbreak_detection_ios", "RESILIENCE-02", symbol("$s7DemoApp5GuardC12isJailbrokenSbyF")
     + '__objc("UIApplication", "- canOpenURL:", {cls: "UIApplication"}, [{cls: "NSURL", url: "cydia://package/com.example.package"}], 0);'),
    ("jailbreak_detection_ios", "RESILIENCE-02", symbol("$s7DemoApp5GuardC12isJailbrokenSbyF") + CYDIA_STAT),      # 이름 있는 앱 함수의 검사 1건
    ("jailbreak_detection_ios", "RESILIENCE-02", '__objc("DTTJailbreakDetection", "+ isJailbroken", {cls: "DTTJailbreakDetection"}, [], 0);'),
    ("debugger_detection_ios", "RESILIENCE-18", symbol("$s7DemoApp5GuardC10isDebuggedSbyF") + P_TRACED),
    ("debugger_detection_ios", "RESILIENCE-18", '__c("dlsym", [ptr(1), __cstr("ptrace")], 1);'),
    ("virtual_device_ios", "RESILIENCE-04", symbol("$s7DemoApp5GuardC9isVirtualSbyF") + VIRTUAL_PATH),
    ("debugger_detection_ios", "RESILIENCE-18", '__c("ptrace", [31, 0, null, 0], 0);'),
    ("screen_lock_ios", "CRYPTO-13", LOCK_QUERY),
    ("screen_lock_ios", "CRYPTO-13", LOCK_ITEM),
    ("screen_lock_ios", "CRYPTO-13", 'globalThis.__callerKind = "sdk"; ' + LOCK_QUERY + 'globalThis.__callerKind = "app"; ' + LOCK_QUERY),      # SDK 와 앱이 모두 조회
]


@node_only
@pytest.mark.parametrize("name, item, call", IOS_GENERAL, ids=[f"{g[0]}-{i}" for i, g in enumerate(IOS_GENERAL)])
def test_detection_rows_do_not_pass_on_general_purpose_calls_ios(tmp_path, name, item, call):
    """시스템·이름이 알려진 SDK·정체를 알 수 없는 호출자의 단발 검사 → 확인필요."""
    sent = ios_run(tmp_path, name, "__run(function () { %s });" % call)
    assert tags_of(sent) and all("undetermined" in t for t in tags_of(sent)), sent
    assert replay(sent, name, item, "ios").status == "review"


@node_only
def test_unidentified_caller_is_written_to_the_evidence(tmp_path):
    def shown(call):
        return [m["args"] for m in ios_run(tmp_path, "jailbreak_detection_ios", "__run(function () { %s });" % call) if m.get("kind") == "evidence"]
    assert all("caller=unidentified" in args for args in shown("".join(JB_PATHS)))
    for name in ("$s7DemoApp5GuardC12isJailbrokenSbyF", "FIRCLSHostIsJailbroken"):                       # 앱 함수, 알려진 SDK 함수
        named = shown(symbol(name) + CYDIA_STAT)
        assert named and not any("caller=unidentified" in args for args in named)


@node_only
@pytest.mark.parametrize("name, item, call", IOS_SPECIFIC, ids=[f"{g[0]}-{i}" for i, g in enumerate(IOS_SPECIFIC)])
def test_detection_rows_still_pass_on_a_specific_indicator_ios(tmp_path, name, item, call):
    assert is_proof(replay(ios_run(tmp_path, name, "__run(function () { %s });" % call), name, item, "ios"))
