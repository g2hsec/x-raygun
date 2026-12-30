"""PRIVACY 항목 검토에서 실행으로 확인한 결함의 회귀.

라이브러리 정의를 근거에서 빼면서 함께 사라진 것: SDK 안에 같은 이름으로 넣은 패키지, android 로 시작하는 앱 패키지, 인자가 있는 getDeviceId(),
긴 한 줄의 이벤트 호출. 근거가 줄어 처음으로 양호가 될 수 있게 된 PRIVACY-01 은 위험 권한 목록이 빠짐없어야 한다.
경로·패키지·값은 모두 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_gap_privacy import (ANON, CAMERA, COLLECT_ID, DEVICE_ID, IMEI, MEDIA, REMOVED, STATIC, STORAGE, is_absent, is_found, labels, lib, row, tag, xml)
from tests.test_support_evidence import run_item
from tests.test_unproven_static import APP, PKG, android, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.checks.android_manifest import RUNTIME_DANGEROUS_PERMISSIONS
from xraygun.models import CheckSpec, Target

EVENT = "이벤트 파라미터에 개인정보 필드 전달 가능성"
CONSENT = "동의 상태 처리 코드 (저장·확인 시점 확인)"
OPT_OUT_CALL = "SDK 자동 초기화·이벤트·광고 ID 수집 비활성 설정 (Facebook·FCM)"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- PRIVACY-01 의 양호 ------------------------------------------------------------------------

def privacy01(tmp_path, permission: str) -> dict:
    """AndroidX 의 권한 요청 정의만 있는 앱에서 PRIVACY-01 항목 전체의 판정."""
    files = xml(permissions=tag("uses-permission", f'android:name="{permission}"')) \
        | lib("androidx/core/app/ActivityCompat", "  static void r(Activity a, String[] p) { a.requestPermissions(p, 1); }") \
        | {f"{APP}/Feature{i}.java": f"package {PKG};\npublic class Feature{i} {{ int v = {i}; }}\n" for i in range(12)}
    root = write_tree(tmp_path, files)
    specs = [CheckSpec(c["name"], dict(c.get("params") or {})) for c in ITEMS["PRIVACY-01"]["checks"] if c["name"] in ("source.grep", "manifest.permissions")]
    return run_item(specs, source=root, package=PKG, manifest=str(root / "resources/AndroidManifest.xml"))


@pytest.mark.parametrize("permission", [
    "android.permission.health.READ_HEART_RATE", "android.permission.health.READ_STEPS", "android.permission.health.READ_HEALTH_DATA_HISTORY",
    "com.android.voicemail.permission.ADD_VOICEMAIL", "com.google.android.gms.permission.ACTIVITY_RECOGNITION",
    "android.permission.RANGING", "android.permission.ACCESS_LOCAL_NETWORK", "android.permission.CAMERA",
])
def test_runtime_permissions_keep_the_item_in_review(tmp_path, permission):
    """헬스 커넥트의 데이터별 권한과 android.permission 밖의 런타임 권한도 위험 권한이다. 이것만 요청하는 앱은 '위험 권한 요청 없음' 으로 양호가 되지 않는다."""
    state = privacy01(tmp_path, permission)
    assert state["results"]["manifest.permissions"]["status"] == "review" and state["status"] == "review", state["note"]
    assert permission in " ".join(state["results"]["manifest.permissions"]["evidence"]), state["results"]


def test_normal_permission_is_not_dangerous(tmp_path):
    """설치 시 자동 허용되는 권한만 있으면 매니페스트 점검은 위험 권한이 없다고 본다. 이름이 비슷한 권한(health 로 시작하지 않음)도 같다."""
    assert privacy01(tmp_path / "a", "android.permission.INTERNET")["results"]["manifest.permissions"]["status"] == "pass"
    assert privacy01(tmp_path / "b", "android.permission.FOREGROUND_SERVICE_HEALTH")["results"]["manifest.permissions"]["status"] == "pass"
    assert "android.permission.INTERNET" not in RUNTIME_DANGEROUS_PERMISSIONS


# --- 제외 경로 ---------------------------------------------------------------------------------

READ_IMEI = "  String a(TelephonyManager t) { return t.getImei(); }"
OPEN_CAMERA = "  Object a() { return Camera.open(0); }"


@pytest.mark.parametrize("rel", [
    "com/vendor/okio/Tracker", "com/vendor/analytics/shaded/okhttp3/Agent", "com/vendor/agent/instrumentation/okhttp3/Hook",
    "com/vendor/androidx/Ids", "com/vendor/kotlinx/Ids", "com/vendor/retrofit2/Ids", "android/vendor/Track",
])
def test_sdk_package_with_library_directory_name_is_read(tmp_path, rel):
    """SDK 안에 okio·okhttp3·androidx 같은 이름의 패키지가 있어도 그 수집 코드는 근거로 남는다. 제외는 라이브러리의 패키지 위치에만 적용한다."""
    ids = grep_item(tmp_path / "a", "PRIVACY-04", lib(rel, READ_IMEI))
    camera = grep_item(tmp_path / "b", "PRIVACY-09", lib(rel, OPEN_CAMERA))
    assert ids.status == "review" and labels(ids) == {IMEI: 1}, (ids.summary, ids.evidence)
    assert camera.status == "review" and labels(camera) == {CAMERA: 1}, (camera.summary, camera.evidence)


def test_app_package_below_android_is_read(tmp_path):
    """패키지가 android 로 시작하는 앱의 코드를 android.* 껍데기로 보고 빼지 않는다."""
    package = "android.fakeviewer"
    files = {"resources/AndroidManifest.xml": xml()["resources/AndroidManifest.xml"].replace(f'package="{PKG}"', f'package="{package}"'),
             "sources/android/fakeviewer/Box.java": f"package {package};\npublic class Box {{\n{READ_IMEI}\n}}\n"}
    result = run("source.grep", android(write_tree(tmp_path, files)), row("PRIVACY-04"), item="PRIVACY-04")
    assert labels(result) == {IMEI: 1}, (result.summary, result.evidence)


def test_kotlin_source_root_is_read(tmp_path):
    """source_dir 가 src/main 이면 kotlin/ 은 표준 라이브러리가 아니라 앱 소스의 루트이다."""
    files = {"AndroidManifest.xml": xml()["resources/AndroidManifest.xml"],
             "kotlin/com/example/fake/Box.kt": f"package {PKG}\n\nfun a(tm: TelephonyManager) = tm.getImei()\n"}
    result = run("source.grep", android(write_tree(tmp_path, files)), row("PRIVACY-04"), item="PRIVACY-04")
    assert labels(result) == {IMEI: 1}, (result.summary, result.evidence)


@pytest.mark.parametrize("folder", ["sources", "smali", "smali_classes2", "smali_classes3", "smali_classes7"])
@pytest.mark.parametrize("package", ["androidx/core/telephony", "kotlin/io", "kotlinx/coroutines"])
def test_library_packages_stay_excluded_in_every_root(tmp_path, folder, package):
    """jadx 의 sources 와 apktool 의 smali 디렉터리마다 라이브러리 패키지는 근거에서 빠진다."""
    body = ".method a()V\n    invoke-virtual {p0}, Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;\n.end method\n"
    files = lib(f"{package}/T", READ_IMEI) if folder == "sources" else {f"{folder}/{package}/T.smali": body}
    result = grep_item(tmp_path, "PRIVACY-04", files)
    assert not labels(result), (result.summary, result.evidence)


# --- getDeviceId() -----------------------------------------------------------------------------

@pytest.mark.parametrize("call", ["e.getDeviceId(context)", "ev.getDeviceId(this.a)", "event.getDeviceId(ctx, true)"])
def test_helper_with_arguments_is_not_an_input_event(tmp_path, call):
    """KeyEvent·MotionEvent 의 getDeviceId() 는 인자가 없다. 난독화로 e 가 된 클래스의 getDeviceId(context) 는 기기 ID 조회이다."""
    body = j(f"  String a(Context context) {{ return {call}; }}")
    assert labels(grep_item(tmp_path / "a", "PRIVACY-04", body)) == {DEVICE_ID: 1}
    assert labels(grep_item(tmp_path / "b", "PRIVACY-09", body)) == {COLLECT_ID: 1}


def test_script_device_id_call_is_listed(tmp_path):
    """JS·TS 에는 KeyEvent.getDeviceId() 가 없으므로 축약된 이름의 호출도 기기 ID 조회로 남긴다."""
    files = {"resources/assets/index.android.bundle": "function r(e){return e.getDeviceId()}\n"}
    assert labels(grep_item(tmp_path / "a", "PRIVACY-04", files)) == {DEVICE_ID: 1}
    assert labels(grep_item(tmp_path / "b", "PRIVACY-09", files)) == {COLLECT_ID: 1}


@pytest.mark.parametrize("receiver", ["telescope", "teleSession", "telepathy"])
def test_other_tele_names_are_not_telephony(tmp_path, receiver):
    """tele 로 시작한다는 이유만으로 전화 식별자(IMEI·IMSI) 라벨을 붙이지 않는다."""
    result = grep_item(tmp_path, "PRIVACY-04", k(f"fun a() = {receiver}.deviceId"))
    assert result.status == "review" and IMEI not in labels(result), result.evidence


@pytest.mark.parametrize("receiver", ["tm", "mTm", "telMgr", "telephony", "telephonyManager", "mTelephonyManager", "telephonyService", "phoneMgr"])
def test_telephony_names_keep_the_imei_label(tmp_path, receiver):
    """전화 서비스 객체에 흔히 쓰는 이름은 그대로 IMEI·IMSI 라벨을 받는다."""
    result = grep_item(tmp_path, "PRIVACY-04", k(f"fun a() = {receiver}.deviceId"))
    assert set(labels(result)) == {IMEI}, result.evidence


# --- PRIVACY-03 --------------------------------------------------------------------------------

@pytest.mark.parametrize("call", ["analytics.logEvent(", "Tracker.getInstance(this).track("])
def test_long_event_call_is_listed(tmp_path, call):
    """값이 많아 한 줄이 길어진 이벤트 호출도 뒤쪽에 있는 개인정보 필드까지 본다."""
    filler = ", ".join(f'"k{i}", v{i}' for i in range(60))
    assert len(filler) > 600
    result = grep_item(tmp_path, "PRIVACY-03", j(f'  void a() {{\n    {call}"open", b({filler}, "email", x));\n  }}'))
    assert labels(result) == {EVENT: 1}, (result.summary, result.evidence)


@pytest.mark.parametrize("files", [
    k("fun a() { MaskedTextField(value = phone, mask = m) }"), j("  Object a = new MaskedEditText(phone);"),
    j("  int a() { return applyBitmask(flags, deviceId); }"),
], ids=["입력 서식 Compose", "입력 서식 View", "비트 마스크"])
def test_input_masks_are_not_anonymisation(tmp_path, files):
    """전화번호 입력 서식과 비트 연산의 mask 는 식별자를 가리는 처리가 아니다."""
    result = grep_item(tmp_path, "PRIVACY-03", files)
    assert ANON not in labels(result), result.evidence


# --- PRIVACY-05 --------------------------------------------------------------------------------

@pytest.mark.parametrize("multiline", [False, True], ids=["한 줄", "여러 줄"])
@pytest.mark.parametrize("name", ["WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"])
def test_removed_storage_permission_is_not_broad_access(tmp_path, name, multiline):
    """병합에서 제거한 저장소 권한은 여러 줄로 적어도 제거 선언이며 전체 접근 라벨을 받지 않는다."""
    removed = tag("uses-permission", f'android:name="android.permission.{name}"', 'tools:node="remove"', multiline=multiline)
    kept = tag("uses-permission", 'android:name="android.permission.INTERNET"', multiline=multiline)
    result = grep_item(tmp_path, "PRIVACY-05", xml(permissions=f"{removed}\n{kept}"))
    assert labels(result) == {REMOVED: 1}, result.evidence


def test_multiline_removal_is_shown_next_to_the_media_permission(tmp_path):
    """여러 줄로 적은 미디어 권한 제거는 이름이 있는 줄만 보이지 않고 제거 선언도 함께 표시한다."""
    removed = tag("uses-permission", 'android:name="android.permission.READ_MEDIA_IMAGES"', 'tools:node="remove"', multiline=True)
    assert labels(grep_item(tmp_path, "PRIVACY-05", xml(permissions=removed))) == {REMOVED: 1, MEDIA: 1}


def test_storage_permission_of_a_neighbour_is_not_removed(tmp_path):
    """이웃한 권한의 제거 선언 때문에 저장소 권한 선언이 사라지지 않는다. sdk-23 태그와 닫는 태그가 따로 있는 형태도 같다."""
    kept = '<uses-permission-sdk-23 android:name="android.permission.WRITE_EXTERNAL_STORAGE"></uses-permission-sdk-23>'
    removed = tag("uses-permission", 'android:name="android.permission.INTERNET"', 'tools:node="remove"')
    assert labels(grep_item(tmp_path, "PRIVACY-05", xml(permissions=f"{kept}\n{removed}"))) == {STORAGE: 1, REMOVED: 1}


# --- PRIVACY-07 --------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "  void a() { boolean autoInitEnabled = ready ? true : false; }",
    "  boolean a() { return FacebookSdk.getAutoLogAppEventsEnabled() == false; }",
])
def test_privacy07_reading_a_flag_is_not_opt_out(tmp_path, body):
    """값을 조건식으로 정하거나 비교하는 줄은 자동 수집을 끄는 설정이 아니다."""
    result = grep_item(tmp_path, "PRIVACY-07", j(body))
    assert result.status == "review" and not labels(result), (result.summary, result.evidence)


@pytest.mark.parametrize("files", [
    j("  void a() { FirebaseMessaging.getInstance().setAutoInitEnabled(false); }"),
    j("  void a() { FacebookSdk.setAutoLogAppEventsEnabled(false); }"),
    {"app.json": '{"expo": {"facebook": {"autoLogAppEventsEnabled": false}}}\n'},
    {"src/app.config.ts": "export default {\n  facebook: {\n    autoLogAppEventsEnabled: false,\n  },\n}\n"},
], ids=["FCM", "Facebook", "설정 JSON", "설정 TS"])
def test_privacy07_opt_out_label_names_both_sdks(tmp_path, files):
    """setAutoInitEnabled 는 FCM 에도 있으므로 라벨이 Facebook SDK 라고 단정하지 않는다."""
    result = grep_item(tmp_path, "PRIVACY-07", files)
    assert is_found(result) and labels(result) == {OPT_OUT_CALL: 1}, (result.summary, result.evidence)


# --- PRIVACY-14 --------------------------------------------------------------------------------

def test_privacy14_option_getters_are_not_consent(tmp_path):
    """getOptInt·getOptInput 과 Kotlin 의 @RequiresOptIn 은 동의 처리가 아니고, OptIn 으로 끝나거나 대문자로 이어지는 이름은 동의 처리이다."""
    noise = j('  int a(JSONObject o) { return Json.getOptInt(o, "x"); }\n  Object b() { return getOptInput(); }') \
        | {f"{APP}/Api.kt": f'package {PKG}\n\n@RequiresOptIn(message = "x")\nannotation class Api\n'}
    assert is_absent(grep_item(tmp_path / "a", "PRIVACY-14", noise))
    result = grep_item(tmp_path / "b", "PRIVACY-14", j("  void a() { s.setOptIn(true); }\n  void b() { s.setOptInEnabled(true); }\n  void c() { s.requestOptInStatus(x); }"))
    assert labels(result) == {CONSENT: 3}, result.evidence


# --- 다른 시험이 보지 않는 라벨 --------------------------------------------------------------------

PLIST = '<plist version="1.0"><dict>\n\t<key>UIBackgroundModes</key>\n\t<array>\n\t\t<string>audio</string>\n\t\t<string>location</string>\n\t</array>\n</dict></plist>\n'
LISTED = [
    ("PRIVACY-04", "광고 ID 권한 확인 코드", j('  boolean a() { return checkSelfPermission("com.google.android.gms.permission.AD_ID") == 0; }')),
    ("PRIVACY-04", "앱 범위 식별자(App Set ID·설치 ID·앱 생성 UUID) 사용", j("  void a() { String v = UUID.randomUUID().toString(); prefs.put(\"install_id\", v); }")),
    ("PRIVACY-04", "Keychain 에 영구 식별자 저장 (재설치 후 유지)", {"App/A.swift": 'func a() { KeychainWrapper.standard.set(value, forKey: "installId") }\n'}),
    ("PRIVACY-04", "기기 식별자 속성 접근 (Kotlin)", k("fun a(info: WifiInfo) = info.macAddress")),
    ("PRIVACY-04", "기기·설치 식별자를 나타내는 이름", k("fun a(prefs: Prefs) = prefs.read(KEY, installationId)")),
    ("PRIVACY-05", "백그라운드·항상 위치 접근 요청", {"App/Info.plist": PLIST, "App/A.swift": "import UIKit\nclass A {}\n"}),
    ("PRIVACY-05", "설치 앱 전체 조회 (queries 요소 대체 검토)", j("  Object a() { return pm.getInstalledPackages(0); }")),
    ("PRIVACY-05", "사진 위치 메타데이터 접근 (필요성 확인)", j("  Object a(String p) { return new ExifInterface(p).getAttribute(ExifInterface.TAG_GPS_LATITUDE); }")),
    ("PRIVACY-07", "Firebase·GA 자동 수집 비활성 빌드 값 (옵트인 전환)", {"app/build.gradle": 'android {\n  manifestPlaceholders = [firebase_analytics_collection_enabled: "false"]\n}\n'}),
    ("PRIVACY-07", "프라이버시 설정 기본값 false (옵트인 방식)", j('  void a() { editor.putBoolean("marketing_push", false); }')),
    ("PRIVACY-14", "동의 체크박스 사전 선택 가능성", j("  void a() { marketingBox.isChecked = true; }")),
    ("PRIVACY-14", "일괄 동의(전체 동의) 처리 (목적별 분리 여부 확인)", j("  void a() { box.setText(R.string.agree_all); }")),
]


@pytest.mark.parametrize("iid,label,files", LISTED, ids=[f"{i} {n}" for n, (i, _, _) in enumerate(LISTED)])
def test_changed_rows_still_list_their_evidence(tmp_path, iid, label, files):
    """검토한 행의 패턴을 지우면 드러나도록 라벨마다 실제 형태 하나를 둔다."""
    if any(f.endswith((".swift", ".plist")) for f in files):
        target = Target(platform="ios", package=PKG, source_dir=str(write_tree(tmp_path, files)))
        result = run("source.grep", target, row(iid), item=iid)
    else:
        result = grep_item(tmp_path, iid, files)
    assert label in labels(result), (result.summary, result.evidence)


# --- 속도 --------------------------------------------------------------------------------------

NEAR = ["Insecure.MD5.hash(", 'MessageDigest.getInstance("MD5") ', "getOptIn", "selectAll", "randomUUID()", "ExifInterface", "track(", "capture(e", "getDeviceId(", "mask("]


@pytest.mark.parametrize("iid", STATIC)
def test_near_matches_grow_with_the_line_length(iid):
    """거의 맞는 문자열이 반복되는 줄에서 시간이 길이의 제곱으로 늘지 않는다. 4배 긴 줄의 시간이 제곱(16배)에 가까우면 범위 제한이 빠진 것이다."""
    def spent(rx: re.Pattern, seed: str, size: int) -> float:
        line, best = (seed * (size // len(seed) + 1))[:size], 9.0
        for _ in range(3):
            started = time.perf_counter()
            for _ in rx.finditer(line):
                pass
            best = min(best, time.perf_counter() - started)
        return best

    for raw in row(iid)["patterns"]:
        rx = re.compile(raw["regex"], re.MULTILINE | (re.IGNORECASE if raw.get("flags") else 0))
        for seed in NEAR:
            long = spent(rx, seed, 32_000)
            assert long < 0.05 or long < 9 * spent(rx, seed, 8_000), (iid, raw["desc"], seed, long)
