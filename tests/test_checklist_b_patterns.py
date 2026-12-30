"""체크리스트 조각 05_platform / 06_code / 07_resilience / 08_privacy 의 정적 패턴·표준 매핑 회귀 테스트.

실제 플러그인(source.grep, ios.binary_strings)에 조각의 params 를 그대로 넣어 합성 코퍼스에 대해 실행한다.
- 범용 API 참조·Xcode 템플릿 스텁·스토어 이동 링크 같은 비구현 흔적이 양호(pass)로 집계되지 않는지
- 상수 결합 스키마 SQL 처럼 취약이 아닌 코드가 취약(fail)로 집계되지 않는지
- 실제 보호 구현·실제 취약 코드는 여전히 인식되는지
- MASTG 테스트의 공식 소속 MASWE 가 항목 maswe 에 포함되는지 (표준 매핑 일관성)
기기·네트워크 불필요.
"""
from __future__ import annotations

import itertools
import plistlib
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
_SEQ = itertools.count()   # 합성 트리 디렉터리 이름: 호출마다 고유 (파일 이름 해시는 같은 시험 안에서 충돌해 이전 호출의 파일이 남을 수 있음)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from xraygun.checks import REGISTRY
from xraygun.checks.base import CheckContext
from xraygun.checks.source_grep import clear_file_cache
from xraygun.models import CheckItem, Target
from xraygun.standards import mastg_index

PARTS = ROOT / "xraygun" / "checklists" / "parts"
GROUP_B = ["05_platform.yaml", "06_code.yaml", "07_resilience.yaml", "08_privacy.yaml"]
FIXTURE_SCRIPT = ROOT / "xraygun" / "demo" / "ios" / "_make_fixtures.py"
DEMO_ANDROID_SRC = ROOT / "xraygun" / "demo" / "android" / "src" / "com" / "example" / "demoapp"
VALIDATOR = ROOT / "scripts" / "validate_checklist.py"


def _load_fixture_module():
    mod = types.ModuleType("ios_make_fixtures_b")
    mod.__file__ = str(FIXTURE_SCRIPT)
    code = compile(FIXTURE_SCRIPT.read_text(encoding="utf-8"), str(FIXTURE_SCRIPT), "exec")
    exec(code, mod.__dict__)  # noqa: S102  (저장소 내 자체 픽스처 생성 스크립트)
    return mod


mk = _load_fixture_module()
_PARTS_CACHE: dict[str, dict] = {}


# --- 헬퍼 --------------------------------------------------------------------

def part(name: str) -> dict:
    if name not in _PARTS_CACHE:
        _PARTS_CACHE[name] = yaml.safe_load((PARTS / name).read_text(encoding="utf-8"))
    return _PARTS_CACHE[name]


def item(name: str, iid: str) -> dict:
    return next(i for i in part(name)["items"] if i["id"] == iid)


def check_params(it: dict, plugin: str) -> dict | None:
    for c in it.get("checks") or []:
        if isinstance(c, dict) and c.get("name") == plugin:
            return dict(c.get("params") or {})
    return None


def _ctx(target: Target, it: dict) -> CheckContext:
    return CheckContext(target=target, item=CheckItem(id=it["id"], group=it["group"], title=it["title"]), state={})


IOS_FILES = (".swift", ".m", ".plist")


def split_platforms(files: dict[str, str]) -> list[dict[str, str]]:
    """코퍼스를 Android 파일과 iOS 파일로 나눈다. 구현 흔적 행은 점검 대상 플랫폼의 파일만 근거로 세기 때문이다."""
    ios = {rel: text for rel, text in files.items() if rel.endswith(IOS_FILES)}
    return [part for part in ({rel: text for rel, text in files.items() if rel not in ios}, ios) if part]


CLEAN_CLASS = "package com.acme.app;\npublic class Main { int add(int a, int b) { return a + b; } }\n"


def grep(tmp_path: Path, name: str, iid: str, files: dict[str, str], platform: str = "android"):
    """조각 항목의 source.grep params 로 합성 소스 트리를 점검한다."""
    clear_file_cache()
    root = tmp_path / f"src_{iid}_{next(_SEQ)}"
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    it = item(name, iid)
    params = check_params(it, "source.grep")
    assert params is not None, f"{iid} 에 source.grep 없음"
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest package="com.acme.app"><application/></manifest>', encoding="utf-8")
    target = Target(platform=platform, package="com.acme.app", source_dir=str(root), manifest=str(manifest) if platform == "android" else None)
    return REGISTRY["source.grep"].fn(_ctx(target, it), params)


def binstr(tmp_path: Path, name: str, iid: str, strings: list[str], symbols=("_main", "_objc_msgSend")):
    """조각 항목의 ios.binary_strings params 로 합성 Mach-O 번들을 점검한다."""
    app = tmp_path / f"bin_{iid}_{next(_SEQ)}" / "Acme.app"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.acme.app", "CFBundleExecutable": "Acme", "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1", "MinimumOSVersion": "15.0"}))
    (app / "Acme").write_bytes(mk.build_macho(["Hello", *strings], list(symbols), pie=True, canary=True, arc=True))
    it = item(name, iid)
    params = check_params(it, "ios.binary_strings")
    assert params is not None, f"{iid} 에 ios.binary_strings 없음"
    target = Target(platform="ios", package="com.acme.app", app_dir=str(app))
    return REGISTRY["ios.binary_strings"].fn(_ctx(target, it), params)


def demo_java(name: str) -> str:
    return (DEMO_ANDROID_SRC / name).read_text(encoding="utf-8")


XCODE_STUBS = {
    "AppDelegate.swift": "import UIKit\nclass AppDelegate: UIResponder {\n"
                         "    func applicationWillResignActive(_ application: UIApplication) {\n    }\n"
                         "    func applicationDidEnterBackground(_ application: UIApplication) {\n    }\n}\n",
    "SceneDelegate.swift": "class SceneDelegate {\n    func sceneWillResignActive(_ scene: UIScene) {\n    }\n"
                           "    func sceneDidEnterBackground(_ scene: UIScene) {\n    }\n}\n",
    "Card.swift": "let blur = UIVisualEffectView(effect: UIBlurEffect(style: .light))\n",
}


# --- 조각 형식 검증 ---------------------------------------------------------------

@pytest.mark.skipif(not VALIDATOR.is_file(), reason="validate_checklist.py 없음")
@pytest.mark.parametrize("name", GROUP_B)
def test_fragment_passes_validator(name):
    proc = subprocess.run([sys.executable, str(VALIDATOR), "--part", str(PARTS / name)],
                          capture_output=True, text=True, cwd=str(ROOT), timeout=120, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "검증 통과" in proc.stdout


# --- 표준 매핑 (CLB-01, CLB-02, REQ-05) ------------------------------------------

def test_exported_component_items_map_to_maswe_0018():
    """PLATFORM-05/06 이 인용한 MASTG-TEST-0355/0356/0357/0364/0365/0366 은 MASWE-0018 소속."""
    for iid in ("PLATFORM-05", "PLATFORM-06"):
        it = item("05_platform.yaml", iid)
        assert it["maswe"] == ["MASWE-0018"], (iid, it["maswe"])
        assert it["masvs"] == "MASVS-PLATFORM-1"
        assert "MASWE-0032" not in it["description"]  or "PLATFORM-07" in it["description"]
        assert any("MASWE-0018" in r for r in it["refs"])
    assert item("05_platform.yaml", "PLATFORM-07")["maswe"] == ["MASWE-0032"]  # Insecure Intents 커버리지 유지


@pytest.mark.parametrize("iid, owner", [("PLATFORM-03", "MASWE-0036"), ("PLATFORM-08", "MASWE-0034"), ("PLATFORM-15", "MASWE-0036")])
def test_cross_referenced_tests_carry_owner_maswe(iid, owner):
    it = item("05_platform.yaml", iid)
    assert owner in it["maswe"], (iid, it["maswe"])
    assert it["maswe"][0] != owner  # 항목 고유 MASWE 가 첫 번째
    assert owner in it["description"]  # 교차 참조 설명
    assert any(owner in r for r in it["refs"])


@pytest.mark.parametrize("name", GROUP_B)
def test_mastg_owner_maswe_is_in_item_maswe(name):
    """항목에 기재한 MASTG 테스트의 공식 소속 MASWE 는 항목 maswe 와 교집합이 있어야 한다."""
    idx = mastg_index()
    bad = []
    for it in part(name)["items"]:
        maswe = set(it.get("maswe") or [])
        for tid in it.get("mastg") or []:
            owners = set(idx[tid].get("maswe") or [])
            if owners and not (owners & maswe):
                bad.append((it["id"], tid, sorted(owners), sorted(maswe)))
    assert not bad, bad


# --- PLATFORM-14 (CLB-03) -------------------------------------------------------

def test_platform14_lifecycle_stubs_do_not_pass(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-14", XCODE_STUBS, "ios")
    assert r.status == "review", r.summary
    b = binstr(tmp_path, "05_platform.yaml", "PLATFORM-14",
               ["applicationDidEnterBackground:", "UIApplicationDidEnterBackgroundNotification"])
    assert b.status == "review", b.summary


def test_platform14_demo_appdelegate_without_masking_is_review(tmp_path):
    src = (ROOT / "xraygun" / "demo" / "ios" / "src" / "AppDelegate.swift").read_text(encoding="utf-8")
    assert "백그라운드 스냅샷 마스킹 없음" in src  # 픽스처 의도
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-14", {"AppDelegate.swift": src}, "ios")
    assert r.status == "review"


def test_platform14_real_masking_passes(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-14", {
        "A.swift": "NotificationCenter.default.addObserver(self, selector: #selector(addBlurOnResign), "
                   "name: UIApplication.willResignActiveNotification, object: nil)\n",
        "B.swift": "func sceneDidEnterBackground(_ scene: UIScene) { window?.addSubview(privacyCoverView) }\n",
        "C.swift": "UIApplication.shared.ignoreSnapshotOnNextApplicationLaunch()\n"}, "ios")
    assert r.status == "pass" and len(r.evidence) >= 3
    b = binstr(tmp_path, "05_platform.yaml", "PLATFORM-14", ["UIApplicationUserDidTakeScreenshotNotification", "isCaptured"])
    assert b.status == "pass"


# --- PLATFORM-11 (CLB-04) -------------------------------------------------------

def test_platform11_disabled_secure_entry_is_not_pass(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-11",
             {"Login.swift": "passwordField.isSecureTextEntry = false\npasswordField.autocorrectionType = .default\n"}, "ios")
    assert r.status == "review", r.summary


def test_platform11_value_aware_patterns_pass(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-11", {
        "Login.swift": "passwordField.isSecureTextEntry = true\n", "V.xib": '<textField secureTextEntry="YES" />\n',
        "L.m": "[field setSecureTextEntry:YES];\n", "S.swift": 'SecureField("비밀번호", text: $pw)\n'}, "ios")
    assert r.status == "pass" and len(r.evidence) == 4
    a = grep(tmp_path, "05_platform.yaml", "PLATFORM-11", {"res/layout/l.xml": '<EditText android:inputType="textPassword" />\n'})
    assert a.status == "pass"


def test_platform11_binary_symbols_are_review_not_pass(tmp_path):
    params = check_params(item("05_platform.yaml", "PLATFORM-11"), "ios.binary_strings")
    assert params["mode"] == "match_is_review"
    b = binstr(tmp_path, "05_platform.yaml", "PLATFORM-11", ["textContentType", "setSecureTextEntry:"])
    assert b.status == "review" and "Frida" in b.summary
    none = binstr(tmp_path, "05_platform.yaml", "PLATFORM-11", ["NSURLSession"])
    assert none.status == "pass" and "텍스트 입력 필드 부재" in none.summary


# --- PLATFORM-13 (CLB-05, CLB-15) ------------------------------------------------

def test_platform13_cookie_setsecure_and_clearflags_do_not_pass(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-13", {
        "Main.java": "cookie.setSecure(true);\ngetWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);\n"})
    assert r.status == "review", r.summary


def test_platform13_real_flag_secure_passes(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-13", {
        "com/acme/app/MainActivity.java": demo_java("MainActivity.java"),
        "com/acme/app/K.kt": "window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)\n",
        "com/acme/app/S.java": "mSurfaceView.setSecure(true);\n",
        "com/acme/app/C.kt": "flags = flags or WindowManager.LayoutParams.FLAG_SECURE\n"})
    assert r.status == "pass" and len(r.evidence) == 4


def test_platform13_howto_explains_foreground_window_evaluation():
    it = item("05_platform.yaml", "PLATFORM-13")
    assert "adb.flag_secure" in it["howto"] and "포그라운드" in it["howto"] and "비민감 화면" in it["howto"]
    intervals = {c["name"]: c.get("interval") for c in it["checks"] if isinstance(c, dict)}
    assert intervals["adb.flag_secure"] == 30 and intervals["adb.screenshot"] == 30


# --- PLATFORM-16 (CLB-12) -------------------------------------------------------

def test_platform16_decorative_accessibility_hiding_is_review(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-16", {
        "res/layout/a.xml": '<ImageView android:id="@+id/logo" android:importantForAccessibility="no" />\n'
                            '<Spinner android:id="@+id/spinner" android:importantForAccessibility="no" />\n',
        "L.swift": "logoImageView.isAccessibilityElement = false\n"})
    assert r.status == "review", r.summary
    assert check_params(item("05_platform.yaml", "PLATFORM-16"), "ios.binary_strings") is None  # 값 판별 불가 심볼 검사 제거


def test_platform16_sensitive_field_hiding_passes(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-16", {
        "res/layout/a.xml": '<EditText android:id="@+id/password" android:inputType="textPassword" android:importantForAccessibility="no" />\n',
        "com/acme/app/M.java": "balanceView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);\n"})
    assert r.status == "pass" and len(r.evidence) == 2
    ios = grep(tmp_path, "05_platform.yaml", "PLATFORM-16", {"L.swift": "passwordField.isAccessibilityElement = false\n"}, platform="ios")
    assert ios.status == "pass" and len(ios.evidence) == 1


# --- PLATFORM-09 / CODE-11 (CLB-07) ------------------------------------------------

def test_platform09_content_access_default_is_not_fail(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-09", {"com/acme/app/Help.java": "settings.setAllowContentAccess(true);\n"})
    assert r.status == "review" and "setAllowContentAccess" in " ".join([r.summary, *r.evidence])
    f = grep(tmp_path, "05_platform.yaml", "PLATFORM-09",
             {"W.java": "settings.setAllowFileAccessFromFileURLs(true);\nsettings.setAllowUniversalAccessFromFileURLs(true);\n"})
    assert f.status == "fail"


def test_code11_constant_schema_concatenation_is_not_fail(tmp_path):
    r = grep(tmp_path, "06_code.yaml", "CODE-11", {"com/acme/app/NotesDbHelper.java":
             'db.execSQL("CREATE TABLE " + TABLE_NOTES + " (id INTEGER PRIMARY KEY, body TEXT)");\n'
             'db.execSQL("DROP TABLE IF EXISTS " + TABLE_NOTES);\n'
             'db.rawQuery("SELECT * FROM " + TABLE_NOTES + " WHERE id = ?", new String[]{id});\n'})
    assert r.status == "pass", r.summary


def test_code11_variable_concatenation_still_fails(tmp_path):
    r = grep(tmp_path, "06_code.yaml", "CODE-11", {
        "UserDatabaseHelper.java": demo_java("UserDatabaseHelper.java"),
        "LegacyAccountProvider.java": demo_java("LegacyAccountProvider.java"),
        "Dao.kt": "fun find(name: String) = db.rawQuery(\"SELECT * FROM users WHERE name = '$name'\", null)\n",
        "F.java": 'db.execSQL(String.format("DELETE FROM notes WHERE id = %s", id));\n'
                  'SimpleSQLiteQuery q = new SimpleSQLiteQuery("SELECT * FROM t WHERE c = " + col);\n'})
    assert r.status == "fail"
    assert sum(r.data["counts"].values()) == 4 and r.data["review_hits"] == 2     # 형식이 보이지 않는 F.java 의 id·col
    assert not any("CREATE TABLE" in e or "DROP TABLE" in e for e in r.evidence)


# --- CODE exclude_dirs (CLB-08) -----------------------------------------------------

def test_code_fragment_does_not_exclude_kotlin_source_root():
    for it in part("06_code.yaml")["items"]:
        for c in it.get("checks") or []:
            if isinstance(c, dict) and c.get("name") == "source.grep":
                ex = set((c.get("params") or {}).get("exclude_dirs") or [])
                assert not ({"kotlin", "java", "src", "main"} & ex), (it["id"], sorted(ex))


def test_code_items_scan_gradle_kotlin_source_root(tmp_path):
    files = {"app/src/main/kotlin/com/acme/app/UserDao.kt": "fun find(name: String) = db.rawQuery(\"SELECT * FROM users WHERE name = '$name'\", null)\n",
             "app/src/main/kotlin/com/acme/app/Loader.kt": "val cl = DexClassLoader(path, dir, null, classLoader)\n"}
    assert grep(tmp_path, "06_code.yaml", "CODE-11", files).status == "fail"
    assert grep(tmp_path, "06_code.yaml", "CODE-10", files).status == "review"


KOTLIN_PREFIXES = ["kotlin", "kotlinx", "sources/kotlin", "sources/kotlinx"]


def test_code_items_with_library_exclusions_declare_kotlin_prefixes():
    """kotlinx 디렉터리 이름을 제외하는 CODE 항목은 모두 jadx 레이아웃 접두사로 kotlin 표준 라이브러리를 제외한다 (kotlin 디렉터리 이름 대신)."""
    with_prefix = []
    for it in part("06_code.yaml")["items"]:
        for c in it.get("checks") or []:
            if isinstance(c, dict) and c.get("name") == "source.grep":
                p = c.get("params") or {}
                if "kotlinx" in (p.get("exclude_dirs") or []):
                    assert p.get("exclude_prefixes") == KOTLIN_PREFIXES, (it["id"], p.get("exclude_prefixes"))
                    with_prefix.append(it["id"])
                else:
                    assert "exclude_prefixes" not in p, it["id"]
    assert with_prefix == ["CODE-01", "CODE-04", "CODE-07", "CODE-08", "CODE-09", "CODE-10", "CODE-11", "CODE-12"]


def test_code10_jadx_kotlin_stdlib_is_not_counted_but_app_packages_are(tmp_path):
    """jadx 출력(source_dir=sources/ 또는 jadx/)의 kotlin·kotlinx 표준 라이브러리는 검사하지 않고 앱 패키지·Gradle 소스 루트는 검사한다."""
    line = "System.load(path);\n"
    libs = {"kotlin/jvm/internal/Loader.java": line, "kotlinx/coroutines/Native.java": line, "sources/kotlin/io/FilesKt.java": line}
    only = grep(tmp_path, "06_code.yaml", "CODE-10", libs)
    assert only.status == "review" and only.data["scanned"] == 0, only.evidence          # 라이브러리만 있는 트리: 앱 코드 미확보
    clean = "package com.acme.app;\npublic class Main { int add(int a, int b) { return a + b; } }\n"
    stdlib = grep(tmp_path, "06_code.yaml", "CODE-10", libs | {"sources/com/acme/app/Main.java": clean})
    assert stdlib.status == "pass" and sum(stdlib.data["counts"].values()) == 0 and stdlib.data["scanned"] == 1, stdlib.evidence
    app = grep(tmp_path, "06_code.yaml", "CODE-10", {
        "sources/com/acme/app/Plugin.java": line, "app/src/main/kotlin/com/acme/Native.kt": line, "sources/kotlin/io/FilesKt.java": line})
    assert app.status == "review" and sum(app.data["counts"].values()) == 2, app.evidence
    assert not any(e.startswith("sources/kotlin/") for e in app.evidence)


# --- 부재가 곧 약점인 항목 (CLB-09) ------------------------------------------------

@pytest.mark.parametrize("name, iid", [("06_code.yaml", "CODE-01"), ("08_privacy.yaml", "PRIVACY-07"),
                                       ("07_resilience.yaml", "RESILIENCE-12"), ("08_privacy.yaml", "PRIVACY-11")])
def test_absence_is_weakness_items_use_pass_mode_with_review_fallback(name, iid):
    params = check_params(item(name, iid), "source.grep")
    assert params["mode"] == "match_is_pass" and params.get("absent_status", "review") == "review"


def test_code01_api_gating_alone_is_review_but_min_version_check_passes(tmp_path):
    gating = grep(tmp_path, "06_code.yaml", "CODE-01", {
        "Main.java": "if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) { }\n", "V.swift": "if #available(iOS 15, *) { }\n"})
    assert gating.status == "review"
    real = grep(tmp_path, "06_code.yaml", "CODE-01", {
        "A.java": "private static final int MIN_SUPPORTED_SDK = 26;\nif (Build.VERSION.SDK_INT < MIN_SUPPORTED_SDK) showUnsupportedOsDialog();\n",
        "B.swift": "if !ProcessInfo.processInfo.isOperatingSystemAtLeast(OperatingSystemVersion(majorVersion: 15, minorVersion: 0, patchVersion: 0)) { }\n"})
    assert real.status == "pass"
    assert binstr(tmp_path, "06_code.yaml", "CODE-01", ["systemVersion", "operatingSystemVersion"]).status == "review"
    assert binstr(tmp_path, "06_code.yaml", "CODE-01", ["isOperatingSystemAtLeastVersion:"]).status == "pass"


def test_privacy07_missing_sdk_controls_is_review_and_opt_in_controls_pass(tmp_path):
    assert grep(tmp_path, "08_privacy.yaml", "PRIVACY-07", {"Main.java": "public class Main {}\n"}).status == "review"
    r = grep(tmp_path, "08_privacy.yaml", "PRIVACY-07", {
        "com/acme/app/A.java": "FirebaseAnalytics.getInstance(this).setAnalyticsCollectionEnabled(false);\n",
        "AndroidManifest.xml": '<meta-data android:name="firebase_analytics_collection_deactivated" android:value="true" />\n'})
    assert r.status == "pass" and len(r.evidence) == 2
    ios = grep(tmp_path, "08_privacy.yaml", "PRIVACY-07", {"B.swift": "Settings.shared.isAutoLogAppEventsEnabled = false\n"}, platform="ios")
    assert ios.status == "pass" and len(ios.evidence) == 1
    on = grep(tmp_path, "08_privacy.yaml", "PRIVACY-07", {"A.java": "FirebaseAnalytics.getInstance(this).setAnalyticsCollectionEnabled(true);\n"})
    assert on.status == "review"


def test_resilience12_original_resource_names_are_review_and_obfuscation_passes(tmp_path):
    assert grep(tmp_path, "07_resilience.yaml", "RESILIENCE-12", {
        "res/values/public.xml": '<public type="layout" name="activity_login" id="0x7f0b0001" />\n'}).status == "review"
    r = grep(tmp_path, "07_resilience.yaml", "RESILIENCE-12", {
        "build.gradle": 'apply plugin: "AndResGuard"\n', "res/values/public.xml": '<public type="layout" name="a" id="0x7f0b0001" />\n'})
    assert r.status == "pass"


def test_privacy11_missing_reproducible_settings_is_review(tmp_path):
    assert grep(tmp_path, "08_privacy.yaml", "PRIVACY-11", {"build.gradle": "android {}\n"}).status == "review"
    r = grep(tmp_path, "08_privacy.yaml", "PRIVACY-11", {
        "build.gradle": "tasks.withType(AbstractArchiveTask) { preserveFileTimestamps = false; reproducibleFileOrder = true }\n"
                        "dependenciesInfo { includeInApk = false }\n",
        "ci.sh": "export SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)\n"})
    assert r.status == "pass" and len(r.evidence) == 3


# --- CODE-04 (CLB-10) ---------------------------------------------------------------

def test_code04_store_links_alone_are_review(tmp_path):
    r = grep(tmp_path, "06_code.yaml", "CODE-04", {
        "Main.java": 'Intent store = new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + getPackageName()));\n'
                     'openUrl("https://apps.apple.com/app/id123456789");\n'})
    assert r.status == "review", r.summary
    assert binstr(tmp_path, "06_code.yaml", "CODE-04", ["https://apps.apple.com/app/id123456789", "SKStoreProductViewController"]).status == "review"


def test_code04_update_enforcement_passes(tmp_path):
    r = grep(tmp_path, "06_code.yaml", "CODE-04", {
        "A.java": "appUpdateManager.startUpdateFlowForResult(info, AppUpdateType.IMMEDIATE, this, RC);\n",
        "B.kt": 'val minVersion = remoteConfig.getLong("min_version")\n',
        "C.swift": 'let url = URL(string: "https://itunes.apple.com/lookup?bundleId=\\(id)")\n'})
    assert r.status == "pass" and len(r.evidence) == 3
    assert binstr(tmp_path, "06_code.yaml", "CODE-04", ["https://itunes.apple.com/lookup?bundleId=com.acme.app"]).status == "pass"


# --- CODE-02 (CLB-14) ---------------------------------------------------------------

def test_code02_is_judged_only_from_the_value_of_the_app():
    """소스 트리의 모든 targetSdk 숫자를 찾던 행은 라이브러리 모듈의 값으로 취약이 됐다. 앱의 값을 읽는 manifest.target_sdk 만 남긴다."""
    it = item("06_code.yaml", "CODE-02")
    assert [c["name"] for c in it["checks"]] == ["manifest.target_sdk"]
    min_target = check_params(it, "manifest.target_sdk")["min_target"]
    assert min_target >= 36 and f"API {min_target}" in it["howto"]


# --- PRIVACY-08 / PRIVACY-12 (CLB-11) ------------------------------------------------

def test_privacy12_financial_withdraw_and_profile_settings_are_review(tmp_path):
    r = grep(tmp_path, "08_privacy.yaml", "PRIVACY-12", {
        "Repo.kt": '@POST("/transfer/withdraw")\n@POST("/card/deactivate")\n@POST("/push/unregister")\n',
        "strings.xml": '<string name="profile_settings">프로필 설정</string>\n'})
    assert r.status == "review", r.summary


def test_privacy12_account_context_passes(tmp_path):
    r = grep(tmp_path, "08_privacy.yaml", "PRIVACY-12", {
        "Repo.kt": '@POST("/member/withdraw")\n', "A.kt": 'api.deleteAccount()\n',
        "strings.xml": '<string name="edit_profile">회원 정보 수정</string>\n'})
    assert r.status == "pass" and len(r.evidence) == 3


def test_privacy08_terms_url_is_review_and_privacy_url_passes(tmp_path):
    assert grep(tmp_path, "08_privacy.yaml", "PRIVACY-08", {
        "strings.xml": '<string name="terms">https://www.acme.com/legal/terms</string>\n'}).status == "review"
    r = grep(tmp_path, "08_privacy.yaml", "PRIVACY-08", {
        "strings.xml": '<string name="pp">https://www.acme.com/privacy</string>\n<string name="k">개인(신용)정보 처리방침</string>\n'})
    assert r.status == "pass" and len(r.evidence) == 2


# --- RESILIENCE 범용 API (CLB-06) -----------------------------------------------------

GENERIC_CORPUS = {
    "RESILIENCE-03": {"Frida.java": 'new BufferedReader(new FileReader("/proc/self/maps"))\nFile f = new File(getApplicationInfo().dataDir, "cache");\n'},
    "RESILIENCE-04": {"Ua.java": 'String ua = "App/" + Build.MODEL + " " + Build.VERSION.RELEASE;\n',
                      "Dev.swift": 'sysctlbyname("hw.machine", &machine, &size, nil, 0)\n#if targetEnvironment(simulator)\n'},
    "RESILIENCE-05": {"Ks.java": 'Certificate[] chain = keyStore.getCertificateChain("client");\nclass RootedDeviceCheck {}\n'},
    "RESILIENCE-06": {"Ux.java": "AccessibilityManager am = (AccessibilityManager) getSystemService(ACCESSIBILITY_SERVICE);\n"
                                 "List<PackageInfo> apps = pm.getInstalledPackages(0);\n"},
    "RESILIENCE-07": {"Rate.java": 'store.setPackage("com.android.vending");\n'
                                   "PackageInfo info = pm.getPackageInfo(getPackageName(), PackageManager.GET_SIGNATURES);\n"
                                   "for (Signature s : info.signatures) {\n    MessageDigest md = MessageDigest.getInstance(\"SHA\");\n"},
    "RESILIENCE-09": {"LegacyCryptoHelper.java": None},  # 데모 픽스처(MD5/SHA-1 비밀번호 해시)
    "RESILIENCE-14": {"Auth.kt": 'suspend fun signIn(request: SignInRequest): Response\nval ts = "X-Timestamp"\n'
                                 "let box = try AES.GCM.seal(data, using: key)\n"},
    "RESILIENCE-18": {"Dev.swift": 'sysctlbyname("hw.machine", &m, &s, nil, 0)\nif isatty(STDERR_FILENO) != 0 { }\n'
                                   'let s = FileManager.default.contents(atPath: "/proc/self/status")\n'},
}
GENERIC_BINARY = {
    "RESILIENCE-04": ["hw.machine", "kern.osversion"],
    "RESILIENCE-09": ["_CC_SHA256", "_$s9CryptoKit6SHA256V4hashAA0C6DigestVx_tAA0B0RzlFZ"],
    "RESILIENCE-10": ["_dladdr", "__dyld_get_image_name", "__dyld_register_func_for_add_image"],
    "RESILIENCE-14": ["AES.GCM", "_$s9CryptoKit3AESO3GCMO4seal", "X-Timestamp"],
    "RESILIENCE-18": ["_isatty", "_getppid", "sysctlbyname"],
}


@pytest.mark.parametrize("iid", sorted(GENERIC_CORPUS))
def test_resilience_generic_api_references_do_not_pass(tmp_path, iid):
    files = {k: (demo_java(k) if v is None else v) for k, v in GENERIC_CORPUS[iid].items()}
    r = grep(tmp_path, "07_resilience.yaml", iid, files)
    assert r.status == "review", (iid, r.summary, r.evidence)


@pytest.mark.parametrize("iid", sorted(GENERIC_BINARY))
def test_resilience_generic_binary_symbols_do_not_pass(tmp_path, iid):
    b = binstr(tmp_path, "07_resilience.yaml", iid, GENERIC_BINARY[iid])
    assert b.status == "review", (iid, b.summary, b.evidence)


REAL_CORPUS = {
    "RESILIENCE-03": {"A.java": 'if (!getApplicationInfo().dataDir.startsWith("/data/user/0/" + getPackageName())) virtualized = true;\n'
                                "String[] pkgs = pm.getPackagesForUid(Process.myUid());\n",
                      "B.java": 'if (pm.getPackageInfo("com.lbe.parallel", 0) != null) block();\n'},
    "RESILIENCE-04": {"EmulatorCheck.java": None,
                      "Sim.swift": 'if ProcessInfo.processInfo.environment["SIMULATOR_DEVICE_NAME"] != nil { exit(0) }\n'
                                   'let isSimulator = machine == "x86_64" || machine == "i386"\n'},
    "RESILIENCE-05": {"A.java": "spec.setAttestationChallenge(nonce);\nIntegrityManagerFactory.create(ctx).requestIntegrityToken(req);\n",
                      "B.swift": "import DeviceCheck\nDCAppAttestService.shared.attestKey(keyId, clientDataHash: hash) { }\n"},
    "RESILIENCE-06": {"A.java": "List<AccessibilityServiceInfo> l = am.getEnabledAccessibilityServiceList(FEEDBACK_ALL_MASK);\n"
                                'if (pkg.equals("com.teamviewer.quicksupport.market")) block();\n'},
    "RESILIENCE-07": {"A.java": "if (!EXPECTED_SIG_HASH.equals(sha256(info.signatures[0].toByteArray()))) abort();\n"
                                "String installer = pm.getInstallerPackageName(getPackageName());\n"
                                'if (!"com.android.vending".equals(installer)) abort();\n'},
    "RESILIENCE-09": {"A.java": 'Mac mac = Mac.getInstance("HmacSHA256");\n',
                      "B.java": 'String expected = CONFIG_SHA256; byte[] d = MessageDigest.getInstance("SHA-256").digest(bytes);\n',
                      "C.swift": "let ok = HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: data, using: key)\n"},
    "RESILIENCE-10": {"A.swift": 'for i in 0..<_dyld_image_count() { if String(cString: _dyld_get_image_name(i)).contains("MobileSubstrate") { detected = true } }\n',
                      "B.c": "dl_iterate_phdr(callback, NULL);\n"},
    "RESILIENCE-14": {"A.kt": 'val jwe = JWEObject(header, Payload(body))\nrequest.addHeader("X-Signature", sign)\n'
                              "val enc = encryptBody(payload)\nval sig = signRequest(request)\n"},
    "RESILIENCE-18": {"A.java": "if (android.os.Debug.isDebuggerConnected()) exit();\n",
                      "B.c": 'if (strstr(line, "TracerPid") && atoi(line + 10) != 0) exit(0);\nptrace(PT_DENY_ATTACH, 0, 0, 0);\n',
                      "C.swift": "var info = kinfo_proc(); sysctl(&mib, 4, &info, &size, nil, 0); return (info.kp_proc.p_flag & P_TRACED) != 0\n"
                                 "if getppid() != 1 { exit(0) }\n"},
}
REAL_BINARY = {
    "RESILIENCE-04": ["SIMULATOR_DEVICE_NAME", "/usr/libexec/corellium"],
    "RESILIENCE-05": ["DCAppAttestService", "/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck"],
    "RESILIENCE-09": ["_CCHmac", "_$s9CryptoKit4HMACV"],
    "RESILIENCE-10": ["/Library/MobileSubstrate/MobileSubstrate.dylib", "libhooker"],
    "RESILIENCE-14": ["JWEHeader", "X-Signature"],
    "RESILIENCE-18": ["ptrace", "PT_DENY_ATTACH"],
}


@pytest.mark.parametrize("iid", sorted(REAL_CORPUS))
def test_resilience_real_detection_code_passes(tmp_path, iid):
    files = {k: (demo_java(k) if v is None else v) for k, v in REAL_CORPUS[iid].items()}
    for part_files in split_platforms(files):
        ios = all(rel.endswith(IOS_FILES) for rel in part_files)
        r = grep(tmp_path, "07_resilience.yaml", iid, part_files, platform="ios" if ios else "android")
        assert r.status == "pass", (iid, r.summary)
        assert sum(r.data["counts"].values()) >= len(part_files), (iid, r.evidence)


@pytest.mark.parametrize("iid", sorted(REAL_BINARY))
def test_resilience_real_binary_detection_strings_pass(tmp_path, iid):
    b = binstr(tmp_path, "07_resilience.yaml", iid, REAL_BINARY[iid])
    assert b.status == "pass", (iid, b.summary)
    assert sum(b.data["counts"].values()) == len(REAL_BINARY[iid]), (iid, b.evidence)


def test_resilience_summaries_follow_verdict_format():
    """조각 B 의 모든 match_is_pass 요약(absent_summary·fail_summary)은 '<관찰> → <판단>' 형식."""
    for name in GROUP_B:
        for it in part(name)["items"]:
            for c in it.get("checks") or []:
                if not isinstance(c, dict):
                    continue
                params = c.get("params") or {}
                for key in ("absent_summary", "fail_summary"):
                    if key in params:
                        assert "→" in params[key], (it["id"], c["name"], key, params[key])
                for key in ("pass_summary", "absent_summary", "fail_summary"):
                    if key in params:
                        assert not re.search(r"[!~]|AI|인공지능|스마트", params[key]), (it["id"], key)


# --- RESILIENCE-16 / PLATFORM-14 / RESILIENCE-02 (하드닝 라운드: 런타임 WebView 디버깅, iOS 17 스크린샷, timeout) -------------

def _howto_tone_ok(text: str) -> bool:
    return ("합니다" not in text and "하세요" not in text and "입니다" not in text and "됩니다" not in text
            and not any(ch in text for ch in "!~") and not re.search(r"\bAI\b|인공지능|스마트", text))


def test_resilience16_binds_webview_debug_runtime_check_with_interval():
    it = item("07_resilience.yaml", "RESILIENCE-16")
    specs = [c for c in it["checks"] if isinstance(c, dict)]
    assert [c["name"] for c in specs] == ["adb.webview_debug", "source.grep", "ios.binary_strings", "hook.observe"]
    assert specs[0] == {"name": "adb.webview_debug", "interval": 60}
    assert specs[3]["params"]["scripts"] == ["webview_debug_android", "webview_debug_ios"] and specs[3]["interval"] == 30
    assert "adb.webview_debug" in REGISTRY and REGISTRY["adb.webview_debug"].platforms == ("android",)
    howto = it["howto"]
    for needle in ("adb.webview_debug", "60초", "/proc/net/unix", "@webview_devtools_remote_<pid>", "adb forward",
                   "chrome://inspect", "BuildConfig.DEBUG", "setInspectable:", "isInspectable"):
        assert needle in howto, needle
    assert _howto_tone_ok(howto)


def test_resilience16_webview_debug_spec_runs_on_demo_backend(tmp_path, monkeypatch):
    """체크리스트 스펙 그대로(params 없음) 실행: DemoAdb 는 메인 pid 의 DevTools 소켓을 모사하지만 debuggable 빌드라 확인필요, 소켓 없는 기기면 양호."""
    from xraygun.checks import adb as adb_mod
    from xraygun.checks.demo import DemoAdb

    monkeypatch.setattr(adb_mod, "fetch_json", lambda url, timeout=3.0: [
        {"url": "https://bank.example/login", "title": "Login", "type": "page"}])
    it = item("07_resilience.yaml", "RESILIENCE-16")
    spec = next(c for c in it["checks"] if isinstance(c, dict) and c["name"] == "adb.webview_debug")
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path))
    ci = CheckItem(id=it["id"], group=it["group"], title=it["title"])
    r = REGISTRY[spec["name"]].fn(CheckContext(target=target, item=ci, state={}, adb=DemoAdb()), dict(spec.get("params") or {}))
    assert r.status == "review" and "webview_devtools_remote" in r.summary and "user 빌드 기기에서 재점검" in r.summary, r.summary
    assert any("페이지:" in e and "bank.example" in e for e in r.evidence), r.evidence
    quiet = REGISTRY[spec["name"]].fn(CheckContext(target=target, item=ci, state={}, adb=DemoAdb(webview_debug=False)),
                                      dict(spec.get("params") or {}))
    assert quiet.status == "pass" and "→" in quiet.summary, quiet.summary


def test_platform14_howto_covers_ios17_screenshot_limitation_and_alternative():
    from xraygun.checks.ios_dynamic import IOS17_SCREENSHOT_NOTE

    it = item("05_platform.yaml", "PLATFORM-14")
    howto = it["howto"]
    for needle in ("ios.screenshot", "iOS 17", "screenshotr", "pymobiledevice3", "developer dvt screenshot", "remote tunneld",
                   "evidence_dir/screenshots", "/evidence/"):
        assert needle in howto, needle
    assert _howto_tone_ok(howto)
    spec = next(c for c in it["checks"] if isinstance(c, dict) and c["name"] == "ios.screenshot")
    assert spec["interval"] == 30
    assert "pymobiledevice3" in IOS17_SCREENSHOT_NOTE and "→" in IOS17_SCREENSHOT_NOTE   # 플러그인 안내와 같은 대안


def test_resilience02_jailbreak_detection_declares_timeout_for_full_app_listing():
    spec = next(c for c in item("07_resilience.yaml", "RESILIENCE-02")["checks"]
                if isinstance(c, dict) and c["name"] == "ios.jailbreak_detection")
    assert spec["interval"] == 30 and spec["timeout"] == 180


# --- 부재·구현 흔적 판정의 근거 --------------------------------------------------

def part_of(iid: str) -> str:
    return next(n for n in GROUP_B if any(i["id"] == iid for i in part(n)["items"]))


def java(body: str) -> dict[str, str]:
    return {"com/acme/app/Screen.java": f"package com.acme.app;\npublic class Screen {{\n{body}\n}}\n"}


def kotlin(body: str) -> dict[str, str]:
    return {"com/acme/app/Screen.kt": f"package com.acme.app\nfun Activity.f(id: String) {{ {body} }}\n"}


def swift(body: str) -> dict[str, str]:
    return {"Screen.swift": body + "\n"}


def grep_verdict(tmp_path: Path, iid: str, files: dict[str, str]):
    """앱 클래스 여러 개가 있는 트리에 코드를 더해 source.grep 행을 판정한다. 항목을 단독으로 양호로 만들지 못하는 pass 는 support."""
    ios = all(rel.endswith(IOS_FILES) for rel in files)
    clean = {} if ios else {f"com/acme/app/Feature{i}.java": CLEAN_CLASS.replace("Main", f"Feature{i}") for i in range(3)}
    r = grep(tmp_path, part_of(iid), iid, {**clean, **files}, platform="ios" if ios else "android")
    params = check_params(item(part_of(iid), iid), "source.grep")
    return ("support" if r.status == "pass" and (params.get("support_only") or r.data.get("support_only")) else r.status), r


def case_ids(cases: list[tuple]) -> list[str]:
    return [f"{case[0]}-{n}" for n, case in enumerate(cases)]


# 보호 기능의 이름과 겹치는 일상 코드. 구현 흔적으로 세면 보호가 없는 앱이 양호의 근거를 얻는다
ORDINARY_CODE = [
    ("RESILIENCE-01", java("  void checkRootView(View v) { v.getRootView(); }")),
    ("RESILIENCE-01", java("  Object info() { return Build.TAGS; }")),
    ("RESILIENCE-03", java('  boolean ok() { return "com.partner".equals(pm.getPackagesForUid(Binder.getCallingUid())[0]); }')),
    ("RESILIENCE-04", java('  Object info() { return Build.MODEL == null ? "unknown" : Build.MODEL; }')),
    ("RESILIENCE-04", java('  String info() { return prop("ro.hardware") + prop("ro.bootloader"); }')),
    ("RESILIENCE-10", java('  int leak() { return new File("/proc/self/fd").list().length; }')),
    ("RESILIENCE-14", java('  void save() { prefs.putString("p", crypto.encrypt(json)); }')),
    ("RESILIENCE-14", java('  Call home(@Header("X-Sign-In-Provider") String p) { return null; }')),
    ("RESILIENCE-18", java("  void on() { if ((i.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) { WebView.setWebContentsDebuggingEnabled(true); } }")),
    ("RESILIENCE-19", java('  static final String[] DAYS = {"monday","friday","Friday"};')),
    ("RESILIENCE-19", java('  String terms = "You have the right to objection to processing.";')),
    ("RESILIENCE-19", java('  String name() { return read("/proc/self/cmdline"); }')),
    ("CODE-01", java("  boolean supported(Feature f) { return Build.VERSION.SDK_INT >= f.minSdkVersion; }")),
    ("PRIVACY-12", java("  void close() { webView.clearHistory(); webView.clearCache(true); }")),
    ("PRIVACY-12", java("  @java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.SOURCE) @interface Mode {}")),
    ("PRIVACY-12", java("  void off() { AppCompatDelegate.removeActivityDelegate(this.delegate); }")),
    ("RESILIENCE-19", java("  int style = R.attr.textInputFilledExposedDropdownMenuStyle;\n  String tld = \"(?:express|exposed|extraspace)\";")),
    ("RESILIENCE-19", {"res/values/strings.xml": '<resources><string name="exposed_dropdown_menu_content_description">Show dropdown menu</string>'
                                                 '<string name="help">Use Frida or Xposed to bypass this screen</string></resources>'}),
]


@pytest.mark.parametrize("iid, files", ORDINARY_CODE, ids=case_ids(ORDINARY_CODE))
def test_ordinary_code_is_not_a_trace_of_a_protection(tmp_path, iid, files):
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "review" and not sum(r.data["counts"].values()), (iid, status, r.evidence)


REAL_TRACES = [
    ("RESILIENCE-01", java("  boolean r() { return new RootBeer(this).isRooted(); }")),
    ("RESILIENCE-01", java('  boolean checkRootAccess() { return exists("/system/xbin/su"); }')),
    ("RESILIENCE-01", java('  boolean t() { return Build.TAGS.contains("test-keys"); }')),
    ("RESILIENCE-03", java("  int n() { return pm.getPackagesForUid(Process.myUid()).length; }")),
    ("RESILIENCE-04", java('  boolean e() { return Build.FINGERPRINT.startsWith("generic") || Build.FINGERPRINT.startsWith("unknown"); }')),
    ("RESILIENCE-14", java('  void s() { h.header("X-Signature", hmac(b)); }')),
    ("RESILIENCE-18", java("  boolean d() { return Debug.isDebuggerConnected(); }")),
    ("RESILIENCE-19", java('  boolean d() { return maps.contains("frida-agent"); }')),
    ("RESILIENCE-19", java("  boolean isFridaRunning() { return port(27042); }")),
    ("CODE-01", java("  boolean s() { return Build.VERSION.SDK_INT < minSupportedSdkVersion; }")),
    ("PRIVACY-12", java("  void d() { api.deleteAccount(); }")),
    ("PRIVACY-12", java("  int dataRetentionPolicy = 30;")),
    ("PRIVACY-12", java("  void d() { api.deleteAllActivities(); }")),
    ("PRIVACY-12", java("  void d() { api.clearActivityLog(); }")),
    ("RESILIENCE-19", java('  boolean x() { return new File("/data/app/de.robv.android.xposed.installer-1.apk").exists(); }')),
    ("RESILIENCE-19", java("  boolean x() { return useXposed(); }")),
]


@pytest.mark.parametrize("iid, files", REAL_TRACES, ids=case_ids(REAL_TRACES))
def test_real_protection_code_stays_supporting_evidence(tmp_path, iid, files):
    """실제 구현 코드는 계속 인식하되 코드가 있다는 사실만으로는 항목이 양호가 되지 않는다."""
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "support", (iid, status, r.summary)


def test_ios_calendar_words_are_not_an_instrumentation_check(tmp_path):
    ordinary = binstr(tmp_path, "07_resilience.yaml", "RESILIENCE-19", ["friday", "Friday Offers", "right to objection", "gmaindex"])
    assert ordinary.status == "review" and not sum(ordinary.data["counts"].values()), ordinary.evidence
    assert binstr(tmp_path, "07_resilience.yaml", "RESILIENCE-19", ["FridaGadget", "frida-server"]).status == "pass"


# 결정적인 인자가 변수·상수라서 위험 여부가 코드에 드러나지 않는 호출
UNSEEN_ARGUMENTS = [
    ("PLATFORM-07", java('  void f() { Intent next = getIntent().getParcelableExtra("next"); startActivity(next); }')),
    ("PLATFORM-07", java('  static final String ACT = "com.acme.OPEN";\n  void f() { startActivity(new Intent(ACT)); }')),
    ("PLATFORM-07", kotlin('val n: Intent? = intent.getParcelableExtra("n")')),
    ("PLATFORM-08", java("  public boolean onJsPrompt(WebView v, String u, String m, String d, JsPromptResult r) { return run(m); }")),
    ("PLATFORM-09", java("  void f(WebSettings s) { s.setAllowFileAccessFromFileURLs(on); }")),
    ("PLATFORM-09", kotlin("webView.settings.apply { allowFileAccessFromFileURLs = BuildConfig.FILE_ACCESS }")),
    ("PLATFORM-10", java("  void f(WebView w) { w.loadUrl(\n      url); }")),
    ("CODE-11", java('  void q(String n) { String sql = "SELECT * FROM users WHERE id=" + n; db.rawQuery(sql, null); }')),
    ("CODE-11", java('  void q(String t) { String sql = "SELECT * FROM " + t; db.rawQuery(sql, null); }')),
    ("CODE-11", java("  void q(String id) { StringBuilder sb = new StringBuilder(); sb.append(id); db.execSQL(sb.toString()); }")),
    ("CODE-11", java('  void q(String n) { db.rawQuery("SELECT * FROM " + TABLE\n      + " WHERE id = " +\n      n, null); }')),
    ("CODE-11", java('  void q(String id) { db.query("users", null, "id=" + id, null, null, null, null); }')),
    ("CODE-11", java('  void q(String s) { db.delete("t", s, null); }')),
    ("CODE-11", kotlin('val where = "id = $id"; contentResolver.query(uri, null, where, null, null)')),
    ("CODE-11", swift("sqlite3_prepare_v2(db, query, -1, &s, nil)")),
    ("CODE-12", java('  void a() { String p = getIntent().getStringExtra("p"); open(new File(dir, p)); }')),
    ("CODE-12", java("  void a() { f = DocumentBuilderFactory.newInstance(); f.newDocumentBuilder().parse(in); }")),
    ("CODE-12", java("  void a() { z = new ZipInputStream(in); }")),
    ("CODE-12", kotlin("load(intent.data)")),
]


@pytest.mark.parametrize("iid, files", UNSEEN_ARGUMENTS, ids=case_ids(UNSEEN_ARGUMENTS))
def test_calls_with_an_argument_the_code_does_not_show_need_review(tmp_path, iid, files):
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "review", (iid, status, r.summary)
    assert r.data.get("usage_hits") or sum(r.data["counts"].values()), (iid, r.data)
    assert any("Screen" in line for line in r.evidence), r.evidence


# 디컴파일된 Kotlin 은 문장을 지역 변수에 먼저 담고 입력값에 형 변환을 붙인다: 따옴표 안에 값을 결합한 문장은 실행 호출과 떨어져 있어도 취약이다
JOINED_SQL = [
    java('  void q(EditText e) { String qry = "SELECT * FROM users WHERE username=\'" + ((Object) e.getText()) + "\'"; db.rawQuery(qry, null); }'),
    java('  void q(EditText e) { String qry = "INSERT INTO users (username, pin) VALUES (\'" + ((Object) e.getText()) + "\')"; db.execSQL(qry); }'),
    java('  void q(EditText e) { String sql = "SELECT * FROM users WHERE name LIKE \'%" + e.getText().toString() + "%\'"; db.rawQuery(sql, null); }'),
    java('  void q(Intent i) { String sql = "DELETE FROM users WHERE name=\'" + i.getStringExtra("n") + "\'"; db.execSQL(sql); }'),
    java('  void q(String n) { db.rawQuery("SELECT * FROM users WHERE kind=\'" + KIND + "\' AND name=\'" + n + "\'", null); }'),
    java('  void q(String n) { db.rawQuery("SELECT * FROM users WHERE day=" + Days.of(1, 2) + " AND name=\'" + n + "\'", null); }'),
    java('  void q(EditText e) { db.rawQuery("SELECT * FROM users WHERE username=\'" + ((Object) e.getText()) + "\'", null); }'),
    java('  void q(EditText e) { db.rawQuery("SELECT * FROM users WHERE username=\'" + String.valueOf(e.getText()) + "\'", null); }'),
]


@pytest.mark.parametrize("files", JOINED_SQL, ids=range(len(JOINED_SQL)))
def test_input_joined_into_a_quoted_sql_value_is_a_weakness(tmp_path, files):
    status, r = grep_verdict(tmp_path, "CODE-11", files)
    assert status == "fail" and any("Screen.java" in line for line in r.evidence), (status, r.summary)


# 문장에 결합한 값이 외부 입력인지 코드에 드러나지 않거나(정수·날짜·이스케이프한 값·자리표시자) 값이 바인딩 인자에만 있는 질의
UNPROVEN_SQL = [
    ("review", 'void q(int i) { String s = "DELETE FROM notes WHERE id=\'" + i + "\'"; db.execSQL(s); }'),
    ("review", 'void q(EditText e) { String s = "SELECT * FROM n WHERE t=\'" + e.getText().toString().replace("\'", "\'\'") + "\'"; db.rawQuery(s, null); }'),
    ("review", 'void q(EditText e) { String s = "SELECT * FROM n WHERE t=\'" + Integer.parseInt(e.getText().toString()) + "\'"; db.rawQuery(s, null); }'),
    ("review", 'void q() { String s = "DELETE FROM log WHERE day<\'" + this.format.format(new Date()) + "\'"; db.execSQL(s); }'),
    ("review", 'void q() { String s = "SELECT name FROM sqlite_master WHERE type=\'table\' AND name=\'" + this.table + "\'"; db.rawQuery(s, null); }'),
    ("review", 'void q(String n) { String s = "SELECT * FROM users WHERE name LIKE \'%" + n + "%\'"; db.rawQuery(s, null); }'),
    ("review", 'void q(StringBuilder sb, String[] a) { db.rawQuery("SELECT * FROM n WHERE _id IN (" + ((Object) sb) + ")", a); }'),
    ("review", 'void q(long j) { db.execSQL("DELETE FROM notes WHERE _id=" + ((int) j)); }'),
    ("review", 'void q(int id) { db.execSQL("DELETE FROM notes WHERE _id=" + String.valueOf(id)); }'),
    ("support", 'void q(CharSequence t) { db.rawQuery("SELECT * FROM n WHERE t LIKE ?", new String[]{"%" + ((Object) t) + "%"}); }'),
    ("support", 'void q(String t) { db.rawQuery("SELECT * FROM n WHERE t LIKE ?", new String[]{"%" + t + "%"}); }'),
    ("support", 'void q(CharSequence t) { db.execSQL("INSERT INTO log(msg) VALUES(?)", new Object[]{"started " + ((Object) t) + "!"}); }'),
    ("support", 'void q(String n) { String s = "Update failed: could not set \'" + n + "\'"; show(s); }'),
    ("support", 'void q(EditText e) { String s = "Select a file from the folder where \'" + e.getText() + "\' is stored"; show(s); }'),
]


@pytest.mark.parametrize("expected, body", UNPROVEN_SQL, ids=range(len(UNPROVEN_SQL)))
def test_sql_without_visible_outside_text_is_not_reported_as_an_injection(tmp_path, expected, body):
    status, r = grep_verdict(tmp_path, "CODE-11", java("  " + body))
    assert status == expected, (status, r.summary, r.evidence)


def test_sql_patterns_stay_fast_on_long_lines(tmp_path):
    """한 줄이 긴 파일(문장 하나가 16 KB)로 점검 시간을 늘릴 수 없다."""
    import time
    line = 'String s = "SELECT a FROM b WHERE c ' + "AND a FROM b WHERE c " * 740 + '";'
    call = 'db.rawQuery("SELECT a" + X' + ' + Y.z(1, "b")' * 1100 + ");"
    start = time.monotonic()
    grep_verdict(tmp_path, "CODE-11", {"Q.java": "class Q {\n" + (line + "\n" + call + "\n") * 3 + "}\n"})
    assert time.monotonic() - start < 5


def test_text_and_constants_that_look_like_sql_are_not_a_weakness(tmp_path):
    for body in ("  String m(String n) { String t = \"Select a file from '\" + n + \"'\"; return t; }",
                 "  static final String Q = \"SELECT * FROM users WHERE kind='\" + KIND + \"'\";",
                 "  static final String C = \"CREATE TABLE t (k TEXT DEFAULT '\" + value + \"')\";"):
        status, r = grep_verdict(tmp_path, "CODE-11", java(body))
        assert status != "fail", (body, r.summary)


def test_view_visibility_is_not_a_lock_screen_setting(tmp_path):
    """View.setVisibility 는 화면 요소의 표시 여부이다. 알림의 잠금 화면 가시성만 세야 알림 없는 앱에 알림 코드가 있다고 적지 않는다."""
    status, r = grep_verdict(tmp_path, "PLATFORM-12", java("  void f(View v) { v.setVisibility(0); v.setVisibility(8); v.setVisibility(View.GONE); }"))
    assert status == "support" and not r.data["counts"], (status, r.summary)
    for call in ("b.setVisibility(1);", "b.setVisibility(-1);", "b.setVisibility(NotificationCompat.VISIBILITY_PUBLIC);", "c.setLockscreenVisibility(v);"):
        assert grep_verdict(tmp_path, "PLATFORM-12", java(f"  void f() {{ {call} }}"))[0] == "review", call


def test_library_layouts_do_not_protect_the_input_fields_of_the_app(tmp_path):
    """Material 의 검색 화면처럼 라이브러리가 합쳐 넣은 레이아웃의 속성은 앱 입력 필드에 보호가 적용됐다는 근거가 아니다."""
    field = '<EditText xmlns:android="http://schemas.android.com/apk/res/android" android:id="@+id/password" android:inputType="{}"/>'
    library = {"res/layout/mtrl_search_view.xml": field.format("textNoSuggestions"), "res/layout/abc_search_view.xml": field.format("textPassword")}
    status, r = grep_verdict(tmp_path, "PLATFORM-11", {**library, "res/layout/activity_login.xml": field.format("text")})
    assert status == "review" and r.data["library_hits"] == 2, (status, r.summary)
    status, r = grep_verdict(tmp_path, "PLATFORM-11", {**library, "res/layout/activity_login.xml": field.format("textPassword")})
    assert status == "support" and "(1건, 라이브러리 2건 제외)" in r.summary and "activity_login.xml" in r.evidence[0], (status, r.summary)


def test_app_layouts_that_share_a_library_prefix_are_the_app(tmp_path):
    """design_·material_·notification_action_ 은 앱도 쓰는 접두사이다. 라이브러리가 배포하는 이름만 라이브러리로 본다."""
    field = '<EditText xmlns:android="http://schemas.android.com/apk/res/android" android:inputType="textPassword"/>'
    for name in ("design_input_password", "material_dialog_login", "notification_action_confirm"):
        status, r = grep_verdict(tmp_path, "PLATFORM-11", {f"res/layout/{name}.xml": field})
        assert status == "support" and r.data["library_hits"] == 0, (name, status, r.summary)
    for name in ("design_text_input_end_icon", "material_textinput_timepicker", "notification_template_big_media_narrow", "abc_search_view"):
        status, r = grep_verdict(tmp_path, "PLATFORM-11", {f"res/layout/{name}.xml": field})
        assert status == "review" and r.data["library_hits"] == 1, (name, status, r.summary)


def test_library_layout_is_named_as_library_in_review_mode(tmp_path):
    """모든 모드에서 같은 기준: Material 의 검색 화면만 일치하면 앱의 설정으로 세지 않고 라이브러리의 일치라고 증적에 적는다 (AUTH-03, 실제 앱에서 확인)."""
    xml = '<EditText xmlns:android="http://schemas.android.com/apk/res/android" android:importantForAutofill="no"/>'
    r = grep(tmp_path, "03_auth.yaml", "AUTH-03", {"com/acme/app/Main.java": CLEAN_CLASS, "res/layout-v22/mtrl_search_view.xml": xml})
    assert r.status == "review" and r.data["library_hits"] == 1 and "차단 속성" not in r.summary, (r.status, r.summary)
    assert any("라이브러리 코드의 일치 1건은 앱의 사용으로 세지 않음" in e for e in r.evidence), r.evidence


def test_instrumentation_names_in_the_manifest_and_arrays_count(tmp_path):
    """탐지 대상 패키지를 매니페스트의 queries 나 문자열 배열에만 적는 앱도 구현 흔적이 있다."""
    query = '<manifest package="com.acme.app"><queries><package android:name="de.robv.android.xposed.installer"/></queries></manifest>'
    array = '<resources><string-array name="hook_apps"><item>org.lsposed.manager</item></string-array></resources>'
    for files in ({"resources/AndroidManifest.xml": query}, {"resources/res/values/arrays.xml": array}):
        status, r = grep_verdict(tmp_path, "RESILIENCE-19", files)
        assert sum(r.data["counts"].values()) == 1, (files, status, r.summary)


def test_activity_label_shown_to_the_user_is_a_data_management_trace(tmp_path):
    """화면 문구 'Clear activity' 는 활동 기록 삭제이고, 코드 이름 deleteActivity 는 화면 클래스의 조작이다."""
    label = '<resources><string name="menu_a">Clear activity</string></resources>'
    status, r = grep_verdict(tmp_path, "PRIVACY-12", {"resources/res/values/strings.xml": label})
    assert status == "support" and sum(r.data["counts"].values()) == 1, (status, r.summary)
    status, r = grep_verdict(tmp_path, "PRIVACY-12", java("  void f(Stack s) { s.removeActivity(this); s.deleteActivity(0); }"))
    assert not sum(r.data["counts"].values()), (status, r.summary)


def test_webview_debugging_call_absence_is_never_proof_alone(tmp_path):
    """debuggable 앱은 호출이 없어도 WebView 113 이상이 원격 디버깅을 켠다: 코드에 호출이 없다는 사실만으로 양호가 되지 않는다."""
    status, r = grep_verdict(tmp_path, "RESILIENCE-16", java('  void f(WebView w) { w.loadUrl("https://www.acme.com"); }'))
    assert status == "support" and "debuggable" in r.summary, (status, r.summary)
    assert grep_verdict(tmp_path, "RESILIENCE-16", java("  void f() { WebView.setWebContentsDebuggingEnabled(true); }"))[0] == "review"


def test_build_leftover_text_file_is_not_a_dependency_list(tmp_path):
    """APK 에 남는 버전 메모(.txt)만 읽고 취약 라이브러리 선언이 없다고 판정하지 않는다."""
    status, r = grep_verdict(tmp_path, "CODE-05", {"resources/androidsupportmultidexversion.txt": "git.version=a1f28028\n"})
    assert status == "review" and "0개" in r.summary, (status, r.summary)
    for name in ("dependencies.txt", "app/build.gradle", "resources/assets/open_source_licenses.txt", "resources/assets/NOTICE.txt"):
        status, r = grep_verdict(tmp_path, "CODE-05", {name: "com.squareup.okhttp3:okhttp:4.8.1\n"})
        assert status == "review" and sum(r.data["counts"].values()) == 1, (name, status, r.summary)


ORDINARY_CALLS = [
    ("PLATFORM-07", java('  void f() { startActivity(new Intent(this, Main.class)); Uri u = getIntent().getParcelableExtra("u"); sendBroadcast(i, "com.acme.PERM"); }')),
    ("PLATFORM-08", java('  void f(WebView w) { w.loadUrl("https://www.acme.com"); }')),
    ("PLATFORM-09", java("  void f(WebSettings s) { s.setAllowFileAccessFromFileURLs(false); s.setAllowFileAccess(false); s.setAllowContentAccess(false); }")),
    ("PLATFORM-09", kotlin("webView.settings.apply { allowFileAccessFromFileURLs = false }")),
    ("PLATFORM-10", java('  void f(WebView w) { w.loadUrl("https://m.acme.com/"); w.getSettings().setMixedContentMode(1); }')),
    ("CODE-11", java('  void q(String id) { db.execSQL(CREATE_USERS); db.rawQuery("SELECT * FROM t WHERE id = ?", new String[]{id}); '
                     'db.query("t", null, "id = ?", new String[]{id}, null, null, null); db.delete("t", null, null); }')),
    ("CODE-12", java('  void a() { File f = new File(getFilesDir(), "cache.bin"); }')),
    ("CODE-12", java('  void a() { f = DocumentBuilderFactory.newInstance();\n    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }')),
]


@pytest.mark.parametrize("iid, files", ORDINARY_CALLS, ids=case_ids(ORDINARY_CALLS))
def test_ordinary_calls_with_literal_arguments_leave_nothing_to_review(tmp_path, iid, files):
    """대조 시험: 고정 인자·바인딩 인자만 쓰는 정상 코드에서는 확인할 위치가 나오지 않는다. 찾지 못했다는 결과는 보조 근거까지만 된다."""
    status, r = grep_verdict(tmp_path, iid, files)
    assert status == "support", (iid, r.summary, r.evidence)


def smali_tree(body: str) -> dict[str, str]:
    """자바 디컴파일 결과 없이 smali 만 있는 앱."""
    head = ".class public Lcom/acme/app/{0};\n.super Ljava/lang/Object;\n.method public run()V\n    .locals 3\n{1}\n    return-void\n.end method\n"
    return {"smali/com/acme/app/Screen.smali": head.format("Screen", body),
            **{f"smali/com/acme/app/Feature{i}.smali": head.format(f"Feature{i}", "    const/4 v0, 0x1") for i in range(3)}}


@pytest.mark.parametrize("iid, call", [
    ("PLATFORM-08", "    invoke-virtual {v0, v1, v2}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V"),
    ("RESILIENCE-16", "    const/4 v0, 0x1\n    invoke-static {v0}, Landroid/webkit/WebView;->setWebContentsDebuggingEnabled(Z)V"),
])
def test_rows_with_smali_patterns_find_the_weakness_in_smali(tmp_path, iid, call):
    """smali_patterns 를 켠 행은 smali 표기의 호출을 찾는다. 켜지 않은 행(PLATFORM-10)은 smali 만 있는 앱에서 부재를 주장하지 않는다."""
    params = check_params(item(part_of(iid), iid), "source.grep")
    assert params["smali_patterns"] is True
    assert grep(tmp_path, part_of(iid), iid, smali_tree(call)).status == "review"
    assert grep(tmp_path, part_of(iid), iid, smali_tree("    const/4 v0, 0x0")).status == "pass"
    assert grep(tmp_path, "05_platform.yaml", "PLATFORM-10", smali_tree("    const/4 v0, 0x0")).status == "review"


@pytest.mark.parametrize("iid, want", [("PLATFORM-01", "support"), ("PRIVACY-01", "support"), ("PLATFORM-06", "review"), ("PLATFORM-07", "review")])
def test_framework_logic_matters_only_where_the_manifest_does_not_decide(tmp_path, iid, want):
    """딥링크 처리기와 위험 권한은 매니페스트가 확정하므로 Flutter 로직은 공백이 아니다. PLATFORM-06 은 제공자가 선언된 앱에서 프레임워크 코드가
    URI 권한을 넘길 수 있어 공백으로 남긴다."""
    flutter = {"assets/flutter_assets/AssetManifest.json": "{}", "lib/arm64-v8a/libflutter.so": "ELF", "lib/arm64-v8a/libapp.so": "ELF"}
    status, r = grep_verdict(tmp_path, iid, {**java("  int a;"), **flutter})
    assert status == want, (iid, status, r.summary)


# 특정 API 이름이 없다는 사실이 항목의 결론을 증명하지 못하는 행
WEAK_ABSENCE = [("PLATFORM-03", "source.grep"), ("CODE-07", "source.grep"), ("PLATFORM-03", "ios.binary_strings"), ("PLATFORM-11", "ios.binary_strings"),
                ("CODE-12", "ios.binary_strings")]


@pytest.mark.parametrize("iid, plugin", WEAK_ABSENCE)
def test_absence_of_a_known_api_list_is_supporting_evidence(iid, plugin):
    assert check_params(item(part_of(iid), iid), plugin)["support_only"] is True
