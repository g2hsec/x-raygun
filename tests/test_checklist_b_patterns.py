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
    target = Target(platform=platform, package="com.acme.app", source_dir=str(root))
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
        "MainActivity.java": demo_java("MainActivity.java"),
        "K.kt": "window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)\n",
        "S.java": "mSurfaceView.setSecure(true);\n",
        "C.kt": "flags = flags or WindowManager.LayoutParams.FLAG_SECURE\n"})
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
        "L.swift": "passwordField.isAccessibilityElement = false\n",
        "M.java": "balanceView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES);\n"})
    assert r.status == "pass" and len(r.evidence) == 3


# --- PLATFORM-09 / CODE-11 (CLB-07) ------------------------------------------------

def test_platform09_content_access_default_is_not_fail(tmp_path):
    r = grep(tmp_path, "05_platform.yaml", "PLATFORM-09", {"Help.java": "settings.setAllowContentAccess(true);\n"})
    assert r.status == "pass" and "setAllowContentAccess" in r.summary
    f = grep(tmp_path, "05_platform.yaml", "PLATFORM-09",
             {"W.java": "settings.setAllowFileAccessFromFileURLs(true);\nsettings.setAllowUniversalAccessFromFileURLs(true);\n"})
    assert f.status == "fail"


def test_code11_constant_schema_concatenation_is_not_fail(tmp_path):
    r = grep(tmp_path, "06_code.yaml", "CODE-11", {"NotesDbHelper.java":
             'db.execSQL("CREATE TABLE " + TABLE_NOTES + " (id INTEGER PRIMARY KEY, body TEXT)");\n'
             'db.execSQL("DROP TABLE IF EXISTS " + TABLE_NOTES);\n'
             'db.rawQuery("SELECT * FROM " + TABLE_NOTES + " WHERE id = ?", new String[]{id});\n'})
    assert r.status == "pass", r.summary


def test_code11_variable_concatenation_still_fails(tmp_path):
    r = grep(tmp_path, "06_code.yaml", "CODE-11", {
        "UserDatabaseHelper.java": demo_java("UserDatabaseHelper.java"),
        "LegacyAccountProvider.java": demo_java("LegacyAccountProvider.java"),
        "Dao.kt": "db.rawQuery(\"SELECT * FROM users WHERE name = '$name'\", null)\n",
        "F.java": 'db.execSQL(String.format("DELETE FROM notes WHERE id = %s", id));\n'
                  'SimpleSQLiteQuery q = new SimpleSQLiteQuery("SELECT * FROM t WHERE c = " + col);\n'})
    assert r.status == "fail"
    assert sum(r.data["counts"].values()) == 6
    assert not any("CREATE TABLE" in e or "DROP TABLE" in e for e in r.evidence)


# --- CODE exclude_dirs (CLB-08) -----------------------------------------------------

def test_code_fragment_does_not_exclude_kotlin_source_root():
    for it in part("06_code.yaml")["items"]:
        for c in it.get("checks") or []:
            if isinstance(c, dict) and c.get("name") == "source.grep":
                ex = set((c.get("params") or {}).get("exclude_dirs") or [])
                assert not ({"kotlin", "java", "src", "main"} & ex), (it["id"], sorted(ex))


def test_code_items_scan_gradle_kotlin_source_root(tmp_path):
    files = {"app/src/main/kotlin/com/acme/app/UserDao.kt": "db.rawQuery(\"SELECT * FROM users WHERE name = '$name'\", null)\n",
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
    assert with_prefix == ["CODE-01", "CODE-02", "CODE-04", "CODE-07", "CODE-08", "CODE-09", "CODE-10", "CODE-11", "CODE-12"]


def test_code10_jadx_kotlin_stdlib_is_not_counted_but_app_packages_are(tmp_path):
    """jadx 출력(source_dir=sources/ 또는 jadx/)의 kotlin·kotlinx 표준 라이브러리는 검사하지 않고 앱 패키지·Gradle 소스 루트는 검사한다."""
    line = "System.load(path);\n"
    stdlib = grep(tmp_path, "06_code.yaml", "CODE-10", {
        "kotlin/jvm/internal/Loader.java": line, "kotlinx/coroutines/Native.java": line, "sources/kotlin/io/FilesKt.java": line})
    assert stdlib.status == "pass" and sum(stdlib.data["counts"].values()) == 0 and stdlib.data["scanned"] == 0, stdlib.evidence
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
        "A.java": "FirebaseAnalytics.getInstance(this).setAnalyticsCollectionEnabled(false);\n",
        "AndroidManifest.xml": '<meta-data android:name="firebase_analytics_collection_deactivated" android:value="true" />\n',
        "B.swift": "Settings.shared.isAutoLogAppEventsEnabled = false\n"})
    assert r.status == "pass" and len(r.evidence) == 3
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

def test_code02_threshold_is_single_valued_across_plugin_and_regex(tmp_path):
    it = item("06_code.yaml", "CODE-02")
    min_target = check_params(it, "manifest.target_sdk")["min_target"]
    assert min_target >= 36
    rx = re.compile(check_params(it, "source.grep")["patterns"][0]["regex"])
    assert rx.search(f"targetSdk {min_target - 1}") and not rx.search(f"targetSdk {min_target}")
    for key in ("fail_summary", "pass_summary"):
        assert f"{min_target} 미만" in check_params(it, "source.grep")[key]
        assert "Google Play" in check_params(it, "source.grep")[key]
    assert grep(tmp_path, "06_code.yaml", "CODE-02", {"build.gradle": f"targetSdk {min_target - 1}\n"}).status == "fail"
    assert grep(tmp_path, "06_code.yaml", "CODE-02", {"build.gradle": f"targetSdk {min_target}\n"}).status == "pass"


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
    r = grep(tmp_path, "07_resilience.yaml", iid, files)
    assert r.status == "pass", (iid, r.summary)
    assert len(r.evidence) >= len(files), (iid, r.evidence)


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
    """체크리스트 스펙 그대로(params 없음) 실행: DemoAdb 는 메인 pid 의 DevTools 소켓을 모사해 취약, 소켓 없는 기기면 양호."""
    from xraygun.checks import adb as adb_mod
    from xraygun.checks.demo import DemoAdb

    monkeypatch.setattr(adb_mod, "_free_port", lambda: 8831)   # DemoAdb 의 forward 스텁 서버를 이 그룹의 포트 범위에 고정
    monkeypatch.setattr(adb_mod, "fetch_json", lambda url, timeout=3.0: [
        {"url": "https://bank.example/login", "title": "Login", "type": "page"}])
    it = item("07_resilience.yaml", "RESILIENCE-16")
    spec = next(c for c in it["checks"] if isinstance(c, dict) and c["name"] == "adb.webview_debug")
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path))
    ci = CheckItem(id=it["id"], group=it["group"], title=it["title"])
    r = REGISTRY[spec["name"]].fn(CheckContext(target=target, item=ci, state={}, adb=DemoAdb()), dict(spec.get("params") or {}))
    assert r.status == "fail" and "webview_devtools_remote" in r.summary and "→" in r.summary, r.summary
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
