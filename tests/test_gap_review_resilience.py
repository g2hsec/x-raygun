"""RESILIENCE 재검토에서 찾은 결함의 회귀: 서명자 선택, 이름만 닮은 저장값·선언.

- RESILIENCE-07: 기기는 아는 서명 체계 중 가장 새 것 하나만 검증한다. v3 로 서명 키를 교체한 배포 APK 의 v1·v2 에는 교체 전 인증서가 남고,
  같은 ID 의 서명 블록 항목이 여럿이면 첫 항목이 쓰인다. 같은 형태의 APK 를 apksigner 로 만들어 `verify --print-certs` 의 서명자와 대조한 결과이다.
- RESILIENCE-09: 화면·동작 설정, 번들·사전·문자열 리소스 읽기는 보안 판단에 쓰일 저장값이 아니다.
- RESILIENCE-06: isCaptured 라는 이름의 선언과 인자는 화면 녹화 상태 검사가 아니다.
인증서·키·이름은 모두 지어낸 값이다.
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

from tests.test_api_families import ITEMS, j, k
from tests.test_gap_resilience import (ASK, DEBUG, PREFS, RELEASE, SF_V1, SF_V2, V1_DEBUG, V1_RELEASE, V2, apk_bytes, block, cert, der, ios_screen, lines, lp, name,
                                       oid, params_of, pkcs7, row, seq, signed, signer)
from tests.test_unproven_static import PKG, is_support, item_status, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


# --- RESILIENCE-07: 어느 서명자가 쓰이는가 ------------------------------------------------

def same_id(*values: bytes) -> bytes:
    """같은 v2 ID 의 항목이 이어진 APK Signing Block."""
    body = b"".join((len(v) + 4).to_bytes(8, "little") + V2.to_bytes(4, "little") + v for v in values)
    size = (len(body) + 24).to_bytes(8, "little")
    return size + body + size + b"APK Sig Block 42"


def test_repeated_block_id_uses_the_first_entry(tmp_path):
    """같은 ID 가 여럿이면 Android 와 apksigner 는 첫 항목으로 검증한다. 뒤에 붙인 배포 인증서로 디버그 서명이 가려지지 않는다."""
    ours, theirs = lp(signer(cert())), lp(signer(cert(DEBUG)))
    assert signed(tmp_path / "a", apk_bytes(sign=same_id(theirs, ours))).status == "fail"
    assert is_support(signed(tmp_path / "b", apk_bytes(sign=same_id(ours, theirs))))


ROTATED = {"v3": block(v2=[signer(cert(DEBUG))], v3=[signer(cert())]), "v3.1": block(v2=[signer(cert(DEBUG))], v3=[signer(cert(DEBUG))], v31=[signer(cert())])}


@pytest.mark.parametrize("scheme,min_sdk,effect", [
    ("v3", 28, "minSdk 28 이상 기기는 디버그 인증서의 서명을 검증에 쓰지 않음"), ("v3", 21, "API 21–27 기기에서는 디버그 인증서가 서명자"),
    ("v3", None, "API 27 이하 기기를 지원하면 디버그 인증서가 서명자"), ("v3.1", 24, "API 24–32 기기에서는 디버그 인증서가 서명자"),
    ("v3.1", 33, "minSdk 33 이상 기기는 디버그 인증서의 서명을 검증에 쓰지 않음")])
def test_rotated_key_is_not_called_debug_signed(tmp_path, scheme, min_sdk, effect):
    """v3 부터는 서명 키를 교체할 수 있고 v1·v2 는 교체 전 키로 남는다. 현재 서명자가 배포 인증서이면 취약이 아니라 이력 확인 대상이다."""
    result = signed(tmp_path, apk_bytes(V1_DEBUG, ROTATED[scheme]), min_sdk=min_sdk)
    assert result.status == "review" and item_status(result) is Status.REVIEW
    assert f"{scheme} 서명자는 C=KR, O=Example Labs, CN=Fake Wallet Release" in result.summary and effect in result.summary
    assert lines(result, "CN=Android Debug") and "이전 서명 체계" in result.summary


def test_current_debug_signer_is_still_a_finding(tmp_path):
    """현재 서명자가 디버그 인증서이면 이전 체계의 인증서와 관계없이 취약이다."""
    raw = apk_bytes(V1_RELEASE, block(v2=[signer(cert())], v3=[signer(cert(DEBUG))]))
    for i, sdk in enumerate((21, 33, None)):
        assert signed(tmp_path / str(i), raw, min_sdk=sdk).status == "fail"


@pytest.mark.parametrize("min_sdk,status", [(24, "review"), (30, "review"), (None, "review"), (23, "fail")])
def test_left_over_v1_signature_of_a_resigned_apk(tmp_path, min_sdk, status):
    """배포 키의 v2 로 다시 서명한 APK 에 남은 디버그 v1 서명은 v2 를 아는 기기(API 24 이상)에서 쓰이지 않는다. 그보다 낮은 기기를 지원하면 취약이다."""
    result = signed(tmp_path, apk_bytes(V1_DEBUG, block(v2=[signer(cert())])), min_sdk=min_sdk)
    assert result.status == status and lines(result, "CN=Android Debug")


def test_damaged_scheme_does_not_hide_a_later_one(tmp_path):
    """한 서명 체계의 값이 손상되어도 다른 체계의 서명자는 읽는다."""
    broken = lp(b"\xff\xff\xff\x7f" + bytes(20))
    result = signed(tmp_path / "a", apk_bytes(sign=block(v2=[broken], v3=[signer(cert(DEBUG))])))
    assert result.status == "fail" and lines(result, "APK Signing Block v2 서명 해석 실패")
    other = signed(tmp_path / "b", apk_bytes(sign=block(v2=[broken], v3=[signer(cert())])))
    assert other.status == "review" and "읽지 못한 서명" in other.summary


def test_file_named_like_a_signature_is_not_an_unread_signature(tmp_path):
    """같은 이름의 .SF 가 없는 META-INF/*.RSA 는 서명이 아니므로 읽지 못한 서명으로 세지 않는다. .SF 가 있으면 그대로 읽지 못한 서명이다."""
    result = signed(tmp_path / "a", apk_bytes({"NOTES.RSA": b"plain text"}, block(v2=[signer(cert())])))
    assert is_support(result) and lines(result, "META-INF/NOTES.RSA: 같은 이름의 .SF 가 없고")
    paired = signed(tmp_path / "b", apk_bytes({"NOTES.RSA": b"plain text", "NOTES.SF": SF_V1}, block(v2=[signer(cert())])))
    assert paired.status == "review" and "읽지 못한 서명" in paired.summary


def test_values_that_look_like_other_attributes_are_quoted(tmp_path):
    """O 값 안의 ', CN=Android Debug' 가 별도 CN 처럼 보이지 않는다 (keytool·apksigner 와 같은 따옴표 표기)."""
    result = signed(tmp_path / "a", apk_bytes(sign=block(v2=[signer(cert(name(("CN", "Fake Bank"), ("O", "Example, CN=Android Debug"))))])))
    assert is_support(result) and 'O="Example, CN=Android Debug", CN=Fake Bank' in result.summary
    company = signed(tmp_path / "b", apk_bytes(sign=block(v2=[signer(cert(name(("CN", "Fake"), ("O", "Example Co., Ltd."))))])))
    assert 'O="Example Co., Ltd.", CN=Fake' in company.summary


def aosp(common: str, email: bytes) -> bytes:
    return seq(name(("CN", common), ("O", "Android"))[2:], der(0x31, seq(oid("2a864886f70d010901"), der(0x16, email))))


def test_public_aosp_test_key_subject_is_review(tmp_path):
    """AOSP 의 testkey·platform 키는 개인 키까지 공개되어 있다. 주체가 같으면 지문으로 확인할 대상이고, 이름만으로 취약이라 하지 않는다."""
    result = signed(tmp_path / "a", apk_bytes(sign=block(v2=[signer(cert(aosp("Android", b"android@android.com")))])))
    assert result.status == "review" and "AOSP 테스트 키" in result.summary and lines(result, "EMAILADDRESS=android@android.com")
    assert is_support(signed(tmp_path / "b", apk_bytes(sign=block(v2=[signer(cert(aosp("Android", b"dev@example.com")))]))))
    assert is_support(signed(tmp_path / "c", apk_bytes(sign=block(v2=[signer(cert(aosp("Fake Vendor", b"android@android.com")))]))))


def test_key_size_is_judged_on_signatures_in_use(tmp_path):
    """교체 전 1024비트 키는 그 서명을 검증하는 기기를 지원할 때만 교체를 권한다. 현재 서명자의 약한 키는 항상 확인필요이다."""
    old = {"OLD.RSA": pkcs7(cert(bits=1024)), "OLD.SF": SF_V2}
    raw = apk_bytes(old, block(v2=[signer(cert())]))
    assert is_support(signed(tmp_path / "a", raw, min_sdk=24))
    for i, sdk in enumerate((23, None)):
        assert "RSA 1024비트" in signed(tmp_path / f"b{i}", raw, min_sdk=sdk).summary
    assert signed(tmp_path / "c", apk_bytes(V1_RELEASE, block(v2=[signer(cert(bits=1024))])), min_sdk=30).status == "review"


# --- RESILIENCE-09: 저장값 이름 ---------------------------------------------------------

def reads(*calls: str) -> dict[str, str]:
    return j(PREFS + "".join(f"  Object a{i}() {{ return p.{call}; }}\n" for i, call in enumerate(calls)))


UI_NAMES = [f'getInt("{n}", 0)' for n in ("text_size_level", "contrastLevel", "difficulty_level", "blur_level", "log_level", "history_limit", "char_limit", "downloadLimit", "limit_ad_tracking",
                                          "audio_balance", "white_balance", "reconnect_attempts", "map_pin_style", "pin_color", "points_of_interest", "badminton_court")]
UI_FLAGS = [f'getBoolean("{n}", false)' for n in ("popup_blocked", "orientation_locked", "isScrollLocked", "pin_to_top", "license_accepted", "hide_premium_popup", "vip_banner_closed", "biometric_tip_seen")]


def test_ordinary_setting_names_are_not_security_values(tmp_path):
    """단계·한도·잠금이라는 말이 든 화면·동작 설정은 보안 판단에 쓰이는 저장값이 아니다. 키를 담은 변수 이름도 같은 기준이다."""
    result = row(tmp_path / "a", "RESILIENCE-09", reads(*UI_NAMES, *UI_FLAGS, 'getString("blocked_users", "")'))
    assert ASK not in result.summary, result.evidence[:3]
    names = j(PREFS + '  void a() { int zoomLevel = p.getInt("z", 3); int logLevel = p.getInt("l", 3); int fontLevel = p.getInt("f", 3); boolean adsBlocked = p.getBoolean("b", false); }')
    assert ASK not in row(tmp_path / "b", "RESILIENCE-09", names).summary


@pytest.mark.parametrize("call", [f'getInt("{n}", 0)' for n in ("level", "user_level", "accessLevel", "game_level", "vip_level", "limit", "dailyTransferLimit", "withdraw_limit", "loginAttempts", "unlocked_stage",
                                                                "pin_token", "points", "credit_score")] +
                         ["getInt(KEY_LEVEL, 0)", "getInt(Keys.PREF_LIMIT, 0)", "getInt(LEVEL_KEY, 0)", 'getBoolean("app_locked", false)', 'getBoolean("is_admin", false)', 'getString("role", null)'])
def test_security_relevant_names_are_still_found(tmp_path, call):
    """좁힌 뒤에도 권한·한도·점수·잠금 상태의 이름은 그대로 잡힌다."""
    result = row(tmp_path, "RESILIENCE-09", reads(call))
    assert ASK in result.summary and result.data["review_hits"] == 1


NOT_PREFS = {
    "jadx 번호가 붙은 번들": j(PREFS + '  void a(Bundle bundle2) { int i = bundle2.getInt("level", 0); }'),
    "메시지 데이터": j(PREFS + '  void a(Message m) { Bundle data = m.getData(); int i = data.getInt("level", 0) + m.getData().getInt("score", 0); }'),
    "작업 입력": k('class W(val p: SharedPreferences) : Worker() { fun a() = inputData.getInt("attempt", 0) }'),
    "번호가 붙은 R 클래스": j(PREFS + '  String a() { return getString(C0567R.string.level_label, 3); }\n  void b() { String role = getString(C0567R.string.fmt, 3); }'),
    "문구에 넣는 값": j(PREFS + "  String a(int score, int max) { return getString(R.string.progress_fmt, score, max); }"),
    "긴 이름의 화면 속성": j(PREFS + "  void a(TypedArray typedArrayObtainStyledAttributes, int i) { int score = typedArrayObtainStyledAttributes.getInt(i, 0); }"),
    "JS 번들": {"resources/assets/index.android.bundle.js": 'var a=prefs.getInt("score",0);'},
}


@pytest.mark.parametrize("files", NOT_PREFS.values(), ids=NOT_PREFS)
def test_other_containers_are_not_stored_values(tmp_path, files):
    """번들·작업 입력·문자열 리소스·화면 속성에서 읽는 값은 저장값이 아니다."""
    assert ASK not in row(tmp_path, "RESILIENCE-09", files).summary


def ios_row(tmp_path: Path, rel: str, code: str):
    root = write_tree(tmp_path / "src", {rel: code, "App/View.swift": "import UIKit\nclass V: UIView {}\n"})
    return run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params_of("RESILIENCE-09"), item="RESILIENCE-09")


DEFAULTS = "#import \"A.h\"\n@implementation A\n- (void)x {{ [[NSUserDefaults standardUserDefaults] synchronize]; }}\n- (id)a {{ return {}; }}\n@end\n"


@pytest.mark.parametrize("rel,code,shown", [
    ("App/A.m", DEFAULTS.format('[json objectForKey:@"role"]'), False), ("App/A.m", DEFAULTS.format('[userInfo objectForKey:@"score"]'), False),
    ("App/A.m", DEFAULTS.format('[[NSUserDefaults standardUserDefaults] objectForKey:@"role"]'), True), ("App/A.m", DEFAULTS.format('[defaults objectForKey:@"role"]'), True),
    ("App/A.swift", 'let d = UserDefaults.standard\nlet c = imageCache.object(forKey: "score")\n', False), ("App/A.swift", 'let d = UserDefaults.standard\nlet c = d.object(forKey: "score")\n', True),
    ("App/A.swift", 'struct A: View {\n  @AppStorage("isPremium") private var pro = false\n}\n', True),
], ids=["objc-json", "objc-userinfo", "objc-defaults", "objc-variable", "swift-cache", "swift-defaults", "app-storage"])
def test_ios_dictionaries_are_not_user_defaults(tmp_path, rel, code, shown):
    """NSDictionary·NSCache 의 objectForKey 는 UserDefaults 가 아니다. SwiftUI 의 @AppStorage 는 UserDefaults 이다."""
    assert (ASK in ios_row(tmp_path, rel, code).summary) is shown


def test_mmkv_reads_are_stored_values(tmp_path):
    """MMKV 는 SharedPreferences 대신 쓰는 평문 저장소이며 읽는 메서드 이름이 decode 로 시작한다."""
    result = row(tmp_path, "RESILIENCE-09", j('  boolean a() { return MMKV.defaultMMKV().decodeBool("is_vip", false); }\n  int b() { return kv.decodeInt("page_index", 0); }'))
    assert result.data["review_hits"] == 1 and lines(result, "is_vip")


# --- RESILIENCE-06: isCaptured 선언 ------------------------------------------------------

@pytest.mark.parametrize("rel,code", [
    ("App/Shot.h", "@property (nonatomic, assign) BOOL isCaptured;"), ("App/Shot.h", "@property (nonatomic, getter=isCaptured) BOOL captured;"), ("App/Shot.m", "- (BOOL)isCaptured {"),
    ("App/Shot.swift", "let shot = Shot(isCaptured: true)"), ("App/Shot.swift", "init(isCaptured: Bool) { }"),
])
def test_declarations_named_is_captured_are_not_a_check(tmp_path, rel, code):
    """앱이 만든 같은 이름의 속성·메서드 선언과 인자 이름은 화면 녹화 상태를 읽지 않는다."""
    assert ios_screen(tmp_path, rel, f"// a\n{code}\n").status == "review"


def test_scene_capture_state_is_the_current_api(tmp_path):
    """iOS 17 부터는 UITraitCollection 의 sceneCaptureState 로 같은 상태를 읽는다."""
    assert ios_screen(tmp_path, "App/A.swift", "// a\nif traitCollection.sceneCaptureState == .active { hide() }\n").status == "pass"


# --- 정규식 비용 ------------------------------------------------------------------

NEAR = [' defaults objectForKey:', "getInt(R.R.R.R.", 'getInt("user_', "user_level_x", "key_level", "AppStorage(", "decodeInt(a.b.c.", "data.get", "json ", "dict.object(", "a.", "a-", "premium=a.b.c.d ", "pin_pin_pin_",
        "isPremium=x.getInt(R.", "BOOL)isCaptured"]


def test_changed_patterns_stay_linear():
    """한 줄로 합쳐진 16 KB 에서 60 ms 이내이고, 네 배 긴 입력의 비용이 길이에 비례한다 (부하를 고려해 세 번 중 가장 빠른 값)."""
    rxs = [u[key] for u in params_of("RESILIENCE-09")["review_patterns"] for key in ("regex", "requires", "safe") if key in u] + [p["regex"] for p in params_of("RESILIENCE-06")["patterns"]]

    def cost(rx: re.Pattern, text: str) -> float:
        spent = []
        for _ in range(3):
            began = time.perf_counter()
            sum(1 for _ in rx.finditer(text))
            spent.append(time.perf_counter() - began)
        return min(spent)

    for source in dict.fromkeys(rxs):
        rx = re.compile(source, re.MULTILINE)
        slow = {u: cost(rx, (u * (16_384 // len(u) + 1))[:16_384]) for u in NEAR}
        worst = max(slow, key=slow.get)
        assert slow[worst] < 0.06, (source[:60], worst, slow[worst])
        assert cost(rx, (worst * (65_536 // len(worst) + 1))[:65_536]) < max(0.01, slow[worst] * 10), (source[:60], worst)


def test_howto_describes_the_signer_rule():
    """절차의 [자동] 설명이 이전 서명 체계와 AOSP 테스트 키의 처리까지 적는다."""
    howto = ITEMS["RESILIENCE-07"]["howto"]
    assert "이전 서명 체계에만 남은 경우" in howto and "AOSP 테스트 키" in howto and "MMKV" in ITEMS["RESILIENCE-09"]["howto"]
