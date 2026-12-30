"""STORAGE-06 의 오탐 두 부류의 회귀.

공개용 앱 키: 앱에 넣어 배포하는 키(지도·Firebase 의 Google API 키, 카카오·페이스북·Adjust·Braze·Amplitude 의 앱 키)는 확인필요이고,
서버·관리자·시크릿 키는 취약이다. 이름만 시크릿인 상수: 주소·경로·알고리즘 이름·변수 이름을 되풀이한 이름은 자격증명이 아니며,
값일 수 있으면 확인필요 이상으로 남는다. 라이브러리 패키지의 개인키는 확인필요, 앱 코드와 에셋의 개인키는 취약이다.
두 행(secrets.scan, source.grep)을 항목과 같은 방식으로 합쳐 판정한다. 키·토큰·계정 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import plistlib
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, binary_item
from tests.test_unproven_static import APP, PKG, android, run, write_tree
from xraygun.checks import secrets
from xraygun.checks import source_grep as sg
from xraygun.checks.base import RULES_VERSION
from xraygun.models import Target

GOOGLE = "AIza" + "SyD3mango00fake11Kx92LmPqRsTuVwXyZa"
HEX = "3f8a1c9e7b24d605af1e8c7d2b6394f0"
UUID = "5c2f9a1e-7b3d-4e86-a9c0-1d2e3f4a5b6c"
RANDOM = "x9Kd82mQpL4vTz7RbN3w"
FCM = "AAAAx7k2m9q:APA91b" + "Hx9KdQm2pL" * 13
AWS = "AKIA" + "Q3EXMNGO4F7K2WZB"
BODY = "CzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW"
PEM = f"-----BEGIN RSA PRIVATE KEY-----\n{BODY}\n-----END RSA PRIVATE KEY-----\n"
RESTRICT = "키 사용 제한(패키지 이름, 서명, 허용 API) 확인"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def judge(tmp_path: Path, files: dict[str, str | bytes], **target) -> tuple[str, dict]:
    """항목의 판정과 행별 결과. 안드로이드에서 도는 두 행을 체크리스트의 파라미터로 실행한다."""
    t = android(write_tree(tmp_path / "jadx", app(files)), **target)
    rows = {c["name"]: run(c["name"], t, c["params"], item="STORAGE-06") for c in ITEMS["STORAGE-06"]["checks"] if not c["name"].startswith("ios.")}
    found = {r.status for r in rows.values()}
    return next(s for s in ("fail", "review", "pass") if s in found), rows


def strings(name: str, value: str) -> dict[str, str]:
    return {"resources/res/values/strings.xml": f'<?xml version="1.0" encoding="utf-8"?>\n<resources>\n    <string name="{name}">{value}</string>\n</resources>\n'}


def constant(name: str, value: str) -> dict[str, str]:
    return {f"{APP}/Const.java": f'package {PKG};\npublic class Const {{\n    public static final String {name} = "{value}";\n}}\n'}


def library(path: str) -> dict[str, str]:
    line = PEM.replace("\n", "\\n")
    return {f"sources/{path}/TestKeys.java": f'package {path.replace("/", ".")};\npublic class TestKeys {{ static final String KEY = "{line}"; }}\n'}


def meta(name: str, value: str) -> dict[str, str]:
    """jadx 가 적는 형태: 속성마다 한 줄."""
    return {"resources/res/xml/meta.xml": f'<application xmlns:android="http://schemas.android.com/apk/res/android">\n    <meta-data\n'
                                          f'        android:name="{name}"\n        android:value="{value}"/>\n</application>\n'}


def code(line: str) -> dict[str, str]:
    return {f"{APP}/Push.java": f"package {PKG};\ninterface Push {{\n    {line}\n}}\n"}


def shown(rows: dict) -> str:
    return "\n".join(f"{name} {r.status}: {r.summary}\n" + "\n".join(r.evidence) for name, r in rows.items())


# --- 공개용 앱 키 -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("files", [
    strings("google_api_key", GOOGLE), strings("google_crash_reporting_api_key", GOOGLE), strings("google_maps_key", GOOGLE),
    meta("com.google.android.geo.API_KEY", GOOGLE), {"resources/google-services.json": f'{{"client": [{{"api_key": [{{"current_key": "{GOOGLE}"}}]}}]}}\n'},
    constant("MAPS_KEY", GOOGLE), {"local.properties": f"MAPS_API_KEY={GOOGLE}\n"}, {"resources/assets/www/app.js": f'var c={{server:"https://api.example.com",mapsApiKey:"{GOOGLE}"}};\n'},
    strings("kakao_app_key", HEX), strings("kakao_native_app_key", HEX), constant("KAKAO_NATIVE_APP_KEY", HEX), meta("com.kakao.sdk.AppKey", HEX),
    strings("facebook_client_token", HEX), strings("adjust_app_token", "x7k2m9q4w1zt"), strings("braze_api_key", UUID), strings("com_braze_api_key", UUID),
    strings("amplitude_api_key", HEX),
])
def test_a_client_key_is_reviewed_for_its_restriction(tmp_path, files):
    """앱에 넣어 배포하는 키는 노출이 아니라 사용 제한이 기준이다. 두 행이 같은 판정과 같은 이름을 쓴다."""
    status, rows = judge(tmp_path, files)
    assert status == "review" and {r.status for r in rows.values()} == {"review"}, shown(rows)
    assert all("공개용 앱 키" in r.summary and RESTRICT in r.summary for r in rows.values()), shown(rows)
    assert "폐기" not in shown(rows) and rows["secrets.scan"].data["credentials"] == 0


@pytest.mark.parametrize("files", [
    strings("google_server_api_key", GOOGLE), constant("ADMIN_MAPS_KEY", GOOGLE), constant("GOOGLE_SECRET", GOOGLE), meta("com.example.SERVER_KEY", GOOGLE),
    {"resources/assets/www/app.js": f'var c={{serverApiKey:"{GOOGLE}"}};\n'},
    {f"{APP}/Push.java": f'package {PKG};\nclass Push {{ void a() {{ c.setRequestProperty("Authorization", "key={GOOGLE}"); }} }}\n'},
    strings("fcm_server_key", FCM), strings("push", FCM), strings("kakao_admin_key", HEX), strings("kakao_rest_api_key", HEX), constant("KAKAO_CLIENT_SECRET", RANDOM),
    strings("facebook_app_secret", HEX), strings("braze_rest_api_key", UUID), constant("AMPLITUDE_SECRET_KEY", HEX), strings("kakao_app_key", "sk_live_4eC39HqLyjWDarjtT1zdp7dc"),
    {**strings("google_maps_key", GOOGLE), **constant("SERVER_MAPS_KEY", GOOGLE)}, {**strings("google_maps_key", GOOGLE), **constant("ACCESS_KEY", AWS)},
])
def test_a_server_key_stays_a_weakness(tmp_path, files):
    """서버·관리자·시크릿 키는 앱 키와 같은 제공사의 것이거나 같은 형식이어도 취약이다."""
    status, rows = judge(tmp_path, files)
    assert status == "fail", shown(rows)


@pytest.mark.parametrize("files", [
    code(f'@Headers({{"Authorization: key={GOOGLE}", "Content-Type: application/json"}})'), code(f'@Headers("Authorization: key={GOOGLE}")'),
    code(f'@Headers("Authorization:key={GOOGLE}")'), constant("AUTH_HEADER", f"Authorization: key={GOOGLE}"), constant("FCM_AUTH", f"key={GOOGLE}"),
    code(f'String a = b.header("Authorization", "key=" + "{GOOGLE}");'),
    {"resources/assets/send.txt": f'curl -H "Authorization: key={GOOGLE}" https://fcm.googleapis.com/fcm/send\n'},
    {"resources/assets/www/a.js": f'fetch(u,{{headers:{{Authorization:"key={GOOGLE}"}}}});\n'},
    {"resources/assets/www/a.js": f"axios.defaults.headers.common['Authorization']='key={GOOGLE}';\n"},
])
def test_a_google_key_of_an_authorization_header_is_a_server_key(tmp_path, files):
    """Authorization 머리글에 key= 로 넣는 키는 푸시를 보내는 서버 키이다. 머리글과 값이 한 문자열이거나 따로이거나 취약이다."""
    status, rows = judge(tmp_path, files)
    assert status == "fail" and {r.status for r in rows.values()} == {"fail"}, shown(rows)


@pytest.mark.parametrize("files", [
    code(f'String a = b.header("X-Goog-Api-Key", "{GOOGLE}");'), constant("MAPS_URL", f"https://maps.googleapis.com/maps/api/js?key={GOOGLE}"),
])
def test_a_google_key_of_a_client_request_is_reviewed(tmp_path, files):
    status, rows = judge(tmp_path, files)
    assert status == "review", shown(rows)


@pytest.mark.parametrize("name, value", [
    ("adjust_api_token", RANDOM), ("adjust_user_token", RANDOM), ("adjust_s2s_token", HEX), ("adjust_report_token", HEX), ("adjustment_token", HEX),
    ("kakao_biz_app_key", HEX), ("kakao_alimtalk_app_key", HEX), ("braze_export_api_key", UUID), ("braze_campaign_api_key", UUID),
    ("amplitude_management_api_key", HEX), ("backend_amplitude_api_key", HEX),
])
def test_a_management_key_of_the_same_provider_stays_a_weakness(tmp_path, name, value):
    """조회·발송·관리에 쓰는 키는 앱 키와 이름이 비슷해도 앱에 넣는 키가 아니다."""
    for i, files in enumerate((strings(name, value), constant(name.upper(), value))):
        status, rows = judge(tmp_path / str(i), files)
        assert status == "fail" and "공개용 앱 키" not in shown(rows), shown(rows)


@pytest.mark.parametrize("name, value", [
    ("KAKAO_JAVASCRIPT_KEY", HEX), ("KAKAO_APP_KEY_DEV", HEX), ("kakaoLoginAppKey", HEX), ("FB_CLIENT_TOKEN", HEX), ("ADJUST_ANDROID_APP_TOKEN", RANDOM),
    ("BRAZE_ANDROID_API_KEY", UUID), ("AMPLITUDE_PROD_API_KEY", HEX),
])
def test_a_client_key_named_with_its_platform_is_reviewed(tmp_path, name, value):
    status, rows = judge(tmp_path, constant(name, value))
    assert status == "review" and "공개용 앱 키" in rows["secrets.scan"].summary, shown(rows)


def test_both_rows_share_the_expressions_for_client_and_server_keys():
    """secrets.scan 과 source.grep 이 같은 정규식을 쓴다: 한쪽만 고치면 두 행의 판정이 갈린다."""
    params = next(c["params"] for c in ITEMS["STORAGE-06"]["checks"] if c["name"] == "source.grep")
    texts = [p["regex"] for key in ("patterns", "review_patterns") for p in params[key]]

    def plain(rx: str) -> str:
        return re.sub(r"\\([\"'])", r"\1", rx)
    client, route = plain(secrets._CLIENT_KEY).removeprefix(r"(?<![\w.\-])"), plain(secrets._ROUTE_TEXT)
    assert plain(secrets._SERVER_KEY.pattern) in texts
    assert sum(client in x for x in texts) == 5 and sum("adjust" in x for x in texts) == 5
    assert sum(route in x for x in texts) == 7 and sum(secrets._ROUTE_WORD in x for x in texts) == 7


def test_results_of_the_previous_rules_are_not_kept_as_proof():
    """이 규칙은 저장된 양호의 뜻을 바꾼다. 규칙 5 까지의 행은 다시 점검할 때까지 양호의 근거가 아니다 (Engine._reassess)."""
    assert RULES_VERSION >= 6


def test_credentials_are_listed_before_client_keys(tmp_path):
    """자격증명과 함께 나온 공개용 앱 키는 건수에 섞지 않고 따로 적는다."""
    _, rows = judge(tmp_path, {**strings("google_maps_key", GOOGLE), **constant("ACCESS_KEY", AWS)})
    found = rows["secrets.scan"]
    assert found.data["credentials"] == 1 and "공개용 앱 키 1건 별도" in found.summary, found.summary
    assert AWS in found.evidence[0] and any(GOOGLE in e for e in found.evidence), found.evidence


def test_a_database_url_is_public_whatever_its_name(tmp_path):
    """Firebase 주소는 이름에 서버가 들어가도 자격증명이 아니다."""
    status, rows = judge(tmp_path, strings("firebase_server_url", "https://fin-app.firebaseio.com"))
    assert status == "review" and "Realtime Database 보안 규칙" in rows["secrets.scan"].summary, shown(rows)


@pytest.mark.parametrize("name, value, status", [("GMSApiKey", GOOGLE, "review"), ("KAKAO_APP_KEY", HEX, "review"), ("ServerAPIKey", GOOGLE, "fail"), ("KakaoAdminKey", HEX, "fail")])
def test_client_keys_in_an_ios_plist(tmp_path, name, value, status):
    ipa = tmp_path / "a.ipa"
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr("Payload/Fin.app/Info.plist", plistlib.dumps({"CFBundleIdentifier": "com.example.fin", "CFBundleExecutable": "Fin"}))
        z.writestr("Payload/Fin.app/Fin", b"\xcf\xfa\xed\xfe" + b"\0" * 64)
        z.writestr("Payload/Fin.app/Keys.plist", plistlib.dumps({name: value}, fmt=plistlib.FMT_BINARY))
    found = run("secrets.scan", Target(platform="ios", package="com.example.fin", ipa=str(ipa)), {}, item="STORAGE-06")
    assert found.status == status, (found.summary, found.evidence)
    assert status == "fail" or "키 사용 제한(번들 ID, 허용 API)" in found.summary, found.summary


@pytest.mark.parametrize("value, status", [(GOOGLE, "review"), (f"apiKey={GOOGLE}", "review"), (FCM, "fail"), (AWS, "fail")])
def test_client_keys_in_an_ios_executable(tmp_path, value, status):
    """실행 파일의 문자열에는 이름이 없으므로 Google API 키는 확인필요이고, 형식만으로 서버용인 키는 취약이다."""
    found = binary_item(tmp_path, "STORAGE-06", strings=(value,))
    assert found.status == status and any(value in e for e in found.evidence), (found.summary, found.evidence)
    assert status == "fail" or "키 사용 제한(번들 ID, 허용 API) 확인" in found.summary, found.summary


# --- 이름만 시크릿인 상수 -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, value", [
    ("FORGOT_PASSWORD_URL", "https://m.fin.co.kr/member/password/reset"), ("RESET_PASSWORD_PATH", "/api/v2/member/password-reset"),
    ("TOKEN_ENDPOINT", "https://auth.fin.co.kr/oauth2/v1/token"), ("REFRESH_TOKEN_URL", "https://api.shop.co.kr/auth/v2/refresh"),
    ("RESET_TOKEN_URL", "https://fin.co.kr/reset?token={token}"), ("RESET_PASSWORD_URL", "https://fin.co.kr?contact=help@fin.co.kr"),
    ("ERROR_INVALID_PASSWORD", "E401_INVALID_PASSWORD"), ("PASSWORD_FIELD_ID", "input_password_01"), ("PASSWORD_CHANGE_SCREEN", "PasswordChangeScreenV2"),
    ("EVENT_PASSWORD_CHANGED", "evt_password_changed_03"), ("KEY_ACCESS_TOKEN", "fin_access_token_v2"), ("SECRET_KEY_ALIAS", "payment_secret_key_v2"),
    ("privateKeyAlgorithm", "EC-secp256r1"),
    # 시크릿 낱말이 이름의 끝에 오는 상수
    ("API_ACCESS_TOKEN", "/api/v2/oauth/access_token"), ("API_ACCESS_TOKEN", "api/v2/oauth/access_token"), ("resetPassword", "/api/v2/member/password-reset"),
    ("changePassword", "member/v2/changePassword"), ("URL_PASSWORD", "/member/v2/password.do"), ("PATH_ACCESS_TOKEN", "oauth/v2/access_token"),
    ("ERROR_INVALID_PASSWORD", "E40123"), ("ERROR_INVALID_PASSWORD", "PWD_1023"), ("ERR_API_KEY", "ERR_API_KEY_4001"), ("EVENT_CHANGE_PASSWORD", "evtChangePassword2"),
    ("SCREEN_PASSWORD", "PasswordChangeScreenV2"), ("KEY_LOGIN_PASSWORD", "login_password_2"), ("KEY_LOGIN_PASSWORD", "loginPassword2"), ("KEY_ACCESS_TOKEN", "access_token2"),
    # 알고리즘 이름, 실행 중에 채우는 자리, 번호
    ("SECRET_KEY_ALG", "ChaCha20-Poly1305"), ("SECRET_KEY_ALGORITHM", "ChaCha20-Poly1305"), ("SECRET_KEY_ALGORITHM", "AES256_GCM_HKDF_4KB"),
    ("RESET_PASSWORD_URL", "https://m.fin.co.kr/pw?token=:token"), ("PASSWORD_URL", "https://m.fin.co.kr/notice/20240102?seq=1234567890123456"),
    ("PASSWORD_URL", "https://m.fin.co.kr/MBR0301M00.do"), ("TOKEN_URL", "https://openapi.fin.co.kr/v1_0/tokenP"),
])
def test_an_address_or_a_name_is_not_a_credential(tmp_path, name, value):
    """주소·경로·알고리즘 이름과, 이름을 담는 상수가 변수 이름을 되풀이한 값은 두 행 모두 찾지 않는다."""
    status, rows = judge(tmp_path, constant(name, value))
    assert status == "pass", shown(rows)


@pytest.mark.parametrize("name, value", [
    ("TOKEN_URL", "https://auth.fin.co.kr/x?access_token=9f3KdLq2Xz7Tn4Wb8Rm1"), ("RESET_TOKEN_URL", "https://fin.co.kr/reset?token=abcd1234efgh"),
    ("RESET_TOKEN_PATH", "/reset?token=abcd1234efgh"), ("PASSWORD_URL", "https://admin:S3cr3t99x@auth.fin.co.kr/x"), ("KEY_ACCESS_TOKEN", RANDOM), ("SECRET_KEY_ALIAS", HEX),
    ("API_KEY", RANDOM), ("API_SECRET", "payment_secret_9f3KdLq2"), ("DB_PASSWORD", "fin_access_2024!"), ("USER_PASSWORD", "Welcome2024"),
    ("ADMIN_PASSWORD", "admin_password_01"), ("KEY_PASSWORD", "fin_key_password1"), ("SIGNING_KEY", "secp256r1-9f3KdLq2Xz7T"),
    # 주소의 비밀번호 매개변수
    ("TOKEN_URL", "https://api.fin.co.kr/v1/login?id=admin&pw=1q2w3e4r!"), ("TOKEN_URL", "https://api.fin.co.kr/v1?user=admin&pass=Fin!2024pw"),
    ("TOKEN_URL", "https://api.fin.co.kr/v1/login?userPw=fin2024pw"), ("TOKEN_URL", "https://api.fin.co.kr/v1/login?userpass=fin2024"),
    ("TOKEN_URL", "https://api.fin.co.kr/v1/login?passcode=882913"), ("TOKEN_URL", "https://api.fin.co.kr/v1?token=$ecr3t99xZ"),
    ("TOKEN_URL", "https://api.fin.co.kr/v1?id=batch%26pw%3DFin2024pw!"), ("PASSWORD_URL", "jdbc:mysql://10.0.0.1/fin?user=root&pass=fin2024"),
    # 이름·주소·오류 코드와 닮은 비밀번호
    ("KEY_PASSWORD", "fin_password_v1"), ("ERROR_PASSWORD", "fin2024pass!"), ("SCREEN_PASSWORD", "FINBANK2024"), ("TYPE_PASSWORD", "fin2024pass"),
    ("ALIAS_PASSWORD", "finalias2024"), ("KEY_ENC_PASSWORD", "fin2024pass"), ("PASSWORD", "/qwer/1234"), ("PASSWORD", "/fin2024/pass"), ("PASSWORD", "/qwer/asdf/zxcv1"),
    ("PASSWORD", "fin/db/pw2024"), ("API_SECRET", "AES-9f3KdLq2Xz7T"),
])
def test_a_secret_value_stays_a_weakness(tmp_path, name, value):
    """주소에 든 토큰·비밀번호, 이름을 담는 상수의 무작위 값, 이름에 번호를 붙여 지은 비밀번호는 취약이다."""
    status, rows = judge(tmp_path, constant(name, value))
    assert status == "fail", shown(rows)


@pytest.mark.parametrize("name, value", [
    ("ACCESS_TOKEN", "fin_access_token_v2"), ("TOKEN_URL", f"https://hooks.fin.co.kr/services/{RANDOM}"), ("SECRET_FILE", "my-secret-v2.p12"),
    # 비밀번호 없는 사용자 자리, 짧은 비밀번호, 세션 매개변수, 낱말이 아닌 글자 배열
    ("TOKEN_URL", "https://fin2024secret@10.0.0.1/x"), ("TOKEN_URL", "https://api.fin.co.kr/v1/login?pin=4821"), ("TOKEN_URL", "https://api.fin.co.kr/v1/login?access=fin2024xyz"),
    ("TOKEN_URL", "https://api.fin.co.kr/v1/login?sessionid=9f3KdLq2"), ("API_SECRET", "k3y://9f3KdLq2Xz7T"), ("API_SECRET", "a9/f3/Kd.Lq2Xz"),
    ("TOKEN_URL", "https://api.fin.co.kr/v1/key/fin2024secret/issue"), ("API_SECRET", "a/b?c=9f3KdLq2"), ("PASSWORD_HASH_SECRET", "/PMyxA/NYEgOSrKw"), ("KEY_API_SECRET", "Secret_fin123"),
])
def test_a_value_that_may_be_a_name_is_reviewed(tmp_path, name, value):
    """값인지 이름인지 가릴 수 없으면 양호로도 취약으로도 두지 않고 그 줄을 남긴다."""
    status, rows = judge(tmp_path, constant(name, value))
    assert status == "review" and any(value in e for r in rows.values() for e in r.evidence), shown(rows)


# --- 라이브러리 패키지의 개인키 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("files", [
    library("org/bouncycastle/test"), library("io/netty/handler/ssl"), library("com/nimbusds/jose"), {"unknown/org/bouncycastle/test/key.pem": PEM},
])
def test_a_private_key_of_a_library_is_reviewed(tmp_path, files):
    status, rows = judge(tmp_path, files)
    assert status == "review" and any("PRIVATE KEY" in e for r in rows.values() for e in r.evidence), shown(rows)


@pytest.mark.parametrize("files", [
    library(APP.removeprefix("sources/")), library("com/unknownvendor/sdk"), {"resources/assets/key.pem": PEM}, {"resources/assets/unknown/org/bouncycastle/key.pem": PEM},
    {**library("org/bouncycastle/test"), "resources/assets/key.pem": PEM},
])
def test_a_private_key_of_the_app_stays_a_weakness(tmp_path, files):
    """앱 코드·소유 미상 패키지·에셋의 개인키는 같은 키가 라이브러리에 있어도 취약이다."""
    status, rows = judge(tmp_path, files)
    assert status == "fail", shown(rows)


@pytest.mark.parametrize("extra, status", [({}, "review"), ({"assets/key.pem": PEM}, "fail")])
def test_the_same_library_key_in_the_dex_follows_the_source(tmp_path, extra, status):
    """APK 의 DEX 문자열에는 클래스 이름이 없으므로, 소스에서 라이브러리의 것으로 확인된 개인키는 DEX 에 있어도 확인필요이다."""
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        for entry, data in {"classes.dex": b"dex\n035\0" + b"\0" * 100 + PEM.encode() + b"\0", **extra}.items():
            z.writestr(entry, data)
    found = run("secrets.scan", android(write_tree(tmp_path / "jadx", app(library("org/bouncycastle/test"))), apk=str(apk)), {}, item="STORAGE-06")
    assert found.status == status and any("라이브러리 코드의 개인키" in e for e in found.evidence), (found.summary, found.evidence)


def test_a_library_key_does_not_replace_a_header_of_the_app():
    """앱 파일의 본문 없는 머리글 뒤에 라이브러리의 개인키를 읽어도 그 본문을 앱의 탐지로 적지 않는다."""
    scanner = secrets.SecretScanner()
    scanner.scan_code(["-----BEGIN RSA PRIVATE KEY-----", "short"], "assets/a.txt")
    before = dict(scanner.hits)
    scanner._library = True
    scanner.scan_code(PEM.splitlines(), "unknown/org/bouncycastle/key.pem")
    assert scanner.hits == before and any(BODY in value for _, value in scanner._library_keys), (scanner.hits, scanner.suspects)


def test_a_pattern_listed_again_for_libraries_only_reviews_library_matches(tmp_path):
    """patterns 원소를 library: true 로 다시 적으면 라이브러리의 일치만 확인 대상이 되고, 앱의 일치는 한 번만 취약으로 센다."""
    row = {"patterns": [{"regex": "danger", "desc": "표시"}], "review_patterns": [{"regex": "danger", "desc": "표시", "library": True}],
           "review_summary": "라이브러리의 표시 존재 → 앱의 사용 여부 확인"}
    lib, own = {"sources/io/netty/A.java": "package io.netty;\nclass A { int danger; }\n"}, {f"{APP}/A.java": f"package {PKG};\nclass A {{ int danger; }}\n"}
    only = run("source.grep", android(write_tree(tmp_path / "a", app(lib))), row)
    assert only.status == "review" and only.data["review_hits"] == 1 and only.data["counts"] == {}, (only.summary, only.data)
    both = run("source.grep", android(write_tree(tmp_path / "b", app({**lib, **own}))), row)
    assert both.status == "fail" and both.data["counts"] == {"표시": 1} and both.data["review_hits"] == 1, (both.summary, both.data)
