"""PRIVACY 항목의 정적 점검 회귀: 라이브러리 정의, 실제와 반대인 라벨, 여러 줄로 나뉜 매니페스트 태그.

플랫폼 라이브러리(AndroidX·Kotlin·OkHttp 등)의 정의는 앱의 동작이 아니므로 근거에 넣지 않고, 데이터를 수집하는 SDK(google·facebook 등)의 호출은 그대로 남긴다.
라벨은 그 줄이 보여 주는 사실만 적는다: 키 입력 장치 번호는 IMEI 가 아니고 hashCode() 는 가명화가 아니며 상태 조회는 예외 요청이 아니다.
경로·패키지·값은 모두 시험용으로 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_support_evidence import run_item
from tests.test_unproven_static import APP, NS, PKG, android, manifest, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import CheckSpec, Target

STATIC = ("PRIVACY-01", "PRIVACY-03", "PRIVACY-04", "PRIVACY-05", "PRIVACY-09", "PRIVACY-14")
IMEI = "하드웨어·SIM 식별자(IMEI/IMSI/시리얼/전화번호) 수집"
DEVICE_ID = "getDeviceId() 호출·정의 (전화 IMEI·앱 자체 기기 ID 구분 필요)"
COLLECT_ID = "기기 식별자 수집 API (식별자 선언 대조)"
DRM_ID, DRM_NEW = "MediaDrm 기기 고유 ID 수집", "MediaDrm 객체 생성 (기기 고유 ID 조회 여부 확인)"
RATIONALE, REQUEST = "권한 요청 근거(rationale) 처리 흔적", "런타임 권한 요청 호출 (요청 시점·맥락 확인)"
HIGH_RISK, MAX_SDK = "정당화 근거가 필요한 고위험 권한 선언", "권한 선언 범위 제한 (maxSdkVersion)"
REMOVED = "병합 매니페스트 권한 제거 선언 (tools:node remove)"
PICKER = "선택기·제한 접근 사용 흔적 (프라이버시 보호 대안 적용)"
STORAGE = "공용 저장소 전체 접근 (문서 선택기·앱 전용 디렉터리 대체 검토)"
MEDIA = "사진·미디어 전체 접근 (사진 선택기 대체 검토)"
ANON, WEAK_HASH = "식별자 해시·익명화 처리 흔적 (솔트·방식 적정성 확인)", "약한 해시 기반 가명화 (재식별 가능)"
CAMERA = "카메라·마이크 수집 API"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def labels(result) -> Counter:
    """증적 줄의 패턴 라벨별 개수."""
    return Counter(m[1] for e in result.evidence if (m := re.match(r"\[(.+?)\] \S+:\d+: ", e)))


def row(iid: str) -> dict:
    """항목의 source.grep 행 params."""
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def is_absent(result) -> bool:
    """미발견. 행의 support_only 는 엔진이 붙이므로 test_exclusions_do_not_reach_data_sdks 와 항목 단위 시험에서 확인한다."""
    return result.status == "pass" and not labels(result)


def is_found(result) -> bool:
    """match_is_pass 행의 구현 흔적 (support_only 인 pass)."""
    return result.status == "pass" and bool(labels(result))


def lib(rel: str, body: str) -> dict[str, str]:
    package = rel.rsplit("/", 1)[0].replace("/", ".")
    return {f"sources/{rel}.java": f"package {package};\npublic class {rel.rsplit('/', 1)[1]} {{\n{body}\n}}\n"}


def xml(body: str = "", permissions: str = "") -> dict[str, str]:
    """매니페스트. android·tools 이름공간과 앱 컴포넌트 선언을 포함한다."""
    text = manifest(components=".Feature0", permissions=permissions, body=body, root_attrs='xmlns:tools="http://schemas.android.com/tools"')
    return {"resources/AndroidManifest.xml": text}


def tag(name: str, *attrs: str, multiline: bool = False) -> str:
    """한 줄(apktool) 또는 속성마다 줄을 나눈(jadx) 빈 요소."""
    sep = "\n            " if multiline else " "
    return f"<{name}{sep}{sep.join(attrs)}/>"


# --- 라이브러리 정의 (n 63–66) -------------------------------------------------------------------

LIBRARY = {
    "PRIVACY-01": lib("androidx/core/app/ActivityCompat", "  static boolean shouldShowRequestPermissionRationale(Activity a, String p) { return false; }\n"
                      "  static void requestPermissions(Activity a, String[] p, int c) { a.requestPermissions(p, c); }"),
    "PRIVACY-03": lib("okhttp3/Address", "  int h(String userName, String p) { return hash(userName, p); }"),
    "PRIVACY-04": lib("androidx/core/telephony/TelephonyManagerCompat", "  static String imei(TelephonyManager tm, int s) { return tm.getImei(s); }")
                  | lib("android/media/MediaDrm", '  static final String ID = "deviceUniqueId";'),
    "PRIVACY-05": lib("androidx/activity/result/contract/ActivityResultContracts", "  static class PickVisualMedia { }\n  static class PickMultipleVisualMedia { }")
                  | lib("android/support/v4/app/TwilightManager", '  String p = "android.permission.ACCESS_FINE_LOCATION";'),
    "PRIVACY-09": lib("androidx/core/location/LocationManagerCompat", "\n".join(f"  void u{i}(LocationManager m) {{ m.requestLocationUpdates(p, {i}); }}" for i in range(90)))
                  | lib("kotlin/io/Tracker", "  void a(Object f) { tracker.track(f); }") | lib("retrofit2/Cam", "  Object c = Camera.open(0);"),
    "PRIVACY-14": lib("kotlinx/ads/Init", "  void a(Context c) { MobileAds.initialize(c); }"),
}


@pytest.mark.parametrize("iid", STATIC)
def test_library_definitions_are_not_app_evidence(tmp_path, iid):
    """AndroidX·지원 라이브러리·Kotlin·OkHttp·Retrofit 과 android.* 껍데기의 정의만 있으면 미발견이고, 그 pass 는 보조 근거까지만."""
    result = grep_item(tmp_path, iid, LIBRARY[iid])
    assert is_absent(result), (result.summary, result.evidence[:3])
    assert row(iid)["support_only"] is True


APP_CODE = {
    "PRIVACY-01": (j('  void a() { if (ActivityCompat.shouldShowRequestPermissionRationale(this, "android.permission.CAMERA")) { return; } }\n'
                     "  Object b = registerForActivityResult(new ActivityResultContracts.RequestPermission(), this::done);\n"
                     "  Object c = registerForActivityResult(new ActivityResultContracts$RequestMultiplePermissions(), this::done);"), {RATIONALE: 1, REQUEST: 2}),
    "PRIVACY-04": (j('  String a(TelephonyManager t) { return t.getImei(); }\n  String b = Settings.Secure.getString(cr, "android_id");'),
                   {IMEI: 1, "ANDROID_ID 수집": 1}),
    "PRIVACY-05": (j("  Object a = registerForActivityResult(new ActivityResultContracts.PickVisualMedia(), this::done);"), {PICKER: 1}),
    "PRIVACY-09": (j("  Object a(int i) { return Camera.open(i); }\n  Object b() { return Camera.open(0); }"), {CAMERA: 2}),
}


@pytest.mark.parametrize("iid", APP_CODE)
def test_app_calls_stay_next_to_library_definitions(tmp_path, iid):
    """같은 트리의 앱 호출만 남고 개수도 앱 호출의 개수이다. 라이브러리 정의가 max_hits 를 채워 앱 호출을 가리지 않는다."""
    files, expected = APP_CODE[iid]
    result = grep_item(tmp_path, iid, LIBRARY[iid] | files)
    assert result.status == "review" and labels(result) == expected, (result.summary, result.evidence)
    assert "라이브러리" not in result.summary, result.summary


@pytest.mark.parametrize("iid,rel,body", [
    ("PRIVACY-09", "com/google/android/gms/location/LocationClient", "  void a(LocationManager m) { m.requestLocationUpdates(p, 0L); }"),
    ("PRIVACY-09", "com/facebook/appevents/AppEventsLogger", '  void a(Logger l) { l.logEvent("open"); }'),
    ("PRIVACY-04", "com/google/android/gms/ads/identifier/Reader", "  Object a(Context c) { return AdvertisingIdClient.getAdvertisingIdInfo(c); }"),
    ("PRIVACY-04", "com/vendor/ads/Ids", "  String a(TelephonyManager telephonyManager) { return telephonyManager.getDeviceId(); }"),
    ("PRIVACY-14", "com/google/android/gms/ads/Loader", "  void a(Context c) { MobileAds.initialize(c); }"),
])
def test_sdk_collection_still_counts(tmp_path, iid, rel, body):
    """데이터를 수집하는 SDK 패키지의 호출은 앱이 배포하는 동작이므로 제외하지 않는다."""
    result = grep_item(tmp_path, iid, lib(rel, body))
    assert result.status == "review" and rel in result.evidence[0], (result.summary, result.evidence)


@pytest.mark.parametrize("folder", ["okhttp3", "androidx", "kotlinx", "retrofit2/internal", "kotlin"])
def test_app_package_with_library_directory_name_is_read(tmp_path, folder):
    """앱 패키지 안의 같은 이름의 디렉터리(패키지를 옮겨 넣은 난독화 결과 포함)는 앱 코드로 읽는다."""
    files = {f"{APP}/{folder}/Cam.java": f"package {PKG}.{folder.replace('/', '.')};\nclass Cam {{\n  Object a = Camera.open(0);\n}}\n"}
    result = grep_item(tmp_path, "PRIVACY-09", files)
    assert result.status == "review" and labels(result) == {CAMERA: 1}, (result.summary, result.evidence)


def test_exclusions_do_not_reach_data_sdks():
    """제외 목록에 google·facebook 같은 SDK 이름이 없고 app_code_only 도 쓰지 않는다. 제외한 행은 모두 support_only 이다."""
    for iid in (*STATIC, "PRIVACY-07", "PRIVACY-11"):
        assert row(iid)["support_only"] is True, iid
    for iid in STATIC:
        params = row(iid)
        names = " ".join([*(params.get("exclude_dirs") or ()), *params["exclude_prefixes"]])
        assert not re.search(r"google|facebook|firebase|analytics|\bads?\b", names) and "android" not in params["exclude_prefixes"], (iid, names)
        assert "app_code_only" not in params, iid


# --- PRIVACY-04 (n 66) -----------------------------------------------------------------------

def test_privacy04_absence_never_makes_the_item_pass(tmp_path):
    """식별자 코드가 없는 AppCompat 앱: 이름의 부재는 보조 근거이고 항목은 양호가 아니라 확인필요로 남는다."""
    assert is_absent(grep_item(tmp_path / "row", "PRIVACY-04", LIBRARY["PRIVACY-04"]))
    root = write_tree(tmp_path / "jadx", xml() | LIBRARY["PRIVACY-04"]
                      | {f"{APP}/Feature{i}.java": f"package {PKG};\npublic class Feature{i} {{ int v = {i}; }}\n" for i in range(12)})
    specs = [CheckSpec(c["name"], dict(c.get("params") or {})) for c in ITEMS["PRIVACY-04"]["checks"] if c["name"] == "source.grep"]
    state = run_item(specs, source=root, package=PKG, manifest=str(root / "resources/AndroidManifest.xml"))
    assert state["results"]["source.grep"]["status"] == "pass", state["note"]
    assert state["status"] == "review", state["note"]


@pytest.mark.parametrize("files,label", [
    (j("  String a() { return telephonyManager.getDeviceId(); }"), IMEI),
    (j("  String a() { return this.mTelephonyManager.getDeviceId(0); }"), IMEI),
    (j('  String a(Context c) { return ((TelephonyManager) c.getSystemService("phone")).getDeviceId(); }'), IMEI),
    (j("  String a(Box this$0) { return this$0.tm.getDeviceId(); }"), IMEI),
    (j("  String a(TelephonyManager t) { return t.getImei(0); }"), IMEI),
    (k("fun a(c: Context) = (c.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager).deviceId"), IMEI),
    (k("fun a() = telephonyManager?.imei"), IMEI),
    (k("fun a() = telephony!!.subscriberId"), IMEI),
    ({f"{APP}/Box.smali": ".method a()V\n    invoke-virtual {p1}, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;\n.end method\n"}, IMEI),
    (j("  String a(Phone p) {\n    return p\n        .getDeviceId();\n  }"), DEVICE_ID),
    (j("  String a() { return getDeviceId(); }"), DEVICE_ID),
    (j("  String a() { return this.repository.getDeviceId(); }"), DEVICE_ID),
    (j("  String a() { return DeviceStore.getInstance(this).getDeviceId(); }"), DEVICE_ID),
    ({f"{APP}/Box.smali": ".method a()V\n    invoke-static {}, Lcom/example/fake/Ids;->getDeviceId()Ljava/lang/String;\n.end method\n"}, DEVICE_ID),
    (j('  byte[] a(UUID u) throws Exception { return new MediaDrm(u).getPropertyByteArray("deviceUniqueId"); }'), DRM_ID),
    (k('fun a(u: UUID) = MediaDrm(u).getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID)'), DRM_ID),
    (j("  MediaDrm a(UUID u) throws Exception { MediaDrm mediaDrm = new MediaDrm(u); return mediaDrm; }"), DRM_NEW),
    ({f"{APP}/Box.smali": ".method a()V\n    invoke-direct {v0, p1}, Landroid/media/MediaDrm;-><init>(Ljava/util/UUID;)V\n.end method\n"}, DRM_NEW),
    (xml(permissions=tag("uses-permission", 'android:name="com.google.android.gms.permission.AD_ID"')), "광고 ID 권한 선언"),
])
def test_privacy04_identifier_forms(tmp_path, files, label):
    """Java·Kotlin·smali 의 식별자 조회와 자체 기기 ID 호출은 각각 사실에 맞는 라벨로 확인필요."""
    result = grep_item(tmp_path, "PRIVACY-04", files)
    assert result.status == "review" and set(labels(result)) == {label}, (result.summary, result.evidence)


INPUT = [
    ("KeyEvent 삼항식", j("  void a(KeyEvent event) { KeyCharacterMap.load(event != null ? event.getDeviceId() : -1); }")),
    ("MotionEvent", j("  int a(MotionEvent motionEvent) { return motionEvent.getDeviceId(); }")),
    ("짧은 이름", j("  int a(MotionEvent e) { return e.getDeviceId(); }\n  int b(KeyEvent ev) { return ev.getDeviceId(); }")),
    ("필드 이벤트", j("  int a() { return this.mLastEvent.getDeviceId(); }")),
    ("접근자 이벤트", j("  int a(Gesture g) { return g.getMotionEvent().getDeviceId(); }")),
    ("InputDevice 조회", j("  Object a(MotionEvent event) { return InputDevice.getDevice(event.getDeviceId()); }")),
    ("smali", {f"{APP}/Box.smali": ".method a()V\n    invoke-virtual {p1}, Landroid/view/KeyEvent;->getDeviceId()I\n.end method\n"}),
    ("Kotlin 안전 호출", k("fun a(event: KeyEvent?) = event?.getDeviceId()")),
    ("Kotlin 속성", k("fun a(event: MotionEvent) = event.deviceId")),
    ("Kotlin 지역 변수", k("fun a(event: MotionEvent) {\n  val deviceId = event.deviceId\n}")),
]


@pytest.mark.parametrize("name,files", INPUT, ids=[n for n, _ in INPUT])
@pytest.mark.parametrize("iid", ["PRIVACY-04", "PRIVACY-09"])
def test_input_device_number_is_not_an_identifier(tmp_path, iid, name, files):
    """키·터치 이벤트의 getDeviceId() 는 입력 장치 번호이므로 PRIVACY-04 의 IMEI 도 PRIVACY-09 의 식별자 수집도 아니다."""
    result = grep_item(tmp_path, iid, files)
    assert not labels(result) and (result.status == "pass" or "smali 로만" in result.summary), (result.summary, result.evidence)


def test_media_drm_cleanup_is_not_collection(tmp_path):
    """D8 이 앱 패키지에 만드는 자동 닫기 클래스의 import·instanceof·release 는 식별자 수집이 아니다."""
    body = "  static void a(Object o) { if (o instanceof MediaDrm) { ((MediaDrm) o).release(); } }"
    assert is_absent(grep_item(tmp_path, "PRIVACY-04", j(body, "import android.media.MediaDrm;")))


def test_telemetry_client_is_not_telephony(tmp_path):
    """tele 로 시작하는 다른 이름(telemetry·telegram)은 전화 식별자 라벨을 받지 않는다."""
    result = grep_item(tmp_path, "PRIVACY-04", j("  String a() { return telemetryClient.getDeviceId(); }"))
    assert set(labels(result)) == {DEVICE_ID}, result.evidence


def test_ad_id_permission_removal_is_not_collection(tmp_path):
    """광고 ID 권한을 병합에서 제거하는 선언은 수집이 아니라 거부이므로 광고 ID 라벨을 받지 않는다. 한 줄·여러 줄 모두 같다."""
    attrs = ('android:name="com.google.android.gms.permission.AD_ID"', 'tools:node="remove"')
    for n, multiline in enumerate((False, True)):
        result = grep_item(tmp_path / str(n), "PRIVACY-04", xml(permissions=tag("uses-permission", *attrs, multiline=multiline)))
        assert is_absent(result), (multiline, result.evidence)


def test_identifier_collection_in_privacy09(tmp_path):
    """전화·자체 기기 ID 와 인라인된 ANDROID_ID 는 PRIVACY-09 의 식별자 수집 API 로 남는다."""
    result = grep_item(tmp_path, "PRIVACY-09", j("  String a() { return telephonyManager.getDeviceId(); }\n  String b() { return getDeviceId(); }\n"
                                                 '  String c() { return Settings.Secure.getString(cr, "android_id"); }\n'
                                                 '  String d(Context c) { return ((TelephonyManager) c.getSystemService("phone")).getDeviceId(); }'))
    assert labels(result) == {COLLECT_ID: 4}, result.evidence


# --- PRIVACY-03 (n 67) -----------------------------------------------------------------------

NOT_ANONYMISED = [
    ("데이터 클래스 hashCode", j("  public int hashCode() { return (this.id.hashCode() * 31) + this.email.hashCode(); }")),
    ("정적 hashCode", j("  public int hashCode() { return ((this.userName.hashCode() * 31) + Integer.hashCode(this.userId)) * 31 + Arrays.hashCode(this.firstNames); }")),
    ("Objects.hash", j("  public int hashCode() { return Objects.hash(this.userId, this.email, this.phone); }")),
    ("전체 이름 Objects.hash", j("  public int h() { return java.util.Objects.hash(email, phone); }")),
    ("Kotlin toHashSet", k("fun a(emails: List<String>) = emails.toHashSet()\nfun b(users: List<User>) = users.map { it.email }.toHashSet()")),
    ("컬렉션 생성", j("  Object a = new HashMap(emailByUserId);\n  Object b = new LinkedHashSet<>(phoneNumbers);\n  Object c = new HashSet(userIds);")),
    ("해시 알고리즘 이름", j("  enum HashType { A(\"a\"); HashType(String name) { } }\n  static byte[] b(Context context, String packageName) { return getPackageCertificateHashBytes(context, packageName); }")),
    ("토큰 분리", j("  Object a = new StringTokenizer(userName, \",\");\n  Object b(Tokenizer t) { return t.tokenizer(email); }")),
    ("빈 digest", j("  void a() { byte[] d = md.digest(); send(d, userId); }")),
    ("역변환", j("  String a() { return detokenize(email); }\n  String b() { return unmaskPhone(phone); }")),
    ("그림 필터", j("  void a() { paint.setMaskFilter(userId); }")),
]


@pytest.mark.parametrize("name,files", NOT_ANONYMISED, ids=[n for n, _ in NOT_ANONYMISED])
def test_privacy03_hash_code_is_not_anonymisation(tmp_path, name, files):
    """hashCode()·Objects.hash·해시 컬렉션은 객체 비교용이며 가명화가 아니다."""
    result = grep_item(tmp_path, "PRIVACY-03", files)
    assert is_absent(result), (result.summary, result.evidence)


@pytest.mark.parametrize("files,label", [
    (j("  String a() { return hashEmail(email); }"), ANON),
    (j("  String a() { return sha256Hash(userId); }"), ANON),
    (j("  String a() { return Hasher.sha256(user.getEmail()); }"), ANON),
    (j("  String a() { return maskPhone(phone); }"), ANON),
    (j("  String a() { return MaskUtils.maskName(name); }"), ANON),
    (j("  byte[] a() { return messageDigest.digest(email.getBytes(Charsets.UTF_8)); }"), ANON),
    (j("  Object a() { return Hashing.sha256().hashString(this.deviceId, UTF_8); }"), ANON),
    (j("  String a() { return this.hasher.hash(userId); }\n  String b() { return hash(email); }"), ANON),
    (j("  String a() { return anonymizer.anonymize(androidId); }"), ANON),
    (k("fun a(user: User) = user.email.sha256()"), ANON),
    (k("fun a(user: User) = user.phoneNumber.masked()"), ANON),
    (j("  String a() { return md5(email); }"), WEAK_HASH),
    (j("  String a() { return HashUtils.sha1Hex(userId); }"), WEAK_HASH),
    (k("fun a(user: User) = user.email.md5()"), WEAK_HASH),
])
def test_privacy03_identifier_hashing_is_still_listed(tmp_path, files, label):
    """식별자를 넘기는 해시·마스킹 호출은 Java·Kotlin 모두 남고, MD5·SHA-1 은 약한 해시 라벨을 받는다."""
    result = grep_item(tmp_path, "PRIVACY-03", files)
    assert result.status == "review" and set(labels(result)) == {label}, (result.summary, result.evidence)
    assert "식별자 해시" in result.summary.split("→")[0], result.summary


# --- PRIVACY-01 (n 64, 68, 71) ---------------------------------------------------------------

def test_privacy01_auto_revoke_getter_is_a_query(tmp_path):
    """isAutoRevokeWhitelisted 는 상태 조회 라벨, 설정 화면 요청과 지정은 예외 요청 라벨."""
    asked, query = "미사용 앱 권한 자동 초기화 예외 요청", "자동 초기화 예외 상태 조회"
    assert labels(grep_item(tmp_path / "a", "PRIVACY-01", j("  boolean a() { return !getPackageManager().isAutoRevokeWhitelisted(); }"))) == {query: 1}
    assert labels(grep_item(tmp_path / "b", "PRIVACY-01", j(
        "  void a() { startActivity(new Intent(Intent.ACTION_AUTO_REVOKE_PERMISSIONS)); }\n"
        '  void b() { startActivity(new Intent("android.intent.action.AUTO_REVOKE_PERMISSIONS")); }\n'
        "  void c() { pm.setAutoRevokeWhitelisted(name, true); }"))) == {asked: 3}


@pytest.mark.parametrize("multiline", [False, True], ids=["한 줄", "여러 줄"])
@pytest.mark.parametrize("attrs,label", [
    (('android:name="android.permission.READ_PHONE_STATE"', 'android:maxSdkVersion="28"'), MAX_SDK),
    (('android:maxSdkVersion="28"', 'android:name="android.permission.WRITE_EXTERNAL_STORAGE"'), MAX_SDK),
    (('android:name="android.permission.READ_SMS"', 'android:required="false"'), HIGH_RISK),
    (('android:name="android.permission.READ_CALL_LOG"', 'tools:node="remove"'), REMOVED),
])
def test_privacy01_permission_tags(tmp_path, attrs, label, multiline):
    """uses-permission 의 속성이 한 줄이든 여러 줄이든 같은 라벨 하나로 집계하고, 증적은 태그 전체와 시작 줄 번호를 보인다."""
    result = grep_item(tmp_path, "PRIVACY-01", xml(permissions=tag("uses-permission", *attrs, multiline=multiline)))
    assert labels(result) == {label: 1}, result.evidence
    assert all(a.split("=")[0] in result.evidence[0] for a in attrs) and "AndroidManifest.xml:1:" in result.evidence[0], result.evidence


@pytest.mark.parametrize("multiline", [False, True], ids=["한 줄", "여러 줄"])
def test_privacy01_neighbouring_elements_are_not_joined(tmp_path, multiline):
    """권한 이름과 maxSdkVersion·tools:node 가 서로 다른 요소에 있으면 하나로 이어 붙이지 않는다."""
    gap = "\n    " if multiline else ""
    body = gap.join([tag("uses-permission", 'android:name="android.permission.INTERNET"', multiline=multiline),
                     tag("uses-library", 'android:name="android.permission.READ_SMS"', 'android:maxSdkVersion="30"', multiline=multiline),
                     tag("meta-data", 'android:name="x"', 'tools:node="remove"', multiline=multiline)])
    result = grep_item(tmp_path, "PRIVACY-01", xml(permissions=body))
    assert is_absent(result), result.evidence


# --- PRIVACY-05 (n 65, 69) -------------------------------------------------------------------

@pytest.mark.parametrize("name", ["WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"])
def test_privacy05_shared_storage_permissions(tmp_path, name):
    """공용 저장소 쓰기·전체 파일 관리 권한은 매니페스트 선언과 코드의 문자열 모두 표시한다."""
    declared = grep_item(tmp_path / "a", "PRIVACY-05", xml(permissions=tag("uses-permission", f'android:name="android.permission.{name}"')))
    split = grep_item(tmp_path / "b", "PRIVACY-05", xml(permissions=tag("uses-permission", f'android:name="android.permission.{name}"', 'android:maxSdkVersion="29"', multiline=True)))
    code = grep_item(tmp_path / "c", "PRIVACY-05", j(f'  void a() {{ requestPermissions(new String[]{{"android.permission.{name}"}}, 1); }}'))
    assert [labels(r) for r in (declared, split, code)] == [{STORAGE: 1}] * 3, (declared.evidence, split.evidence, code.evidence)


def test_privacy05_labels_tell_broad_access_from_alternatives(tmp_path):
    """queries 선언과 선택기 인텐트는 보호 대안, 매니페스트 권한 제거는 전체 접근이 아니다. 대략 위치 상수는 대안 적용이라고 단정하지 않는다."""
    root = xml(permissions=tag("uses-permission", 'android:name="android.permission.READ_MEDIA_IMAGES"', 'tools:node="remove"')
               + '\n<queries><package android:name="com.example.other"/></queries>\n' + tag("uses-permission", 'android:name="android.permission.ACCESS_COARSE_LOCATION"'))
    result = grep_item(tmp_path, "PRIVACY-05", root | j('  Object a = new Intent("android.intent.action.OPEN_DOCUMENT");\n  Object b = new Intent(Intent.ACTION_PICK);\n'
                                                        '  Object c = new Intent("android.provider.action.PICK_IMAGES");'))
    assert labels(result) == {REMOVED: 1, "조회 대상 앱을 한정하는 queries 요소 선언 (프라이버시 보호 대안 적용)": 1, PICKER: 3,
                              "대략·저정밀 위치 사용 흔적 (정밀 위치 병행 요청 여부 확인)": 1}, result.evidence


# --- PRIVACY-07 (n 70, 71) -------------------------------------------------------------------

OPT_OUT = ["firebase_analytics_collection_enabled", "google_analytics_adid_collection_enabled", "google_analytics_default_allow_ad_storage",
           "firebase_crashlytics_collection_enabled", "firebase_performance_collection_enabled", "com.facebook.sdk.AutoLogAppEventsEnabled",
           "com.facebook.sdk.AdvertiserIDCollectionEnabled"]


@pytest.mark.parametrize("name", OPT_OUT)
def test_privacy07_meta_data_opt_out(tmp_path, name):
    """자동 수집 비활성 meta-data 는 한 줄·여러 줄·속성 순서와 관계없이 같은 결과이고, value 가 true 이면 비활성 근거가 아니다."""
    seen = set()
    for n, (value, multiline, swap) in enumerate((v, m, s) for v in ("false", "true") for m in (False, True) for s in (False, True)):
        attrs = [f'android:name="{name}"', f'android:value="{value}"']
        result = grep_item(tmp_path / str(n), "PRIVACY-07", xml(body=tag("meta-data", *(attrs[::-1] if swap else attrs), multiline=multiline)))
        assert is_found(result) if value == "false" else result.status == "review", (value, multiline, swap, result.summary, result.evidence)
        seen.add((value, tuple(labels(result).items())))
    assert len(seen) == 2, seen


@pytest.mark.parametrize("multiline", [False, True], ids=["한 줄", "여러 줄"])
def test_privacy07_values_of_other_elements_are_not_joined(tmp_path, multiline):
    """이웃한 meta-data 의 false 를 자동 수집 설정의 값으로 읽지 않는다. 비활성(deactivated) 키는 value 가 true 일 때만 근거이다."""
    gap = "\n" if multiline else ""
    pair = gap.join([tag("meta-data", 'android:name="firebase_analytics_collection_enabled"', 'android:value="true"', multiline=multiline),
                     tag("meta-data", 'android:name="com.example.other"', 'android:value="false"', multiline=multiline)])
    assert grep_item(tmp_path / "a", "PRIVACY-07", xml(body=pair)).status == "review"
    for n, (value, expected) in enumerate((("true", "pass"), ("false", "review"))):
        body = tag("meta-data", 'android:name="firebase_analytics_collection_deactivated"', f'android:value="{value}"', multiline=multiline)
        assert grep_item(tmp_path / f"b{n}", "PRIVACY-07", xml(body=body)).status == expected, value


@pytest.mark.parametrize("key,value,expected", [
    ("FirebaseAnalyticsCollectionEnabled", "<false/>", "pass"), ("FIREBASE_ANALYTICS_COLLECTION_ENABLED", "<false/>", "pass"),
    ("FacebookAutoLogAppEventsEnabled", "<false/>", "pass"), ("GADDelayAppMeasurementInit", "<true/>", "pass"),
    ("FirebaseAnalyticsCollectionEnabled", "<true/>", "review"), ("FacebookAutoLogAppEventsEnabled", "<true/>", "review"),
    ("FirebaseAnalyticsCollectionDeactivated", "<false/>", "review"),
])
def test_privacy07_plist_value_decides(tmp_path, key, value, expected):
    """Info.plist 키의 선언만으로는 비활성이 아니다. 바로 다음 요소의 값이 수집을 끄는 값일 때만 근거이다."""
    body = f'<plist version="1.0"><dict>\n\t<key>{key}</key>\n\t{value}\n\t<key>Other</key>\n\t<false/>\n</dict></plist>\n'
    root = write_tree(tmp_path, {"App/Info.plist": body, "App/A.swift": "import UIKit\nclass A {}\n"})
    result = run("source.grep", Target(platform="ios", package="com.example.fake", source_dir=str(root)), row("PRIVACY-07"), item="PRIVACY-07")
    assert result.status == expected, (result.summary, result.evidence)


@pytest.mark.parametrize("attrs,expected", [
    (('android:key="marketing_push"', 'android:defaultValue="false"'), "pass"), (('app:defaultValue="false"', 'app:key="share_location"'), "pass"),
    (('android:key="marketing_push"', 'android:defaultValue="true"'), "review"), (('android:key="dark_mode"', 'android:defaultValue="false"'), "review"),
])
def test_privacy07_preference_default(tmp_path, attrs, expected):
    """설정 화면 XML 의 옵트인 기본값도 한 줄·여러 줄이 같은 결과이고, 이웃한 설정의 값과 섞지 않는다."""
    for n, multiline in enumerate((False, True)):
        other = tag("SwitchPreference", 'android:key="wifi"', 'android:defaultValue="false"', multiline=multiline)
        files = {"resources/res/xml/prefs.xml": f"<PreferenceScreen {NS}>\n{tag('SwitchPreference', *attrs, multiline=multiline)}\n{other}</PreferenceScreen>"}
        assert grep_item(tmp_path / str(n), "PRIVACY-07", files).status == expected, multiline


def test_privacy07_calls_and_absent_text(tmp_path):
    """코드의 비활성 호출은 근거로 남고, 아무것도 없을 때의 문구는 SDK 가 들어 있다고 단정하지 않는다."""
    calls = j("  void a() { analytics.setAnalyticsCollectionEnabled(false); crashlytics.setCrashlyticsCollectionEnabled((Boolean) false); }")
    assert is_found(grep_item(tmp_path / "a", "PRIVACY-07", calls))
    assert is_found(grep_item(tmp_path / "b", "PRIVACY-07", k("fun a() { Firebase.crashlytics.isCrashlyticsCollectionEnabled = false }")))
    assert grep_item(tmp_path / "c", "PRIVACY-07", j("  void a() { analytics.setAnalyticsCollectionEnabled(true); }")).status == "review"
    empty = grep_item(tmp_path / "d", "PRIVACY-07", {})
    assert empty.status == "review" and "SDK 포함 여부" in empty.summary and "포함 시" in empty.summary, empty.summary
    assert "가능성" not in empty.summary and "Firebase" not in empty.summary, empty.summary


# --- PRIVACY-11 (n 72) -----------------------------------------------------------------------

MODULE = 'plugins {\n    id("com.android.application")\n}\n\nandroid {\n    namespace = "com.example.fake"\n}\n'
SETTINGS = "\ntasks.withType(AbstractArchiveTask).configureEach {\n    preserveFileTimestamps = false\n    reproducibleFileOrder = true\n}\n"
NO_SCRIPT, NO_SETTING = "빌드 스크립트 미확보", "재현 설정이 없는 빌드 스크립트"


def privacy11(tmp_path, files):
    root = write_tree(tmp_path, files)
    target = Target(platform="ios", package=PKG, source_dir=str(root)) if any(f.endswith(".pbxproj") for f in files) else android(root)
    return run("source.grep", target, row("PRIVACY-11"), item="PRIVACY-11")


@pytest.mark.parametrize("files", [
    {"resources/androidsupportmultidexversion.txt": "git.version=0000\n", "resources/META-INF/app-metadata.properties": "appMetadataVersion=1.1\n"},
    {"resources/assets/config.json": '{"dependencies": {"a": 1}, "android": {"b": 2}}'},
    {"docs/notes.md": "android {\ndependencies {\n"},
    {f"{APP}/A.java": "class A {}\n"},
])
def test_privacy11_decompiled_tree_has_no_build_script(tmp_path, files):
    """빌드 스크립트가 없는 디컴파일 결과: 미제공으로 단정하지 않고 미확보로 적는다."""
    result = privacy11(tmp_path, files)
    assert result.status == "review" and NO_SETTING not in result.summary and "미제공" not in result.summary, result.summary
    assert NO_SCRIPT in result.summary or "점검 조건에 맞는 파일 0개" in result.summary, result.summary


@pytest.mark.parametrize("files", [
    {"app/build.gradle.kts": MODULE}, {"app/build.gradle": "apply plugin: 'com.android.application'\r\nandroid {\r\n}\r\n"},
    {"app/build.gradle.kts": MODULE, "lib/build.gradle.kts": MODULE.replace("application", "library") + SETTINGS},
    {"App.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n}\n"},
])
def test_privacy11_build_script_without_settings(tmp_path, files):
    """빌드 스크립트가 있는데 재현 설정이 없으면 그 스크립트를 증적에 적고 확인필요. 일부 모듈에만 있어도 같다."""
    result = privacy11(tmp_path, files)
    assert result.status == "review" and NO_SETTING in result.summary and NO_SCRIPT not in result.summary, result.summary
    assert next(iter(files)) in " ".join(result.evidence), result.evidence


@pytest.mark.parametrize("files", [
    {"app/build.gradle.kts": MODULE + SETTINGS}, {"app/build.gradle": SETTINGS + MODULE},
    {"app/build.gradle": MODULE.replace("namespace", "dependenciesInfo { includeInApk = false }\n    namespace")},
])
def test_privacy11_settings_are_support(tmp_path, files):
    """재현 설정이 있는 스크립트는 위치와 관계없이 보조 근거이고 확정 양호는 아니다."""
    result = privacy11(tmp_path, files)
    assert is_found(result) and NO_SETTING not in result.summary, (result.summary, result.evidence)


# --- PRIVACY-14 와 공통 -----------------------------------------------------------------------

def test_privacy14_key_agreement_is_not_consent(tmp_path):
    """키 합의·옵션 범위 이름은 동의 처리 코드가 아니고, 동의 이름의 메서드는 그대로 표시한다."""
    noise = j('  Object a() { return getKeyAgreementAlgorithm(); }\n  int b(Expr e) { return e.getOptInclusiveEnd(); }')
    assert is_absent(grep_item(tmp_path / "a", "PRIVACY-14", noise))
    result = grep_item(tmp_path / "b", "PRIVACY-14", j("  void a() { store.saveUserAgreement(true); store.setOptIn(true); store.hasConsent(); }\n  void b() { setMarketingOptIn(x); }"))
    assert labels(result) == {"동의 상태 처리 코드 (저장·확인 시점 확인)": 2}, result.evidence


SEEDS = ["a.", "event.", "deviceId ", "getDeviceId", "hash(", "mask(a ", "sha256", "username.", "email.", "tm.", "TelephonyManager ", ").", "L/", "track(",
         "<meta-data ", "<uses-permission ", 'app:key="', 'android:value="false" ', "<string>a</string>", "KeyAgreement", "Intent(", " ", "checked", "consent "]


@pytest.mark.parametrize("iid", [*STATIC, "PRIVACY-07", "PRIVACY-11"])
def test_patterns_stay_fast_on_long_lines(iid):
    """16 KB 한 줄에서 정규식 하나가 줄 길이의 제곱에 비례하는 시간을 쓰지 않는다 (느린 실행 환경을 고려해 상한은 넉넉히 둔다)."""
    params = row(iid)
    for key in ("patterns", "usage_patterns", "review_patterns"):
        for raw in params.get(key) or []:
            safe = raw.get("safe") or []
            for text in [raw["regex"], *([safe] if isinstance(safe, str) else safe)]:
                rx = re.compile(text, re.MULTILINE | (re.IGNORECASE if raw.get("flags") else 0))
                for seed in SEEDS:
                    line = (seed * (16_000 // len(seed) + 1))[:16_000]
                    started = time.perf_counter()
                    for _ in rx.finditer(line):
                        pass
                    assert time.perf_counter() - started < 0.3, (iid, raw.get("desc"), seed)
