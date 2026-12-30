"""점검 절차(howto)의 문장이 점검 행의 실제 동작과 맞는지 확인한다.

양호로 정할 수 있는 행이 없는 자동 항목은 그 사실과 점검자가 확인할 내용을 적고, 선언으로 양호가 나와도 다른 행 때문에 확인필요로 남는 항목은 무엇을
확인한 뒤 양호로 정하는지 적는다. 판정이 바뀐 규칙은 작은 표본을 실제로 실행해 절차의 문장과 같은 답을 내는지 본다."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tests.fakes import FakeFlowService, make_flow, make_session
from tests.test_pass_by_absence import APP, DECIDES, ITEMS, PKG, SPECS, android_app, closed, hooks, sg, write_tree
from xraygun.checks import REGISTRY, CheckContext
from xraygun.checks.base import SUPPORT_KEY, is_proof
from xraygun.engine import Engine
from xraygun.models import CheckItem, Status, Target

AUTOMATIC = [iid for iid, it in ITEMS.items() if not it.get("manual_list")]
NEVER_PASS = "도구는 이 항목을 양호로 정하지 않음"
STAYS = "확인필요로 남음"
# DECIDES 의 점검이지만 이 항목에서는 확인필요나 보조 근거만 내는 행
NO_PASS_HERE = {("STORAGE-03", "ios.bundle_inventory"), ("CODE-05", "ios.bundle_inventory"), ("RESILIENCE-13", "ios.bundle_inventory")}
CAN_PASS = {iid for iid, name, params in SPECS if name in DECIDES and not closed(params) and (iid, name) not in NO_PASS_HERE}


def howto(iid: str) -> str:
    return ITEMS[iid]["howto"]


def lines(iid: str, label: str) -> list[str]:
    return [line for line in howto(iid).splitlines() if line.startswith(f"[{label}]")]


# --- 양호를 누가 정하는지 -------------------------------------------------------------------------------

def test_the_automatic_items_are_the_known_ones():
    assert len(AUTOMATIC) == 33 and NO_PASS_HERE <= {(iid, name) for iid, name, _ in SPECS}


@pytest.mark.parametrize("iid", AUTOMATIC)
def test_an_item_without_a_deciding_row_says_so_and_names_the_condition(iid):
    said = [line for line in lines(iid, "판정") if NEVER_PASS in line]
    assert len(said) == (iid not in CAN_PASS), (iid, said)
    for line in said:
        weak, safe = line.split(NEVER_PASS, 1)
        assert "취약." in weak and "양호." in safe, line


NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
LAUNCHER = ('<activity android:name=".Feature0" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/>'
            '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>')
PROVIDER = ('<provider android:name="androidx.core.content.FileProvider" android:authorities="com.example.files" android:exported="false" '
            'android:grantUriPermissions="true"><meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/paths"/></provider>')
EXCLUDES = "".join(f'<exclude domain="{d}" path="."/>' for d in ("root", "file", "database", "sharedpref", "external"))
RESOURCES = {
    "resources/res/xml/rules.xml": f"<data-extraction-rules><cloud-backup>{EXCLUDES}</cloud-backup><device-transfer>{EXCLUDES}</device-transfer></data-extraction-rules>",
    "resources/res/xml/nsc.xml": '<network-security-config><base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/>'
                                 "</trust-anchors></base-config></network-security-config>",
    "resources/res/xml/paths.xml": '<paths><cache-path name="shared" path="shared/"/></paths>',
}


def manifest_text(attrs: str = "", components: str = LAUNCHER, sdk: int = 36) -> str:
    return (f'<manifest {NS} package="{PKG}">\n<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="{sdk}"/>\n<application {attrs}>\n'
            f"{components}\n</application></manifest>")


def verdict(iid: str, app: dict[str, Any], tmp_path: Path, **services: Any) -> tuple[Status, dict[str, dict[str, Any]]]:
    it, target, rows = ITEMS[iid], app["target"], {}
    sg.clear_file_cache()
    for c in it["checks"]:
        info, params = REGISTRY[c["name"]], c.get("params") or {}
        if target.platform not in info.platforms:
            continue
        ctx = CheckContext(target=target, item=CheckItem(id=iid, group=it["group"], title=it["title"], platform=it["platform"]), state={},
                           adb=app.get("adb"), evidence_dir=str(tmp_path / "evidence"), **services)
        result = info.fn(ctx, dict(params))
        if result.status == "pass" and params.get(SUPPORT_KEY) is True:
            result.data = {**(result.data or {}), SUPPORT_KEY: True}
        result.check = c["name"]
        rows[c["name"]] = result.to_dict()
    sg.clear_file_cache()
    return Engine._aggregate(rows)[0], rows


@pytest.fixture
def careful_app(tmp_path) -> dict[str, Any]:
    """런처 화면, 백업 규칙, 네트워크 보안 설정, 제한한 FileProvider 를 갖춘 배포 앱."""
    app = android_app(tmp_path)
    attrs = 'android:allowBackup="false" android:dataExtractionRules="@xml/rules" android:networkSecurityConfig="@xml/nsc"'
    write_tree(tmp_path / "jadx", {"resources/AndroidManifest.xml": manifest_text(attrs, LAUNCHER + PROVIDER), **RESOURCES})
    return app


@pytest.mark.parametrize("iid", ["STORAGE-08", "AUTH-01", "NETWORK-01", "PLATFORM-05", "PLATFORM-06"])
def test_an_item_that_stays_open_in_a_careful_app_says_what_to_check(iid, careful_app, tmp_path):
    """선언 행은 양호이지만 항목은 확인필요로 남는 경우: 절차에 그 사실과 확인할 내용이 있다."""
    target = careful_app["target"]
    traffic = FakeFlowService(flows=[make_flow(path=f"/v1/{n}") for n in range(25)], sessions=[make_session(app=target.package, platform="android")])
    status, rows = verdict(iid, careful_app, tmp_path, hooks=hooks(target), traffic=traffic)
    assert status is Status.REVIEW and any(is_proof(row) for row in rows.values()), {n: (r["status"], r["summary"]) for n, r in rows.items()}
    said = [line for line in lines(iid, "판정") if STAYS in line]
    assert len(said) == 1 and said[0].split(STAYS, 1)[1].count("확인한 뒤 양호로 정함") == 1, howto(iid)


def test_the_network_declaration_alone_still_passes(careful_app, tmp_path):
    """대조 시험: 트래픽과 후킹이 없으면 NSC 선언이 NETWORK-01 을 양호로 정하고, 절차도 캡처한 앱만 남는다고 적는다."""
    status, rows = verdict("NETWORK-01", careful_app, tmp_path)
    assert status is Status.PASS, {n: (r["status"], r["summary"]) for n, r in rows.items()}
    assert "NSC 파일이 없거나 트래픽을 캡처한 앱은 확인필요로 남음" in howto("NETWORK-01")


# --- 규칙과 문장 ----------------------------------------------------------------------------------------

def java(name: str, body: str, package: str = PKG) -> dict[str, str]:
    return {f"sources/{package.replace('.', '/')}/{name}.java": f"package {package};\nclass {name} {{\n{body}\n}}\n"}


def crypto(spec: str, use: str = "return c.doFinal(b);") -> str:
    return f'  byte[] a(byte[] b, Key k) throws Exception {{ Cipher c = Cipher.getInstance("{spec}"); c.init(1, k); {use} }}'


def shared(path: str) -> dict[str, str]:
    return {"resources/res/xml/paths.xml": f"<paths>{path}</paths>", "resources/AndroidManifest.xml": manifest_text("", LAUNCHER + PROVIDER)}


RULES = [
    # 항목, 점검, 표본, 결과, 절차의 문장
    ("CRYPTO-01", "source.grep", java("Box", crypto("AES")), "fail", "모드 미지정"),
    ("CRYPTO-01", "source.grep", java("Box", crypto("DES/CBC/PKCS5Padding")), "fail", "깨진 알고리즘"),
    ("CRYPTO-01", "source.grep", java("Box", crypto("RSA/ECB/NoPadding")), "fail", "패딩 없는 RSA"),
    ("CRYPTO-01", "source.grep", java("Box", crypto("RSA/ECB/PKCS1Padding")), "review", "RSA 의 PKCS#1 v1.5 패딩"),
    ("CRYPTO-01", "source.grep", java("Box", crypto("AES/CBC/PKCS5Padding")), "review", "인증 없는 모드(CBC·CTR 등)"),
    ("CRYPTO-01", "source.grep", java("Box", crypto("AES/ECB/PKCS5Padding"), "org.unknown.tool"), "review", "앱 패키지 밖에 있고 알려진 라이브러리도 아닌 코드"),
    ("CRYPTO-01", "source.grep", java("Box", crypto("AES/GCM/NoPadding")), "pass", NEVER_PASS),
    ("CODE-11", "source.grep", java("Dao", '  void a(SQLiteDatabase db, Intent i) { db.rawQuery("SELECT * FROM t WHERE n=" + i.getStringExtra("n"), null); }'),
     "fail", "화면 입력·인텐트·URI 값"),
    ("CODE-11", "source.grep", java("Dao", '  void a(SQLiteDatabase db, Item i) { db.execSQL("DELETE FROM t WHERE id=" + i.getId()); }'), "review", "item.getId()"),
    ("CODE-11", "source.grep", java("Dao", '  void a(SQLiteDatabase db, String n) { db.rawQuery("SELECT * FROM t WHERE n=?", new String[]{n}); }'), "pass", "아무것도 찾지 못하면 보조 근거"),
    ("PLATFORM-06", "manifest.fileprovider", shared('<root-path name="all" path="/"/>'), "fail", "기기 전체(/)나 앱 데이터 폴더 전체를 여는 <root-path>"),
    ("PLATFORM-06", "manifest.fileprovider", shared('<files-path name="all" path="."/>'), "review", '폴더 전체를 여는 그 밖의 경로(path=".")'),
    ("PLATFORM-06", "manifest.fileprovider", shared('<cache-path name="s" path="shared/"/>'), "pass", "모든 경로가 하위 폴더로 제한되어 있으면 양호"),
    ("CODE-02", "manifest.target_sdk", {"resources/AndroidManifest.xml": manifest_text(sdk=36)}, "pass", "같거나 높으면 양호"),
    ("CODE-02", "manifest.target_sdk", {"resources/AndroidManifest.xml": manifest_text(sdk=30)}, "fail", "기준값보다 낮으면 취약"),
]


@pytest.mark.parametrize("iid, name, files, status, said", RULES, ids=[f"{r[0]}-{r[3]}-{n}" for n, r in enumerate(RULES)])
def test_the_rule_answers_as_the_text_says(iid, name, files, status, said, tmp_path):
    clean = {f"{APP}/Feature{n}.java": f"package {PKG};\npublic class Feature{n} {{ int add(int a) {{ return a + {n}; }} }}\n" for n in range(3)}
    tree = write_tree(tmp_path / "jadx", {"resources/AndroidManifest.xml": manifest_text(), **clean, **files})
    it = ITEMS[iid]
    params = next(c.get("params") or {} for c in it["checks"] if c["name"] == name)
    target = Target(platform="android", package=PKG, source_dir=str(tree), manifest=str(tree / "resources" / "AndroidManifest.xml"))
    sg.clear_file_cache()
    result = REGISTRY[name].fn(CheckContext(target=target, item=CheckItem(id=iid, group=it["group"], title=it["title"], platform=it["platform"]), state={},
                                            evidence_dir=str(tmp_path / "evidence")), dict(params))
    sg.clear_file_cache()
    assert result.status == status, (result.summary, result.evidence)
    assert said in howto(iid)


@pytest.mark.parametrize("iid, has, lacks", [
    ("CRYPTO-01", ["후킹 중에 실행되면 hook.observe 가 취약으로 보고"], ["고정 값과의 XOR, 권장 목록 밖 알고리즘을 취약"]),
    ("PLATFORM-11", ["일회용 인증번호(OTP) 칸(one-time-code)", "'OTP 비밀번호' 처럼 비밀번호라고 적힌 칸은 취약"], []),
    ("PLATFORM-06", ["그 폴더에 민감한 파일이 있는지 확인하고, 있으면 취약"], ["등 광범위 경로와 기기 전체(/)나 앱 데이터 디렉터리 전체를 여는 <root-path> 를 취약으로 판단"]),
    ("PRIVACY-09", ["주민등록번호·카드번호와 로그인 화면에서 입력했거나 미리 등록한 비밀번호를 SDK 에 넘기면 취약"], ["그 밖의 SDK 호출(sdk-call)을 확인필요로 보고"]),
    ("PRIVACY-04", ["adb.logcat_sensitive 와 ios.syslog_sensitive 도 증적 전용"], []),
    ("PRIVACY-10", ["추적 도메인 접속이 없으면 보조 근거"], ["1차 도메인 응답이 있으면 양호"]),
    ("NETWORK-03", ["라이브러리에만 있는 설정 호출, 디버그 빌드에서만 실행되는 호출"], ["라이브러리 코드의 설정 호출은 세지 않고"]),
    ("CODE-11", ["결합한 값이 밖에서 들어온 값임이 보이는 경우만 취약"], ["결합한 값이 문자열임이 보이는 경우만 취약"]),
    ("RESILIENCE-13", ["태그 이름은 무관"], ["OkHttp 요청·응답 기록만"]),
    ("NETWORK-01", ["base-config 에 cleartextTrafficPermitted 값이 없을 때"], []),
    ("STORAGE-08", ["민감한 파일이 클라우드 백업과 기기 간 전송 양쪽 모두 제외"], []),
])
def test_the_corrected_sentences_stay(iid, has, lacks):
    text = howto(iid)
    assert [s for s in has if s not in text] == [] and [s for s in lacks if s in text] == []
