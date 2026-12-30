"""찾지 못했다는 결과만으로 항목이 양호가 되지 않는지 98개 항목 전체에서 확인한다.

항목을 양호로 만들 수 있는 행은 선언(매니페스트, 네트워크 보안 설정, Info.plist, 서명 권한, 바이너리 표시)을 읽었거나 값을 잰 점검뿐이다.
DECIDES 는 그 점검과 이유의 목록이고, 그 밖의 행은 체크리스트의 support_only 또는 점검 코드가 보조 근거로 낸다. 점검을 새로 추가하면 이 목록이나
NEVER 에 이유와 함께 적어야 시험이 통과한다."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
for entry in (str(ROOT), str(ROOT / "scripts")):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import validate_checklist as vc

from tests.fakes import FakeFlowService, FakeHooksService, make_flow, make_session
from tests.test_android_storage import BENIGN, Device, make_db
from tests.test_ios_checks import StubIos, make_clean_app, target_for
from tests.test_unproven_static import APP, PKG, manifest, write_tree
from xraygun.checks import REGISTRY, CheckContext
from xraygun.checks import source_grep as sg
from xraygun.checks.base import SUPPORT_KEY, is_proof
from xraygun.checks.flow import TRACKING_VERDICT_ITEMS
from xraygun.engine import Engine
from xraygun.hooks.scripts import builtin_names
from xraygun.models import CheckItem, Status, Target

ITEMS = {i["id"]: i for i in yaml.safe_load((ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml").read_text(encoding="utf-8"))["items"]}
SPECS = [(iid, c["name"], c.get("params") or {}) for iid, it in ITEMS.items() for c in it.get("checks") or []]

DECIDES = {
    "manifest.allow_backup": "매니페스트의 백업 선언과 규칙 파일을 읽는다",
    "manifest.exported": "매니페스트의 컴포넌트 공개 여부와 권한 선언을 읽는다",
    "manifest.cleartext": "매니페스트의 평문 통신 선언과 대상 SDK 의 기본값을 읽는다",
    "manifest.nsc": "네트워크 보안 설정 파일의 선언을 읽는다",
    "manifest.fileprovider": "매니페스트의 FileProvider 와 공유 경로 선언을 읽는다",
    "manifest.target_sdk": "매니페스트의 대상 SDK 숫자를 읽는다",
    "manifest.debuggable": "매니페스트의 debuggable 선언을 읽는다",
    "adb.allow_backup": "설치된 앱의 백업 표시와 대상 SDK 를 기기에서 읽는다",
    "adb.debuggable": "설치된 앱의 디버그 표시를 기기에서 읽는다",
    "ios.plist_ats": "Info.plist 의 ATS 선언을 읽는다",
    "ios.plist_url_schemes": "Info.plist 의 URL 스킴 선언을 읽는다",
    "ios.entitlements": "서명에 든 권한 선언을 읽는다",
    "ios.binary_protections": "실행파일 머리말의 보호 표시를 읽는다",
    "ios.bundle_inventory": "Info.plist 의 SDK 버전 선언을 읽는다 (파일 공유 행은 점검 코드가 보조 근거로 낸다)",
    "flow.cleartext": "수집한 앱 통신이 모두 TLS 였는지 잰다",
    "flow.pinning": "다른 인증서를 제시한 연결을 앱이 끊었는지 잰다",
    "hook.probe": "보호를 우회하지 않은 상태에서 앱이 반응하는지 잰다",
    "source.obfuscation": "앱 클래스 이름 가운데 난독화된 이름의 비율을 잰다",
    "sca.osv": "잠금 파일에 선언된 의존성 전체를 취약점 목록과 대조한다",
}
NEVER = {
    "adb.clipboard", "adb.emulator_detection", "adb.file_permissions", "adb.flag_secure", "adb.frida_detection", "adb.logcat_sensitive",
    "adb.root_detection", "adb.screenshot", "adb.webview_debug", "apk.native_libs", "apk.signing_cert", "flow.session", "flow.tls", "flow.update",
    "hook.observe", "ios.jailbreak_detection", "ios.privacy_manifest", "ios.screenshot", "ios.syslog_sensitive", "manifest.min_sdk", "secrets.scan",
    "source.sdk_inventory",
}                                                              # pass 를 내지 않거나 점검 코드가 보조 근거로 표시한다


def closed(params: dict[str, Any]) -> bool:
    """체크리스트가 이 행의 pass 로 항목이 양호가 되는 것을 막았는지."""
    return params.get(SUPPORT_KEY) is True or params.get("evidence_only") is True


# --- 체크리스트 전체의 행 --------------------------------------------------------------------------

def test_only_declarations_and_measurements_can_decide_an_item():
    """행마다 이유가 있어야 한다: 보조 근거로 지정했거나, pass 를 내지 않거나, 선언·측정 점검이다."""
    assert len(ITEMS) == 98
    unexplained = [(iid, name) for iid, name, params in SPECS if not closed(params) and name not in DECIDES and name not in NEVER
                   and not (name == "flow.hosts" and iid not in TRACKING_VERDICT_ITEMS)       # 그 밖의 항목에서는 접속 목록을 확인필요로만 적는다
                   and not (name in vc.GREP_PLUGINS and params.get("mode") != "match_is_pass" and params.get("absent_status") in ("review", "fail"))]
    assert unexplained == []


def test_the_lists_name_only_checks_that_are_in_use():
    used = {name for _, name, _ in SPECS}
    assert set(DECIDES) <= used and NEVER <= used and not NEVER & set(DECIDES) and all(DECIDES.values())


@pytest.mark.parametrize("iid, name, params, wrong", [
    ("CODE-11", "source.grep", {"mode": "match_is_fail"}, True),
    ("CODE-11", "source.grep", {"mode": "match_is_review", "absent_status": "pass"}, True),
    ("CODE-11", "source.grep", {"mode": "match_is_pass", "absent_status": "review"}, True),
    ("CODE-11", "source.grep", {"mode": "match_is_fail", "support_only": False}, True),
    ("STORAGE-01", "ios.storage_scan", {}, True), ("STORAGE-01", "adb.prefs_plaintext", {}, True), ("PRIVACY-10", "flow.hosts", {}, True),
    ("CODE-11", "source.grep", {"mode": "match_is_fail", "support_only": True}, False),
    ("CODE-06", "source.grep", {"mode": "match_is_review", "absent_status": "review"}, False),
    ("PRIVACY-07", "flow.hosts", {}, False), ("STORAGE-08", "manifest.allow_backup", {}, False),
])
def test_the_validator_rejects_a_search_row_that_could_decide(iid, name, params, wrong):
    errors: list[str] = []
    vc.check_absence("X: ", iid, name, params, errors)
    assert [("support_only: true 필요" in e) for e in errors] == [True] * wrong, errors


# --- 읽을 수 있지만 관련 코드가 없는 앱 --------------------------------------------------------------------

class Phone(Device):
    """배포용으로 설치된 앱(디버그·백업 표시 없음, 대상 SDK 36)의 기기."""

    def shell(self, cmd: str, timeout: int = 20) -> str:
        said = super().shell(cmd, timeout)
        return said.replace("targetSdk=28", "targetSdk=36").replace("DEBUGGABLE ", "").replace(" ALLOW_BACKUP", "") if cmd.startswith("dumpsys package") else said


def hooks(target: Target) -> FakeHooksService:
    """모든 내장 스크립트가 적용됐고 대상 API 는 한 번도 불리지 않은 5분 세션. 이벤트를 받은 세션임은 다른 스크립트의 이벤트가 보인다."""
    applied = [{"name": name, "progress": {"phase": "hooked", "hooked": 5, "failed": 0}} for name in sorted(builtin_names())]
    service = FakeHooksService(platform=target.platform, package=target.package, scripts=[*applied, {"name": "own_script"}], builtin_names=builtin_names())
    service.add_event(script="own_script", api="own", args=[], tags=[], items=[])
    return service


def android_app(root: Path) -> dict[str, Any]:
    """컴포넌트와 클래스가 모두 읽히고, 저장소는 평범한 값만 있고, 후킹은 이벤트가 없고, 통신은 TLS 인 앱."""
    clean = manifest(app_attrs='android:allowBackup="false" android:usesCleartextTraffic="false"', target_sdk=36, components=".Feature0")
    classes = {f"{APP}/Feature{n}.java": f"package {PKG};\npublic class Feature{n} {{\n  int add(int a, int b) {{ return a + b + {n}; }}\n}}\n" for n in range(12)}
    tree = write_tree(root / "jadx", {"resources/AndroidManifest.xml": clean, **classes})
    return {"target": Target(platform="android", package=PKG, source_dir=str(tree), manifest=str(tree / "resources" / "AndroidManifest.xml")),
            "adb": Phone({"shared_prefs/ui.xml": BENIGN, "databases/notes.db": make_db("CREATE TABLE note(body TEXT)", "INSERT INTO note VALUES('today')")}, access="su -c")}


def ios_app(root: Path) -> dict[str, Any]:
    """실행파일과 소스가 읽히고 관련 이름이 없는 iPhone 앱."""
    source = write_tree(root / "src", {f"Feature{n}.swift": f"struct Feature{n} {{ func add(_ a: Int, _ b: Int) -> Int {{ a + b + {n} }} }}\n" for n in range(12)})
    return {"target": target_for(make_clean_app(root), root, source_dir=str(source)), "ios": StubIos(syslog="Jan  1 00:00:00 iPhone CleanApp[1]: ready\n")}


@pytest.fixture(scope="module", params=["android", "ios"])
def table(request, tmp_path_factory) -> dict[str, dict[str, dict[str, Any]]]:
    """플랫폼의 모든 항목을 엔진과 같은 방식으로 실행한 결과: 항목 → 점검 이름 → 행."""
    patch = pytest.MonkeyPatch()
    request.addfinalizer(patch.undo)

    def offline(*_: Any, **__: Any) -> Any:
        raise OSError("시험에서는 네트워크를 쓰지 않는다")
    for name in ("socket.create_connection", "httpx.post"):
        patch.setattr(name, offline)
    sg.clear_file_cache()
    root = tmp_path_factory.mktemp(request.param)
    app = (android_app if request.param == "android" else ios_app)(root)
    target = app["target"]
    services = {"hooks": hooks(target),
                "traffic": FakeFlowService(flows=[make_flow(path=f"/v1/{n}") for n in range(25)], sessions=[make_session(app=target.package, platform=target.platform)])}
    out: dict[str, dict[str, dict[str, Any]]] = {}
    for iid, it in ITEMS.items():
        if target.platform not in it["platform"]:
            continue
        for c in it.get("checks") or []:
            info, params = REGISTRY[c["name"]], c.get("params") or {}
            if target.platform not in info.platforms:
                continue
            ctx = CheckContext(target=target, item=CheckItem(id=iid, group=it["group"], title=it["title"], platform=it["platform"]), state={},
                               adb=app.get("adb"), ios=app.get("ios"), evidence_dir=str(root / "evidence"), **services)
            result = info.fn(ctx, dict(params))
            if result.status == "pass" and params.get(SUPPORT_KEY) is True:
                result.data = {**(result.data or {}), SUPPORT_KEY: True}
            result.check = c["name"]
            out.setdefault(iid, {})[c["name"]] = result.to_dict()
    sg.clear_file_cache()
    return out


def test_an_app_with_nothing_relevant_passes_only_by_declarations_and_measurements(table):
    """읽을 수 있는 앱에서 양호가 되는 항목은 선언이나 측정 행이 양호의 근거를 낸 항목뿐이다."""
    proofs = {(iid, name) for iid, rows in table.items() for name, row in rows.items() if is_proof(row)}
    assert {(iid, name) for iid, name in proofs if name not in DECIDES} == set()
    ok = {iid for iid, rows in table.items() if Engine._aggregate(rows)[0] is Status.PASS}
    assert ok <= {iid for iid, _ in proofs}
    assert not ok & {"STORAGE-01", "STORAGE-07", "CRYPTO-01", "CODE-11", "PLATFORM-09", "PRIVACY-10"}, ok


def test_the_app_was_read_and_the_searches_ran(table):
    """위 시험이 '읽지 못함' 으로 통과한 것이 아닌지: 코드 검색 행은 대상 파일을 읽고 미발견을 보조 근거로 냈다."""
    searched = [row for rows in table.values() for name, row in rows.items() if name in vc.SEARCH_PLUGINS and row["status"] == "pass"]
    assert len(searched) > 40 and all((row["data"] or {}).get(SUPPORT_KEY) is True for row in searched)
    assert not [row["summary"] for rows in table.values() for row in rows.values() if row["status"] == "error"]


def test_declarations_still_decide(table, request):
    """대조 시험: 선언만으로 확정되는 항목은 그대로 양호이다."""
    ok = {iid for iid, rows in table.items() if Engine._aggregate(rows)[0] is Status.PASS}
    platform = request.node.callspec.params["table"]
    assert ok >= {"android": {"AUTH-01", "PLATFORM-05", "PLATFORM-06", "CODE-02", "RESILIENCE-15"}, "ios": {"AUTH-01", "RESILIENCE-17"}}[platform], ok
