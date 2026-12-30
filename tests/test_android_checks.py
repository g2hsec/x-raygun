"""Android 플러그인(정적 manifest.*, 동적 adb.*)과 보조 함수(pull_apk, decompile) 테스트. 기기·네트워크 불필요."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pytest

from xraygun.checks import REGISTRY, CheckContext, get_check
from xraygun.checks.adb import (ACCESS_ADB_ROOT, ACCESS_RUN_AS, ACCESS_SU_0, ACCESS_SU_C, USER_KEY, Adb, AdbError, _read_args,
                                _run_tool, apk_signer, app_pid, app_pids, base_apk, build_artifact, data_dir_commands, decompile,
                                devtools_sockets, is_config_split, mask_match, parse_datastore_preferences, parse_version_info,
                                pull_apk, read_data_file, read_failure_text, scan_sensitive, sensitive_name)
from xraygun.checks.android_extra import (DATA_DIR_MARK, DIRS_MARK, PNG_MAGIC, clip_items, db_entries, parse_network_proxies,
                                         sensitive_tables, wal_files)
from xraygun.checks.android_manifest import DANGEROUS_PERMISSIONS, RUNTIME_DANGEROUS_PERMISSIONS, SPECIAL_PERMISSIONS
from xraygun.checks.android_storage import read_script
from xraygun.checks.demo import CLIPBOARD_REDACTED, DATASTORE_PB, LOG_LEAK, PKG, DemoAdb, SimStorage, demo_wal_bytes
from xraygun.config import demo_project
from xraygun.models import CheckItem, Target

MANIFEST_PLUGINS = ["manifest.nsc", "manifest.fileprovider", "manifest.allow_backup", "manifest.exported",
                    "manifest.cleartext", "manifest.debuggable", "manifest.target_sdk"]
# 레지스트리의 모든 adb.* 플러그인 (손으로 쓴 목록이 아니므로 새 플러그인도 공통 규칙 테스트에 자동 포함)
ADB_PLUGINS = sorted(n for n in REGISTRY if n.startswith("adb."))
ROSTER = MANIFEST_PLUGINS + ADB_PLUGINS
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿]")
ANDROID_NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
RAW_SECRETS = ["P@ssw0rd!", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789",
               "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ",
               "1234-5678-9012-3456", "010-1234-5678", "900101-1234567"]
POLITE_ENDING = re.compile(r"(합니다|습니다|하세요|십시오|해요|예요)[.!]?(\s|$|\)|:)")


# ---------------------------------------------------------------------------
# 공통 도우미
# ---------------------------------------------------------------------------

def make_ctx(target: Target, adb=None, evidence_dir: str | None = None, state: dict | None = None) -> CheckContext:
    item = CheckItem(id="TEST-01", group="TEST", title="테스트 항목", platform=["android"])
    return CheckContext(target=target, item=item, state={} if state is None else state, adb=adb,
                        evidence_dir=evidence_dir)


def plain_db() -> bytes:
    """민감 정보가 없는 작은 SQLite 파일."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "plain.db"
        conn = sqlite3.connect(path)
        try:
            conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
            conn.execute("INSERT INTO notes VALUES (1, 'grocery list')")
            conn.commit()
        finally:
            conn.close()
        return path.read_bytes()


def run(name: str, ctx: CheckContext, params: dict | None = None):
    return get_check(name).fn(ctx, params or {})


def write_manifest(tmp_path: Path, *, app_attrs: str = "", body: str = "", permissions: str = "",
                   target_sdk: int = 33, package: str = "com.example.other") -> Target:
    root = tmp_path / "decoded"
    (root / "res" / "xml").mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest {ANDROID_NS} package="{package}">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="{target_sdk}" />
    {permissions}
    <application android:label="x" {app_attrs}>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        {body}
    </application>
</manifest>
"""
    (root / "AndroidManifest.xml").write_text(xml, encoding="utf-8")
    return Target(platform="android", package=package, manifest=str(root / "AndroidManifest.xml"),
                  source_dir=str(root / "src"))


def write_res_xml(target: Target, name: str, content: str) -> Path:
    p = Path(target.manifest).parent / "res" / "xml" / f"{name}.xml"
    p.write_text(content, encoding="utf-8")
    return p


class FakeAdb:
    """명령 → 응답 매핑(부분 일치, 선언 순서)으로 동작하는 최소 adb 스텁. 값이 예외이면 raise.

    files 를 주면 매핑에 없는 저장소 목록·읽기 스크립트에 가상 파일 시스템(SimStorage)으로 응답한다.
    상대 경로는 앱 데이터 디렉터리 기준이며, user 는 그 디렉터리의 Android 사용자다.
    """

    description = "fake"

    def __init__(self, shell: dict | None = None, exec_out: dict | None = None, jdwp: list[int] | None = None,
                 available: tuple[bool, str] = (True, "ok"), files: dict[str, bytes] | None = None, user: int = 0, **storage):
        self.home = f"/data/user/{user}/{PKG}" if user else f"/data/data/{PKG}"
        full = {(k if k.startswith("/") else f"{self.home}/{k}"): v for k, v in (files or {}).items()}
        if "modes" in storage:
            storage["modes"] = {f"{self.home}/{k}": v for k, v in storage["modes"].items()}
        self.storage = SimStorage(full, **storage) if files is not None else None
        self.shell_map = list((shell or {}).items())
        self.exec_map = list((exec_out or {}).items())
        self.jdwp_pids = list(jdwp or [])
        self._available = available
        self.commands: list[str] = []

    def available(self):
        return self._available

    def shell(self, cmd: str, timeout: int = 20) -> str:
        self.commands.append(cmd)
        for key, val in self.shell_map:
            if key in cmd:
                if isinstance(val, Exception):
                    raise val
                return val
        if self.storage and "XG-CALLS" in cmd:
            words = shlex.split(cmd) if cmd.startswith(("run-as ", "su ")) else [cmd]
            mark = f"{DATA_DIR_MARK}\n" if DATA_DIR_MARK in cmd else ""
            return mark + self._stored(words).decode("utf-8", "replace")
        return ""

    def _stored(self, words: list[str]) -> bytes:
        """앱 권한(run-as)은 /data, su 와 root 셸은 전체, 그 외 셸은 외부 저장소만 볼 수 있다."""
        inside = words[0] == "run-as" or "cd /data/" in words[-1]
        visible = "/data/" if words[0] == "run-as" else "/" if words[0] == "su" or inside else "/s"
        return self.storage.reply(words[-1], self.home if inside else "/", visible)

    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        joined = " ".join(args)
        for key, val in self.exec_map:
            if key in joined:
                if isinstance(val, Exception):
                    raise val
                return val
        if self.storage and "XG-CALLS" in joined:
            return self._stored(args)
        return b""

    def jdwp(self, timeout: float = 3.0) -> list[int]:
        return list(self.jdwp_pids)

    def run(self, args: list[str], timeout: int = 20) -> str:
        return ""

    def logcat(self, args: list[str], timeout: int = 20) -> str:
        return ""


def android_target(**kw) -> Target:
    return Target(platform="android", package=PKG, **kw)


@pytest.fixture
def demo_target() -> Target:
    return demo_project("android").target


@pytest.fixture
def demo_adb() -> DemoAdb:
    adb = DemoAdb(seed=1)
    adb._tick = lambda: 0  # 20초 토글 고정
    return adb


# ---------------------------------------------------------------------------
# 레지스트리 / 공통 규칙
# ---------------------------------------------------------------------------

def test_registry_contains_android_roster():
    expected_adb = {"adb.device_info", "adb.debuggable", "adb.allow_backup", "adb.root_detection", "adb.frida_detection",
                    "adb.flag_secure", "adb.logcat_sensitive", "adb.prefs_plaintext", "adb.emulator_detection",
                    "adb.sqlite_scan", "adb.file_permissions", "adb.clipboard", "adb.screenshot", "adb.proxy_settings",
                    "adb.webview_debug"}
    assert expected_adb <= set(ADB_PLUGINS)
    for name in ROSTER:
        assert name in REGISTRY, name
        assert REGISTRY[name].platforms == ("android",)
        assert REGISTRY[name].description


@pytest.mark.parametrize("name", MANIFEST_PLUGINS)
def test_manifest_plugins_skip_without_inputs(name, tmp_path):
    assert run(name, make_ctx(android_target())).status == "skip"
    missing = android_target(manifest=str(tmp_path / "nope.xml"))
    assert run(name, make_ctx(missing)).status == "skip"
    ios = Target(platform="ios", package=PKG, manifest=str(tmp_path / "nope.xml"))
    assert run(name, make_ctx(ios)).status == "skip"


@pytest.mark.parametrize("name", MANIFEST_PLUGINS)
def test_manifest_plugins_error_on_broken_xml(name, tmp_path):
    bad = tmp_path / "AndroidManifest.xml"
    bad.write_text("<manifest><application", encoding="utf-8")
    res = run(name, make_ctx(android_target(manifest=str(bad))))
    assert res.status == "error"


@pytest.mark.parametrize("name", ADB_PLUGINS)
def test_adb_plugins_skip_without_backend(name, tmp_path):
    assert run(name, make_ctx(android_target(), adb=None, evidence_dir=str(tmp_path))).status == "skip"
    ios = Target(platform="ios", package=PKG)
    assert run(name, make_ctx(ios, adb=DemoAdb(), evidence_dir=str(tmp_path))).status == "skip"


@pytest.mark.parametrize("name", ADB_PLUGINS)
def test_adb_plugins_error_when_adb_unavailable(name, tmp_path):
    adb = FakeAdb(available=(False, "기기 연결 안 됨"))
    res = run(name, make_ctx(android_target(), adb=adb, evidence_dir=str(tmp_path)))
    assert res.status == "error"
    assert "adb 사용 불가" in res.summary


@pytest.mark.parametrize("name", ADB_PLUGINS)
def test_adb_plugins_never_raise(name, tmp_path):
    class BrokenAdb(FakeAdb):
        def shell(self, cmd, timeout=20):
            raise RuntimeError("backend exploded")

        def exec_out(self, args, timeout=60):
            raise RuntimeError("backend exploded")

        def jdwp(self, timeout=3.0):
            raise RuntimeError("backend exploded")

    class FailingAdb(FakeAdb):
        def shell(self, cmd, timeout=20):
            raise AdbError("adb shell 실패: device offline")

        def exec_out(self, args, timeout=60):
            raise AdbError("adb exec-out 실패: device offline")

    for backend in (BrokenAdb(), FailingAdb()):
        res = run(name, make_ctx(android_target(), adb=backend, evidence_dir=str(tmp_path)))
        # 접근 불가는 review, 도구 오류는 error. 어느 쪽이든 예외는 밖으로 나오지 않는다.
        assert res.status in ("error", "review"), (name, type(backend).__name__, res.status)


def test_user_facing_strings_follow_writing_rules(demo_target, demo_adb, tmp_path):
    results = [(n, run(n, make_ctx(demo_target))) for n in MANIFEST_PLUGINS]
    results += [(n, run(n, make_ctx(demo_target, adb=demo_adb, evidence_dir=str(tmp_path)))) for n in ADB_PLUGINS]
    for name, res in results:
        assert res.status in ("pass", "fail", "review"), (name, res.status, res.summary)
        assert "→" in res.summary, (name, res.summary)
        assert "!" not in res.summary and not EMOJI.search(res.summary), (name, res.summary)
        assert not re.search(r"\bAI\b|인공지능|스마트", res.summary), (name, res.summary)
        assert not POLITE_ENDING.search(res.summary), (name, res.summary)
        for line in res.evidence:
            assert not EMOJI.search(line), (name, line)
            assert not POLITE_ENDING.search(line), (name, line)


def test_error_and_skip_summaries_follow_writing_rules(tmp_path):
    """오류·미수행 요약(adb 미연결, 기기 2대, 백엔드 예외, 입력 없음)도 명사형 종결·감탄문 금지 규칙을 따른다."""
    class Broken(FakeAdb):
        def shell(self, cmd, timeout=20):
            raise RuntimeError("backend exploded")

        def exec_out(self, args, timeout=60):
            raise RuntimeError("backend exploded")

    backends = [FakeAdb(available=(False, "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices/emulators found)")),
                FakeAdb(available=(False, "기기 2대 이상 연결 → target.device 에 adb 시리얼 지정 필요")), Broken(),
                FakeAdb(shell={"": AdbError("adb shell ls 실패: device offline")})]
    summaries = []
    for name in ADB_PLUGINS:
        for adb in backends:
            summaries.append((name, run(name, make_ctx(android_target(), adb=adb, evidence_dir=str(tmp_path))).summary))
        summaries.append((name, run(name, make_ctx(android_target(), adb=None)).summary))
        bad = Target(platform="android", package="com.x; rm -rf /sdcard/*")
        summaries.append((name, run(name, make_ctx(bad, adb=FakeAdb())).summary))
    for name in MANIFEST_PLUGINS:
        summaries.append((name, run(name, make_ctx(android_target())).summary))
        summaries.append((name, run(name, make_ctx(android_target(apk=str(tmp_path / "x.apk")))).summary))
    for name, summary in summaries:
        assert summary and "!" not in summary and not EMOJI.search(summary), (name, summary)
        assert not POLITE_ENDING.search(summary), (name, summary)
        assert "안 됨" not in summary, (name, summary)


# ---------------------------------------------------------------------------
# manifest.nsc
# ---------------------------------------------------------------------------

def test_nsc_demo_fails_on_cleartext_and_user_ca(demo_target):
    res = run("manifest.nsc", make_ctx(demo_target))
    assert res.status == "fail"
    assert 'cleartextTrafficPermitted="true"' in res.summary and "사용자 CA" in res.summary
    joined = "\n".join(res.evidence)
    assert "legacy.example.com" in joined and 'src="user"' in joined
    assert "pin-set:" in joined and "api.example.com" in joined
    assert res.data["pin_sets"] == 1 and res.data["user_anchors"] == 1


def test_nsc_clean_config_passes(tmp_path):
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc"')
    write_res_xml(t, "nsc", """<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="system"/></trust-anchors>
  </base-config>
  <domain-config>
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2035-01-01"><pin digest="SHA-256">AAAA</pin><pin digest="SHA-256">BBBB</pin></pin-set>
  </domain-config>
</network-security-config>""")
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "pass", res.summary
    assert "pin-set 설정" in res.summary
    assert any(e.startswith("pin-set:") and "pin 2개" in e for e in res.evidence)


def test_nsc_without_pin_set_passes_and_notes_it(tmp_path):
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc"')
    write_res_xml(t, "nsc", "<network-security-config><base-config cleartextTrafficPermitted=\"false\"/></network-security-config>")
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "pass" and "pin-set 없음" in res.summary
    assert res.data["pin_sets"] == 0


def test_nsc_debug_overrides_review(tmp_path):
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc" android:debuggable="true"')
    write_res_xml(t, "nsc", """<network-security-config>
  <base-config cleartextTrafficPermitted="false"/>
  <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>""")
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "review" and "debug-overrides" in res.summary
    assert any("debug-overrides" in e and "debuggable=true" in e for e in res.evidence)


def test_nsc_expired_pin_set_fails(tmp_path):
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc"')
    write_res_xml(t, "nsc", """<network-security-config>
  <domain-config><domain>api.example.com</domain>
    <pin-set expiration="2020-01-01"><pin digest="SHA-256">AAAA</pin></pin-set></domain-config>
</network-security-config>""")
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "fail" and "pin-set 만료" in res.summary


def test_nsc_no_base_config_below_28_fails_on_the_platform_default(tmp_path):
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc"', target_sdk=27)
    write_res_xml(t, "nsc", "<network-security-config><domain-config><domain>a.example.com</domain></domain-config></network-security-config>")
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "fail" and "base-config 미선언" in res.summary and "평문 통신 기본 허용" in res.summary


def test_nsc_unused_review(tmp_path):
    t = write_manifest(tmp_path)
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "review" and "networkSecurityConfig 미사용" in res.summary


def test_nsc_missing_file_review(tmp_path):
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/absent"')
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "review" and "미확인" in res.summary
    assert any(e.startswith("탐색 경로:") for e in res.evidence)


def test_nsc_resource_lookup_in_jadx_layout(tmp_path):
    # 매니페스트는 별도 디렉터리, 리소스는 jadx 레이아웃(<out>/resources/res/xml), source_dir 은 <out>/sources
    t = write_manifest(tmp_path, app_attrs='android:networkSecurityConfig="@xml/nsc"')
    jadx = tmp_path / "jadx"
    (jadx / "sources" / "com").mkdir(parents=True)
    (jadx / "resources" / "res" / "xml").mkdir(parents=True)
    (jadx / "resources" / "res" / "xml" / "nsc.xml").write_text(
        '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>', encoding="utf-8")
    t.source_dir = str(jadx / "sources")
    res = run("manifest.nsc", make_ctx(t))
    assert res.status == "fail"
    assert any("resources/res/xml/nsc.xml" in e.replace(os.sep, "/") for e in res.evidence)


# ---------------------------------------------------------------------------
# manifest.fileprovider
# ---------------------------------------------------------------------------

def _fileprovider(exported: str = "false", meta: bool = True, name: str = "androidx.core.content.FileProvider") -> str:
    md = ('<meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/file_paths" />'
          if meta else "")
    return (f'<provider android:name="{name}" android:authorities="com.example.other.fp" '
            f'android:exported="{exported}" android:grantUriPermissions="true">{md}</provider>')


def test_fileprovider_demo_fails_on_root_path(demo_target):
    res = run("manifest.fileprovider", make_ctx(demo_target))
    assert res.status == "fail" and "FileProvider 위험 설정" in res.summary
    joined = "\n".join(res.evidence)
    assert "<root-path" in joined and "file_paths.xml" in joined
    assert res.data["providers"] == ["androidx.core.content.FileProvider"]


def test_fileprovider_restricted_paths_pass(tmp_path):
    t = write_manifest(tmp_path, body=_fileprovider())
    write_res_xml(t, "file_paths", '<paths><files-path name="reports" path="reports/"/><cache-path name="c" path="share/"/></paths>')
    res = run("manifest.fileprovider", make_ctx(t))
    assert res.status == "pass", res.summary


def test_fileprovider_broad_path_review(tmp_path):
    t = write_manifest(tmp_path, body=_fileprovider())
    write_res_xml(t, "file_paths", '<paths><external-path name="all" path="."/></paths>')
    res = run("manifest.fileprovider", make_ctx(t))
    assert res.status == "review" and "광범위" in res.summary


def test_fileprovider_exported_fails(tmp_path):
    t = write_manifest(tmp_path, body=_fileprovider(exported="true"))
    write_res_xml(t, "file_paths", '<paths><files-path name="reports" path="reports/"/></paths>')
    res = run("manifest.fileprovider", make_ctx(t))
    assert res.status == "fail" and any("exported=true" in e for e in res.evidence)


def test_fileprovider_subclass_detected_by_meta_data(tmp_path):
    t = write_manifest(tmp_path, body=_fileprovider(name=".storage.SharingProvider"))
    write_res_xml(t, "file_paths", '<paths><root-path name="r" path="/"/></paths>')
    res = run("manifest.fileprovider", make_ctx(t))
    assert res.status == "fail" and res.data["providers"] == [".storage.SharingProvider"]


def test_fileprovider_absent_passes(tmp_path):
    t = write_manifest(tmp_path, body='<provider android:name=".DataProvider" android:authorities="x" android:exported="false"/>')
    res = run("manifest.fileprovider", make_ctx(t))
    assert res.status == "pass" and "선언 없음" in res.summary


def test_fileprovider_missing_paths_file_review(tmp_path):
    t = write_manifest(tmp_path, body=_fileprovider())
    res = run("manifest.fileprovider", make_ctx(t))
    assert res.status == "review" and any("미확인" in e for e in res.evidence)


# ---------------------------------------------------------------------------
# manifest.allow_backup
# ---------------------------------------------------------------------------

def test_allow_backup_demo_fails(demo_target):
    res = run("manifest.allow_backup", make_ctx(demo_target))
    assert res.status == "fail"
    assert 'allowBackup="true"' in res.summary and "백업 규칙 없음" in res.summary


def test_allow_backup_false_passes(tmp_path):
    """targetSdk 30 이하는 allowBackup=false 가 모든 경로를 막는다. 31 이상은 기기 간 전송이 남으므로 확인필요 (A1)."""
    t = write_manifest(tmp_path, app_attrs='android:allowBackup="false"', target_sdk=30)
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "pass" and 'allowBackup="false"' in res.summary
    res = run("manifest.allow_backup", make_ctx(write_manifest(tmp_path / "b", app_attrs='android:allowBackup="false"', target_sdk=33)))
    assert res.status == "review" and "기기 간 전송" in res.summary


def test_allow_backup_unspecified_without_rules_fails(tmp_path):
    t = write_manifest(tmp_path)
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "fail" and "미지정" in res.summary


def test_allow_backup_data_extraction_rules_review(tmp_path):
    t = write_manifest(tmp_path, target_sdk=33,
                       app_attrs='android:allowBackup="true" android:dataExtractionRules="@xml/backup_rules"')
    write_res_xml(t, "backup_rules", """<data-extraction-rules>
  <cloud-backup disableIfNoEncryptionCapabilities="true">
    <include domain="sharedpref" path="."/>
    <exclude domain="sharedpref" path="auth.xml"/>
    <exclude domain="database" path="app.db"/>
  </cloud-backup>
  <device-transfer>
    <exclude domain="file" path="tokens/"/>
  </device-transfer>
</data-extraction-rules>""")
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "review", res.summary
    assert "dataExtractionRules" in res.summary and "exclude 3개" in res.summary and "include 1개" in res.summary
    assert len(res.data["excludes"]) == 3
    joined = "\n".join(res.evidence)
    assert "exclude [cloud-backup] domain=sharedpref path=auth.xml" in joined
    assert "exclude [device-transfer] domain=file path=tokens/" in joined
    assert "disableIfNoEncryptionCapabilities=true" in joined


def test_allow_backup_full_backup_content_below_31_review(tmp_path):
    t = write_manifest(tmp_path, target_sdk=29, app_attrs='android:fullBackupContent="@xml/backup"')
    write_res_xml(t, "backup", '<full-backup-content><exclude domain="sharedpref" path="auth.xml"/></full-backup-content>')
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "review" and "fullBackupContent" in res.summary and "exclude 1개" in res.summary


def test_allow_backup_prefers_data_extraction_rules_on_31(tmp_path):
    t = write_manifest(tmp_path, target_sdk=34, app_attrs=(
        'android:allowBackup="true" android:fullBackupContent="@xml/old" android:dataExtractionRules="@xml/new"'))
    write_res_xml(t, "old", '<full-backup-content><exclude domain="database" path="a.db"/></full-backup-content>')
    write_res_xml(t, "new", '<data-extraction-rules><cloud-backup/></data-extraction-rules>')
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "review" and "dataExtractionRules" in res.summary and "exclude 0개" in res.summary
    assert any("규칙 없음" in e for e in res.evidence)


def test_allow_backup_missing_rules_file_review(tmp_path):
    t = write_manifest(tmp_path, target_sdk=33, app_attrs='android:allowBackup="true" android:dataExtractionRules="@xml/absent"')
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "review" and "규칙 파일 미확인" in res.summary


# ---------------------------------------------------------------------------
# manifest.exported
# ---------------------------------------------------------------------------

def test_exported_demo_fails_with_weak_permission_and_broad_grant(demo_target):
    res = run("manifest.exported", make_ctx(demo_target))
    assert res.status == "fail"
    assert any(n.endswith("TransferActivity") for n in res.data["unprotected"])
    assert any(n.endswith("DeepLinkActivity") for n in res.data["open_entries"])      # 링크 전용 화면은 확인필요로만 기록
    assert not any(n.endswith("DeepLinkActivity") for n in res.data["unprotected"])
    assert any(n.endswith("PushReceiver") for n in res.data["weak"])
    assert any(n.endswith("LegacyAccountProvider") for n in res.data["broad_grant"])
    joined = "\n".join(res.evidence)
    assert "protectionLevel=normal" in joined and 'pathPattern=".*"' in joined
    assert "SyncService" in joined and "signature 수준 보호" in joined
    assert "MainActivity" not in joined  # 런처는 제외


def test_exported_all_signature_review(tmp_path):
    perms = '<permission android:name="com.example.other.permission.SYNC" android:protectionLevel="signature|privileged"/>'
    body = '<service android:name=".SyncService" android:exported="true" android:permission="com.example.other.permission.SYNC"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, permissions=perms, body=body)))
    assert res.status == "review" and "signature" in res.summary and res.data["count"] == 0


def test_exported_numeric_protection_level(tmp_path):
    perms = '<permission android:name="com.example.other.permission.X" android:protectionLevel="0x2"/>'
    body = '<receiver android:name=".R" android:exported="true" android:permission="com.example.other.permission.X"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, permissions=perms, body=body)))
    assert res.status == "review" and any("protectionLevel=signature" in e for e in res.evidence)


def test_exported_dangerous_permission_fails(tmp_path):
    perms = '<permission android:name="com.example.other.permission.D" android:protectionLevel="dangerous"/>'
    body = '<receiver android:name=".R" android:exported="true" android:permission="com.example.other.permission.D"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, permissions=perms, body=body)))
    assert res.status == "fail" and "normal/dangerous" in res.summary and res.data["weak"] == [".R"]


def test_exported_external_permission_review(tmp_path):
    body = '<service android:name=".JobService" android:exported="true" android:permission="com.partner.hub.permission.BIND_JOB"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, body=body)))
    assert res.status == "review" and "외부 정의" in res.summary


def test_exported_implicit_via_intent_filter_fails(tmp_path):
    body = '<activity android:name=".Open"><intent-filter><action android:name="x.OPEN"/></intent-filter></activity>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, body=body)))
    assert res.status == "fail" and any("암시(intent-filter)" in e for e in res.evidence)


def test_exported_provider_partial_read_write_permission_fails(tmp_path):
    body = ('<provider android:name=".P" android:authorities="x.p" android:exported="true" '
            'android:readPermission="com.example.other.permission.READ"/>')
    perms = '<permission android:name="com.example.other.permission.READ" android:protectionLevel="signature"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, permissions=perms, body=body)))
    assert res.status == "fail" and res.data["unprotected"] == [".P"]
    assert any("한쪽만 보호" in e for e in res.evidence)


def test_exported_broad_grant_on_private_provider_fails(tmp_path):
    body = ('<provider android:name=".P" android:authorities="x.p" android:exported="false" android:grantUriPermissions="false">'
            '<grant-uri-permission android:pathPrefix="/"/></provider>')
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, body=body)))
    assert res.status == "fail" and res.data["broad_grant"] == [".P"] and res.data["unprotected"] == []


def test_exported_none_passes(tmp_path):
    body = '<activity android:name=".Hidden" android:exported="false"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, body=body)))
    assert res.status == "pass" and "exported 컴포넌트 없음" in res.summary


# ---------------------------------------------------------------------------
# adb.debuggable (jdwp 확장)
# ---------------------------------------------------------------------------

def test_adb_debuggable_demo_fails_with_jdwp(demo_target, demo_adb):
    res = run("adb.debuggable", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail" and res.data["jdwp"] is True
    assert "jdwp" in res.summary and any("jdwp pid 목록: 12345" in e for e in res.evidence)


def test_adb_debuggable_release_app_passes():
    adb = FakeAdb(shell={"pidof": "777\n", "dumpsys package": "Package [x]\n  flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]\n"},
                  jdwp=[100])
    res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and res.data["jdwp"] is False


def test_adb_debuggable_jdwp_only_on_user_build_fails():
    adb = FakeAdb(shell={"pidof": "777\n", "dumpsys package": "  flags=[ HAS_CODE ]\n", "getprop ro.debuggable": "0\n",
                         "getprop ro.build.type": "user\n"}, jdwp=[777])
    res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and "jdwp" in res.summary and res.data["jdwp"] is True
    assert res.data["device_debuggable"] is False
    assert any("ro.debuggable=0" in e and "ro.build.type=user" in e for e in res.evidence)


def test_adb_debuggable_jdwp_on_userdebug_device_is_review():
    """ro.debuggable=1(userdebug/eng, 에뮬레이터) 기기는 모든 앱이 jdwp 에 노출되므로 앱 빌드 속성으로 단정하지 않는다."""
    for props in ({"getprop ro.debuggable": "1\n", "getprop ro.build.type": "userdebug\n"},
                  {"getprop ro.debuggable": "\n", "getprop ro.build.type": "eng\n"}):
        adb = FakeAdb(shell={"pidof": "777\n", "dumpsys package": "  flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]\n", **props},
                      jdwp=[1111, 777, 5555])
        res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
        assert res.status == "review", (props, res.summary)
        assert "user 빌드 기기에서 재점검" in res.summary and res.data["jdwp"] is True and res.data["device_debuggable"] is True
    # 기기 빌드 속성을 읽지 못하면 역시 단정하지 않음
    adb = FakeAdb(shell={"pidof": "777\n", "dumpsys package": "  flags=[ HAS_CODE ]\n"}, jdwp=[777])
    res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and res.data["device_debuggable"] is None


def test_adb_debuggable_flag_fails_even_on_userdebug_device():
    adb = FakeAdb(shell={"pidof": "777\n", "dumpsys package": "  flags=[ DEBUGGABLE HAS_CODE ]\n",
                         "getprop ro.debuggable": "1\n", "getprop ro.build.type": "userdebug\n"}, jdwp=[777])
    res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and "DEBUGGABLE" in res.summary


def test_adb_debuggable_backend_without_jdwp_support():
    class NoJdwp(FakeAdb):
        jdwp = None

    adb = NoJdwp(shell={"pidof": "777\n", "dumpsys package": "  flags=[ HAS_CODE ]\n"})
    res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and any("백엔드 미지원" in e for e in res.evidence)


def test_adb_debuggable_unreadable_flags_review():
    adb = FakeAdb(shell={"dumpsys package": "Unable to find package\n"}, jdwp=[])
    res = run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert res.status == "review"


# ---------------------------------------------------------------------------
# adb.emulator_detection
# ---------------------------------------------------------------------------

def test_emulator_demo_fails(demo_target, demo_adb):
    res = run("adb.emulator_detection", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail"
    joined = "\n".join(res.evidence)
    assert "ro.kernel.qemu=1" in joined and "ro.hardware=ranchu" in joined and "pid 12345" in joined


def test_emulator_real_device_review():
    adb = FakeAdb(shell={"pidof": "1\n", "getprop ro.hardware": "qcom\n", "getprop ro.product.model": "SM-S918N\n",
                         "getprop ro.product.device": "dm3q\n", "getprop ro.build.fingerprint": "samsung/dm3qksx/dm3q:14\n",
                         "getprop": "\n"})
    res = run("adb.emulator_detection", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "실기기" in res.summary and res.data["indicators"] == []


def test_emulator_app_not_running_review():
    adb = FakeAdb(shell={"getprop ro.kernel.qemu": "1\n", "getprop": "\n", "pidof": "\n", "ps -A": "USER PID\n"})
    res = run("adb.emulator_detection", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "미실행" in res.summary


def test_emulator_getprop_failure_error():
    adb = FakeAdb(shell={"getprop": AdbError("x"), "pidof": AdbError("x"), "ps -A": AdbError("x")})
    res = run("adb.emulator_detection", make_ctx(android_target(), adb=adb))
    assert res.status == "error"


# ---------------------------------------------------------------------------
# adb.sqlite_scan
# ---------------------------------------------------------------------------

def test_sqlite_demo_fails(demo_target, demo_adb):
    res = run("adb.sqlite_scan", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail", res.summary
    joined = "\n".join(res.evidence)
    assert "CREATE TABLE users" in joined and "password" in joined and "[JWT]" in joined
    assert "run-as" in joined
    assert res.data["databases"] == ["app.db"] and res.data["wal"] == ["app.db-wal"] and res.data["user"] == 0
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ" in joined  # 원문 표시
    # WAL 프레임(체크포인트 전 기록)도 스캔: WAL 에만 있는 세션 토큰이 증적에 남는다
    assert any("app.db:" in e and "wal 포함(" in e for e in res.evidence)
    assert "[토큰/키] refresh_token=rt_wal_5f4e3d2c1b0a9f8e7d6c5b4a39281706" in joined
    assert res.evidence[0] == f"접근 방식: {ACCESS_RUN_AS}, Android 사용자 0(pm list packages 탐지)"


def test_sqlite_no_db_passes():
    adb = FakeAdb(files={"shared_prefs/app.xml": b"<map></map>"})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and "DB 파일 없음" in res.summary
    # 저장된 파일이 하나도 없으면 아직 판정할 것이 없는 상태다
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=FakeAdb(files={})))
    assert res.status == "review" and "저장한 파일 없음" in res.summary


def test_sqlite_access_denied_review():
    adb = FakeAdb(shell={"run-as": AdbError("run-as: package not debuggable"), "su -c": AdbError("su: not found")})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "접근 불가" in res.summary


def test_sqlite_silent_failure_without_marker_review():
    adb = FakeAdb(shell={"run-as": "", "su -c": ""})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "review"


def test_sqlite_falls_back_to_su():
    adb = FakeAdb(shell={"run-as": AdbError("not debuggable")}, files={"databases/secure.db": b"\x13\x37garbage-no-header" * 8})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    # SQLite 헤더 부재만으로 노출 없음을 단정하지 않는다 (SQLCipher 인지 Realm·JSON 등 다른 형식인지 수동 확인)
    assert res.status == "review" and "비 SQLite 형식 → SQLCipher 여부·파일 형식 수동 확인" in res.summary
    assert res.data["non_sqlite"] == 1 and res.data["read_failed"] == 0
    assert any(ACCESS_SU_C in e for e in res.evidence)


def test_sqlite_clean_db_passes(tmp_path):
    db = tmp_path / "notes.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO notes VALUES (1, 'grocery list')")
    conn.commit()
    conn.close()
    adb = FakeAdb(files={"databases/notes.db": db.read_bytes(), "databases/notes.db-journal": b""})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and "민감 패턴·민감 컬럼 없음" in res.summary
    assert res.data["databases"] == ["notes.db"]


def test_sqlite_sensitive_column_fails_only_with_stored_values(tmp_path):
    db = tmp_path / "x.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE IF NOT EXISTS \"members\" (id INTEGER PRIMARY KEY, pin_code TEXT, nickname TEXT)")
    conn.commit()
    empty = db.read_bytes()
    conn.execute("INSERT INTO members VALUES (1, 'zq81', 'x')")
    conn.commit()
    conn.close()
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=FakeAdb(files={"databases/x.db": db.read_bytes()})))
    assert res.status == "fail" and any("members: 민감 컬럼 pin_code" in e for e in res.evidence)
    # 행이 없으면 저장된 비밀값도 없다: 기능 수행 후 다시 볼 항목으로 남긴다
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=FakeAdb(files={"databases/x.db": empty})))
    assert res.status == "review" and any("members: 민감 컬럼 pin_code" in e for e in res.evidence)


def test_sqlite_max_bytes_truncation(demo_target, demo_adb):
    res = run("adb.sqlite_scan", make_ctx(demo_target, adb=demo_adb), {"max_bytes": 64})
    assert any("max_bytes 초과분 제외" in e for e in res.evidence)


# ---------------------------------------------------------------------------
# adb.file_permissions
# ---------------------------------------------------------------------------

def test_file_permissions_demo_fails(demo_target, demo_adb):
    res = run("adb.file_permissions", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail", res.summary
    assert any("debug_report.txt" in w and "world-readable" in w for w in res.data["shut"]) and res.data["world"] == []      # 앱 데이터 디렉터리가 0700 이다
    assert any(e.endswith("export_accounts.csv") for e in res.data["external"])
    assert any("디렉터리:" in e and "shared_prefs" in e for e in res.evidence)


def test_file_permissions_clean_passes():
    res = run("adb.file_permissions", make_ctx(android_target(), adb=FakeAdb(files={"files/a.txt": b"x"})))
    assert res.status == "pass", res.summary
    assert res.data["world"] == [] and res.data["external"] == []


def test_file_permissions_external_only_review():
    report = f"/sdcard/Android/data/{PKG}/files/report.csv"
    adb = FakeAdb(files={"files/a.txt": b"x", report: b"item,count\na,1\n"})
    res = run("adb.file_permissions", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "외부 저장소" in res.summary
    assert res.data["external"] == [report] and res.data["external_hits"] == 0


def test_file_permissions_denied_review():
    adb = FakeAdb(shell={"/sdcard/": "", "run-as": AdbError("not debuggable"), "su -c": AdbError("su: not found")})
    res = run("adb.file_permissions", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "접근 불가" in res.summary


def test_file_permissions_ls_lr_fallback_detects_world_writable():
    adb = FakeAdb(files={"files/open.txt": b"0123456789"}, modes={"files/open.txt": "-rw-rw-rw-", "": "drwxr-x--x"}, has_stat=False)   # stat -c 미지원 기기
    res = run("adb.file_permissions", make_ctx(android_target(), adb=adb))
    assert res.status == "fail"
    assert res.data["world"] == ["-rw-rw-rw- files/open.txt (world-readable/writable)"]
    assert any("ls -laR" in c for c in adb.commands)


@pytest.mark.parametrize("modes, wanted", [({"": "drwx------"}, "review"), ({"": "drwxr-x--x"}, "fail"), ({"": "drwxrwxrwt"}, "fail"), ({"": "drwxr-x--x", "files/": "drwxrwx---"}, "review")],
                         ids=["home 0700", "home 0751", "home 1777", "files 0770"])
@pytest.mark.parametrize("has_stat", [True, False], ids=["stat", "ls"])
def test_a_world_readable_file_needs_folders_other_apps_can_enter(modes, wanted, has_stat):
    adb = FakeAdb(files={"files/open.txt": b"0123456789"}, modes={"files/open.txt": "-rw-rw-r--", **modes}, has_stat=has_stat)
    res = run("adb.file_permissions", make_ctx(android_target(), adb=adb))
    line = "-rw-rw-r-- files/open.txt (world-readable)"
    assert res.status == wanted and (res.data["world"], res.data["shut"]) == (([line], []) if wanted == "fail" else ([], [line])), res.summary
    if wanted == "review":
        assert "진입 권한 없음" in res.summary and any(line in e for e in res.evidence)


# ---------------------------------------------------------------------------
# adb.clipboard
# ---------------------------------------------------------------------------

def test_clipboard_demo_fails_and_accumulates(demo_target, demo_adb):
    state: dict = {}
    res = run("adb.clipboard", make_ctx(demo_target, adb=demo_adb, state=state))
    assert res.status == "fail" and res.data["total"] == 1 and res.data["new"] == 1
    joined = "\n".join(res.evidence)
    assert "[계좌번호] 1234-5678-9012-3456" in joined  # 원문 표시. 앱이 복사하면서 적은 이름으로 값의 뜻을 안다
    assert "label=계좌번호" in joined
    demo_adb._tick = lambda: 1  # 다음 구간: 무해한 텍스트
    res2 = run("adb.clipboard", make_ctx(demo_target, adb=demo_adb, state=state))
    assert res2.status == "fail" and res2.data["new"] == 0 and res2.data["total"] == 1
    assert any("조회 2회" in e for e in res2.evidence)


CLIP_OWNER = f"  mPrimaryClipPackage={PKG}\n"        # 점검 대상 앱이 복사한 클립보드


def test_clipboard_empty_passes():
    adb = FakeAdb(shell={"dumpsys clipboard": "Clipboard for user 0:\n  mPrimaryClip=null\n"})
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and "비어 있음" in res.summary


def test_clipboard_benign_text_passes():
    adb = FakeAdb(shell={"dumpsys clipboard": 'Clipboard for user 0:\n  mPrimaryClip=ClipData { text/plain {T:hello world} }\n'})
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and "민감 패턴 없음" in res.summary


def test_clipboard_unavailable_review():
    for out in ("", "Can't find service: clipboard\n", "Permission Denial: can't dump ClipboardService\n"):
        adb = FakeAdb(shell={"dumpsys clipboard": out})
        res = run("adb.clipboard", make_ctx(android_target(), adb=adb))
        assert res.status == "review", out


def test_clipboard_custom_patterns():
    adb = FakeAdb(shell={"dumpsys clipboard": 'ClipData { text/plain {T:otp 482913} }\n' + CLIP_OWNER})
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb), {"patterns": [{"regex": r"otp \d{6}", "desc": "OTP"}]})
    assert res.status == "fail" and any("[OTP]" in e for e in res.evidence)


@pytest.mark.parametrize("number", ["010-1234-5678", "+82 10-1234-5678", "010.1234.5678"])
def test_clipboard_phone_number_alone_is_left_to_check_in_every_spelling(number):
    """앱이 고객센터 번호를 복사해 줄 수도 있다. 비밀번호와 함께 복사한 글은 번호가 있어도 취약이다."""
    def copied(text: str):
        return run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": f"ClipData {{ text/plain {{T:{text}}} }}\n" + CLIP_OWNER})))
    assert copied(number).status == "review" and copied(f"{number} password: Hong!234").status == "fail"


# ---------------------------------------------------------------------------
# adb.screenshot
# ---------------------------------------------------------------------------

def test_screenshot_demo_saves_png_and_prunes(demo_target, demo_adb, tmp_path):
    ctx = make_ctx(demo_target, adb=demo_adb, evidence_dir=str(tmp_path / "ev"))
    paths = []
    for _ in range(3):
        res = run("adb.screenshot", ctx, {"keep": 2})
        assert res.status == "review" and "저장" in res.summary
        paths.append(Path(res.data["path"]))
    assert paths[-1].read_bytes().startswith(PNG_MAGIC)
    assert paths[-1].parent == tmp_path / "ev" / "screenshots"
    assert sorted((tmp_path / "ev" / "screenshots").glob("*.png")) == sorted(paths[1:])
    assert not paths[0].exists() and res.data["kept"] == 2


def test_screenshot_uses_target_evidence_dir(demo_adb, tmp_path):
    t = android_target(evidence_dir=str(tmp_path / "target_ev"))
    res = run("adb.screenshot", make_ctx(t, adb=demo_adb, evidence_dir=None))
    assert res.status == "review" and Path(res.data["path"]).is_file()
    assert str(tmp_path / "target_ev") in res.data["path"]


def test_screenshot_skips_without_evidence_dir(demo_adb):
    res = run("adb.screenshot", make_ctx(android_target(), adb=demo_adb, evidence_dir=None))
    assert res.status == "skip"


def test_apk_manifest_loading_silences_androguard_debug_logs(monkeypatch, capfd):
    """실기기 회귀: androguard 의 DEBUG 로그(APK 1개에 약 2만 줄)가 serve 콘솔을 덮어 세션 안내가 보이지 않았다."""
    apk_module, loguru = pytest.importorskip("androguard.core.apk"), pytest.importorskip("loguru")
    from xraygun.checks.android_manifest import load_manifest_from_apk

    class NoisyApk:
        def __init__(self, path):
            namespace = {"__name__": "androguard.core.axml", "logger": loguru.logger}
            exec("logger.debug('noisy-line')", namespace)
            raise ValueError("stop")
    monkeypatch.setattr(apk_module, "APK", NoisyApk)
    loguru.logger.enable("androguard")
    with pytest.raises(ValueError, match="stop"):
        load_manifest_from_apk("app.apk")
    assert "noisy-line" not in capfd.readouterr().err


def test_screenshot_does_not_save_the_screen_of_another_app(tmp_path):
    """실기기 회귀: 점검 앱이 종료되면 전면에 남은 다른 앱의 화면이 증적으로 저장됐다 → 포커스 창이 점검 앱의 것이 아니면 캡처하지 않는다.
    포커스를 알 수 없거나 앱을 특정할 수 없는 팝업 창이면 종전처럼 캡처한다. Android 9 이하는 포커스 줄을 dumpsys window windows 에만 적는다."""
    commands = []

    def capture(focus):
        adb = FakeAdb(shell={"dumpsys window displays": focus}, exec_out={"screencap": PNG_MAGIC + b"x" * 64})
        res = run("adb.screenshot", make_ctx(android_target(), adb=adb, evidence_dir=str(tmp_path / "ev")))
        commands.extend(c for c in adb.commands if "mCurrentFocus" in c)
        return res, len(list(tmp_path.rglob("*.png")))
    res, saved = capture("  mCurrentFocus=Window{98d6a54 u0 com.example.messenger/com.example.messenger.Main}\n")
    assert res.status == "review" and res.summary == "다른 앱 화면이 전면에 있음 → 점검 앱을 전면에 띄운 뒤 재점검" and saved == 0
    assert "com.example.messenger" not in json.dumps(res.evidence) and not res.data.get("files")
    assert len(commands) == 1 and "dumpsys window windows" in commands[0]
    old = "  mFocusedApp=AppWindowToken{3a6 token=Token{1f u0 com.example.messenger/.Main t7}}\n"
    assert capture("  mCurrentFocus=Window{1a u0 Pop-Up Window}\n" + old)[1] == 0                    # Android 9 의 포커스 앱 표기
    ours = f"  mFocusedApp=ActivityRecord{{56011d8 u0 {PKG}/.MainActivity t6}}\n"
    other = "  mFocusedApp=ActivityRecord{56011d8 u0 com.example.messenger/.Main t7}\n"
    assert capture("  mCurrentFocus=Window{98d6a54 u0 NotificationShade}\n" + ours)[1] == 0          # 알림창·잠금 화면은 앱 위를 덮는다
    assert capture("  mCurrentFocus=Window{1a u0 Pop-Up Window}\n" + other)[1] == 0
    assert capture("  mCurrentFocus=Window{1a u0 AtchDlg:com.example.messenger/com.example.messenger.Main}\n" + other)[1] == 0
    for count, focus in enumerate([f"  mCurrentFocus=Window{{1a u0 {PKG}/{PKG}.MainActivity}}\n", f"  mCurrentFocus=Window{{1a u0 {PKG}}}\n",
                                   "  mCurrentFocus=Window{1a u0 PopupWindow:9c1}\n", "  mCurrentFocus=null\n", "", AdbError("dumpsys 실패"),
                                   "  mCurrentFocus=Window{1a u0 Pop-Up Window}\n" + ours, "  mCurrentFocus=Window{1a u0 팝업 창}\n" + ours,
                                   "  mCurrentFocus=Window{1a u0 팝업 창}\n", f"  mCurrentFocus=Window{{1a u0 AtchDlg:{PKG}/{PKG}.MainActivity}}\n" + ours,
                                   f"  mCurrentFocus=Window{{1a u0 Panel:{PKG}/{PKG}.MainActivity}}\n",
                                   f"  mCurrentFocus=Window{{1a u0 Sys2038:{PKG}/{PKG}.MainActivity}}\n"], start=1):
        res, saved = capture(focus)
        assert res.status == "review" and "저장" in res.summary and saved == count, focus


def test_screenshot_non_png_error(tmp_path):
    adb = FakeAdb(exec_out={"screencap": b"not a png"})
    res = run("adb.screenshot", make_ctx(android_target(), adb=adb, evidence_dir=str(tmp_path)))
    assert res.status == "error" and "PNG" in res.summary
    assert not list(tmp_path.rglob("*.png"))


def test_screenshot_exec_failure_error(tmp_path):
    adb = FakeAdb(exec_out={"screencap": AdbError("adb exec-out screencap 실패: device offline")})
    res = run("adb.screenshot", make_ctx(android_target(), adb=adb, evidence_dir=str(tmp_path)))
    assert res.status == "error"


# ---------------------------------------------------------------------------
# adb.proxy_settings
# ---------------------------------------------------------------------------

def test_proxy_demo_review(demo_target, demo_adb):
    res = run("adb.proxy_settings", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "review"
    joined = "\n".join(res.evidence)
    assert "192.168.0.10:8080" in joined and "9a5ba575.0" in joined
    assert res.data["proxy"] == "192.168.0.10:8080" and res.data["user_ca"] == ["9a5ba575.0"]
    assert "설정됨" in res.summary and "전역 192.168.0.10:8080" in res.summary and "네트워크별 wlan0 192.168.0.10:8080" in res.summary
    assert res.data["network_proxies"] == ["wlan0 192.168.0.10:8080"] and res.data["rooted"] is True  # 중복(mDefaultProxy·wifi) 제거
    assert any(e.startswith("사용자 설치 CA(/data/misc/user/0/cacerts-added, Android 사용자 0") and "1개: 9a5ba575.0" in e
               for e in res.evidence)


def test_proxy_unset_review():
    adb = FakeAdb(shell={"settings get global": "null\n", "cacerts-added": ""})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "미설정" in res.summary
    assert res.data["proxy"] is None and res.data["user_ca"] == []


def test_proxy_host_port_form():
    adb = FakeAdb(shell={"settings get global http_proxy": ":0\n", "global_http_proxy_host": "10.0.0.5\n",
                         "global_http_proxy_port": "8888\n", "settings get global": "null\n", "cacerts-added": ""})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=adb))
    assert res.data["proxy"] == "10.0.0.5:8888"


def test_proxy_ca_permission_denied_noted():
    adb = FakeAdb(shell={"settings get global": "null\n", "cacerts-added": AdbError("ls: Permission denied")})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and any("확인 불가" in e for e in res.evidence)


def test_proxy_settings_failure_error():
    adb = FakeAdb(shell={"settings get global": AdbError("settings: not found"), "cacerts-added": ""})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=adb))
    assert res.status == "error"


# ---------------------------------------------------------------------------
# pull_apk / decompile / Adb 래퍼
# ---------------------------------------------------------------------------

def test_pull_apk_demo(tmp_path):
    paths = pull_apk(DemoAdb(), PKG, tmp_path / "apk")
    assert len(paths) == 1 and paths[0].endswith("base.apk")
    assert zipfile.is_zipfile(paths[0])
    with zipfile.ZipFile(paths[0]) as z:
        assert "AndroidManifest.xml" in z.namelist()
        assert b"com.example.demoapp" in z.read("AndroidManifest.xml")


def test_pull_apk_not_installed(tmp_path):
    assert pull_apk(FakeAdb(shell={"pm path": ""}), "com.absent", tmp_path) == []


def test_pull_apk_split_apks(tmp_path):
    class Pulling(FakeAdb):
        def run(self, args, timeout=20):
            Path(args[2]).write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            return "1 file pulled"

    adb = Pulling(shell={"pm path": "package:/data/app/x/base.apk\npackage:/data/app/x/split_config.arm64_v8a.apk\n"})
    paths = pull_apk(adb, "x", tmp_path / "out")
    assert [Path(p).name for p in paths] == ["base.apk", "split_config.arm64_v8a.apk"]
    assert all(Path(p).is_file() for p in paths)


def test_pull_apk_failure_raises(tmp_path):
    adb = FakeAdb(shell={"pm path": "package:/data/app/x/base.apk\n"})  # run() 이 파일을 만들지 않음
    with pytest.raises(AdbError):
        pull_apk(adb, "x", tmp_path / "out")


def test_decompile_without_tools(tmp_path, monkeypatch):
    monkeypatch.setattr("xraygun.checks.adb.shutil.which", lambda name: None)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    res = decompile(apk, tmp_path / "out")
    assert res["ok"] is False and res["manifest"] is None and res["source_dir"] is None
    assert res["apktool"]["available"] is False and res["jadx"]["available"] is False
    assert any("apktool 미설치" in m for m in res["messages"]) and any("jadx 미설치" in m for m in res["messages"])


def test_decompile_missing_apk(tmp_path):
    res = decompile(tmp_path / "none.apk", tmp_path / "out")
    assert res["ok"] is False and any("APK 파일 없음" in m for m in res["messages"])


def test_decompile_with_fake_tools(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    apktool = bin_dir / "apktool"
    apktool.write_text('#!/bin/sh\n# apktool d -f -o OUT APK\nout="$4"\nmkdir -p "$out/res/xml"\n'
                       'echo "<manifest/>" > "$out/AndroidManifest.xml"\n', encoding="utf-8")
    jadx = bin_dir / "jadx"
    jadx.write_text('#!/bin/sh\n# jadx -d OUT APK (일부 클래스 실패 시 종료 코드 1)\nout="$2"\n'
                    'mkdir -p "$out/sources/com" "$out/resources"\necho "<manifest/>" > "$out/resources/AndroidManifest.xml"\n'
                    'exit 1\n', encoding="utf-8")
    for tool in (apktool, jadx):
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    res = decompile(apk, tmp_path / "out")
    assert res["ok"] and res["apktool"]["ok"] and res["jadx"]["ok"]
    assert res["manifest"] == str(tmp_path / "out" / "apktool" / "AndroidManifest.xml")
    assert res["source_dir"] == str(tmp_path / "out" / "jadx" / "sources")


def test_decompile_tool_failure_reported(tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    apktool = bin_dir / "apktool"
    apktool.write_text('#!/bin/sh\necho "I: Using Apktool" \necho "Exception: bad apk" >&2\nexit 1\n', encoding="utf-8")
    apktool.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    res = decompile(apk, tmp_path / "out")
    assert res["apktool"]["available"] and not res["apktool"]["ok"] and "bad apk" in res["apktool"]["message"]
    assert res["jadx"]["available"] is False and res["ok"] is False


def test_real_adb_exec_out_and_jdwp(monkeypatch):
    calls: list[list[str]] = []

    class Done:
        def __init__(self, stdout=b"", stderr=b"", rc=0):
            self.stdout, self.stderr, self.returncode = stdout, stderr, rc

    def fake_run(cmd, **kw):
        calls.append(list(cmd))
        if cmd[-1] == "jdwp":
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 3), output=b"123\n456\nabc\n")
        if "exec-out" in cmd:
            return Done(stdout=b"\x89PNGdata")
        return Done()

    monkeypatch.setattr("xraygun.checks.adb.run_captured", fake_run)
    adb = Adb(serial="emulator-5554")
    assert adb.jdwp() == [123, 456]
    assert adb.exec_out(["screencap", "-p"]) == b"\x89PNGdata"
    assert calls[-1][:5] == ["adb", "-s", "emulator-5554", "exec-out", "screencap"]


def test_real_adb_exec_out_failure(monkeypatch):
    class Done:
        stdout = b""
        stderr = b"error: device offline"
        returncode = 1

    monkeypatch.setattr("xraygun.checks.adb.run_captured", lambda cmd, **kw: Done())
    with pytest.raises(AdbError):
        Adb().exec_out(["screencap", "-p"])
    monkeypatch.setattr("xraygun.checks.adb.run_captured", lambda cmd, **kw: (_ for _ in ()).throw(OSError("no adb")))
    with pytest.raises(AdbError):
        Adb().jdwp()


# ---------------------------------------------------------------------------
# Adb 래퍼: 연결 상태 문구 / 오류 문구 (AND-13, AND-14)
# ---------------------------------------------------------------------------

class _Done:
    def __init__(self, stdout="", stderr="", rc=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, rc


def test_real_adb_available_messages(monkeypatch):
    monkeypatch.setattr("xraygun.checks.adb.shutil.which", lambda name: "/usr/bin/adb")
    cases = [
        (_Done(stdout="device\n"), (True, "ok")),
        (_Done(stderr="error: more than one device/emulator\n", rc=1), "기기 2대 이상 연결 → target.device"),
        (_Done(stderr="error: device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is not set\n", rc=1), "기기 미승인 상태"),
        (_Done(stderr="error: no devices/emulators found\n", rc=1), "기기 미연결 또는 상태 비정상 (adb get-state: error: no devices"),
        (_Done(stdout="offline\n"), "기기 미연결 또는 상태 비정상 (adb get-state: offline)"),
    ]
    for done, expected in cases:
        monkeypatch.setattr("xraygun.checks.adb.run_captured", lambda cmd, **kw: done)
        ok, why = Adb().available()
        if isinstance(expected, tuple):
            assert (ok, why) == expected
        else:
            assert not ok and expected in why, why
            assert "안 됨" not in why and "!" not in why
    monkeypatch.setattr("xraygun.checks.adb.shutil.which", lambda name: None)
    ok, why = Adb().available()
    assert not ok and "PATH" in why


def test_real_adb_run_error_text_is_short(monkeypatch):
    long_cmd = "ls -la /sdcard/Android/data/com.example.demoapp/files /sdcard/Android/data/com.example.demoapp/cache"
    monkeypatch.setattr("xraygun.checks.adb.run_captured",
                        lambda cmd, **kw: _Done(stderr="ls: /sdcard/Android/data/com.example.demoapp/files: No such file or directory\n", rc=1))
    with pytest.raises(AdbError) as ei:
        Adb().shell(long_cmd)
    msg = str(ei.value)
    assert msg.startswith("adb shell ls 실패: ls: /sdcard/") and "/cache" not in msg  # 전체 명령 대신 첫 단어 + stderr
    monkeypatch.setattr("xraygun.checks.adb.run_captured", lambda cmd, **kw: _Done(rc=1))
    with pytest.raises(AdbError, match="종료 코드 1, 출력 없음"):
        Adb().shell("true")
    monkeypatch.setattr("xraygun.checks.adb.run_captured", lambda cmd, **kw: _Done(stdout="partial\n", rc=1))
    assert Adb().shell(long_cmd) == "partial\n"  # 일부 디렉터리만 있으면 stdout 반환


# ---------------------------------------------------------------------------
# 패키지명 검증 / 셸 인용 (AND-11)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ADB_PLUGINS)
def test_adb_plugins_reject_malformed_package_before_any_command(name, tmp_path):
    for bad in ("com.x; rm -rf /sdcard/*", "com.x'`id`", "single", "1com.x", "com..x", "com.x "):
        adb = FakeAdb(shell={"": "anything"})
        res = run(name, make_ctx(Target(platform="android", package=bad), adb=adb, evidence_dir=str(tmp_path)))
        assert res.status == "error" and "target.package 형식 오류" in res.summary, (name, bad, res.summary)
        assert adb.commands == [], (name, bad)
    res = run(name, make_ctx(Target(platform="android", package=""), adb=FakeAdb(), evidence_dir=str(tmp_path)))
    assert res.status == "skip" and "target.package 미설정" in res.summary


def test_package_interpolation_is_quoted(tmp_path):
    adb = FakeAdb(shell={"pidof": "1\n", "dumpsys package": "flags=[ HAS_CODE ]\n"}, jdwp=[])
    run("adb.debuggable", make_ctx(android_target(), adb=adb))
    assert f"pidof {PKG}" in adb.commands and f"dumpsys package {PKG}" in adb.commands  # 정상 패키지명은 원문 그대로
    adb = FakeAdb(files={"files/a.txt": b"x"})
    run("adb.file_permissions", make_ctx(android_target(), adb=adb))
    assert any(f"xgl /sdcard/Android/data/{PKG};" in c for c in adb.commands)
    assert pull_apk(FakeAdb(shell={"pm path": ""}), "com.x; rm -rf /", tmp_path) == []  # pm path 인자가 인용됨


# ---------------------------------------------------------------------------
# 민감값 마스킹 (AND-05)
# ---------------------------------------------------------------------------

def test_scan_sensitive_reports_a_secret_list_once():
    """로그 한 줄의 JSON 에서 비밀 키의 값이 배열이면 배열 전체가 한 건으로 원문 표시된다."""
    for key in ("password", "x-api-key", "passphrase", "access_token"):
        hits = scan_sensitive('D/Net: {"%s": ["first-secret", ["hunter2secret", 1234567]], "items": ["a", "b"]}' % key)
        assert len(hits) == 1 and '["first-secret", ["hunter2secret", 1234567]]' in hits[0], hits
        assert '"items": ["a", "b"]' in hits[0]


def test_scan_sensitive_shows_matches_and_mask_match_hides_them():
    hits = scan_sensitive("\n".join(LOG_LEAK))
    joined = "\n".join(hits)
    for raw in (r for r in RAW_SECRETS if r in "\n".join(LOG_LEAK)):
        assert raw in joined, raw
    assert len(hits) == 4 and "*" not in joined
    assert hits[0].startswith("[비밀번호]") and "password=P" in hits[0] and "user=demo_user" in hits[0]
    assert "Authorization: Bearer eyJh" in hits[1] and "card=12" in hits[2] and "phone=01" in hits[3] and "rrn=90" in hits[3]
    # 라인 전체를 보이지 않고 일치 구간만 남기는 모드 (SQLite 레코드 바이트용)
    rec = scan_sensitive("3demo_userP@ssw0rd!4111-1111-1111-1111 tail", context=0)
    assert rec == ["[카드번호] 4111-1111-1111-1111"]
    ctx = scan_sensitive("prefix 4111-1111-1111-1111 suffix", context=3)
    assert ctx == ["[카드번호] ix 4111-1111-1111-1111 su"]
    # 트래픽·후킹의 마스킹 모드(partial, full)가 쓰는 함수
    assert mask_match("password=hunter2") == "password=h*****2"
    assert mask_match('"Authorization": "Basic dXNlcjpwYXNz"') .startswith('"Authorization": "Basic d')
    assert "dXNlcjpwYXNz" not in mask_match('"Authorization": "Basic dXNlcjpwYXNz"')
    assert mask_match("ab") == "**"   # 6자 이하 비밀값은 전부 가림 (checks.base.mask 길이 구간 규칙)
    # 바이너리 문자열의 포맷 문자열용: 자리표시자 값은 비밀값이 아니므로 keep_placeholders=True 에서만 원문 유지
    assert mask_match("password=%@", keep_placeholders=True) == "password=%@"
    assert mask_match("token: {0}", keep_placeholders=True) == "token: {0}"
    assert mask_match("password=%@") == "password=**"
    assert mask_match("password=hunter2", keep_placeholders=True) == "password=h*****2"


def test_demo_evidence_shows_the_raw_secrets(demo_target, demo_adb, tmp_path):
    class LeakyAdb(DemoAdb):
        def logcat(self, args, timeout=20):
            return "".join(f"11-08 10:00:0{i}.000 12345 12345 {msg}\n" for i, msg in enumerate(LOG_LEAK))

    leaky = LeakyAdb(seed=1)
    leaky._tick = lambda: 0
    results = [run(n, make_ctx(demo_target, adb=leaky, evidence_dir=str(tmp_path)))
               for n in ("adb.logcat_sensitive", "adb.prefs_plaintext", "adb.sqlite_scan", "adb.clipboard")]
    assert [r.status for r in results] == ["fail"] * 4
    text = "\n".join("\n".join(res.evidence) for res in results)
    for raw in RAW_SECRETS:
        assert raw in text, raw
    prefs = results[1]
    assert any("민감 키:" in e and 'name="user_pw"' in e and "P@ssw0rd!" in e for e in prefs.evidence)
    assert any("민감 키:" in e and 'name="auth_token"' in e and "eyJhbGci" in e and "*" not in e for e in prefs.evidence)
    sqlite = results[2]
    assert any("[카드번호] 1234-5678-9012-3456" in e for e in sqlite.evidence)
    assert not any("demo_user" in e for e in sqlite.evidence)  # 레코드 인접 컬럼 비노출


# ---------------------------------------------------------------------------
# 민감 키/컬럼 이름 휴리스틱 (AND-10)
# ---------------------------------------------------------------------------

def test_sensitive_name_tokenises_identifiers():
    benign = ["shipping_address", "spinner_index", "mapping_version", "discard_count", "cardview_state", "pinned_tabs",
              "fcm_token", "push_token", "device_token", "account_id", "map_pin", "user_id", "username", "sort_key",
              "session_count", "display_name", "bypass_mode", "key", "value", "cookie"]
    assert [sensitive_name(n) for n in benign] == [None] * len(benign)
    strong = ["password", "user_pw", "pin_code", "userPin", "pin", "auth_token", "access_token", "id_token", "sessionId",
              "api_key", "encryption_key", "secret", "client_secret", "otp_code", "cvv", "passwordHash", "계좌번호", "주민번호"]
    assert [sensitive_name(n) for n in strong] == ["strong"] * len(strong)
    weak = ["card_number", "account_no", "token", "csrf_token", "auth_cookie", "credit_card"]
    assert [sensitive_name(n) for n in weak] == ["weak"] * len(weak)
    assert sensitive_tables("CREATE TABLE accounts (account_id INTEGER, display_name TEXT, fcm_token TEXT, map_pin TEXT)") == []
    assert sensitive_tables("CREATE TABLE users (id INTEGER, password TEXT, card_number TEXT)") == [("users", ["password", "card_number"])]


def test_prefs_benign_keys_pass_and_weak_keys_review():
    def prefs(body: str) -> FakeAdb:
        return FakeAdb(files={"shared_prefs/app.xml": f"<map>\n{body}\n</map>\n".encode("utf-8")})

    benign = ("<string name=\"shipping_address\">Seoul</string>\n<int name=\"spinner_index\" value=\"3\" />\n"
              "<string name=\"fcm_token\">dX1:APA91bHx</string>\n<boolean name=\"pin_enabled\" value=\"true\" />\n"
              "<string name=\"password\"></string>")
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=prefs(benign)))
    assert res.status == "pass", res.summary
    weak = "<string name=\"card_number\">41111111</string>\n<string name=\"token\">opaque-value-1</string>"
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=prefs(weak)))
    assert res.status == "review" and "값 패턴 미일치" in res.summary and res.data["weak_keys"] == 2
    assert any("41111111" in e for e in res.evidence) and any("opaque-value-1" in e for e in res.evidence)
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=prefs("<string name=\"user_pw\">hunter2</string>")))
    assert res.status == "fail" and res.data["keys"] == 1 and any("hunter2" in e for e in res.evidence)


# ---------------------------------------------------------------------------
# 앱 데이터 디렉터리 접근 변형 (AND-01, AND-06)
# ---------------------------------------------------------------------------

def test_prefs_plaintext_uses_valid_script_and_run_as(demo_target, demo_adb):
    res = run("adb.prefs_plaintext", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail" and any("접근 방식: run-as(debuggable)" in e for e in res.evidence)
    adb = FakeAdb(files={"files/a.txt": b"x"})
    run("adb.prefs_plaintext", make_ctx(android_target(), adb=adb))
    script = adb.commands[-1]
    assert script.startswith(f"run-as {PKG} sh -c '") and "'==" not in script
    # 앱 데이터 디렉터리 전체와 기기 보호 저장소(user_de)를 개수·크기 제한 없이 나열하고, 목록이 끝까지 왔는지 표식으로 확인한다
    assert f"xgl .; xgl /data/user_de/0/{PKG}; echo $k-END" in script and re.search(r"\bk=XG[0-9a-f]{24};", script)
    assert "head -40" not in script and "-size" not in script and "-type f" in script


def test_data_dir_access_falls_back_to_su_0_when_su_c_unsupported():
    """AOSP su(userdebug/에뮬레이터) 는 -c 를 지원하지 않으므로 `su 0 sh -c` 변형으로 접근한다."""
    class AospSu(FakeAdb):
        def shell(self, cmd, timeout=20):
            self.commands.append(cmd)
            if cmd.startswith("run-as"):
                raise AdbError("adb shell run-as 실패: run-as: package not debuggable: com.example.demoapp")
            if cmd == "id -u":
                return "2000\n"
            if cmd.startswith("su -c"):
                raise AdbError("adb shell su 실패: unknown id: -c")
            return super().shell(cmd, timeout)

        def exec_out(self, args, timeout=60):
            assert args[:4] == ["su", "0", "sh", "-c"] and len(args) == 5, args
            return super().exec_out(args, timeout)

    adb = AospSu(files={"databases/secure.db": plain_db()})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "pass", res.summary
    assert any(f"접근 방식: {ACCESS_SU_0}" in e for e in res.evidence)
    assert any(c.startswith("su 0 sh -c 'cd /data/data/") for c in adb.commands)


def test_data_dir_access_uses_root_shell_directly():
    class RootShell(FakeAdb):
        def shell(self, cmd, timeout=20):
            self.commands.append(cmd)
            if cmd.startswith("run-as"):
                raise AdbError("run-as: package not debuggable")
            if cmd == "id -u":
                return "0\n"
            assert not cmd.startswith("su"), f"su 를 호출하면 안 됨: {cmd}"
            return super().shell(cmd, timeout)

    adb = RootShell(files={"files/a.txt": b"x"})
    res = run("adb.file_permissions", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and any(f"접근 방식: {ACCESS_ADB_ROOT}" in e for e in res.evidence)
    assert not any(c.startswith("su") for c in adb.commands)


def test_data_dir_access_denied_reports_each_variant():
    adb = FakeAdb(shell={"run-as": AdbError("adb shell run-as 실패: run-as: package not debuggable"), "id -u": "2000\n",
                         "su -c": AdbError("adb shell su 실패: unknown id: -c"), "su 0": AdbError("adb shell su 실패: su: not found")})
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "접근 불가" in res.summary
    assert "not debuggable" in res.summary and "unknown id: -c" in res.summary and "su: not found" in res.summary
    assert "루팅 아님" not in res.summary  # 접근 불가 사유를 추정하지 않고 실제 응답을 기록


# ---------------------------------------------------------------------------
# adb.flag_secure 형식 (AND-02, REQ-18)
# ---------------------------------------------------------------------------

def _api27_dump(fl: str) -> str:
    return (f"WINDOW MANAGER WINDOWS (dumpsys window windows)\n"
            f"  Window #7 Window{{9a1b2c3 u0 {PKG}/{PKG}.MainActivity}}:\n"
            f"    mDisplayId=0 stackId=1 mSession=Session{{abc 1234:u0a123}} mClient=android.os.BinderProxy@def\n"
            f"    mOwnerUid=10123 mShowToOwnerOnly=true package={PKG} appop=NONE\n"
            f"    mAttrs=WM.LayoutParams{{(0,0)(fillxfill) sim=#120 ty=1 fl={fl} pfl=0x20000 fmt=-3 wanim=0x10302f2 vsysui=0x700}}\n"
            f"  mCurrentFocus=Window{{9a1b2c3 u0 {PKG}/{PKG}.MainActivity}}\n")


def test_flag_secure_parses_api27_hex_with_hash_prefix():
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": _api27_dump("#81810100")})))
    assert res.status == "review" and res.data["insecure"] == 1 and any("FLAG_SECURE 없음" in e for e in res.evidence)      # 민감한 화면인지 모름
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": _api27_dump("#81812100")})))
    assert res.status == "pass" and res.data["insecure"] == 0 and res.data["unparsed"] == 0
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": _api27_dump("0x2000")})))
    assert res.status == "pass"


def test_flag_secure_api28_symbolic_and_zero_flags(demo_target, demo_adb):
    res = run("adb.flag_secure", make_ctx(demo_target, adb=demo_adb))
    # NavigationBar 창은 제외, Splash Screen 창은 앱 창이지만 판정 대상(포커스·BASE_APPLICATION)이 아님
    assert res.status == "review" and res.data["windows"] == 2 and res.data["judged"] == 1 and res.data["insecure"] == 1
    demo_adb._tick = lambda: 3
    assert run("adb.flag_secure", make_ctx(demo_target, adb=demo_adb)).status == "pass"
    zero = (f"  Window #1 Window{{a u0 {PKG}/{PKG}.LoginActivity}}:\n"
            f"    mAttrs={{(0,0)(fillxfill) ty=BASE_APPLICATION fmt=TRANSLUCENT\n      pfl=USE_BLAST\n      fitSides=}}\n")
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": zero})))
    assert res.status == "review" and any("FLAG_SECURE 없음" in e for e in res.evidence)  # fl= 생략 = flags 0


def test_flag_secure_unparsed_is_review_and_empty_dump_is_review():
    weird = f"  Window #1 Window{{a u0 {PKG}/{PKG}.MainActivity}}:\n    something unexpected\n"
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": weird})))
    assert res.status == "review" and "해석 불가" in res.summary and res.data["unparsed"] == 1
    for dump in ("", "\n  Window #0 Window{x u0 other/other.A}:\n    mAttrs={ty=1 fl=#0}\n"):
        res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": dump})))
        assert res.status == "review", (dump, res.summary)


# ---------------------------------------------------------------------------
# adb.logcat_sensitive: 커서·다중 프로세스 (AND-08, AND-16)
# ---------------------------------------------------------------------------

class CursorAdb(FakeAdb):
    """`-T` 를 logd 처럼 처리(지정 시각 이상 포함)하고 `--pid=` 로 거르는 logcat 스텁."""

    def __init__(self, lines: list[str], procs: dict[int, str]):
        super().__init__()
        self.lines = lines
        self.procs = procs
        self.logcat_args: list[list[str]] = []

    def shell(self, cmd, timeout=20):
        self.commands.append(cmd)
        if cmd.startswith("pidof"):
            main = [str(p) for p, n in self.procs.items() if n == PKG]
            return " ".join(main) + "\n"
        if cmd.startswith("ps"):
            return "USER PID PPID VSZ RSS WCHAN ADDR S NAME\n" + "".join(f"u0_a1 {p} 1 1 1 0 0 S {n}\n" for p, n in self.procs.items())
        return ""

    def logcat(self, args, timeout=20):
        self.logcat_args.append(list(args))
        lines = list(self.lines)
        pid = next((a.split("=", 1)[1] for a in args if a.startswith("--pid=")), None)
        if pid:
            lines = [l for l in lines if l.split()[2] == pid]
        if "-T" in args:
            cursor = args[args.index("-T") + 1]
            lines = [l for l in lines if l[:18] >= cursor]
        return "".join(l + "\n" for l in lines)


def test_logcat_cursor_does_not_double_count_boundary_line():
    leak = "11-08 10:00:01.200 100 100 D/AuthInterceptor: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig"
    adb = CursorAdb(["11-08 10:00:00.100 100 100 D/MainActivity: onResume", leak], {100: PKG})
    state: dict = {}
    r1 = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state))
    assert r1.status == "fail" and r1.data == {"new": 1, "total": 1, "pids": [100]} and state["last_ts"] == "11-08 10:00:01.200"
    r2 = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state))
    assert adb.logcat_args[-1][-3:-1] == ["-T", "11-08 10:00:01.200"]
    assert r2.data["new"] == 0 and r2.data["total"] == 1, r2.evidence  # 경계 라인 재출력은 재집계하지 않음
    r3 = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state))
    assert r3.data["total"] == 1 and "신규 0건" in r3.summary
    adb.lines.append("11-08 10:00:05.000 100 100 D/Profile: rrn=900101-1234567")
    r4 = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state))
    assert r4.data["new"] == 1 and r4.data["total"] == 2 and state["last_ts"] == "11-08 10:00:05.000"
    assert "rrn=900101-1234567" in "\n".join(r4.evidence)


def test_logcat_scans_secondary_processes_and_reports_missing_app():
    lines = ["11-08 10:00:00.000 100 100 D/MainActivity: onResume",
             "11-08 10:00:00.500 200 200 D/SyncWorker: password=hunter2"]
    adb = CursorAdb(lines, {100: PKG, 200: f"{PKG}:sync", 300: "com.other.app"})
    res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and res.data["pids"] == [100, 200]
    assert sorted(a[-1] for a in adb.logcat_args) == ["--pid=100", "--pid=200"]  # pid 당 한 번, 다른 앱 제외
    assert any("[비밀번호]" in e and "SyncWorker" in e and "password=hunter2" in e for e in res.evidence)
    # 앱 미실행: 아무것도 스캔하지 않았으므로 pass 가 아니라 review (누적이 있으면 fail 유지)
    idle = CursorAdb(lines, {300: "com.other.app"})
    res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=idle))
    assert res.status == "review" and "미실행" in res.summary and idle.logcat_args == []
    res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=idle, state={"total_hits": 2, "recent": ["x"]}))
    assert res.status == "fail" and res.data["total"] == 2 and res.data["new"] == 0


def test_logcat_keeps_line_hashes_for_the_batch_boundary():
    """배치 경계의 라인은 해시로 보관하고, 이전 버전이 원문으로 저장한 상태도 읽는다."""
    line = "11-08 10:00:00.100 100 100 D/Login: password=Test-Pass-01"
    adb, state = CursorAdb([line], {100: PKG}), {}
    assert run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state)).status == "fail"
    assert len(state["tail"]) == 1 and line not in state["tail"]
    state["tail"] = [line]                                                      # 이전 버전이 원문으로 저장한 상태
    res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state))
    assert res.data["new"] == 0 and res.data["total"] == 1 and line not in state["tail"]


@pytest.mark.parametrize("reply", ["read: Permission denied\n", "logcat: unknown option -- pid\nUsage: logcat [options] [filterspecs]\n"])
def test_logcat_output_that_is_not_a_log_is_review(reply):
    adb = CursorAdb([], {100: PKG})
    adb.logcat = lambda args, timeout=20: "--------- beginning of main\n" + reply
    for state in ({}, {"scanned": 40}):                                         # 앞선 주기에 읽은 로그가 있어도 이번 응답은 로그가 아님
        res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=adb, state=state))
        assert res.status == "review" and "로그 형식이 아님" in res.summary and any(reply.split("\n")[0] in e for e in res.evidence), res.summary


def test_logcat_demo_two_polls_use_cursor(demo_target, demo_adb):
    state: dict = {}
    r1 = run("adb.logcat_sensitive", make_ctx(demo_target, adb=demo_adb, state=state))
    assert r1.evidence[0].startswith("집계 시작 ")   # 첫 줄은 누적 집계 시작 시각 (REQ-08), 수치 줄은 그 다음
    scanned = int(re.search(r"스캔 라인 (\d+)", r1.evidence[1]).group(1))
    assert r1.status in ("pass", "fail") and "last_ts" in state and state["tail"]
    r2 = run("adb.logcat_sensitive", make_ctx(demo_target, adb=demo_adb, state=state))
    scanned2 = int(re.search(r"스캔 라인 (\d+)", r2.evidence[1]).group(1))
    assert 3 <= scanned2 - scanned <= 8  # 경계 라인(재출력) 은 다시 세지 않음
    assert "12345, 12346" in r2.evidence[1]
    assert r2.evidence[0] == r1.evidence[0]   # 같은 집계 구간(상태 유지) 에서는 시작 시각이 바뀌지 않음


# ---------------------------------------------------------------------------
# adb.allow_backup: targetSdk 반영 (AND-09, REQ-02)
# ---------------------------------------------------------------------------

def _dumpsys(flags: str, target: int) -> str:
    return f"Package [x]\n  versionCode=1 minSdk=26 targetSdk={target}\n  flags=[ {flags} ]\n  targetSdk={target}\n"


def test_adb_allow_backup_target_31_plus_is_review():
    adb = FakeAdb(shell={"dumpsys package": _dumpsys("HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP", 34), "getprop": "34\n"})
    res = run("adb.allow_backup", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "adb backup 비대상" in res.summary and "dataExtractionRules" in res.summary
    assert res.data["target_sdk"] == 34 and any("targetSdk=34, 기기 SDK=34" in e for e in res.evidence)
    assert "추출 가능" not in res.summary


def test_adb_allow_backup_fail_cases_and_pass():
    adb = FakeAdb(shell={"dumpsys package": _dumpsys("HAS_CODE ALLOW_BACKUP", 30), "getprop": "33\n"})
    res = run("adb.allow_backup", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and "targetSdk=30" in res.summary and "adb backup 으로 앱 데이터 추출 가능" in res.summary
    adb = FakeAdb(shell={"dumpsys package": _dumpsys("DEBUGGABLE HAS_CODE ALLOW_BACKUP", 34), "getprop": "33\n"})
    res = run("adb.allow_backup", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and "DEBUGGABLE" in res.summary
    adb = FakeAdb(shell={"dumpsys package": _dumpsys("HAS_CODE", 34), "getprop": "33\n"})
    res = run("adb.allow_backup", make_ctx(android_target(), adb=adb))
    assert res.status == "pass" and "→" in res.summary
    adb = FakeAdb(shell={"dumpsys package": "  flags=[ HAS_CODE ALLOW_BACKUP ]\n", "getprop": "33\n"})
    res = run("adb.allow_backup", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "targetSdk 미확인" in res.summary


@pytest.mark.parametrize("rules, device, flags, wanted", [
    ('android:fullBackupContent="@xml/backup_rules"', "33", "HAS_CODE ALLOW_BACKUP", "review"), ('android:fullBackupContent="false"', "33", "HAS_CODE ALLOW_BACKUP", "review"),
    ('android:dataExtractionRules="@xml/rules"', "33", "HAS_CODE ALLOW_BACKUP", "review"), ('android:dataExtractionRules="@xml/rules"', "30", "HAS_CODE ALLOW_BACKUP", "fail"),
    ('android:fullBackupContent="true"', "33", "HAS_CODE ALLOW_BACKUP", "fail"), ("", "33", "HAS_CODE ALLOW_BACKUP", "fail"),
    ('android:fullBackupContent="@xml/backup_rules"', "33", "DEBUGGABLE HAS_CODE ALLOW_BACKUP", "fail")],
    ids=["legacy rules", "legacy off", "new rules", "new rules on Android 11", "true is no rule", "no rule", "debuggable"])
def test_adb_allow_backup_reads_the_declared_backup_rules(tmp_path, rules, device, flags, wanted):
    """백업 규칙을 선언한 앱은 어떤 파일이 나가는지를 규칙이 정하므로 플래그만으로 추출 가능이라고 하지 않는다."""
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{PKG}"><application {rules}/></manifest>', encoding="utf-8")
    adb = FakeAdb(shell={"dumpsys package": _dumpsys(flags, 30), "getprop": device + "\n"})
    res = run("adb.allow_backup", make_ctx(android_target(manifest=str(manifest)), adb=adb))
    assert res.status == wanted and ("manifest.allow_backup" in res.summary) is (wanted == "review"), res.summary


def test_adb_allow_backup_demo_fails(demo_target, demo_adb):
    res = run("adb.allow_backup", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail" and "targetSdk=28" in res.summary and "DEBUGGABLE" in res.summary


# ---------------------------------------------------------------------------
# adb.clipboard 중복 집계 (AND-07)
# ---------------------------------------------------------------------------

def test_clipboard_same_content_counted_once():
    clip = 'Clipboard for user 0:\n  mPrimaryClip=ClipData { text/plain "x" {T:4111-1111-1111-1111} }\n' + CLIP_OWNER
    adb = FakeAdb(shell={"dumpsys clipboard": clip})
    state: dict = {}
    for _ in range(3):
        res = run("adb.clipboard", make_ctx(android_target(), adb=adb, state=state))
    assert res.status == "fail" and res.data["total"] == 1 and res.data["new"] == 0
    assert "노출 1건" in res.summary and any("조회 3회" in e and "동일한 내용" in e for e in res.evidence)
    adb.shell_map = [("dumpsys clipboard", 'ClipData { text/plain "y" {T:5500-0000-0000-0004} }\n' + CLIP_OWNER)]
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb, state=state))
    assert res.data["total"] == 2 and res.data["new"] == 1  # 내용이 바뀌면 새 노출로 집계
    adb.shell_map = [("dumpsys clipboard", clip)]
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb, state=state))
    assert res.data["total"] == 3  # 이전 값으로 되돌아와도 변경이므로 집계


# ---------------------------------------------------------------------------
# adb.file_permissions 외부 저장소 문구 (AND-13)
# ---------------------------------------------------------------------------

def test_file_permissions_external_missing_vs_failure_notes():
    def with_external(answer: Exception | None = None):
        adb = FakeAdb(shell={"/sdcard/": answer, "su ": AdbError("su: not found")} if answer else {}, files={"files/a.txt": b"x"})
        return adb, run("adb.file_permissions", make_ctx(android_target(), adb=adb))

    adb, res = with_external()
    assert res.status == "pass"
    assert any(e == "외부 저장소 앱 디렉터리 없음 (Android/data·Android/media 에 앱 디렉터리 미생성)" for e in res.evidence)
    assert any("xgl /sdcard/" in c and "2>&1" in c for c in adb.commands)       # 없음과 거부를 구분할 stderr 를 남김
    # 목록을 얻지 못한 것은 파일이 없는 것이 아니다
    _, res = with_external(AdbError("adb shell ls 실패: ls: /sdcard/Android/data: Permission denied"))
    assert res.status == "review" and any("외부 저장소 조회 불가(Permission denied)" in e for e in res.evidence)
    _, res = with_external(AdbError("adb shell ls 실패: error: device offline"))
    assert res.status == "review" and any(e == "외부 저장소 조회 실패: error: device offline" for e in res.evidence)


# ---------------------------------------------------------------------------
# adb.sqlite_scan: 기기 측 크기 제한 (AND-15)
# ---------------------------------------------------------------------------

def test_sqlite_scan_limits_the_read_on_the_device_and_reports_the_rest(tmp_path):
    db = tmp_path / "big.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    conn.executemany("INSERT INTO notes VALUES (?, ?)", [(i, "x" * 500) for i in range(200)])
    conn.commit()
    conn.close()
    data = db.read_bytes()
    scripts: list[str] = []

    class HeadAdb(FakeAdb):
        def exec_out(self, args, timeout=60):
            scripts.append(args[-1])
            return super().exec_out(args, timeout)

    adb = HeadAdb(files={"databases/big.db": data, "databases/big.db-journal": b""})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb), {"max_bytes": 4096})
    # 앞부분만 읽은 DB 는 나머지에 무엇이 있는지 알 수 없으므로 양호가 아니다
    assert res.status == "review" and res.data["databases"] == ["big.db"]
    assert scripts and all(re.search(r"xg \d+ 4097 (\./)?databases/big\.db(;|$)", script) for script in scripts)
    assert any(e.startswith(f"big.db: {len(data)} bytes") and "max_bytes 초과분 제외, 앞 4096 bytes 만 검색" in e for e in res.evidence)
    listing = (f"total 128\n-rw-rw---- 1 u0_a1 u0_a1 {len(data)} 2024-05-01 10:00 big.db\n"
               "-rw-rw---- 1 u0_a1 u0_a1 0 2024-05-01 10:00 big.db-journal\n")
    assert db_entries(listing) == [("big.db", len(data))]
    assert db_entries("app.db\napp.db-journal\nnotes\n") == [("app.db", None), ("notes", None)]
    assert db_entries("-rw-rw---- u0_a1 u0_a1 2048 2024-05-01 10:00 old.db\n") == [("old.db", 2048)]  # 구형 toolbox 형식


def test_read_data_file_falls_back_to_cat_when_head_unsupported():
    """단일 파일 읽기 도우미. 묶음 읽기 스크립트는 기기에서 head -c 를 시험해 없으면 dd 로 바꾼다."""
    for refusal in (b"", b"head: invalid option -- c\n"):                       # 구형 toolbox: 무응답 또는 사용법 오류
        class NoHead(FakeAdb):
            def exec_out(self, args, timeout=60):
                calls.append(list(args))
                return refusal if "head" in args else b"content"

        calls: list[list[str]] = []
        assert read_data_file(NoHead(), PKG, ACCESS_RUN_AS, "databases/x.db", max_bytes=64) == b"content"
        assert [c[2] for c in calls] == ["head", "cat"]
    script = read_script("XG1", [("databases/x.db", 64)])
    assert "head -c" in script and "dd " in script


# ---------------------------------------------------------------------------
# apktool 디코딩 매니페스트 (uses-sdk 없음) 와 apktool.yml / build.gradle (AND-03)
# ---------------------------------------------------------------------------

APKTOOL_YML = """!!brut.androlib.meta.MetaInfo
apkFileName: base.apk
isFrameworkApk: false
sdkInfo:
  minSdkVersion: '26'
  targetSdkVersion: '34'
usesFramework:
  ids:
  - 1
version: 2.9.3
"""


def write_apktool_manifest(tmp_path: Path, *, app_attrs: str = "", body: str = "", with_yml: bool = True) -> Target:
    root = tmp_path / "apktool"
    (root / "res" / "xml").mkdir(parents=True, exist_ok=True)
    xml = f"""<?xml version="1.0" encoding="utf-8" standalone="no"?>
<manifest {ANDROID_NS} android:compileSdkVersion="34" package="com.example.other" platformBuildVersionCode="34">
    <application android:label="x" {app_attrs}>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
        </activity>
        <provider android:name=".cache.ImageCacheProvider" android:authorities="com.example.other.cache"/>
        {body}
    </application>
</manifest>
"""
    (root / "AndroidManifest.xml").write_text(xml, encoding="utf-8")
    if with_yml:
        (root / "apktool.yml").write_text(APKTOOL_YML, encoding="utf-8")
    return Target(platform="android", package="com.example.other", manifest=str(root / "AndroidManifest.xml"))


def test_apktool_manifest_reads_sdk_from_apktool_yml(tmp_path):
    t = write_apktool_manifest(tmp_path, app_attrs='android:allowBackup="false"')
    res = run("manifest.cleartext", make_ctx(t))
    assert res.status == "pass", res.summary
    assert any("targetSdk=34" in e and "apktool.yml" in e for e in res.evidence)
    res = run("manifest.exported", make_ctx(t))
    assert res.status == "pass", res.summary  # exported 미지정 provider 는 targetSdk 34 에서 비노출
    res = run("manifest.target_sdk", make_ctx(t))
    assert res.status == "pass" and "targetSdkVersion=34" in res.summary
    res = run("manifest.allow_backup", make_ctx(t))      # targetSdk 34: allowBackup=false 만으로는 기기 간 전송이 남는다
    assert res.status == "review" and "targetSdk 34" in res.summary


def test_apktool_manifest_without_sdk_info_never_assumes_zero(tmp_path):
    t = write_apktool_manifest(tmp_path, with_yml=False)
    res = run("manifest.cleartext", make_ctx(t))
    assert res.status == "review" and "targetSdk 미확인" in res.summary
    res = run("manifest.exported", make_ctx(t))
    assert res.status == "pass" and not any("ImageCacheProvider" in e for e in res.evidence)
    assert run("manifest.target_sdk", make_ctx(t)).status == "review"
    t = write_apktool_manifest(tmp_path / "b", with_yml=False,
                               app_attrs='android:allowBackup="true" android:fullBackupContent="@xml/old" android:dataExtractionRules="@xml/new"')
    write_res_xml(t, "old", '<full-backup-content><exclude domain="database" path="a.db"/></full-backup-content>')
    write_res_xml(t, "new", '<data-extraction-rules><cloud-backup><exclude domain="sharedpref" path="auth.xml"/></cloud-backup></data-extraction-rules>')
    res = run("manifest.allow_backup", make_ctx(t))
    assert res.status == "review" and "dataExtractionRules" in res.summary  # 미확인이면 최신 규칙 우선
    assert any("targetSdk 미확인" in e for e in res.evidence)
    assert not any("Android 12 이상에서만 적용" in e for e in res.evidence)


def test_manifest_sdk_from_build_gradle_in_source_dir(tmp_path):
    t = write_apktool_manifest(tmp_path, with_yml=False)
    src = tmp_path / "project"
    (src / "app").mkdir(parents=True)
    (src / "app" / "build.gradle.kts").write_text("android {\n    defaultConfig {\n        minSdk = 24\n        targetSdk = 27\n    }\n}\n")
    t.source_dir = str(src)
    res = run("manifest.cleartext", make_ctx(t))
    assert res.status == "fail" and "targetSdk<28" in res.summary and any("build.gradle.kts" in e for e in res.evidence)
    t.manifest = str(Path(t.manifest))
    assert run("manifest.target_sdk", make_ctx(t)).status == "fail"


def test_provider_default_exported_only_below_target_17(tmp_path):
    body = '<provider android:name=".P" android:authorities="x.p"/>'
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path, body=body, target_sdk=16)))
    assert res.status == "fail" and res.data["unprotected"] == [".P"]
    assert any("암시(targetSdk<17 provider 기본값)" in e for e in res.evidence)
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path / "b", body=body, target_sdk=17)))
    assert res.status == "pass"
    res = run("manifest.exported", make_ctx(write_manifest(tmp_path / "c", body='<activity android:name=".O"><intent-filter><action android:name="x"/></intent-filter></activity>')))
    assert any("암시(intent-filter)" in e for e in res.evidence)


# ---------------------------------------------------------------------------
# 누적 카운터의 집계 시작 시각 (REQ-08): logcat·클립보드
# ---------------------------------------------------------------------------

def test_cumulative_counters_report_aggregation_start_first(demo_target, demo_adb):
    """누적 수치(누적 탐지 N건)의 기준 시각이 모든 결과의 첫 증적 줄 (상태 유지 중 고정, 상태 초기화 시 재시작)."""
    for name in ("adb.logcat_sensitive", "adb.clipboard"):
        state: dict = {}
        r1 = run(name, make_ctx(demo_target, adb=demo_adb, state=state))
        since = state["since"]
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", since), (name, since)
        assert r1.status in ("pass", "fail") and r1.evidence[0] == f"집계 시작 {since}", (name, r1.evidence[:2])
        r2 = run(name, make_ctx(demo_target, adb=demo_adb, state=state))
        assert r2.evidence[0] == f"집계 시작 {since}" and state["since"] == since, name
        preset = {"since": "2001-01-01T00:00:00+09:00"}
        assert run(name, make_ctx(demo_target, adb=demo_adb, state=preset)).evidence[0] == "집계 시작 2001-01-01T00:00:00+09:00"
        assert run(name, make_ctx(demo_target, adb=demo_adb, state={})).evidence[0] != "집계 시작 2001-01-01T00:00:00+09:00"
    # 앱 미실행·조회 실패·접근 불가 결과도 첫 줄은 집계 시작 시각 (누적 수치가 어느 구간의 값인지 항상 식별 가능)
    idle = FakeAdb(shell={"ps": "USER PID PPID VSZ RSS WCHAN ADDR S NAME\nroot 1 0 0 0 0 0 S init\n"})
    res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=idle))
    assert res.status == "review" and res.evidence[0].startswith("집계 시작 ") and "누적 탐지 0건" in res.evidence[1]
    broken = FakeAdb(shell={"ps": AdbError("adb shell ps 실패: device offline"), "pidof": AdbError("adb shell pidof 실패: device offline")})
    res = run("adb.logcat_sensitive", make_ctx(android_target(), adb=broken))
    assert res.status == "error" and res.evidence[0].startswith("집계 시작 ")
    res = run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": "Can't find service: clipboard\n"})))
    assert res.status == "review" and res.evidence[0].startswith("집계 시작 ")
    res = run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": AdbError("adb shell dumpsys 실패: offline")})))
    assert res.status == "error" and res.evidence[0].startswith("집계 시작 ")


def test_pending_reset_restarts_aggregation_window(monkeypatch):
    """REQ-08: 항목을 미점검으로 초기화하면 엔진이 플러그인 상태를 비우므로(_reset_plugin_state) 누적 집계 시각도 새로 시작한다."""
    import asyncio

    import xraygun.checks.adb as A
    from xraygun.checklist import Checklist
    from xraygun.engine import Engine
    from xraygun.models import CheckSpec

    clock = iter(["2026-01-01T09:00:00+09:00", "2026-01-01T09:05:00+09:00", "2026-01-01T09:10:00+09:00"])
    monkeypatch.setattr(A, "now_iso", lambda: next(clock))
    items = [CheckItem(id="T-01", group="T", title="로그 모니터링", platform=["android"],
                       checks=[CheckSpec("adb.logcat_sensitive", {}, interval=10)])]
    engine = Engine(Checklist(name="t", version="1", groups=[{"id": "T", "title": "T"}], items=items),
                    Target(platform="android", package=PKG, device="demo"), run_on_start=False)
    key = ("T-01", "adb.logcat_sensitive")

    async def scenario():
        await engine.start()
        try:
            await engine.run_item("T-01")
            assert engine._ctx_state[key]["since"] == "2026-01-01T09:00:00+09:00"
            assert any(e.strip() == "집계 시작 2026-01-01T09:00:00+09:00" for e in engine.states["T-01"].evidence)
            await engine.run_item("T-01")
            assert engine._ctx_state[key]["since"] == "2026-01-01T09:00:00+09:00"   # 재점검은 집계 구간을 유지
            await engine.set_status("T-01", "pending")
            assert key not in engine._ctx_state
            await engine.run_item("T-01")
            assert engine._ctx_state[key]["since"] == "2026-01-01T09:05:00+09:00"   # 초기화 후 새 구간
            assert any(e.strip() == "집계 시작 2026-01-01T09:05:00+09:00" for e in engine.states["T-01"].evidence)
            assert not any("09:00:00" in e for e in engine.states["T-01"].evidence)
        finally:
            await engine.stop()

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 실기기 결함 회귀 테스트 (hardening round 3, android-cli)
# ---------------------------------------------------------------------------

def test_read_args_are_well_formed_for_every_access_variant(demo_adb):
    """[1] exec-out 인자: adb 가 인자별로 인용하므로 호출자는 원문을 넘긴다. `su -c` 의 명령 문자열만 내부에서 경로를 인용한다.
    DemoAdb 는 실제 adb 와 같이 인용·셸 해석·su/run-as 실행을 재현하므로 이전(이중 인용) 형태는 실패하고 수정 형태는 DB 를 읽는다."""
    head = ["head", "-c", "64"]
    assert _read_args(PKG, ACCESS_RUN_AS, "databases/app.db", head) == ["run-as", PKG, "head", "-c", "64", "databases/app.db"]
    assert _read_args(PKG, ACCESS_ADB_ROOT, "databases/app.db", head) == ["head", "-c", "64", f"/data/data/{PKG}/databases/app.db"]
    assert _read_args(PKG, ACCESS_SU_0, "databases/app.db", head) == ["su", "0", "head", "-c", "64", f"/data/data/{PKG}/databases/app.db"]
    assert _read_args(PKG, ACCESS_SU_C, "databases/app.db", head) == ["su", "-c", f"head -c 64 /data/data/{PKG}/databases/app.db"]
    # 공백·특수문자 파일명: run-as/su 0 은 원문(adb 가 인용), su -c 는 sh -c 문자열 안에서만 인용
    assert _read_args(PKG, ACCESS_RUN_AS, "databases/my notes.db", ["cat"]) == ["run-as", PKG, "cat", "databases/my notes.db"]
    assert _read_args(PKG, ACCESS_SU_C, "databases/my notes.db", ["cat"]) == ["su", "-c", f"cat '/data/data/{PKG}/databases/my notes.db'"]
    assert _read_args(PKG, ACCESS_RUN_AS, "databases/app.db", ["cat"], user=10) == ["run-as", PKG, "--user", "10", "cat", "databases/app.db"]
    assert _read_args(PKG, ACCESS_SU_0, "databases/app.db", ["cat"], user=10) == ["su", "0", "cat", f"/data/user/10/{PKG}/databases/app.db"]
    expected = demo_adb.exec_out(["run-as", PKG, "head", "-c", "64", "databases/app.db"])
    assert expected.startswith(b"SQLite format 3\x00")
    for how in (ACCESS_RUN_AS, ACCESS_SU_C, ACCESS_SU_0):
        assert demo_adb.exec_out(_read_args(PKG, how, "databases/app.db", head)) == expected, how
    broken = demo_adb.exec_out(["su", "-c", f"'head -c 64 /data/data/{PKG}/databases/app.db'"])  # 수정 전 이중 인용 형태
    assert b"inaccessible or not found" in broken and read_failure_text(broken)


def test_sqlite_scan_reads_db_through_magisk_su_c(demo_target):
    """[1] Magisk 기기(run-as 불가, su -c 가능): 목록 조회와 DB 본문 읽기 모두 su -c 로 성공해 평문 레코드를 탐지한다."""
    class Magisk(DemoAdb):
        def shell(self, cmd, timeout=20):
            if cmd.startswith("run-as"):
                raise AdbError("adb shell run-as 실패: run-as: package not debuggable: com.example.demoapp")
            return super().shell(cmd, timeout)

    adb = Magisk(seed=1)
    adb._tick = lambda: 0
    res = run("adb.sqlite_scan", make_ctx(demo_target, adb=adb))
    assert res.status == "fail", (res.summary, res.evidence)
    assert res.evidence[0].startswith(f"접근 방식: {ACCESS_SU_C}") and any("CREATE TABLE users" in e for e in res.evidence)
    assert not any("읽기 실패" in e for e in res.evidence)


def test_sqlite_scan_treats_device_error_text_as_read_failure():
    """[2] exec-out 은 종료 코드 없이 stderr 를 합치므로 오류 문구를 데이터로 받으면 암호화 추정이 아니라 읽기 실패(error/review)."""
    files = {"databases/secure.db": plain_db(), "databases/other.db": plain_db()}
    err = f"/system/bin/sh: head -c 5242880 /data/data/{PKG}/databases/secure.db: inaccessible or not found\n".encode()
    adb = FakeAdb(shell={"run-as": AdbError("not debuggable"), "id -u": "2000\n"}, exec_out={"su -c": err}, files=files)
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "error" and "모두 읽기 실패" in res.summary and "inaccessible or not found" in res.summary
    assert res.data["read_failed"] == 2
    assert any(e.startswith("미판정 2개, 사유") and "secure.db" in e and "other.db" in e for e in res.evidence)
    # 한 파일만 거부된 경우: 묶음 응답의 파일별 상태로 구분하고, 거부된 파일을 증적에 적는다
    denied = FakeAdb(files=files, denied=(f"/data/data/{PKG}/databases/secure.db",))
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=denied))
    assert res.status == "review" and "1개 읽기 실패(읽기 거부)" in res.summary and res.data["read_failed"] == 1
    assert any(e.startswith("미판정 1개, 사유 읽기 거부: databases/secure.db") for e in res.evidence)
    for text in (b"run-as: package not debuggable: x\n", b"cat: x.db: No such file or directory\n", b"su: invalid uid/gid '-c'\n",
                 b"/system/bin/sh: head: inaccessible or not found\n"):
        assert read_failure_text(text), text
    assert read_failure_text(b"SQLite format 3\x00" + b"\x00" * 100) is None
    assert read_failure_text(b"{\"cache\": \"token not found yet\"}") is None   # 도구 접두 없는 평문은 데이터
    assert read_failure_text(b"head: x: Permission denied\n" * 200) is None     # 긴 출력은 데이터로 간주
    assert read_failure_text(b"") is None


def test_sqlite_scan_include_wal_scans_wal_frames(tmp_path):
    """[4] WAL 저널 모드: 체크포인트 전의 최근 기록은 <db>-wal 에만 있으므로 include_wal(기본 true) 로 함께 스캔한다."""
    db = tmp_path / "notes.db"
    conn = sqlite3.connect(db, isolation_level=None)
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("INSERT INTO notes VALUES (1, 'password=hunter2-after-login')")
    wal = (tmp_path / "notes.db-wal").read_bytes()
    main_bytes = db.read_bytes()
    conn.close()
    assert b"hunter2" in wal and b"hunter2" not in main_bytes
    listing = (f"-rw-rw---- 1 u0_a1 u0_a1 {len(main_bytes)} 2024-05-01 10:00 notes.db\n"
               f"-rw-rw---- 1 u0_a1 u0_a1 32768 2024-05-01 10:00 notes.db-shm\n"
               f"-rw-rw---- 1 u0_a1 u0_a1 {len(wal)} 2024-05-01 10:00 notes.db-wal\n")
    files = {"databases/notes.db": main_bytes, "databases/notes.db-shm": b"\x00" * 32768, "databases/notes.db-wal": wal}
    adb = FakeAdb(files=files)
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb))
    assert res.status == "fail", res.summary
    assert any("notes.db:" in e and f"wal 포함({len(wal)} bytes)" in e for e in res.evidence) and res.data["wal"] == ["notes.db-wal"]
    assert any("[비밀번호] password=hunter2-after-login" in e for e in res.evidence)
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb), {"include_wal": False})
    # 보지 않은 WAL 이 있으면 양호가 아니다: 설정으로 제외했거나 읽지 못한 경우 모두 미판정으로 남긴다
    assert res.status == "review" and any("WAL 점검 제외" in e for e in res.evidence) and res.data["wal"] == []
    assert wal_files(listing) == {"notes.db-wal": len(wal)}
    assert db_entries(listing) == [("notes.db", len(main_bytes))]
    broken = FakeAdb(files=files, denied=(f"/data/data/{PKG}/databases/notes.db-wal",))
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=broken))
    assert res.status == "review" and any("wal 읽기 실패" in e for e in res.evidence) and res.data["wal"] == []
    assert demo_wal_bytes()[:4] == b"\x37\x7f\x06\x82"


def test_proxy_settings_reports_per_network_proxy_and_root_state():
    """[3] Wi-Fi 설정 화면의 네트워크별 프록시(settings global 은 null)도 설정됨으로 요약하고, 비루팅 기기는 사용자 CA 확인 불가를 명시."""
    conn = ("  LinkProperties{InterfaceName: wlan0 LinkAddresses: [ 10.0.0.5/24 ] HttpProxy: [10.0.0.9] 8080 xl=[] }\n"
            "  mDefaultProxy=[10.0.0.9] 8080 xl=[]\n")
    adb = FakeAdb(shell={"settings get global": "null\n", "dumpsys connectivity": conn, "dumpsys wifi": "", "which su": "",
                         "id -u": "2000\n"})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=adb))
    assert res.status == "review" and "설정됨(네트워크별 wlan0 10.0.0.9:8080)" in res.summary and "미설정" not in res.summary
    assert res.data["proxy"] == "10.0.0.9:8080" and res.data["global_proxy"] is None
    assert res.data["network_proxies"] == ["wlan0 10.0.0.9:8080"] and res.data["rooted"] is False and res.data["user_ca"] == []
    assert any(e.endswith("비루팅: 확인 불가") for e in res.evidence) and "사용자 CA 비루팅" in res.summary
    assert not any("cacerts-added" in c for c in adb.commands)  # 비루팅이면 ls 를 시도하지 않음
    wifi = "   Proxy settings: PAC\n   HTTP proxy: PAC Script: http://proxy.corp/wpad.dat\n"
    assert parse_network_proxies("", wifi) == ["wifi 설정 PAC http://proxy.corp/wpad.dat"]
    assert parse_network_proxies(conn, "   HTTP proxy: [10.0.0.9] 8080 xl=[]\n") == ["wlan0 10.0.0.9:8080"]
    assert parse_network_proxies("", "") == []
    # 전역·네트워크별 모두 없음 → 미설정, 루팅(su) 기기는 su 로 사용자 CA 목록화
    rooted = FakeAdb(shell={"settings get global": "null\n", "which su": "/system/xbin/su\n", "id -u": "2000\n",
                            "su -c 'ls": "9a5ba575.0\nabc1.0\n"})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=rooted))
    assert "미설정(전역·네트워크별 모두 없음)" in res.summary and res.data["proxy"] is None
    assert res.data["user_ca"] == ["9a5ba575.0", "abc1.0"] and res.data["rooted"] is True and "사용자 CA 2개" in res.summary
    denied = FakeAdb(shell={"settings get global": "null\n", "which su": "/system/xbin/su\n", "id -u": "2000\n",
                            "cacerts-added": "ls: /data/misc/user/0/cacerts-added: Permission denied\n"})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=denied))
    assert res.data["user_ca"] == [] and any("확인 불가(권한 부족)" in e for e in res.evidence)
    # 실기기 회귀: 사용자 CA 를 설치한 적이 없으면 디렉터리 자체가 없다 → 권한 부족이 아니라 0개
    absent = FakeAdb(shell={"settings get global": "null\n", "which su": "/system/xbin/su\n", "id -u": "2000\n",
                            "cacerts-added": "ls: /data/misc/user/0/cacerts-added: No such file or directory\n"})
    res = run("adb.proxy_settings", make_ctx(android_target(), adb=absent))
    assert res.data["user_ca"] == [] and any("0개 (디렉터리 없음)" in e for e in res.evidence) and not any("권한 부족" in e for e in res.evidence)


def test_user_ca_listing_ignores_the_usage_error_of_aosp_su():
    """에뮬레이터·userdebug 의 su 는 -c 를 모른다: 그 오류 문구를 CA 파일 이름으로 세지 않고 `su 0 ls` 로 넘어간다."""
    for listing, expected in (("ls: /data/misc/user/0/cacerts-added: No such file or directory\n", []), ("9a5ba575.0\n", ["9a5ba575.0"])):
        adb = FakeAdb(shell={"settings get global": "null\n", "which su": "/system/xbin/su\n", "id -u": "2000\n",
                             "su -c 'ls /data/misc": "su: invalid uid/gid '-c'\n", "su 0 ls /data/misc": listing})
        res = run("adb.proxy_settings", make_ctx(android_target(), adb=adb))
        assert res.data["user_ca"] == expected and not any("invalid uid" in e for e in res.evidence), res.evidence


def test_adb_subprocess_calls_decode_utf8_regardless_of_locale(monkeypatch):
    """[5] adb/도구 텍스트 출력은 호스트 로케일(Windows cp949) 과 무관하게 UTF-8 로 디코딩하고, exec-out 은 바이너리 그대로."""
    calls: list[tuple[list[str], dict]] = []

    class Done:
        def __init__(self, stdout, stderr="", rc=0):
            self.stdout, self.stderr, self.returncode = stdout, stderr, rc

    def fake_run(cmd, **kw):
        calls.append((list(cmd), kw))
        if kw.get("encoding"):
            return Done("device\n" if cmd[-1] == "get-state" else "비밀번호=x\n")
        return Done(b"\x89PNG", b"")

    monkeypatch.setattr("xraygun.checks.adb.run_captured", fake_run)
    monkeypatch.setattr("xraygun.checks.adb.shutil.which", lambda name: "/usr/bin/adb")
    adb = Adb()
    assert adb.available() == (True, "ok")
    assert adb.shell("cat prefs") == "비밀번호=x\n"
    adb.logcat(["-d"])
    adb.jdwp()
    _run_tool(["apktool", "d"], 5)
    text_calls = [kw for cmd, kw in calls if "exec-out" not in cmd]
    assert len(text_calls) == 5
    assert all(kw.get("encoding") == "utf-8" and kw.get("errors") == "replace" for kw in text_calls), text_calls
    assert adb.exec_out(["screencap", "-p"]) == b"\x89PNG"
    binary_kw = calls[-1][1]
    assert "encoding" not in binary_kw and not binary_kw.get("text")


def test_multi_user_paths_follow_target_extra_user(tmp_path):
    """[6] target.extra.user=10: /data/user/10/<pkg>, run-as --user 10, pm path --user 10, /storage/emulated/10, cacerts user 10,
    ps USER 열 u10_ 접두로 pid 선별."""
    class Work(FakeAdb):
        def shell(self, cmd, timeout=20):
            self.commands.append(cmd)
            if cmd.startswith("run-as"):
                assert cmd.startswith(f"run-as {PKG} --user 10 sh -c '"), cmd
            if cmd.startswith("ps"):
                return ("USER PID PPID VSZ RSS WCHAN ADDR S NAME\n"
                        f"u0_a123 100 1 1 1 0 0 S {PKG}\nu10_a123 200 1 1 1 0 0 S {PKG}\nu10_a123 201 1 1 1 0 0 S {PKG}:sync\n")
            return super().shell(cmd, timeout)

        def exec_out(self, args, timeout=60):
            self.exec_args = list(args)
            return super().exec_out(args, timeout)

    t = Target(platform="android", package=PKG, extra={"user": 10})
    adb = Work(files={"databases/work.db": plain_db()}, user=10)
    res = run("adb.sqlite_scan", make_ctx(t, adb=adb))
    assert res.status == "pass" and res.data["user"] == 10
    assert adb.exec_args[:-1] == ["run-as", PKG, "--user", "10", "sh", "-c"] and "databases/work.db" in adb.exec_args[-1]
    assert any(f"xgl /data/user_de/10/{PKG};" in c for c in adb.commands)
    assert res.evidence[0] == f"접근 방식: {ACCESS_RUN_AS}, Android 사용자 10(target.extra.user)"
    assert not any(c.startswith("pm list") for c in adb.commands)  # 설정값이 있으면 탐지하지 않음
    assert app_pid(adb, PKG, 10) == 200 and app_pid(adb, PKG, 0) == 100 and app_pids(adb, PKG, 10) == [200, 201]
    res = run("adb.file_permissions", make_ctx(t, adb=adb))
    assert res.status == "pass" and any(f"xgl /storage/emulated/10/Android/data/{PKG};" in c for c in adb.commands)
    assert not any("/sdcard/" in c for c in adb.commands)
    res = run("adb.logcat_sensitive", make_ctx(t, adb=adb))
    assert res.data["pids"] == [200, 201] and "Android 사용자 10(target.extra.user)" in res.evidence[1]
    cmds = data_dir_commands(PKG, "ls", root_shell=True, user=10)
    assert cmds[0][0].startswith(f"run-as {PKG} --user 10 sh -c") and cmds[1][0].startswith(f"cd /data/user/10/{PKG} && ")
    assert f"cd /data/user/10/{PKG} && " in cmds[2][0] and f"cd /data/user/10/{PKG} && " in cmds[3][0]
    assert data_dir_commands(PKG, "ls")[0][0] == f"run-as {PKG} sh -c ls"  # 사용자 0 은 종전과 동일
    pulled = FakeAdb(shell={"pm path": ""})
    pull_apk(pulled, PKG, tmp_path, user=10)
    assert pulled.commands == [f"pm path --user 10 {PKG}"]
    proxy = FakeAdb(shell={"settings get global": "null\n", "id -u": "0\n", "cacerts-added": "abc.0\n"})
    res = run("adb.proxy_settings", make_ctx(t, adb=proxy))
    assert any(c.startswith("ls /data/misc/user/10/cacerts-added") for c in proxy.commands) and res.data["user_ca"] == ["abc.0"]
    # 잘못된 사용자 값은 명령 전에 오류
    bad = FakeAdb(shell={"": "x"})
    res = run("adb.prefs_plaintext", make_ctx(Target(platform="android", package=PKG, extra={"user": "work"}), adb=bad))
    assert res.status == "error" and "target.extra.user 형식 오류" in res.summary and bad.commands == []


def test_multi_user_demo_app_only_in_user_0(demo_target, demo_adb):
    """[6] 데모 앱은 user 0 에만 설치: user 10 지정 시 run-as/su 모두 실기기처럼 실패해 접근 불가(review)로 끝난다."""
    t = Target(platform="android", package=PKG, extra={"user": 10}, evidence_dir=demo_target.evidence_dir)
    res = run("adb.prefs_plaintext", make_ctx(t, adb=demo_adb))
    assert res.status == "review" and "접근 불가" in res.summary and "not installed for user 10" in res.summary
    res = run("adb.device_info", make_ctx(demo_target, adb=demo_adb))
    assert res.data["user"] == 0 and res.data["users"] == [0, 10]
    assert any(e == "Android 사용자: 0(pm list packages 탐지) (기기 사용자 목록: 0, 10)" for e in res.evidence)


def test_user_detected_via_pm_list_packages_when_unset():
    """[6] extra.user 미지정: pm list users → pm list packages --user <u> <pkg> 로 설치 사용자를 탐지해 증적 첫 줄에 기록하고 캐시."""
    users = "Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{10:Work profile:1030} running\n"
    adb = FakeAdb(shell={"pm list users": users, f"pm list packages --user 0 {PKG}": "",
                         f"pm list packages --user 10 {PKG}": f"package:{PKG}\n"},
                  files={"databases/a.db": plain_db()}, user=10)
    state: dict = {}
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=adb, state=state))
    assert res.status == "pass" and res.data["user"] == 10
    assert res.evidence[0] == f"접근 방식: {ACCESS_RUN_AS}, Android 사용자 10(pm list packages 탐지)"
    assert any(c.startswith(f"run-as {PKG} --user 10 sh -c") for c in adb.commands)
    assert state[USER_KEY] == {"user": 10, "note": "10(pm list packages 탐지)"}
    before = len([c for c in adb.commands if c.startswith("pm list")])
    run("adb.sqlite_scan", make_ctx(android_target(), adb=adb, state=state))
    assert len([c for c in adb.commands if c.startswith("pm list")]) == before  # 캐시
    plain = FakeAdb(files={"databases/a.db": plain_db()})
    res = run("adb.sqlite_scan", make_ctx(android_target(), adb=plain))
    assert "Android 사용자 0(기본값, pm list packages 로 설치 사용자 미탐지)" in res.evidence[0]
    assert [c for c in plain.commands if c.startswith("pm list packages")] == [f"pm list packages --user 0 {PKG} 2>/dev/null",
                                                                                f"pm list packages --user 10 {PKG} 2>/dev/null"]


def test_clipboard_length_redacted_output_is_review(demo_target):
    """[7] Android 12 이상 dumpsys clipboard 는 내용을 길이로 치환({T:19}) → 숫자를 텍스트로 보고 양호 판정하지 않고 Frida/직접 확인 안내."""
    adb = FakeAdb(shell={"dumpsys clipboard": CLIPBOARD_REDACTED, "getprop ro.build.version.sdk": "34\n"})
    state: dict = {}
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb, state=state))
    assert res.status == "review" and "길이로 치환됨(T:19" in res.summary and "ClipboardManager.setPrimaryClip" in res.summary
    assert res.data["redacted"] is True and res.data["total"] == 0
    assert any("현재 클립보드: 텍스트 19자 (내용 비공개" in e and "label=계좌번호" in e and f"소유 {PKG}" in e for e in res.evidence)
    assert res.evidence[0].startswith("집계 시작 ")
    demo = DemoAdb(seed=1, clipboard_redacted=True)
    demo._tick = lambda: 0
    res = run("adb.clipboard", make_ctx(demo_target, adb=demo))
    assert res.status == "review" and res.data["redacted"] is True
    # SDK 를 읽지 못해도 숫자만 남은 텍스트는 길이로 본다 (거짓 양호 방지); Android 11 이하에서는 숫자 텍스트 원문
    assert run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": "ClipData { text/plain {T:12} }\n"}))).status == "review"
    old = FakeAdb(shell={"dumpsys clipboard": "ClipData { text/plain {T:12} }\n", "getprop ro.build.version.sdk": "30\n"})
    assert run("adb.clipboard", make_ctx(android_target(), adb=old)).status == "pass"


def test_clipboard_html_uri_items_hashed_and_reported():
    """[7] HTML·URI 전용 클립은 비어 있음이 아니라 확인 필요이며, H/U 항목이 바뀌면 재집계한다."""
    uri = "Clipboard for user 0:\n  mPrimaryClip=ClipData { text/uri-list {U:content://com.example/files/report.pdf} }\n"
    res = run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": uri})))
    assert res.status == "review" and "텍스트 외 항목" in res.summary and res.data["items"] == ["U"]
    assert any("텍스트 외 항목: U:content://com.example/files/report.pdf" in e for e in res.evidence)
    html = 'ClipData { text/html {H:<b>4111-1111-1111-1111</b>} }\n' + CLIP_OWNER
    res = run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": html})))
    assert res.status == "fail" and "4111-1111-1111-1111" in "\n".join(res.evidence)
    state: dict = {}
    adb = FakeAdb(shell={"dumpsys clipboard": "ClipData { text/plain {T:4111-1111-1111-1111 U:content://a} }\n" + CLIP_OWNER})
    run("adb.clipboard", make_ctx(android_target(), adb=adb, state=state))
    adb.shell_map = [("dumpsys clipboard", "ClipData { text/plain {T:4111-1111-1111-1111 U:content://b} }\n" + CLIP_OWNER)]
    res = run("adb.clipboard", make_ctx(android_target(), adb=adb, state=state))
    assert res.data["total"] == 2 and res.data["items"] == ["T", "U"]
    assert clip_items("ClipData { text/plain {T:4111 U:content://a} }") == [("T", "4111"), ("U", "content://a")]
    assert clip_items('ClipData { text/html "x" {H:<b>hi</b> T:hi} }') == [("H", "<b>hi</b>"), ("T", "hi")]
    assert clip_items("ClipData { text/uri-list {U(content)} }") == [("U", "content")]
    assert clip_items("  mPrimaryClip=null\n") == []


def test_prefs_datastore_pb_is_collected_and_scanned(demo_target, demo_adb):
    """[8] files/ 하위 DataStore(.preferences_pb) 를 재귀 수집해 평문 문자열로 스캔하고, 파일 목록에 databases 구분자를 섞지 않는다."""
    res = run("adb.prefs_plaintext", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "fail" and "files/datastore/session.preferences_pb" in res.data["device_files"]
    assert res.data["datastore"] == ["files/datastore/session.preferences_pb"] and "databases" not in res.data["device_files"]
    assert "files" not in res.data  # 기기 측 파일명은 증적 파일 목록(data["files"] → /evidence/ 링크)이 아님
    assert any(e.startswith("민감 키: files/datastore/session.preferences_pb: refresh_token = rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1") for e in res.evidence)
    assert res.evidence[1].startswith("파일 7개(") and "DataStore 1개): shared_prefs/auth.xml" in res.evidence[1]   # DB 를 포함한 전체 목록
    assert any("[토큰/키] refresh_token=rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1" in e for e in res.evidence)  # protobuf 해석 후 key=value 형태로 값 패턴 스캔
    adb = FakeAdb(files={"files/datastore/user.preferences_pb": DATASTORE_PB})
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and res.data["keys"] == 1 and res.data["hits"] == 1
    assert any(e == "민감 키: files/datastore/user.preferences_pb: refresh_token = rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1" for e in res.evidence)
    # 손상된 DataStore 는 해석되는 부분으로 판정하고 나머지는 미판정으로 남긴다
    damaged = FakeAdb(files={"files/datastore/user.preferences_pb": DATASTORE_PB[:-6]})
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=damaged))
    assert res.status == "fail" and res.data["unread"] == 1, (res.summary, res.evidence)
    assert parse_datastore_preferences(DATASTORE_PB) == [("refresh_token", "rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1"), ("last_screen", "home")]
    assert parse_datastore_preferences(b"\x0a\x0f\x0a\x09dark_mode\x12\x02\x08\x01") == [("dark_mode", "true")]
    assert parse_datastore_preferences(b"\x0a\x0e\x0a\x05count\x12\x05\x1a\x03\x2a\x01\x07") == [("count", "")]  # 손상 길이도 예외 없음
    assert parse_datastore_preferences(b"\x0a\xff\xff") == [] and parse_datastore_preferences(b"") == []
    benign = FakeAdb(files={"files/datastore/ui.preferences_pb": b"\x0a\x0f\x0a\x09dark_mode\x12\x02\x08\x01"})
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=benign))
    assert res.status == "pass" and res.evidence[1].startswith("파일 1개")
    res = run("adb.prefs_plaintext", make_ctx(android_target(), adb=FakeAdb(files={})))      # 저장된 것이 없으면 판정할 것도 없음
    assert res.status == "review" and "파일 0개" in res.evidence[1] and res.data["device_files"] == []


def test_flag_secure_judges_focused_and_base_windows_only(demo_target, demo_adb):
    """[9] Splash Screen·Dialog·SurfaceView 자식 창은 판정에서 제외(정보), SECURE 창이 하나라도 있으면 캡처 차단; strict_windows 는 모든 창."""
    demo_adb._tick = lambda: 3  # 앱 BASE_APPLICATION 창에 SECURE, Splash Screen 창에는 없음
    res = run("adb.flag_secure", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "pass", res.summary
    assert res.data == {"windows": 2, "judged": 1, "secure": 1, "insecure": 0, "unparsed": 0, "hidden": 0, "strict": False, "support_only": True}     # 현재 화면만 본 보조 근거
    assert any(e.startswith("정보(판정 제외): ") and "Splash Screen" in e and "FLAG_SECURE 없음" in e for e in res.evidence)
    assert any(e.startswith("판정 기준: 포커스 창·BASE_APPLICATION 창") for e in res.evidence)
    res = run("adb.flag_secure", make_ctx(demo_target, adb=demo_adb), {"strict_windows": True})
    assert res.status == "fail" and res.data["judged"] == 2 and res.data["strict"] is True and "모든 창 개별 판정" in res.summary
    # SECURE 활동 위의 비 SECURE Dialog 가 포커스: BASE_APPLICATION 창이 SECURE 이므로 캡처 차단 → 양호
    dump = (f"  Window #5 Window{{d1 u0 {PKG}/{PKG}.MainActivity}}:\n"
            f"    mAttrs={{(0,0)(wrapxwrap) ty=APPLICATION fmt=TRANSLUCENT\n      fl=DIM_BEHIND\n      fitSides=}}\n"
            f"  Window #4 Window{{b1 u0 {PKG}/{PKG}.MainActivity}}:\n"
            f"    mAttrs={{(0,0)(fillxfill) ty=BASE_APPLICATION fmt=TRANSLUCENT\n      fl=LAYOUT_IN_SCREEN SECURE\n      fitSides=}}\n"
            f"  Window #3 Window{{s1 u0 SurfaceView - {PKG}/{PKG}.MainActivity}}:\n"
            f"    mAttrs={{(0,0)(fillxfill) ty=APPLICATION_MEDIA fmt=OPAQUE\n      fl=LAYOUT_IN_SCREEN\n      fitSides=}}\n"
            f"  mCurrentFocus=Window{{d1 u0 {PKG}/{PKG}.MainActivity}}\n")
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": dump})))
    assert res.status == "pass" and res.data["judged"] == 2 and res.data["secure"] == 1 and res.data["insecure"] == 1
    assert sum(e.startswith("정보(판정 제외): ") for e in res.evidence) == 1
    res = run("adb.flag_secure", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys window": dump})), {"strict_windows": "true"})
    assert res.status == "fail" and res.data["insecure"] == 2


def test_permissions_android14_runtime_list_and_extra_dangerous(tmp_path):
    """[11] Android 13/14 런타임 권한(미디어·근거리 기기·알림·신체 활동 등)을 위험 권한으로 보고 extra_dangerous 로 추가 허용."""
    for name in ("READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "READ_MEDIA_VISUAL_USER_SELECTED", "NEARBY_WIFI_DEVICES",
                 "BLUETOOTH_ADVERTISE", "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION",
                 "UWB_RANGING", "ANSWER_PHONE_CALLS", "ACCEPT_HANDOVER", "ADD_VOICEMAIL", "USE_SIP", "RECEIVE_MMS", "RECEIVE_WAP_PUSH",
                 "POST_NOTIFICATIONS", "CAMERA", "RECORD_AUDIO", "ACCESS_BACKGROUND_LOCATION", "READ_CALL_LOG"):
        assert f"android.permission.{name}" in RUNTIME_DANGEROUS_PERMISSIONS, name
    assert "android.permission.INTERNET" not in DANGEROUS_PERMISSIONS and "android.permission.VIBRATE" not in DANGEROUS_PERMISSIONS
    assert "android.permission.SYSTEM_ALERT_WINDOW" in SPECIAL_PERMISSIONS and DANGEROUS_PERMISSIONS >= RUNTIME_DANGEROUS_PERMISSIONS
    perms = "".join(f'<uses-permission android:name="android.permission.{p}"/>' for p in
                    ("READ_MEDIA_IMAGES", "NEARBY_WIFI_DEVICES", "BLUETOOTH_ADVERTISE", "POST_NOTIFICATIONS", "BODY_SENSORS_BACKGROUND",
                     "INTERNET", "VIBRATE", "SYSTEM_ALERT_WINDOW"))
    perms += '<uses-permission android:name="com.samsung.android.permission.KNOX"/>'
    t = write_manifest(tmp_path, permissions=perms)
    res = run("manifest.permissions", make_ctx(t))
    assert res.status == "review" and len(res.data["runtime"]) == 5 and res.data["special"] == ["android.permission.SYSTEM_ALERT_WINDOW"]
    assert res.data["extra"] == [] and len(res.data["dangerous"]) == 6
    assert res.evidence[0] == "총 권한 9개 (런타임 위험 5, 특수 1, extra_dangerous 0)"
    assert any(e == "위험 권한(런타임): android.permission.READ_MEDIA_IMAGES" for e in res.evidence)
    res = run("manifest.permissions", make_ctx(t), {"extra_dangerous": ["com.samsung.android.permission.KNOX", "VIBRATE"]})
    assert res.data["extra"] == ["android.permission.VIBRATE", "com.samsung.android.permission.KNOX"] and len(res.data["dangerous"]) == 8
    assert any(e == "위험 권한(extra_dangerous): android.permission.VIBRATE" for e in res.evidence) and "8개 요청" in res.summary
    res = run("manifest.permissions", make_ctx(write_manifest(tmp_path / "b", permissions='<uses-permission android:name="android.permission.INTERNET"/>')))
    assert res.status == "pass" and res.data["dangerous"] == []


def test_manifest_extra_manifests_merge_feature_split(tmp_path):
    """[10] target.extra.manifests 의 feature split 매니페스트 컴포넌트·권한을 base 에 병합해 manifest.* 가 함께 판정한다."""
    t = write_manifest(tmp_path, permissions='<uses-permission android:name="android.permission.CAMERA"/>')
    split = tmp_path / "split" / "AndroidManifest.xml"
    split.parent.mkdir()
    split.write_text(f"""<?xml version="1.0" encoding="utf-8"?>
<manifest {ANDROID_NS} package="com.example.other" split="feature_pay">
    <uses-permission android:name="android.permission.READ_CONTACTS"/>
    <application>
        <activity android:name="com.example.other.pay.PayActivity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="pay" android:host="checkout"/></intent-filter>
        </activity>
        <activity android:name=".MainActivity" android:exported="true"/>
    </application>
</manifest>
""", encoding="utf-8")
    t.extra = {"manifests": [str(split)]}
    state: dict = {}
    res = run("manifest.exported", make_ctx(t, state=state))
    assert res.status == "fail" and res.data["unprotected"] == ["com.example.other.pay.PayActivity"]
    res = run("manifest.deeplinks", make_ctx(t, state=state))
    assert res.status == "review" and any("PayActivity" in e and "schemes=pay" in e for e in res.evidence)
    res = run("manifest.permissions", make_ctx(t, state=state))
    assert res.data["runtime"] == ["android.permission.CAMERA", "android.permission.READ_CONTACTS"]
    info = state["_manifest_cache"]["info"]
    assert info.extra_sources == [str(split)] and "(+split manifest 1개)" in info.source
    assert sum(c.name == ".MainActivity" for c in info.components) == 1  # 같은 컴포넌트는 base 우선, 중복 없음
    assert any("(+split manifest 1개)" in e for e in run("manifest.debuggable", make_ctx(t, state=state)).evidence)
    t.extra = {"manifests": str(split)}  # 문자열 하나도 허용
    assert run("manifest.exported", make_ctx(t)).status == "fail"
    t.extra = {"manifests": [str(tmp_path / "missing.xml")]}
    res = run("manifest.debuggable", make_ctx(t))
    assert res.status == "error" and "target.extra.manifests 경로 없음" in res.summary
    t.extra = {"manifests": {"a": 1}}
    assert run("manifest.debuggable", make_ctx(t)).status == "error"


def test_webview_debug_demo_reports_socket_and_pages(demo_target, demo_adb):
    """[12] /proc/net/unix 의 @webview_devtools_remote_<앱 pid> → 데모 기기는 debuggable 빌드라 확인필요, adb forward 로 DevTools /json 페이지 목록을 증적에 남기고 forward 제거."""
    res = run("adb.webview_debug", make_ctx(demo_target, adb=demo_adb))
    assert res.status == "review" and res.data["device_debuggable"] is True, (res.summary, res.evidence)
    assert "@webview_devtools_remote_12345" in res.summary and "user 빌드 기기에서 재점검" in res.summary
    joined = "\n".join(res.evidence)
    assert "DevTools 소켓: @webview_devtools_remote_12345 (앱 pid 12345)" in joined
    assert "페이지: 계좌 조회 (https://bank.example.com/accounts) [page]" in joined
    assert "다른 프로세스의 DevTools 소켓 @chrome_devtools_remote (pid 미표기, Chrome 등)" in joined
    assert res.data["sockets"] == ["webview_devtools_remote_12345"] and res.data["pids"] == [12345, 12346]
    assert demo_adb.run(["forward", "--list"]) == ""  # 조회 후 forward 제거
    assert REGISTRY["adb.webview_debug"].platforms == ("android",) and "WebView" in REGISTRY["adb.webview_debug"].description
    quiet = DemoAdb(seed=1, webview_debug=False)
    quiet._tick = lambda: 0
    res = run("adb.webview_debug", make_ctx(demo_target, adb=quiet))
    assert res.status == "pass" and "원격 디버깅 소켓 없음" in res.summary and res.data["sockets"] == ["chrome_devtools_remote"]


def test_webview_debug_not_running_unreadable_and_other_pid():
    ps = f"USER PID PPID VSZ RSS WCHAN ADDR S NAME\nu0_a1 100 1 1 1 0 0 S {PKG}\n"
    unix_other = "Num RefCount Protocol Flags Type St Inode Path\n0: 00000002 00000000 00010000 0001 01 1 @webview_devtools_remote_999\n"
    res = run("adb.webview_debug", make_ctx(android_target(), adb=FakeAdb(shell={"ps": "USER PID PPID VSZ RSS WCHAN ADDR S NAME\n", "/proc/net/unix": unix_other})))
    assert res.status == "review" and "미실행" in res.summary and any("다른 프로세스" in e for e in res.evidence)
    res = run("adb.webview_debug", make_ctx(android_target(), adb=FakeAdb(shell={"ps": ps, "/proc/net/unix": ""})))
    assert res.status == "review" and "/proc/net/unix 를 읽지 못함" in res.summary
    res = run("adb.webview_debug", make_ctx(android_target(), adb=FakeAdb(shell={"ps": ps, "/proc/net/unix": unix_other})))
    assert res.status == "pass" and res.data["pids"] == [100]
    res = run("adb.webview_debug", make_ctx(android_target(), adb=FakeAdb(shell={"ps": AdbError("x"), "pidof": AdbError("x")})))
    assert res.status == "error"
    assert devtools_sockets(unix_other + "0: 1 1 1 1 1 2 @chrome_devtools_remote\n0: 1 1 1 1 1 3 @chrome_devtools_remote_42\n") == \
        [("webview_devtools_remote_999", 999), ("chrome_devtools_remote", None), ("chrome_devtools_remote_42", 42)]


def test_webview_debug_real_path_forwards_fetches_and_removes(monkeypatch):
    """[12] 실제 adb 경로: forward tcp:<빈 포트> localabstract:<소켓> → /json 조회 → forward --remove (조회 실패해도 제거·판정 유지)."""
    class Fwd(FakeAdb):
        def __init__(self):
            super().__init__(shell={"getprop ro.debuggable": "0\n", "ps": f"USER PID PPID VSZ RSS WCHAN ADDR S NAME\nu0_a1 100 1 1 1 0 0 S {PKG}\n",
                                    "/proc/net/unix": "0: 00000002 00000000 00010000 0001 01 1 @webview_devtools_remote_100\n"})
            self.runs: list[list[str]] = []

        def run(self, args, timeout=20):
            self.runs.append(list(args))
            return ""

    monkeypatch.setattr("xraygun.checks.adb.fetch_json",
                        lambda url, timeout=3.0: [{"type": "page", "title": "Login", "url": "https://x/login"}, "junk"])
    adb = Fwd()
    res = run("adb.webview_debug", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and any("페이지: Login (https://x/login) [page]" in e for e in res.evidence)
    assert len(adb.runs) == 2 and adb.runs[0][0] == "forward" and adb.runs[0][1].startswith("tcp:")
    assert adb.runs[0][2] == "localabstract:webview_devtools_remote_100"
    assert adb.runs[1] == ["forward", "--remove", adb.runs[0][1]]

    def refused(url, timeout=3.0):
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr("xraygun.checks.adb.fetch_json", refused)
    adb = Fwd()
    res = run("adb.webview_debug", make_ctx(android_target(), adb=adb))
    assert res.status == "fail" and any("페이지 목록 미수집: DevTools /json 조회 실패: ConnectionRefusedError" in e for e in res.evidence)
    assert adb.runs[1][:2] == ["forward", "--remove"]


def test_screenshot_reports_relative_file_under_evidence_dir(demo_target, demo_adb, tmp_path):
    res = run("adb.screenshot", make_ctx(demo_target, adb=demo_adb, evidence_dir=str(tmp_path / "ev")))
    assert res.data["files"] == [f"screenshots/{Path(res.data['path']).name}"]
    assert (tmp_path / "ev" / res.data["files"][0]).is_file() and "\\" not in res.data["files"][0]


def test_pull_helpers_base_apk_and_config_split_detection(tmp_path):
    """[10] base.apk 는 이름으로 식별(pm path 순서 무관), split_config.* 는 디컴파일 제외, decompile(label) 은 jadx_<label> 레이아웃."""
    assert is_config_split("split_config.arm64_v8a.apk") and is_config_split("/x/split_config.ko.apk") and is_config_split("split_config.xxhdpi.apk")
    assert not is_config_split("split_feature_pay.apk") and not is_config_split("base.apk")
    assert base_apk(["/a/split_config.x.apk", "/a/base.apk"]) == "/a/base.apk" and base_apk(["/a/x.apk"]) == "/a/x.apk" and base_apk([]) is None
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "jadx").write_text('#!/bin/sh\nout="$2"\nmkdir -p "$out/sources/com"\n', encoding="utf-8")
    (bin_dir / "jadx").chmod(0o755)
    (bin_dir / "apktool").write_text('#!/bin/sh\nout="$4"\nmkdir -p "$out"\necho "<manifest/>" > "$out/AndroidManifest.xml"\n', encoding="utf-8")
    (bin_dir / "apktool").chmod(0o755)
    apk = tmp_path / "split_feature_pay.apk"
    apk.write_bytes(b"PK")
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        res = decompile(apk, tmp_path / "out", label="split_feature_pay")
    assert res["ok"] and res["source_dir"] == str(tmp_path / "out" / "jadx_split_feature_pay" / "sources")
    assert res["manifest"] == str(tmp_path / "out" / "apktool_split_feature_pay" / "AndroidManifest.xml")


def test_build_artifact_collects_hash_version_and_signer(tmp_path, monkeypatch):
    """[13] artifact.json 내용: sha256·크기·versionName/Code·min/targetSdk·debuggable·수집 시각, apksigner 가 있으면 서명자 지문."""
    adb = DemoAdb(seed=1)
    paths = pull_apk(adb, PKG, tmp_path / "apk")
    art = build_artifact(adb, PKG, paths)
    assert art["sha256"] == hashlib.sha256(Path(paths[0]).read_bytes()).hexdigest() and art["size"] == Path(paths[0]).stat().st_size
    assert art["version"] == art["version_name"] == "1.4.2" and art["version_code"] == 142
    assert art["min_sdk"] == 21 and art["target_sdk"] == 28 and art["debuggable"] is True and art["user"] is None
    assert art["path"].endswith("base.apk") and art["splits"] == [] and art["collected_at"] and art["device"].startswith("demo")
    assert art["package"] == PKG
    if not shutil.which("apksigner"):
        assert art["signer"] is None and any("apksigner 미설치" in n for n in art["notes"])
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "apksigner").write_text(
        '#!/bin/sh\necho "Verifies"\necho "Verified using v1 scheme (JAR signing): false"\n'
        'echo "Verified using v2 scheme (APK Signature Scheme v2): true"\necho "Verified using v3 scheme (APK Signature Scheme v3): true"\n'
        'echo "Number of signers: 1"\necho "Signer #1 certificate DN: CN=Demo, O=Example"\n'
        'echo "Signer #1 certificate SHA-256 digest: ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"\n'
        'echo "Signer #1 certificate SHA-1 digest: 0000"\n', encoding="utf-8")
    (bin_dir / "apksigner").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    signer = apk_signer(paths[0])
    assert signer == {"tool": "apksigner", "sha256": "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12",
                      "dn": "CN=Demo, O=Example", "schemes": ["v2", "v3"]}
    art = build_artifact(adb, PKG, paths + [str(tmp_path / "apk" / "split_config.arm64_v8a.apk")])
    assert art["signer"]["sha256"].startswith("ab12") and any("해시 계산 실패" in n for n in art["notes"])  # 없는 split 은 notes
    (bin_dir / "apksigner").write_text('#!/bin/sh\necho "DOES NOT VERIFY" >&2\nexit 1\n', encoding="utf-8")
    assert "error" in apk_signer(paths[0])
    info = parse_version_info("Package [x]\n  versionCode=7 minSdk=24 targetSdk=34\n  versionName=2.0\n  flags=[ HAS_CODE ]\n")
    assert info == {"version_name": "2.0", "version_code": 7, "min_sdk": 24, "target_sdk": 34, "debuggable": False}
    assert parse_version_info("") == {"version_name": None, "version_code": None, "min_sdk": None, "target_sdk": None, "debuggable": None}
