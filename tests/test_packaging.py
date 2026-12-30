"""패키지 데이터 회귀 테스트 (DESIGN §9.2 test_packaging, D1·D2).

importlib.resources 로 설치 패키지 기준 경로를 열거해 후킹 내장 스크립트(§5.6), 벤더링한 브리지 번들
(D2: frida-tools 14.13.1 의 java/objc/swift + COPYING + MANIFEST.json, sha256 고정), hooks new 템플릿, DemoFrida·DemoTraffic 고정 파일이
들어 있는지, pyproject.toml 의 package-data 글롭이 그 파일들을 모두 포함하는지 확인한다. 휠 빌드는 하지 않는다.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path, PurePosixPath

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import xraygun  # noqa: E402
from xraygun.hooks import scripts as S  # noqa: E402

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 (requires-python >= 3.10): tomli 가 있으면 사용
    tomllib = pytest.importorskip("tomli")

PKG = resources.files("xraygun")
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
# DESIGN §5.6 내장 스크립트 목록 (Android 31 + iOS 28 = 59)
BUILTIN_SCRIPTS = frozenset({
    "accessibility_android", "biometric_android", "clipboard_android", "crypto_params_android", "debugger_detection_android",
    "deeplink_android", "emulator_detection_android", "enforced_update_android", "external_storage_android", "hook_detection_probe_android",
    "identifiers_android", "implicit_intents_android", "intent_results_android", "logging_android", "network_apis_android",
    "notifications_android", "permissions_android", "pinning_observe_android", "root_detection_android", "screen_lock_android",
    "screenshot_flags_android", "sdk_data_android", "storage_writes_android", "strictmode_android", "text_fields_android",
    "trust_eval_android", "webview_bridge_android", "webview_cleanup_android", "webview_debug_android", "webview_settings_android",
    "webview_urlloading_android",
    "background_snapshot_ios", "backup_eligible_ios", "biometric_ios", "crypto_params_ios", "debugger_detection_ios", "deeplink_ios",
    "enforced_update_ios", "entitlement_apis_ios", "file_protection_ios", "hook_detection_probe_ios", "identifiers_ios",
    "jailbreak_detection_ios", "keychain_access_ios", "logging_ios", "network_apis_ios", "pasteboard_ios", "pinning_observe_ios",
    "protected_resources_ios", "random_ios", "screen_lock_ios", "sdk_data_ios", "storage_writes_ios", "text_fields_ios", "trust_eval_ios",
    "virtual_device_ios", "webview_bridge_ios", "webview_debug_ios", "webview_file_access_ios",
})
# D2: frida-tools 14.13.1 브리지 번들 sha256
BRIDGE_SHA256 = {
    "java.js": "b3e38898cfb44f0ceab6d6b6e03ac94620bcff3c7dfef73b0953bbc95ac0e4ee",
    "objc.js": "298b2dd83ffe4646d5e23850ad27bfe4461c9d07fd9ac245057cd03ef654c20a",
    "swift.js": "61bef509c8cc33b28667c116ac6d9faca7ca1f1e368b42de26e47c20a0377414",
}
# 화면 파일이 다른 화면 파일을 가리키는 자리: HTML 의 src·href, 모듈의 import, 스타일의 @import
WEB_REFERENCE = re.compile(r"""(?:\b(?:src|href)=|\bfrom\s*|\bimport\s*\(?\s*|@import\s+(?:url\()?)["']((?:/static/|\.{1,2}/)[\w./-]+\.(?:js|css))["']""")
TEMPLATE_FILES = {f"{t}.js" for t in S.TEMPLATES}


def entries(*parts: str) -> dict[str, object]:
    """패키지 자원 디렉터리의 (이름 → Traversable) 사전."""
    node = PKG.joinpath(*parts)
    assert node.is_dir(), "/".join(parts)
    return {child.name: child for child in node.iterdir()}


def package_files(*parts: str) -> list[str]:
    """패키지 기준 POSIX 상대 경로 (하위 디렉터리 포함, __pycache__ 제외)."""
    base = ROOT / "xraygun"
    out: list[str] = []
    for path in sorted((base.joinpath(*parts)).rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            out.append(PurePosixPath(*path.relative_to(base).parts).as_posix())
    return out


def package_data_files() -> set[str]:
    """pyproject.toml [tool.setuptools.package-data] xraygun 글롭이 포함하는 파일 (setuptools 와 같은 재귀 glob 해석)."""
    patterns = PYPROJECT["tool"]["setuptools"]["package-data"]["xraygun"]
    base = ROOT / "xraygun"
    out: set[str] = set()
    for pattern in patterns:
        for match in glob.glob(pattern, root_dir=base, recursive=True):
            if (base / match).is_file():
                out.add(PurePosixPath(*Path(match).parts).as_posix())
    return out


def test_builtin_directory_ships_every_design_script_and_the_prelude_only():
    found = entries("hooks", "builtin")
    scripts = {name[:-3] for name in found if name.endswith(".js") and not name.startswith("_")}
    assert scripts == BUILTIN_SCRIPTS and len(scripts) == 59
    assert "_prelude.js" in found and found["_prelude.js"].is_file()
    assert set(found) - {f"{s}.js" for s in scripts} - {"_prelude.js"} == set()
    assert {m.name for m in S.builtin_catalog()} == BUILTIN_SCRIPTS == S.builtin_names()
    assert sum(1 for s in scripts if s.endswith("_android")) == 31 and sum(1 for s in scripts if s.endswith("_ios")) == 28


def test_builtin_scripts_declare_header_name_and_known_modes():
    by_name = {m.name: m for m in S.builtin_catalog()}
    for name, meta in by_name.items():
        text = entries("hooks", "builtin")[f"{name}.js"].read_text(encoding="utf-8")
        assert f"// @xraygun name: {name}" in text.splitlines()[0], name
        assert meta.origin == "builtin" and meta.mode in ("observe", "probe", "technique"), (name, meta.mode)
        assert meta.autorun == (meta.mode == "observe"), (name, "probe·technique 는 수동 적용")
        assert name.startswith("bypass_") == (meta.mode == "technique"), (name, meta.mode)      # 판정 보류(suspend_on) 글롭과 이름 일치
        assert meta.platforms == [name.rsplit("_", 1)[1]], (name, meta.platforms)
    assert {n for n, m in by_name.items() if m.mode == "probe"} == {"hook_detection_probe_android", "hook_detection_probe_ios"}


def test_bridges_directory_ships_the_three_bundles_with_licence_and_manifest():
    found = entries("hooks", "bridges")
    assert set(found) == set(BRIDGE_SHA256) | {"COPYING", "MANIFEST.json", "THIRD_PARTY_NOTICES.txt"}
    for name, digest in BRIDGE_SHA256.items():
        assert hashlib.sha256(found[name].read_bytes()).hexdigest() == digest, name
    manifest = json.loads(found["MANIFEST.json"].read_text(encoding="utf-8"))
    assert manifest["source"] == "frida-tools 14.13.1" and manifest["licence_file"] == "COPYING"
    assert manifest["licence"] == "LGPL-2.0-or-later WITH WxWindows-exception-3.1"
    assert {k: v["sha256"] for k, v in manifest["files"].items()} == BRIDGE_SHA256
    licence = found["COPYING"].read_text(encoding="utf-8")
    assert "wxWindows Library Licence" in licence and "GNU Library General Public Licence" in licence
    notices = found["THIRD_PARTY_NOTICES.txt"].read_text(encoding="utf-8")          # java.js 에 함께 묶인 세 라이브러리의 고지
    assert "Copyright 2008 Fair Oaks Labs, Inc." in notices and "Copyright (c) Feross Aboukhadijeh" in notices
    assert "Length must be a multiple of 4" in found["java.js"].read_text(encoding="utf-8") and "Copyright (c) 2014 Jameson Little" in notices


def test_templates_directory_ships_every_hooks_new_template():
    found = entries("hooks", "templates")
    assert set(found) == TEMPLATE_FILES and len(TEMPLATE_FILES) == 4
    used: set[str] = set()
    for name in TEMPLATE_FILES:
        text = found[name].read_text(encoding="utf-8")
        assert all(ph in text for ph in ("__NAME__", "__ITEMS__", "__MODE__")), name     # java-method/objc-method 는 플랫폼 고정
        used |= {ph for ph in S.TEMPLATE_PLACEHOLDERS if ph in text}
    assert used == set(S.TEMPLATE_PLACEHOLDERS)


def test_demo_hook_fixtures_and_custom_demo_script_are_packaged():
    root = entries("demo", "hooks")
    assert "custom_demo.js" in root and {"android", "ios"} <= set(root)
    for platform in ("android", "ios"):
        fixtures = entries("demo", "hooks", platform)
        assert "custom_demo.jsonl" in fixtures and f"hook_detection_probe_{platform}.jsonl" in fixtures
        stems = {name[:-6] for name in fixtures if name.endswith(".jsonl")}
        assert stems - {"custom_demo"} <= BUILTIN_SCRIPTS, platform                     # 고정 파일은 내장 스크립트 이름과 일치
        assert all(stem.endswith(f"_{platform}") for stem in stems - {"custom_demo"}), platform
        for name, node in fixtures.items():
            first = node.read_text(encoding="utf-8").splitlines()[0]
            assert json.loads(first)["t"] >= 0, (platform, name)


def test_demo_traffic_fixtures_are_packaged():
    found = entries("demo", "traffic")
    assert {"android.har", "ios.har", "android_events.jsonl", "ios_events.jsonl"} <= set(found)
    for platform in ("android", "ios"):
        har = json.loads(found[f"{platform}.har"].read_text(encoding="utf-8"))
        assert har["log"]["entries"], platform
        event = json.loads(found[f"{platform}_events.jsonl"].read_text(encoding="utf-8").splitlines()[0])
        assert isinstance(event, dict) and event, platform


@pytest.mark.parametrize("parts", [("hooks", "builtin"), ("hooks", "bridges"), ("hooks", "templates"), ("demo", "hooks"),
                                   ("demo", "traffic")])
def test_pyproject_package_data_globs_cover_the_runtime_files(parts):
    files = package_files(*parts)
    assert files, parts
    missing = sorted(set(files) - package_data_files())
    assert not missing, missing


def test_pyproject_package_data_also_covers_checklist_standards_and_web():
    covered = package_data_files()
    assert "checklists/mobile_masvs_ko.yaml" in covered and {"web/index.html", "web/js/main.js", "web/js/tabs/stores.js", "web/css/base.css"} <= covered
    assert any(f.startswith("standards/") and f.endswith(".json") for f in covered)
    assert not any(f.startswith("checklists/parts/") for f in covered)                # 조각은 원본 저장소 전용 (병합본만 배포)


@pytest.mark.parametrize("folder", ["knowledge", "web"])
def test_pyproject_package_data_covers_every_data_file_below(folder):
    """하위 폴더의 자료(항목 설명 YAML, 화면 모듈·스타일)가 빠지면 설치한 xraygun 의 화면이 비거나 서버가 시작하지 않는다."""
    files = {f for f in package_files(folder) if not f.endswith(".py")}
    assert files and not files - package_data_files(), sorted(files - package_data_files())


def test_installed_layout_opens_the_dashboard_and_the_knowledge(tmp_path):
    """package-data 에 든 파일과 .py 만 둔 사본에서 화면의 모듈·스타일 참조가 모두 파일로 이어지고, 항목 설명을 읽을 수 있어야 한다."""
    base = ROOT / "xraygun"
    for name in {*package_data_files(), *(f for f in package_files() if f.endswith(".py"))}:
        target = tmp_path / "xraygun" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base / name, target)
    web = tmp_path / "xraygun" / "web"
    pages = [web / "index.html", *web.rglob("*.js"), *web.rglob("*.css")]
    found = [(page, ref) for page in pages for ref in WEB_REFERENCE.findall(page.read_text(encoding="utf-8"))]
    root = "/static/"
    missing = [f"{page.relative_to(web)}: {ref}" for page, ref in found
               if not (web / ref.removeprefix(root) if ref.startswith(root) else page.parent / ref).is_file()]
    assert found and not missing, missing
    code = "from xraygun import knowledge; assert all(knowledge.all_items(p) and knowledge.manual_stores(p) for p in ('android', 'ios')) and knowledge.manual_tools()"
    res = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=dict(os.environ, PYTHONPATH=str(tmp_path)), capture_output=True, timeout=120)
    assert res.returncode == 0, res.stderr.decode("utf-8", "replace")


def test_contrib_forwarders_stay_outside_the_python_distribution():
    """P13: contrib/ 의 Burp·Caido 전송 확장(Java·JavaScript 독립 소스)은 xraygun 패키지 밖에 둔다. packages.find 는 xraygun* 만 포함하고
    package-data 글롭은 xraygun 패키지 안만 가리키며 MANIFEST.in 이 없으므로 휠·sdist 어디에도 들어가지 않는다 (P13 문서 통합 단계에서
    트리 사본으로 sdist·휠을 빌드해 contrib 항목 0개 확인). 이 조건이 바뀌면 배포물 구성을 다시 결정한다."""
    assert PYPROJECT["tool"]["setuptools"]["packages"]["find"] == {"include": ["xraygun*"]}
    contrib = ROOT / "contrib"
    assert {p.name for p in contrib.iterdir() if p.is_dir()} >= {"burp-xraygun-forwarder", "caido-xraygun-forwarder"}
    assert not list(contrib.rglob("__init__.py"))                                       # 파이썬 패키지 아님
    assert not (ROOT / "MANIFEST.in").exists()
    patterns = PYPROJECT["tool"]["setuptools"]["package-data"]["xraygun"]
    assert not any(".." in p or p.startswith("/") or "contrib" in p for p in patterns)
    assert not any(f.startswith("contrib") for f in package_data_files())
    for name in ("burp-xraygun-forwarder", "caido-xraygun-forwarder"):                    # 각 확장은 자체 README 로 설치·검증 상태를 안내
        assert (contrib / name / "README.md").is_file()


def test_pyproject_dependencies_keep_frida_and_mitmproxy_optional():
    project = PYPROJECT["project"]
    runtime = " ".join(project["dependencies"]).lower()
    assert "frida" not in runtime and "mitmproxy" not in runtime                       # D2: 런타임 필수 의존성 아님
    extras = project["optional-dependencies"]
    assert extras["hooks"] == ["frida>=17.26,<18"] and extras["traffic"] == ["mitmproxy>=12,<13; python_version >= '3.12'"]
    assert not any("frida-tools" in dep or "frida_tools" in dep for deps in extras.values() for dep in deps)


def test_traffic_extra_is_limited_to_python_3_12_and_dev_extra_declares_the_test_client_floor():
    """GAP PK-02/PK-05: mitmproxy 11 이상은 Requires-Python >=3.12 이므로 [traffic] 은 3.12 이상에서만 설치 대상이다 (3.10/3.11 의
    pip install -e '.[traffic]' 이 해석 실패로 멈추지 않고, .mitm 직접 가져오기 대신 별도 환경의 mitmdump 재생을 쓴다). 테스트가
    쓰는 TestClient 는 client= 인자(starlette 0.45)와 IPv6 Host 해석(starlette 1.7)이 필요하므로 [dev] 가 starlette>=1.7 을 선언하고
    (fastapi 0.133 이상이 허용), pyyaml 하한은 CPython 3.13 휠이 있는 6.0.2 다."""
    from packaging.requirements import Requirement
    project = PYPROJECT["project"]
    assert project["requires-python"] == ">=3.10"
    (traffic,) = project["optional-dependencies"]["traffic"]
    req = Requirement(traffic)
    assert req.name == "mitmproxy" and req.specifier.contains("12.3.1") and not req.specifier.contains("13.0") \
        and not req.specifier.contains("11.1.0")
    assert req.marker is not None
    assert all(req.marker.evaluate({"python_version": v}) for v in ("3.12", "3.13", "3.14"))
    assert not any(req.marker.evaluate({"python_version": v}) for v in ("3.10", "3.11"))
    assert Requirement(project["optional-dependencies"]["hooks"][0]).marker is None       # frida 는 3.10 이상 전부 설치 가능
    dev = {Requirement(d).name: Requirement(d) for d in project["optional-dependencies"]["dev"]}
    assert {"pytest", "pytest-asyncio", "starlette"} <= set(dev)
    assert dev["starlette"].specifier.contains("1.7.0") and not dev["starlette"].specifier.contains("1.6.0")
    deps = {Requirement(d).name: Requirement(d) for d in project["dependencies"]}
    assert deps["pyyaml"].specifier.contains("6.0.2") and not deps["pyyaml"].specifier.contains("6.0.1")


def test_license_files_are_declared_and_the_documents_name_the_same_license():
    """코드는 Apache-2.0. OWASP 를 바탕으로 만든 자료와 Frida 브리지는 원래 조건을 유지하므로 표현에 함께 적고, 전문과 고지는 휠에도 넣는다."""
    project = PYPROJECT["project"]
    assert project["license"].split(" AND ") == ["Apache-2.0", "CC-BY-SA-4.0", "LGPL-2.0-or-later WITH WxWindows-exception-3.1", "BSD-3-Clause", "MIT"]
    assert {"LICENSE", "NOTICE"} < set(project["license-files"]) and all((ROOT / name).is_file() for name in project["license-files"])
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in text[:120] and "END OF TERMS AND CONDITIONS" in text
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Apache License, Version 2.0" in notice and "CC BY-SA 4.0" in notice
    listed = [line.strip() for line in notice.splitlines() if line.startswith("  ") and not line.startswith("   ") and line.strip().startswith(("xraygun/", "docs/", "contrib/"))]
    assert len(listed) == 9 and all(list(ROOT.glob(line.split()[0])) for line in listed)
    for name in ("README.md", "README.en.md", "docs/guide/ko/security.md", "docs/guide/en/security.md", "CONTRIBUTING.md"):
        assert "Apache License 2.0" in (ROOT / name).read_text(encoding="utf-8"), name


def test_python_m_xraygun_runs_the_cli(tmp_path):
    """GAP PK-10: xraygun/__main__.py 로 `python -m xraygun` (Windows: `py -m xraygun`) 이 콘솔 스크립트와 같은 CLI 를 실행한다."""
    assert PKG.joinpath("__main__.py").is_file()
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONIOENCODING="utf-8")
    res = subprocess.run([sys.executable, "-m", "xraygun", "--version"], cwd=tmp_path, env=env, capture_output=True, text=True,
                         encoding="utf-8", timeout=120)
    assert res.returncode == 0 and res.stdout.strip() == f"xraygun {xraygun.__version__}", (res.stdout, res.stderr)
    res = subprocess.run([sys.executable, "-m", "xraygun"], cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8",
                         timeout=120)
    assert res.returncode == 1 and "xraygun" in res.stdout and "Traceback" not in res.stderr     # 명령 없음 → 도움말, 종료 코드 1
