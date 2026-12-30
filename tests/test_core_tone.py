"""표현 규칙 검사 (UI-06/UI-07/REQ-11): 코어 모듈·플러그인의 문자열 리터럴에 서술형 종결(습니다/세요 등)과
픽토그램이 없어야 한다. 문자열 상수는 ast 로 추출한다 (f-string 포함).
사용자에게 노출되는 텍스트 전체(xraygun/**/*.py, xraygun/web/**/*, xraygun/checklists/**/*.yaml)에서 허용 화살표는 판정 문구의
→(U+2192) 뿐이며 ←(U+2190)·↔(U+2194)·⇒(U+21D2) 는 문자열·주석을 가리지 않고 파일 전체에서 금지한다.
체크리스트의 문장 필드(title·description·howto·요약 문구·패턴 설명)는 서술형 종결·금지 단어·이모지·느낌표·물결표·-> => 도 금지한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ast
import re

import pytest

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")
FORBIDDEN_ARROWS = re.compile("[←↔⇒]")          # ← ↔ ⇒ (허용 화살표는 → U+2192 뿐)

CORE_FILES = [
    "xraygun/engine.py", "xraygun/server.py", "xraygun/client.py", "xraygun/config.py", "xraygun/checklist.py",
    "xraygun/models.py", "xraygun/standards.py", "xraygun/report.py", "xraygun/checks/base.py",
    "xraygun/checks/source_grep.py", "xraygun/checks/network.py", "xraygun/checks/secrets.py", "xraygun/checks/sca.py",
]
# P12(후킹·트래픽) 코어 모듈 18개: 통합 완료로 전부 존재하며 존재 여부와 무관하게 항상 검사한다 (G6 에서 존재 필터 제거)
P12_CORE_FILES = [
    "xraygun/hooks/service.py", "xraygun/hooks/scripts.py", "xraygun/hooks/protocol.py", "xraygun/hooks/driver.py",
    "xraygun/hooks/demo.py", "xraygun/hooks/doctor.py", "xraygun/flows/model.py", "xraygun/flows/masking.py",
    "xraygun/flows/parsers.py", "xraygun/flows/store.py", "xraygun/flows/service.py", "xraygun/flows/attribution.py",
    "xraygun/flows/hosts.py", "xraygun/flows/demo.py", "xraygun/deviceproxy.py", "xraygun/proxy_addon.py",
    "xraygun/checks/hook.py", "xraygun/checks/flow.py",
]
CORE_FILES += P12_CORE_FILES
# P13 추가 코어 모듈: iOS 신뢰 저장소 SSH 점검 (ca check --ssh)
P13_CORE_FILES = ["xraygun/deviceproxy_ios.py"]
CORE_FILES += P13_CORE_FILES
# 후킹 스크립트·템플릿·작성 안내: 문자열 상수가 아닌 파일 전체를 화살표·픽토그램·서술형 종결 규칙으로 검사한다 (docs/HOOKS.md 는 문서 단계에서 추가)
P12_TEXT_GLOBS = ("xraygun/hooks/builtin/*.js", "xraygun/hooks/templates/*.js", "docs/HOOKS.md")
# 패키지 밖 전송 확장(Burp·Caido)의 한국어 안내 문서: 같은 규칙 + 본문(인라인 코드 제외)의 느낌표·물결표·ASCII 화살표 금지
CONTRIB_DOC_GLOBS = ("contrib/*/README.md",)

def string_literals(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append((node.lineno, node.value))
    return out


@pytest.mark.parametrize("rel", CORE_FILES)
def test_no_polite_endings_or_pictographs_in_core_strings(rel):
    path = ROOT / rel
    violations = []
    for lineno, text in string_literals(path):
        if POLITE.search(text) or EMOJI.search(text) or FORBIDDEN_WORDS.search(text):
            violations.append(f"{rel}:{lineno}: {text[:80]!r}")
    assert not violations, "\n".join(violations)
    assert not EMOJI.search(path.read_text(encoding="utf-8")), rel


def p12_text_files() -> list[str]:
    """후킹 스크립트(내장·템플릿)와 docs/HOOKS.md (있을 때)."""
    files: list[Path] = []
    for pattern in P12_TEXT_GLOBS:
        files += [p for p in ROOT.glob(pattern) if p.is_file()]
    return sorted(p.relative_to(ROOT).as_posix() for p in files)


def user_facing_text_files() -> list[str]:
    """사용자 노출 텍스트가 있는 파일: 패키지의 모든 .py, 웹 대시보드의 화면·모듈·스타일(하위 폴더 포함), 체크리스트 YAML(조각·병합본),
    후킹 스크립트(내장·템플릿)와 docs/HOOKS.md."""
    files = [p for p in ROOT.glob("xraygun/**/*.py") if "__pycache__" not in p.parts]
    files += [p for p in (ROOT / "xraygun" / "web").rglob("*") if p.is_file()]
    files += list(ROOT.glob("xraygun/checklists/**/*.yaml"))
    return sorted(set(p.relative_to(ROOT).as_posix() for p in files) | set(p12_text_files()))


USER_FACING_FILES = user_facing_text_files()
P12_TEXT_FILES = p12_text_files()
WEB_FILES = [rel for rel in USER_FACING_FILES if rel.startswith("xraygun/web/")]


def test_user_facing_file_inventory_is_complete():
    assert {"xraygun/engine.py", "xraygun/checks/source_grep.py", "xraygun/checks/ios_static.py", "xraygun/web/index.html",
            "xraygun/web/js/main.js", "xraygun/web/js/tabs/stores.js", "xraygun/web/css/base.css", "xraygun/checklists/mobile_masvs_ko.yaml",
            "xraygun/checklists/parts/01_storage.yaml"} <= set(USER_FACING_FILES)
    assert FORBIDDEN_ARROWS.search("a ← b") and FORBIDDEN_ARROWS.search("a ↔ b") and FORBIDDEN_ARROWS.search("a ⇒ b")
    assert not FORBIDDEN_ARROWS.search("관찰 → 판단")


def test_p12_core_files_all_exist_and_are_tone_scanned():
    """P12 코어 모듈 18개는 모두 존재하며 CORE_FILES 에 들어가 문자열 상수 검사를 받는다; 스크립트 글롭도 비어 있지 않다."""
    assert len(P12_CORE_FILES) == 18 and len(set(P12_CORE_FILES)) == 18
    assert all((ROOT / f).is_file() for f in P12_CORE_FILES) and all(f in CORE_FILES for f in P12_CORE_FILES)
    assert P12_TEXT_FILES and all((ROOT / f).is_file() for f in P12_TEXT_FILES) and set(P12_TEXT_FILES) <= set(USER_FACING_FILES)
    assert any(f.startswith("xraygun/hooks/builtin/") for f in P12_TEXT_FILES) and any(f.startswith("xraygun/hooks/templates/") for f in P12_TEXT_FILES)
    assert "xraygun/engine.py" in CORE_FILES and "xraygun/config.py" in CORE_FILES


def test_p13_core_files_exist_and_are_tone_scanned():
    """P13 코어 모듈(iOS 신뢰 저장소 SSH 점검)도 문자열 상수 검사 대상이다."""
    assert P13_CORE_FILES == ["xraygun/deviceproxy_ios.py"]
    assert all((ROOT / f).is_file() and f in CORE_FILES for f in P13_CORE_FILES)
    assert not set(P13_CORE_FILES) & set(P12_CORE_FILES)


def contrib_doc_files() -> list[str]:
    return sorted(p.relative_to(ROOT).as_posix() for pattern in CONTRIB_DOC_GLOBS for p in ROOT.glob(pattern) if p.is_file())


CONTRIB_DOC_FILES = contrib_doc_files()


def test_contrib_doc_inventory_covers_both_forwarders():
    assert CONTRIB_DOC_FILES == ["contrib/burp-xraygun-forwarder/README.md", "contrib/caido-xraygun-forwarder/README.md"]


@pytest.mark.parametrize("rel", CONTRIB_DOC_FILES)
def test_contrib_forwarder_docs_follow_the_writing_rules(rel):
    """Burp·Caido 전송 확장 README: 픽토그램·금지 화살표·서술형 종결·금지 단어 없음, 한글 줄의 본문(인라인 코드 제외)에 느낌표·물결표·->·=> 없음."""
    text = (ROOT / rel).read_text(encoding="utf-8")
    violations = []
    for lineno, line in enumerate(text.splitlines(), 1):
        prose = re.sub(r"`[^`]*`", "", line)
        if (EMOJI.search(line) or FORBIDDEN_ARROWS.search(line) or POLITE.search(line) or FORBIDDEN_WORDS.search(line)
                or (HANGUL.search(line) and PROSE_MARKS.search(prose))):
            violations.append(f"{rel}:{lineno}: {line.strip()[:100]!r}")
    assert not violations, "\n".join(violations)
    assert "실기기 미검증" in text


@pytest.mark.parametrize("rel", P12_TEXT_FILES)
def test_hook_scripts_and_hooks_doc_follow_the_writing_rules(rel):
    """내장 스크립트·템플릿·HOOKS.md 전체(주석·설명 포함): 픽토그램·금지 화살표·서술형 종결·금지 단어 없음."""
    text = (ROOT / rel).read_text(encoding="utf-8")
    violations = [f"{rel}:{lineno}: {line.strip()[:100]!r}" for lineno, line in enumerate(text.splitlines(), 1)
                  if EMOJI.search(line) or FORBIDDEN_ARROWS.search(line) or POLITE.search(line) or FORBIDDEN_WORDS.search(line)]
    assert not violations, "\n".join(violations)


@pytest.mark.parametrize("rel", USER_FACING_FILES)
def test_only_the_judgement_arrow_is_used_in_user_facing_text(rel):
    """←·↔·⇒ 금지 (REQ-11): 증적 구분자·대조 표기에도 → 외의 화살표를 쓰지 않는다. 주석·독스트링도 예외 없이 파일 전체를 검사한다."""
    path = ROOT / rel
    violations = [f"{rel}:{lineno}: {line.strip()[:100]!r}"
                  for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                  if FORBIDDEN_ARROWS.search(line)]
    assert not violations, "\n".join(violations)


CHECKLIST = ROOT / "xraygun" / "checklists" / "mobile_masvs_ko.yaml"
PROSE_MARKS = re.compile(r"[!~]|->|=>")


def checklist_prose() -> list[tuple[str, str, str]]:
    """병합 체크리스트의 문장 필드: (항목 ID, 필드, 값). 정규식 값은 제외하고 요약 문구(*_summary, summary_*)와 패턴 설명(desc)은 포함."""
    import yaml

    data = yaml.load(CHECKLIST.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))  # noqa: S506
    out: list[tuple[str, str, str]] = []
    for it in data["items"]:
        for key in ("title", "description", "howto"):
            out.append((it["id"], key, str(it.get(key) or "")))
        for c in it.get("checks") or []:
            if not isinstance(c, dict):
                continue
            for key, value in (c.get("params") or {}).items():
                if key.endswith("summary") or key.startswith("summary_"):
                    out.append((it["id"], f"{c['name']}.{key}", str(value)))
                elif key == "patterns" and isinstance(value, list):
                    out += [(it["id"], f"{c['name']}.desc", str(p["desc"])) for p in value if isinstance(p, dict) and p.get("desc")]
    return out


def test_checklist_prose_follows_the_writing_rules():
    """체크리스트 문장(후킹·트래픽 바인딩의 howto·요약 포함): 서술형 종결·금지 단어·이모지·금지 화살표·느낌표·물결표 없음."""
    prose = checklist_prose()
    assert len(prose) > 98 * 3 and any(field.startswith("hook.observe.summary_") for _iid, field, _v in prose)
    violations = [f"{iid} {field}: {value[:80]!r}" for iid, field, value in prose
                  if POLITE.search(value) or FORBIDDEN_WORDS.search(value) or EMOJI.search(value) or FORBIDDEN_ARROWS.search(value)
                  or PROSE_MARKS.search(value)]
    assert not violations, "\n".join(violations)


# 물결표: 범위는 – (U+2013) 로 표기하고 물결표는 홈 디렉터리 경로 접두(~/, ~\) 로만 쓴다 (VERIFY-r1 F3: init 템플릿 '1~64')
HANGUL = re.compile(r"[가-힣]")
PROSE_TILDE = re.compile(r"~(?![/\\])")


def package_string_literals() -> list[tuple[str, int, str]]:
    """xraygun/**/*.py 의 모든 문자열 상수 (독스트링·f-string 조각·템플릿 포함): (파일, 줄, 값)."""
    out: list[tuple[str, int, str]] = []
    for path in sorted(ROOT.glob("xraygun/**/*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT).as_posix()
        out += [(rel, lineno, text) for lineno, text in string_literals(path)]
    return out


def test_tilde_rule_detector_examples():
    """검출 규칙 자체: 범위·장식 물결표는 잡고 홈 디렉터리 경로 접두는 허용한다."""
    def bad(text: str) -> bool:
        return bool(HANGUL.search(text) and PROSE_TILDE.search(text))

    assert bad("플러그인 수 (1~64)") and bad("3~8줄") and bad("가능~") and bad("~ 사용 가능")
    assert not bad("홈 디렉터리 경로 ~/ 사용 가능") and not bad("경로(~\\) 확장") and not bad("플러그인 수 (1–64)")
    assert not bad("/data/app/~~Zx1Q==/base.apk")          # 한글 없는 코드 문자열(경로·정규식)은 대상 아님


def test_no_prose_tilde_in_package_string_literals():
    """한글 문장이 든 문자열 상수에는 물결표 금지 (범위는 1–64, 경로 접두 ~/ 만 허용). init 템플릿·로그·안내 문구·독스트링 모두 포함."""
    literals = package_string_literals()
    assert any(rel == "xraygun/config.py" and "max_parallel" in text for rel, _l, text in literals)
    violations = [f"{rel}:{lineno}: {text[:100]!r}" for rel, lineno, text in literals
                  if HANGUL.search(text) and PROSE_TILDE.search(text)]
    assert not violations, "\n".join(violations)


@pytest.mark.parametrize("rel", WEB_FILES)
def test_no_prose_tilde_in_dashboard_text(rel):
    """대시보드 정적 파일: 한글이 든 줄에는 물결표 금지 (경로 접두 ~/ 제외)."""
    text = (ROOT / rel).read_text(encoding="utf-8")
    violations = [f"{rel}:{lineno}: {line.strip()[:100]!r}" for lineno, line in enumerate(text.splitlines(), 1)
                  if HANGUL.search(line) and PROSE_TILDE.search(line)]
    assert not violations, "\n".join(violations)


def test_generated_init_yaml_follows_the_writing_rules(tmp_path):
    """xraygun init 이 쓰는 xraygun.yaml 의 설명 주석: 서술형 종결·금지 단어·이모지·금지 화살표·느낌표·물결표(경로 표기 포함)·-> => 없음,
    범위는 – 표기 (max_parallel 1–64)."""
    from xraygun.config import load_project, render_project_template, write_project_template

    path = write_project_template(tmp_path / "xraygun.yaml", name="물결표 점검")
    text = path.read_text(encoding="utf-8")
    assert text == render_project_template("물결표 점검")
    comments = [(lineno, line.split("#", 1)[1]) for lineno, line in enumerate(text.splitlines(), 1) if "#" in line]
    assert len(comments) > 40
    violations = [f"xraygun.yaml:{lineno}: {c.strip()[:100]!r}" for lineno, c in comments
                  if POLITE.search(c) or FORBIDDEN_WORDS.search(c) or EMOJI.search(c) or FORBIDDEN_ARROWS.search(c)
                  or "!" in c or "->" in c or "=>" in c or "~" in c]
    assert not violations, "\n".join(violations)
    max_parallel = next(c for _l, c in comments if "동시에 실행하는 자동 점검 플러그인 수" in c)
    assert "(1–64)" in max_parallel and "~" not in max_parallel
    assert "홈 디렉터리 기호(물결표)로 시작하는 경로 사용 가능" in next(c for _l, c in comments if "점검 상태 저장 파일" in c)
    assert load_project(path).engine.max_parallel == 4                 # 템플릿은 그대로 파싱된다
