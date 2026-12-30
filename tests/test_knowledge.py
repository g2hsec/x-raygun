"""취약점 설명과 [수동] 저장소 안내(xraygun/knowledge) 회귀 테스트.

- items/*.yaml: 체크리스트 98개 항목이 모두 있고, 화면 칸에 맞는 길이와 형식, 표현 규칙(test_core_tone)을 지키는지
- manual_stores.yaml, tools.yaml: 항목·저장소·도구 참조가 실제로 있고, 명령이 현재 CLI 로 해석되며(실행하지 않음), 기기 설정이나
  앱 자료를 바꾸는 단계에 되돌리는 방법이 적혀 있는지
- 로더: 자리표시자 치환, ios 값 덮어쓰기, 파일 오류 문구
"""
from __future__ import annotations

import re
import shlex
import sys
from importlib import resources
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_core_tone import (EMOJI, FORBIDDEN_ARROWS, FORBIDDEN_WORDS, HANGUL, POLITE, PROSE_MARKS,  # noqa: E402
                                  PROSE_TILDE)
from xraygun import knowledge as K  # noqa: E402
from xraygun.checklist import load_checklist  # noqa: E402
from xraygun.cli import build_parser  # noqa: E402

DATA = resources.files("xraygun.knowledge")
CHECKLIST = load_checklist("mobile_masvs_ko")
ITEMS = CHECKLIST.by_id()
PARTS = {p.name: [it["id"] for it in yaml.safe_load(p.read_text(encoding="utf-8"))["items"]]
         for p in sorted((ROOT / "xraygun" / "checklists" / "parts").glob("*.yaml"))}
PLATFORMS = ("android", "ios")
ITEM_LIMITS = {"title_fail": 34, "title_review": 34, "risk": 46}                # 목록 한 줄에 들어가는 글자 수
LIST_SIZES = {"attack": (2, 5), "fix": (1, 4)}
STORE_IDS = {"android": {"prefs", "ds", "db", "edb", "files", "cache", "code", "web", "nb", "ext", "pub", "key", "log", "sdk"},
             "ios": {"ud", "kc", "cd", "doc", "as", "cc", "tmp", "wk", "ag", "ic", "sl", "sk"}}
# 시안의 예시 앱과 기기 이름. 문구는 앱과 무관해야 한다
DEMO_NAMES = re.compile(r"demoapp|demo\.test|com\.example\.|거래내역\.pdf|vault\.db|secure_prefs|Pixel|Galaxy|iPhone \d", re.I)
PKG = "kr.co.sample.bank"
# 저장소 탭과 다른 화면이 이름으로 연결하는 안내 (이름을 바꾸면 연결이 끊긴다)
LINKED_IDS = {"and-sqlcipher", "and-esp", "and-keystore-key", "and-keystore-list", "and-public", "and-doc-meta", "and-memory",
              "ios-media", "ios-icloud-server", "ios-memory"}
MANUAL = {p: K.manual_stores(p, PKG) for p in PLATFORMS}
ENTRIES = [e for p in PLATFORMS for e in MANUAL[p]]
STEPS = [(e, i, s) for e in ENTRIES for i, s in enumerate(e["steps"], 1)]
# tools.yaml 에 적지 않는 명령: 기기 연결, 이 도구, 운영체제에 들어 있는 명령
BASE_COMMANDS = {"adb", "xraygun", "cd", "mkdir", "tar", "python", "grep", "ssh", "scp", "log"}
CODE_START = re.compile(r"Java\.perform|Process\.attachModuleObserver|Interceptor\.attach|const |target:|\{\"interaction\"|PRAGMA ")


def raw(name: str) -> str:
    return DATA.joinpath(name).read_text(encoding="utf-8")


def tone_errors(text: str, prose: bool = True) -> bool:
    """prose=False: 명령과 코드 (느낌표, => 는 문법이므로 허용)."""
    found = any(rule.search(text) for rule in (EMOJI, POLITE, FORBIDDEN_WORDS, FORBIDDEN_ARROWS))
    return found or bool(PROSE_MARKS.search(text) if prose else HANGUL.search(text) and PROSE_TILDE.search(text))


def item_texts(entry: dict) -> list[tuple[str, str]]:
    out = [(k, v) for k, v in entry.items() if isinstance(v, str)]
    return out + [(f"{k}[{i}]", v) for k in ("attack", "fix") for i, v in enumerate(entry[k])]


def commands(step: dict) -> list[str]:
    """붙여 넣는 명령의 줄 목록. 스크립트, 설정 파일, SQL 은 제외."""
    cmd = step["cmd"]
    return [] if not cmd or CODE_START.match(cmd) else [line for line in cmd.splitlines() if line.strip()]


def name(entry: dict, number: int) -> str:
    return f"{entry['id']} {number}단계"


class UniqueKeys(yaml.SafeLoader):
    """같은 이름이 두 번 나오면 뒤의 값이 앞의 값을 조용히 덮어쓰므로 오류로 처리."""

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(k, deep=True) for k, _v in node.value]
        dup = {k for k in keys if keys.count(k) > 1}
        if dup:
            raise yaml.constructor.ConstructorError(None, None, f"중복된 이름: {sorted(dup)}", node.start_mark)
        return super().construct_mapping(node, deep)


# --------------------------------------------------------------- 항목 설명

def test_every_checklist_item_has_an_explanation_in_the_matching_file():
    assert len(ITEMS) == 98 and sum(len(ids) for ids in PARTS.values()) == 98
    for part, ids in PARTS.items():
        assert DATA.joinpath("items", part).is_file(), f"items/{part} 없음"
        written = yaml.load(raw(f"items/{part}"), Loader=UniqueKeys)          # noqa: S506
        assert set(written) == set(ids), f"items/{part}: {sorted(set(written) ^ set(ids))}"
    for platform in PLATFORMS:
        assert set(K.all_items(platform)) == set(ITEMS)


def test_item_fields_have_the_right_type_and_fit_the_screen():
    errors = []
    for platform in PLATFORMS:
        for item_id, entry in K.all_items(platform).items():
            where = f"{item_id} ({platform})"
            unknown = set(entry) - set(K.ITEM_FIELDS) - {"code"}
            if unknown:
                errors.append(f"{where}: 모르는 값 {sorted(unknown)}")
            errors += [f"{where}: {k} {len(entry[k])}자 > {n}" for k, n in ITEM_LIMITS.items() if len(entry[k]) > n]
            errors += [f"{where}: {k} {len(entry[k])}개" for k, (low, high) in LIST_SIZES.items() if not low <= len(entry[k]) <= high]
            errors += [f"{where}: {k} 에 글자가 아닌 값" for k in ("attack", "fix", "cwe")
                       if not all(isinstance(v, str) and v.strip() for v in entry[k])]
            if entry["ease"] not in (1, 2, 3):
                errors.append(f"{where}: ease {entry['ease']}")
            errors += [f"{where}: cwe {c}" for c in entry["cwe"] if not re.fullmatch(r"CWE-\d{1,4}", str(c))]
            code = entry["code"]
            if code is not None and set(code) != {"lang", "bad", "good"}:
                errors.append(f"{where}: code {sorted(code)}")
    assert not errors, "\n".join(errors)


def test_item_text_follows_the_writing_rules():
    errors = []
    for platform in PLATFORMS:
        for item_id, entry in K.all_items(platform).items():
            errors += [f"{item_id} ({platform}) {field}: {text[:80]!r}" for field, text in item_texts(entry)
                       if tone_errors(text) or DEMO_NAMES.search(text)]
            code = entry["code"] or {}
            errors += [f"{item_id} ({platform}) code.{k}" for k in ("bad", "good") if tone_errors(code.get(k, ""), prose=False)]
    assert not errors, "\n".join(errors)


# --------------------------------------------------------------- [수동] 저장소 안내

def test_manual_entries_are_complete_and_refer_to_things_that_exist():
    tools = yaml.load(raw("tools.yaml"), Loader=UniqueKeys)                   # noqa: S506
    written = yaml.load(raw("manual_stores.yaml"), Loader=UniqueKeys)         # noqa: S506
    allowed = set(K.MANUAL_FIELDS) | set(K.MANUAL_OPTIONAL)
    assert len(written) == len(ENTRIES) and LINKED_IDS <= {e["id"] for e in ENTRIES}
    errors = [f"{e['id']}: 모르는 값 {sorted(set(e) - allowed)}" for e in written if set(e) - allowed]
    errors += [f"{e['id']}: 단계의 모르는 값" for e in written for s in e["steps"] if set(s) - {"text", "cmd"}]
    for e in ENTRIES:
        platform = e["platform"]
        if not e["id"].startswith({"android": "and-", "ios": "ios-"}[platform]):
            errors.append(f"{e['id']}: 이름과 플랫폼 불일치")
        if len(e["short"]) > 14:
            errors.append(f"{e['id']}: short {len(e['short'])}자")
        if e["store"] is not None and e["store"] not in STORE_IDS[platform]:
            errors.append(f"{e['id']}: 없는 저장소 {e['store']}")
        if not e["items"] or not e["paths"] or not e["steps"]:
            errors.append(f"{e['id']}: items, paths, steps 중 빈 목록")
        errors += [f"{e['id']}: 없는 항목 {i}" for i in e["items"] if i not in ITEMS or platform not in ITEMS[i].platform]
        errors += [f"{e['id']}: tools.yaml 에 없는 도구 {t}" for t in e["tools"] if t not in tools]
        if bool(e["only"]) and (e["only"] not in K.ONLY or not e["when"]):
            errors.append(f"{e['id']}: only 는 정해진 값이어야 하고 when 문장이 함께 필요")
        if e["go"] not in ("", "memory"):
            errors.append(f"{e['id']}: go {e['go']}")
    assert not errors, "\n".join(errors)
    unused = set(tools) - {t for e in ENTRIES for t in e["tools"]}
    assert not unused, f"어느 안내도 쓰지 않는 도구: {sorted(unused)}"
    for platform in PLATFORMS:                                                # 구조상 볼 수 없는 곳이 먼저, 짧은 이름은 겹치지 않음
        groups = [e["group"] for e in MANUAL[platform]]
        assert groups == sorted(groups) and set(groups) == {"blocked", "pending"}
        shorts = [e["short"] for e in MANUAL[platform]]
        assert len(shorts) == len(set(shorts))


def test_manual_text_follows_the_writing_rules():
    errors = []
    for e in ENTRIES:
        prose = [e["name"], e["short"], e["why"], e["bad"], e["good"], e["maybe"], e["when"], *(s["text"] for s in e["steps"])]
        # PRAGMA key = "x'…'"; 처럼 문장 안에 적은 입력값은 그대로 검사한다 (느낌표, 화살표가 필요 없음)
        errors += [f"{e['id']}: {t[:80]!r}" for t in prose if tone_errors(t) or DEMO_NAMES.search(t)]
        errors += [f"{e['id']}: {t[:80]!r}" for t in [*e["paths"], *(s["cmd"] for s in e["steps"])]
                   if tone_errors(t, prose=False) or DEMO_NAMES.search(t)]
    for tool in K.manual_tools():
        errors += [f"{tool['name']}: {tool[k]}" for k in ("install", "use") if tone_errors(tool[k])]
    assert not errors, "\n".join(errors)


def test_manual_criteria_are_written_for_each_entry():
    """같은 판정 문장을 여러 안내에 돌려쓰지 않는다 (플랫폼 사이의 같은 저장소는 예외)."""
    for platform in PLATFORMS:
        for key in ("bad", "good", "why"):
            values = [e[key] for e in MANUAL[platform]]
            assert len(values) == len(set(values)), f"{platform} {key}: {[v for v in values if values.count(v) > 1]}"


def test_guides_name_each_other_by_the_label_on_the_screen():
    """다른 안내로 넘기는 문장('…' 안내)은 목록에 보이는 이름을 그대로 쓴다."""
    seen = [(e, ref) for e, _i, s in STEPS for ref in re.findall(r"'([^']+)' 안내", s["text"])]
    assert seen
    for e, ref in seen:
        assert ref in {x["short"] for x in MANUAL[e["platform"]]}, f"{e['id']}: {ref}"


def test_commands_use_listed_tools():
    probes = {exe: tool for tool, info in yaml.safe_load(raw("tools.yaml")).items() for exe in info["probe"]}
    errors = []
    for e, i, s in STEPS:
        for line in commands(s):
            exe = line.split()[0]
            if exe not in BASE_COMMANDS and probes.get(exe) not in e["tools"]:
                errors.append(f"{name(e, i)}: tools 에 없는 명령 {exe}")
        if CODE_START.match(s["cmd"]) and not re.search(r"저장|추가|입력|넣고", s["text"]):
            errors.append(f"{name(e, i)}: 코드나 설정을 어디에 넣는지 안내 누락")
    assert not errors, "\n".join(errors)


def test_xraygun_commands_parse_with_the_current_command_line():
    """해석만 하고 실행하지 않는다. 후킹 스크립트와 점검 항목 이름도 실제로 있는지 확인."""
    parser, seen = build_parser(), 0
    builtin = resources.files("xraygun") / "hooks" / "builtin"
    for e, i, s in STEPS:
        for line in commands(s):
            if not line.startswith("xraygun "):
                continue
            seen += 1
            try:
                args = parser.parse_args(shlex.split(line)[1:])
            except SystemExit:
                pytest.fail(f"{name(e, i)}: 해석할 수 없는 명령 {line}")
            if args.command == "hooks":
                script = shlex.split(line)[shlex.split(line).index("--script") + 1]
                assert (builtin / f"{script}.js").is_file() and script.endswith("_" + e["platform"]), f"{name(e, i)}: {script}"
            if args.command == "run":
                assert set(shlex.split(line)[2:]) <= set(ITEMS), f"{name(e, i)}: {line}"
            assert not (args.command == "pull" and e["platform"] == "ios"), f"{name(e, i)}: pull 은 Android 전용"
    assert seen > 30


def test_steps_say_what_they_need():
    """루팅, 탈옥, 셸 종류가 필요한 단계는 문장에 적는다."""
    errors = []
    for e, i, s in STEPS:
        text, cmd = s["text"], "\n".join(commands(s))
        where = name(e, i)
        if "su -c" in cmd and "루팅" not in text:
            errors.append(f"{where}: 루팅 필요 안내 누락")
        if re.search(r"^(ssh|scp) ", cmd, re.M) and "탈옥" not in text:
            errors.append(f"{where}: 탈옥 필요 안내 누락")
        if re.search(r"^(frida|objection -n) ", cmd, re.M) and not re.search("루팅|탈옥", text):
            errors.append(f"{where}: 루팅 또는 탈옥 필요 안내 누락")
        if e["platform"] == "ios" and re.search(r"^xraygun (dump|hooks) ", cmd, re.M) and "탈옥" not in text:
            errors.append(f"{where}: 탈옥 필요 안내 누락")
        if e["platform"] == "android" and re.search(r"^xraygun (dump memory|hooks) ", cmd, re.M) and "루팅" not in text:
            errors.append(f"{where}: 루팅 필요 안내 누락")                       # dump files 는 run-as 로도 읽는다
        if re.search(r" [<>] \S+$", cmd, re.M) and "Git Bash" not in text:
            errors.append(f"{where}: PowerShell 5.1 에서 깨지는 리디렉션 안내 누락")
        if re.search(r"^grep ", cmd, re.M) and "Git Bash" not in text:
            errors.append(f"{where}: PC 의 grep 은 Git Bash 에서 실행한다는 안내 누락")
        if re.search(r'^adb pull "?/', cmd, re.M) and "Git Bash" not in text:
            errors.append(f"{where}: Git Bash 의 경로 변환 안내 누락")
    assert not errors, "\n".join(errors)


@pytest.mark.parametrize("change, undo", [
    (r"^adb uninstall ", r"앱 데이터가 모두 삭제|데이터가 모두 삭제"),
    (r"^adb shell bmgr transport com\.android", r"되돌림"),
    (r"^ *user: ", r"추가한 줄 삭제"),
    (r"backup2 encryption on", r"백업 암호 해제"),
    (r"touch /data/local/tmp/ref", r"빈 파일 삭제"),
])
def test_steps_that_change_something_say_how_to_undo_it(change, undo):
    changed = [e for e in ENTRIES if any(re.search(change, s["cmd"], re.M) for s in e["steps"])]
    assert changed, change
    for e in changed:
        assert re.search(undo, " ".join(s["text"] for s in e["steps"])), e["id"]


def test_device_changes_are_limited_to_the_reviewed_ones():
    """기기나 앱을 바꾸는 명령은 되돌리는 방법을 확인한 것만 쓴다."""
    changing = re.compile(r"\b(pm clear|settings put|setprop|adb root|remount|rm -r|--erase|setenforce|pm grant|appops set)\b|--erase")
    errors = [f"{name(e, i)}: {s['cmd'][:80]}" for e, i, s in STEPS if changing.search(s["cmd"])]
    assert not errors, "\n".join(errors)


# --------------------------------------------------------------- 로더

def test_package_name_is_filled_in():
    assert any(PKG in s["cmd"] for _e, _i, s in STEPS) and any(PKG in p for e in ENTRIES for p in e["paths"])
    for platform, unknown in (("android", "<패키지 이름>"), ("ios", "<번들 ID>")):
        empty = K.manual_stores(platform)
        assert "{pkg}" not in str(empty) + str(MANUAL[platform]) and unknown in str(empty)
    assert [e["id"] for e in K.manual_stores("android")] == [e["id"] for e in MANUAL["android"]]
    assert K.manual_stores("windows") == []


def test_optional_values_are_always_present():
    for e in ENTRIES:
        assert set(K.MANUAL_OPTIONAL) <= set(e) and all(set(s) == {"text", "cmd"} for s in e["steps"])


def test_callers_cannot_change_the_loaded_text():
    first = K.manual_stores("android", PKG)
    first[0]["steps"][0]["text"] = "바뀐 값"
    first[0]["items"].clear()
    assert K.manual_stores("android", PKG)[0] == MANUAL["android"][0]


def test_tools_report_whether_they_are_installed(monkeypatch):
    monkeypatch.setattr(K.shutil, "which", lambda exe: "C:/tools/jadx.bat" if exe == "jadx" else None)
    tools = {t["name"]: t for t in K.manual_tools()}
    assert list(tools) == list(yaml.safe_load(raw("tools.yaml")))
    assert tools["jadx"]["found"] and tools["jadx"]["path"] == "C:/tools/jadx.bat"          # 두 번째 이름으로 찾음
    assert not tools["frida"]["found"] and tools["frida"]["path"] is None
    assert set(tools["frida"]) == {"name", "install", "use", "found", "path"}


SAMPLE = """
TEST-01:
  title_fail: 가
  title_review: 나
  risk: 다
  what: 라
  why: 마
  attack: [하나, 둘]
  impact: 바
  fix: [고침]
  retest: 사
  basis: 아
  ease: 2
  cwe: []
  code: {android: {lang: java, bad: a, good: b}}
  ios: {attack: [셋, 넷], risk: 자}
"""


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """임시 폴더의 파일을 읽는 로더. 끝나면 원래 파일을 다시 읽도록 비운다."""
    caches = (K._items, K._manual, K._tools)
    (tmp_path / "items").mkdir()
    (tmp_path / "items" / "01.yaml").write_text(SAMPLE, encoding="utf-8")
    monkeypatch.setattr(K.resources, "files", lambda _name: tmp_path)
    for c in caches:
        c.cache_clear()
    yield tmp_path
    for c in caches:
        c.cache_clear()


def test_ios_values_replace_the_common_ones(folder):
    android, ios = K.explain("TEST-01", "android"), K.explain("TEST-01", "ios")
    assert android["attack"] == ["하나", "둘"] and android["risk"] == "다" and android["code"] == {"lang": "java", "bad": "a", "good": "b"}
    assert ios["attack"] == ["셋", "넷"] and ios["risk"] == "자" and ios["what"] == "라" and ios["code"] is None
    assert "ios" not in android and "ios" not in ios
    ios["attack"].append("다섯")
    assert K.explain("TEST-01", "ios")["attack"] == ["셋", "넷"]
    assert K.explain("NOPE-01", "android") is None


@pytest.mark.parametrize("path, text, message", [
    ("items/01.yaml", "TEST-01: [", "items/01.yaml"),
    ("items/01.yaml", "- 목록", "items/01.yaml"),
    ("items/01.yaml", SAMPLE.replace("  risk: 다\n", ""), "TEST-01: risk 값 누락"),
    ("items/01.yaml", SAMPLE.replace("fix: [고침]", "fix: 고침"), "TEST-01: fix 형식 오류"),
    ("items/01.yaml", SAMPLE.replace("ios: {", "ios: {code: 1, "), "ios 에서 바꿀 수 없는 값 code"),
    ("items/02.yaml", SAMPLE, "items/02.yaml: TEST-01: 같은 항목이 두 번"),
])
def test_broken_item_file_is_named_in_the_error(folder, path, text, message):
    (folder / path).write_text(text, encoding="utf-8")
    with pytest.raises(K.KnowledgeError, match=re.escape(message)):
        K.explain("TEST-01", "android")


def test_broken_manual_and_tool_files_are_named_in_the_error(folder):
    with pytest.raises(K.KnowledgeError, match="manual_stores.yaml"):         # 파일 없음
        K.manual_stores("android")
    good = yaml.safe_load(raw_file("manual_stores.yaml"))[0]
    for change, message in (({"why": None}, "and-keystore-key: why 값 누락"), ({"group": "x"}, "group 은 blocked 또는 pending"),
                            ({"steps": [{"cmd": "adb"}]}, "steps: text 값 누락")):
        (folder / "manual_stores.yaml").write_text(yaml.safe_dump([{**good, **change}], allow_unicode=True), encoding="utf-8")
        with pytest.raises(K.KnowledgeError, match=re.escape(message)):
            K.manual_stores("android")
    (folder / "manual_stores.yaml").write_text(yaml.safe_dump([good, good], allow_unicode=True), encoding="utf-8")
    with pytest.raises(K.KnowledgeError, match="두 번 정의됨"):
        K.manual_stores("android")
    (folder / "tools.yaml").write_text("frida: {install: x, use: y}", encoding="utf-8")
    with pytest.raises(K.KnowledgeError, match="tools.yaml: frida: probe 값 누락"):
        K.manual_tools()


def raw_file(name_: str) -> str:
    """로더를 거치지 않고 저장소의 파일을 읽음 (임시 폴더로 바꾼 동안 사용)."""
    return (ROOT / "xraygun" / "knowledge" / name_).read_text(encoding="utf-8")
