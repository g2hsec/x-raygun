"""공개 문서(README, docs/guide)의 검사: 한국어판과 영어판의 짜임과 명령이 같은지, 링크와 제목 자리가 있는지, 적은 명령이 실제 명령인지, 문체와 수치."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
import yaml

from tests.test_checklist_patterns import _cli_tree, unknown_cli_words
from tests.test_core_tone import EMOJI, FORBIDDEN_ARROWS, FORBIDDEN_WORDS, POLITE

KO, EN = ROOT / "docs" / "guide" / "ko", ROOT / "docs" / "guide" / "en"
CHAPTERS = ("README", "install", "devices", "configuration", "usage", "commands", "hooks", "traffic", "dump", "verdicts", "checks", "extending", "reports", "security", "development")
PAIRS = {"readme": (ROOT / "README.md", ROOT / "README.en.md"), **{name: (KO / f"{name}.md", EN / f"{name}.md") for name in CHAPTERS}}
OTHERS = [p for p in (ROOT / "CONTRIBUTING.md", ROOT / "SECURITY.md", ROOT / "docs" / "SPEC.md", ROOT / "docs" / "HOOKS.md", ROOT / "docs" / "CHECKLIST.md",
                      *ROOT.glob("contrib/*/README.md")) if p.is_file()]
FENCE = re.compile(r"^\s*```(\w*)\s*$")
HANGUL = re.compile(r"[가-힣]")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def split(text: str) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """(코드 블록 밖의 줄, [(언어, 코드 블록의 줄)])."""
    prose, blocks, inside = [], [], False
    for line in text.splitlines():
        if m := FENCE.match(line):
            inside = not inside
            if inside:
                blocks.append((m[1], []))
        elif inside:
            blocks[-1][1].append(line.rstrip())
        else:
            prose.append(line)
    assert not inside, "닫지 않은 코드 블록"
    return prose, blocks


def headings(text: str) -> list[tuple[int, str]]:
    return [(len(m[1]), m[2].strip()) for line in split(text)[0] if (m := re.match(r"(#{1,6}) (.+)", line))]


def anchors(text: str) -> set[str]:
    """GitHub 가 제목에 붙이는 이름."""
    seen: dict[str, int] = {}
    out = set(re.findall(r'<a (?:id|name)="([^"]+)"', text))
    for _level, title in headings(text):
        plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", plain.lower()).replace(" ", "-")
        out.add(slug if slug not in seen else f"{slug}-{seen[slug]}")
        seen[slug] = seen.get(slug, 0) + 1
    return out


def commands(lines: list[str]) -> list[str]:
    """주석을 뺀 명령 줄. 주석과 출력 예시는 언어마다 다를 수 있다."""
    return [re.sub(r"\s+#.*", "", line).strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


@pytest.mark.parametrize("name", PAIRS)
def test_both_languages_have_the_same_structure_and_commands(name):
    ko, en = (read(p) for p in PAIRS[name])
    assert [level for level, _title in headings(ko)] == [level for level, _title in headings(en)]
    (ko_lines, ko_blocks), (en_lines, en_blocks) = split(ko), split(en)
    assert [lang for lang, _lines in ko_blocks] == [lang for lang, _lines in en_blocks]
    for (lang, a), (_lang, b) in zip(ko_blocks, en_blocks):
        if lang in ("bash", "powershell", "sh", "python", "js", "json"):
            assert commands(a) == commands(b), lang
        elif lang in ("yaml", "yml"):
            assert yaml.safe_load("\n".join(a)) == yaml.safe_load("\n".join(b))
    assert sum(line.startswith("|") for line in ko_lines) == sum(line.startswith("|") for line in en_lines), "표의 줄 수"


@pytest.mark.parametrize("path", [p for pair in PAIRS.values() for p in pair] + OTHERS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_relative_links_and_their_headings_exist(path):
    text, bad = "\n".join(split(read(path))[0]), []
    for target in re.findall(r"\]\(([^)\s]+)\)", re.sub(r"`[^`\n]*`", "", text)):
        if re.match(r"[a-z]+:", target):
            continue
        rel, _, anchor = target.partition("#")
        there = (path.parent / rel).resolve() if rel else path
        if not there.exists() or anchor and there.suffix == ".md" and anchor not in anchors(read(there)):
            bad.append(target)
    assert bad == []


@pytest.mark.parametrize("name", PAIRS)
def test_documented_commands_exist(name):
    tree, bad = _cli_tree(), []
    for path in PAIRS[name]:
        lines, blocks = split(read(path))
        said = re.findall(r"`(xraygun [^`\n]+)`", "\n".join(lines))
        said += [re.sub(r"^\$\s+", "", line.strip()).split(" #")[0] for _lang, block in blocks for line in block if re.match(r"\s*(?:\$ )?xraygun ", line)]
        bad += [(path.name, command, words) for command in said if (words := unknown_cli_words(command, tree))]
    assert bad == []


@pytest.mark.parametrize("name", PAIRS)
def test_korean_text_follows_the_writing_rules(name):
    bad = []
    for line in split(read(PAIRS[name][0]))[0]:
        plain = re.sub(r"`[^`]*`|\]\([^)]*\)", "", line)
        if POLITE.search(line) or EMOJI.search(line) or FORBIDDEN_WORDS.search(line) or FORBIDDEN_ARROWS.search(line) or "—" in plain \
                or re.search(r"\d\s*~\s*\d|[가-힣]\s*~|~\s*[가-힣]", plain) or re.search(r"\bP1[1-4]\b|(?:수정|고치기) 전|리뷰 수정", plain):
            bad.append(line.strip()[:120])
    assert bad == []


@pytest.mark.parametrize("name", PAIRS)
def test_english_text_is_english(name):
    """화면의 한국어 이름은 `저장소` 처럼 코드로 적고 뜻을 함께 쓴다."""
    lines = split(read(PAIRS[name][1]))[0]
    bad = [line.strip()[:120] for line in lines if HANGUL.search(re.sub(r"`[^`]*`|\[한국어\]|\]\([^)]*\)", "", line)) or EMOJI.search(line)]
    assert bad == []


def test_every_chapter_is_listed_in_the_guide_index():
    for folder in (KO, EN):
        listed = set(re.findall(r"\]\((\w+)\.md\)", read(folder / "README.md")))
        assert listed >= set(CHAPTERS) - {"README"}
        assert {p.stem for p in folder.glob("*.md")} == set(CHAPTERS)
