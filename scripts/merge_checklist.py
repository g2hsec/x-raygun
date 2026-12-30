#!/usr/bin/env python3
"""체크리스트 조각(xraygun/checklists/parts/*.yaml)을 하나의 체크리스트 YAML 로 병합한다.

사용법: python scripts/merge_checklist.py [--parts DIR] [--out FILE]
조각 형식:
  group: {id, title, description, masvs: [...]}
  items: [ ... ]
그룹 순서는 MASVS 카테고리 순서(STORAGE, CRYPTO, AUTH, NETWORK, PLATFORM, CODE, RESILIENCE, PRIVACY)로 고정한다.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ORDER = ["STORAGE", "CRYPTO", "AUTH", "NETWORK", "PLATFORM", "CODE", "RESILIENCE", "PRIVACY"]
HEADER = {
    "name": "모바일 앱 취약점 진단 체크리스트 (OWASP MASVS v2.1.0 / MASWE v1.0.0 / MASTG v2.0.0 / Mobile Top 10 2024)",
    "version": "1.0",
    "standards": {
        "masvs": "v2.1.0", "maswe": "v1.0.0", "mastg": "v2.0.0", "mobile_top10": "2024",
        "snapshot_note": "약점과 시험의 색인은 OWASP/maswe main 의 2026-12-08 판, OWASP/mastg master 의 2026-12-21 판(커밋 eecafad)과 대조했다. 시험이 가리키는 약점의 번호는 MASWE v1.0.0 을 따르므로 MASTG v2.0.0 태그의 본문에 적힌 번호와 다를 수 있다.",
        "license_note": "MASVS·MASWE·MASTG 는 OWASP MAS 프로젝트의 저작물(CC BY-SA 4.0)이다. 이 체크리스트는 표준의 ID 와 제목, 내용을 줄여 한국어로 옮긴 글을 담으며 같은 조건(CC BY-SA 4.0)으로 배포한다. 출처와 판은 저장소의 NOTICE 에 있다.",
    },
}


class LiteralDumper(yaml.SafeDumper):
    pass


def _str_presenter(dumper, data):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


LiteralDumper.add_representer(str, _str_presenter)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts", default="xraygun/checklists/parts")
    ap.add_argument("--out", default="xraygun/checklists/mobile_masvs_ko.yaml")
    args = ap.parse_args()
    parts_dir = Path(args.parts)
    groups: dict[str, dict] = {}
    items_by_group: dict[str, list] = {}
    for f in sorted(parts_dir.glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        g = data.get("group") or {}
        gid = str(g.get("id") or f.stem.split("_", 1)[-1]).upper()
        if gid not in ORDER:
            print(f"[warn] {f.name}: 알 수 없는 그룹 {gid}", file=sys.stderr)
        groups[gid] = {"id": gid, "title": g.get("title", gid), "description": g.get("description", ""),
                       "masvs": g.get("masvs", [])}
        items_by_group.setdefault(gid, []).extend(data.get("items") or [])
    out = dict(HEADER)
    out["groups"] = [groups[g] for g in ORDER if g in groups] + [groups[g] for g in groups if g not in ORDER]
    out["items"] = [it for g in ORDER if g in items_by_group for it in items_by_group[g]] + \
                   [it for g in items_by_group if g not in ORDER for it in items_by_group[g]]
    Path(args.out).write_text(yaml.dump(out, Dumper=LiteralDumper, allow_unicode=True, sort_keys=False, width=110),
                              encoding="utf-8")
    print(f"병합 완료: 그룹 {len(out['groups'])}개, 항목 {len(out['items'])}개 → {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
