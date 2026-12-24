"""OWASP MASWE / MASTG 표준 인덱스 조회 (패키지에 포함된 JSON 인덱스 사용)."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any, Iterable

MAS_SITE = "https://mas.owasp.org"
MASVS_URL = MAS_SITE + "/MASVS/controls/{id}/"
MTOP10_TITLES = {
    "M1": "Improper Credential Usage",
    "M2": "Inadequate Supply Chain Security",
    "M3": "Insecure Authentication/Authorization",
    "M4": "Insufficient Input/Output Validation",
    "M5": "Insecure Communication",
    "M6": "Inadequate Privacy Controls",
    "M7": "Insufficient Binary Protections",
    "M8": "Security Misconfiguration",
    "M9": "Insecure Data Storage",
    "M10": "Insufficient Cryptography",
}
MTOP10_URL = "https://owasp.org/www-project-mobile-top-10/2023-risks/m{n}-{slug}.html"
MTOP10_SLUGS = {
    "M1": "improper-credential-usage", "M2": "inadequate-supply-chain-security",
    "M3": "insecure-authentication-authorization", "M4": "insufficient-input-output-validation",
    "M5": "insecure-communication", "M6": "inadequate-privacy-controls",
    "M7": "insufficient-binary-protection", "M8": "security-misconfiguration",
    "M9": "insecure-data-storage", "M10": "insufficient-cryptography",
}


def _load(name: str) -> list[dict[str, Any]]:
    p = resources.files("xraygun") / "standards" / name
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


@lru_cache(maxsize=None)
def maswe_index() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for w in _load("maswe.json"):
        wid = str(w.get("id") or "").upper()
        if not wid:
            continue
        out[wid] = {
            "id": wid, "title": w.get("title") or wid, "category": w.get("category"),
            "platform": w.get("platform") or [], "profiles": w.get("profiles") or [],
            "masvs": (w.get("mappings") or {}).get("masvs-v2") or [],
            "cwe": (w.get("mappings") or {}).get("cwe") or [],
            "requirement": w.get("requirement") or "", "threat": w.get("threat") or "",
            "url": f"{MAS_SITE}/MASWE/{w.get('category')}/{wid}/",
        }
    return out


@lru_cache(maxsize=None)
def mastg_index() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for t in _load("mastg_tests.json"):
        tid = str(t.get("id") or "").upper()
        if not tid:
            continue
        path = str(t.get("path") or "")
        out[tid] = {
            "id": tid, "title": t.get("title") or tid, "platform": t.get("platform"),
            "type": t.get("type") or [], "maswe": t.get("maswe") or [], "status": t.get("status"),
            "covered_by": t.get("covered_by") or [], "version": "v2" if t.get("source") == "tests-beta" else "v1",
            "url": f"{MAS_SITE}/MASTG/{path[:-3] if path.endswith('.md') else path}/",
        }
    return out


def lookup(ref: str) -> dict[str, Any] | None:
    """MASWE-xxxx / MASTG-TEST-xxxx / MASVS-xxx-n / M1..M10 참조 정보."""
    r = ref.strip().upper()
    if r.startswith("MASWE-"):
        return maswe_index().get(r)
    if r.startswith("MASTG-TEST-"):
        return mastg_index().get(r)
    if r.startswith("MASVS-"):
        return {"id": r, "title": r, "url": MASVS_URL.format(id=r)}
    if r in MTOP10_TITLES:
        n = r[1:]
        return {"id": r, "title": MTOP10_TITLES[r], "url": MTOP10_URL.format(n=n, slug=MTOP10_SLUGS[r])}
    return None


def referenced_standards(items: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """체크리스트 항목들이 참조하는 표준 ID 의 제목/URL 맵 (스냅샷에 포함)."""
    refs: set[str] = set()
    for it in items:
        refs.update(getattr(it, "maswe", []) or [])
        refs.update(getattr(it, "mastg", []) or [])
        refs.update(getattr(it, "mtop10", []) or [])
        if getattr(it, "masvs", ""):
            refs.add(it.masvs)
    out: dict[str, dict[str, Any]] = {}
    for r in sorted(refs):
        info = lookup(r)
        if info:
            out[r] = {"title": info["title"], "url": info["url"]}
    return out
