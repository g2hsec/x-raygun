"""자료를 한 줄 글로 바꾸는 함수. 화면과 무관하므로 그림 없이 시험할 수 있다.

로그, 후킹 이벤트, 플로우, 점검 환경, 점검 결과 data 의 표기가 여기에 있다.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from rich.cells import cell_len

from ..models import escape_controls
from ..report import ATTRIBUTION_KO, CA_TRUST_KO, HOOK_STATE_KO, KIND_KO, PIN_KIND_KO, hook_empty_text, parse_iso, session_markers_text
from .theme import INK, INK2, INK3, LEVEL
from .widgets import Line, seg

HISTORY_KIND_KO: dict[str, str] = {"auto": "자동 판정", "manual": "수동 판정", "confirm": "판정 확정", "note": "비고", "pin": "증적 지정"}
HOOK_KIND_KO: dict[str, str] = {"hello": "시작", "evidence": "증적", "finding": "판정", "verdict": "판정(항목)", "log": "로그", "file": "파일", "progress": "진행"}
LEVEL_KO: dict[str, str] = {"info": "정보", "ok": "양호", "warn": "주의", "fail": "취약", "error": "오류"}
INPUT_KEYS = ("source_dir", "manifest", "apk", "ipa", "app_dir")         # 정적 분석에 쓰는 target 의 경로
DATA_LIST_LIMIT = 6           # 점검 결과 data 목록 값의 표시 개수 (나머지는 '외 N건')
DATA_LINE_LIMIT = 160         # 점검 결과 data 한 줄의 폭
DATA_LONG_PART = 48           # 이보다 넓은 data 항목(긴 경로)은 줄 끝으로
OBSERVATION_LIMIT = 10        # 항목 내용에 보이는 후킹 관찰과 트래픽 줄 수
ARGS_LIMIT = 4                # 후킹 이벤트 줄의 인자 수
LINE_LIMIT = 2000             # 후킹, 트래픽 한 줄의 글자 수


def clip(text: Any, limit: int) -> str:
    """빈칸을 정리하고 제어 문자를 표기로 바꾼 뒤 limit 글자를 넘으면 줄임."""
    s = escape_controls(" ".join(str(text or "").split()))
    return s if len(s) <= limit else s[: max(1, limit - 1)] + "…"


def clip_cells(text: Any, w: int) -> str:
    """clip 과 같으나 화면 폭(한글 2칸) 기준."""
    s = escape_controls(" ".join(str(text or "").split()))
    if cell_len(s) <= w:
        return s
    out = ""
    for ch in s:
        if cell_len(out + ch) > w - 1:
            break
        out += ch
    return out + "…"


def toward(word: str) -> str:
    """받침에 맞춘 '로' 또는 '으로' (판정 이름 뒤에 붙임)."""
    code = ord(word[-1]) - 0xAC00 if word else -1
    return word + ("으로" if 0 <= code < 11172 and code % 28 not in (0, 8) else "로")


# ---------------------------------------------------------------- 시각
def ts_sort_key(ts: Any) -> float:
    """ISO 8601 시각의 정렬 값(epoch 초). 읽을 수 없으면 0 이라 목록 앞에 놓인다."""
    if ts is None or ts == "":
        return 0.0
    return parse_iso(str(ts)) or 0.0


def latest_check(state: Any) -> str | None:
    """마지막 점검 시각: 판정이 바뀐 시각(updated_at)과 자동 점검이 돈 시각(evaluated_at) 가운데 나중 것. 결과가 같으면 updated_at 이 그대로라
    주기 점검이 도는지는 evaluated_at 으로만 알 수 있다."""
    stamps = [str(v) for v in (state.get("updated_at"), state.get("evaluated_at")) if v] if isinstance(state, dict) else []
    return max(stamps, key=lambda s: (ts_sort_key(s), s)) if stamps else None


def stamp(ts: Any, seconds: bool = True) -> str:
    """ISO 8601 → 2026-12-29 09:09:23. 읽을 수 없는 글은 그대로."""
    text = str(ts or "")
    return f"{text[:10]} {text[11:19 if seconds else 16]}" if len(text) >= 19 and text[10] == "T" else text or "-"


def hms(ts: Any) -> str:
    """로그의 ISO 시각에서 시:분:초만."""
    text = str(ts or "")
    return text[11:19] if len(text) >= 19 and text[10] == "T" else text or "-"


def hms_epoch(ts: Any) -> str:
    """epoch 밀리초(후킹) 또는 초(플로우) → 시:분:초."""
    try:
        t = float(ts)
        return datetime.fromtimestamp(t / 1000 if t > 1e11 else t).strftime("%H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return "--:--:--"


# ---------------------------------------------------------------- 점검 환경
def environment_line(env: Any) -> str:
    """기기: Android 는 모델, 버전, SDK, 빌드 유형. iOS 는 기기 유형과 버전. 그 밖에는 점검이 적은 요약."""
    if not isinstance(env, dict):
        return ""
    props = env.get("props")
    if isinstance(props, dict) and props:
        release, sdk = props.get("ro.build.version.release"), props.get("ro.build.version.sdk")
        parts = [props.get("ro.product.model"), f"Android {release}" if release else None, f"SDK {sdk}" if sdk else None, props.get("ro.build.type")]
        if any(parts):
            return ", ".join(str(x) for x in parts if x)
    device = env.get("device")
    if isinstance(device, dict) and device:
        version = device.get("ProductVersion")
        parts = [device.get("ProductType"), f"iOS {version}" if version else None]
        if any(parts):
            return ", ".join(str(x) for x in parts if x)
    return str(env.get("summary") or "")


def artifact_line(art: Any) -> str:
    """점검한 앱 파일: 파일 이름, 버전, sha256 앞 12자."""
    if not isinstance(art, dict):
        return ""
    sha = str(art.get("sha256") or "")[:12]
    parts = (str(art.get("name") or art.get("path") or ""), f"v{art['version']}" if art.get("version") else "", f"sha256 {sha}" if sha else "")
    return ", ".join(x for x in parts if x)


def number(x: Any) -> int:
    """서버 값의 정수. 비었거나 다른 형식이면 0."""
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def hook_event_total(counts: Any) -> int:
    """받은 이벤트 수. 형식이 틀렸거나 버린 메시지의 수는 빼고 센다."""
    return sum(number(counts.get(k)) for k in HOOK_KIND_KO) if isinstance(counts, dict) else 0


def hook_state(hooks: Any) -> str:
    state = str((hooks or {}).get("state") or "idle")
    return str((hooks or {}).get("state_ko") or HOOK_STATE_KO.get(state, state))


def hook_scripts(hooks: Any) -> tuple[int, int]:
    """적용된 스크립트 수와 전체 수."""
    scripts = [s for s in ((hooks or {}).get("scripts") or []) if isinstance(s, dict)]
    return sum(s.get("state") == "loaded" for s in scripts), len(scripts)


def hooks_line(hooks: Any) -> str:
    """후킹: 상태, pid, 적용된 스크립트 수, 이벤트 수. 서비스가 없으면 ''."""
    if not isinstance(hooks, dict) or not hooks:
        return ""
    return f"{hook_state(hooks)}, pid {hooks.get('pid') or '-'}, 스크립트 {hook_scripts(hooks)[0]}개, 이벤트 {hook_event_total(hooks.get('counts'))}건"


def traffic_line(traffic: Any) -> str:
    """트래픽: 요청 수, 캡처 세션, 평문, TLS 실패, CA 신뢰 상태, 세션 표식. 서비스가 없으면 ''.

    CA 는 활성 세션의 값을 먼저 본다: flows 이벤트의 통계에는 세션만 새로 실리므로 처음 받은 ca_trust_ko 를 쓰면 세션을 바꾼 뒤에도 이전 상태가 남는다."""
    if not isinstance(traffic, dict) or not traffic:
        return ""
    active = traffic.get("active_session") if isinstance(traffic.get("active_session"), dict) else {}
    trust = CA_TRUST_KO.get(str(active["ca_trust"]), str(active["ca_trust"])) if active.get("ca_trust") else traffic.get("ca_trust_ko") or CA_TRUST_KO.get("unknown", "미확인")
    markers = session_markers_text(active.get("markers"), sep=", ")
    return (f"요청 {number(traffic.get('flows'))}건, 세션 {active.get('id') or '없음'}, 평문 {number(traffic.get('cleartext'))}건, "
            f"TLS 실패 {number(traffic.get('tls_failed'))}건, CA {trust}" + (f", 표식 {markers}" if markers else ""))


def traffic_warning(traffic: Any) -> str:
    """캡처 세션이 없는데 플로우가 들어올 때 서버가 싣는 안내."""
    return str(traffic.get("warning") or "") if isinstance(traffic, dict) else ""


# ---------------------------------------------------------------- 로그, 후킹 이벤트, 플로우
def log_line(entry: dict[str, Any]) -> Line:
    level = str(entry.get("level") or "info")
    msg, item = str(entry.get("msg") or ""), str(entry.get("item") or "")
    label = LEVEL_KO.get(level, level)
    return [seg(hms(entry.get("ts")) + "  ", INK3), seg(label + " " * max(1, 6 - cell_len(label)), LEVEL.get(level, INK2), "", "b"),
            *([seg(item + "  ", INK, "", "b")] if item and not msg.startswith(item) else []), seg(msg)]


def hook_event_line(event: Any) -> str:
    """후킹 이벤트 한 줄: [시각] 스크립트 종류 함수(인자) → 돌려준 값 [태그] ×횟수 → 항목."""
    if not isinstance(event, dict):
        return ""
    kind = str(event.get("kind") or "evidence")
    if kind == "summary":     # 한 번에 보낼 수 있는 수를 넘은 묶음
        return f"[--:--:--] 후킹 이벤트 {number(event.get('dropped'))}건 생략 (배치 상한)"
    extra = event.get("extra") if isinstance(event.get("extra"), dict) else {}
    if kind in ("finding", "verdict"):
        body = f"{event.get('status') or 'review'} {clip(event.get('summary'), 160)}"
    elif kind == "log":
        body = f"{event.get('level') or 'info'}: {clip(event.get('msg'), 160)}"
    elif kind == "file":
        body = f"{event.get('name') or '-'} ({event.get('mime') or '-'})"
    elif kind == "progress":
        body = str(extra.get("phase") or "-")
    elif kind == "hello":
        body = f"frida {extra.get('fridaVersion') or '-'} pid {extra.get('pid') or '-'}"
    else:
        given = event.get("args") or []
        args = [clip(a, 60) for a in given[:ARGS_LIMIT]] + (["…"] if len(given) > ARGS_LIMIT else [])
        body = f"{event.get('api') or 'send'}({', '.join(args)})" + (f" → {clip(event.get('ret'), 60)}" if event.get("ret") not in (None, "") else "")
    tags = [str(t) for t in (event.get("tags") or [])]
    body += f" [{', '.join(tags[:6])}]" if tags else ""
    count = event.get("count")
    body += f" ×{count}" if isinstance(count, int) and count > 1 else ""
    items = list(dict.fromkeys([*map(str, event.get("items") or []), *([str(event["item"])] if event.get("item") else [])]))
    body += f" → {', '.join(items)}" if items else ""
    return clip(f"[{hms_epoch(event.get('ts'))}] {event.get('script') or '-'} {HOOK_KIND_KO.get(kind, kind)} {body}", LINE_LIMIT)


def flow_line(row: Any) -> str:
    """플로우 한 줄: [시각] 종류 메서드 호스트경로 → 상태 TLS 귀속=수준 [태그]."""
    if not isinstance(row, dict):
        return ""
    kind, status, level = str(row.get("kind") or "http"), row.get("status"), str(row.get("attr") or "weak")
    target = f"{row.get('host') or '-'}{clip(row.get('path') or '', 80)}"
    outcome = str(status) if status is not None else "핸드셰이크 실패" if kind == "tls_failed" or row.get("tls_failed") else "-"
    tls = row.get("tls_version") or ("TLS" if kind in ("tls_ok", "tls_failed") or str(row.get("scheme") or "") == "https" else "평문")
    tags = [str(t) for t in (row.get("tags") or [])]
    return clip(f"[{hms_epoch(row.get('ts'))}] {KIND_KO.get(kind, kind)} {row['method'] + ' ' if row.get('method') else ''}{target} → {outcome} {tls} 귀속={ATTRIBUTION_KO.get(level, level)}"
                + (f" [{', '.join(tags[:5])}]" if tags else ""), LINE_LIMIT)


def plain_flow(row: dict[str, Any]) -> bool:
    """눈에 띄게 보일 플로우: 암호화하지 않았거나 핸드셰이크에 실패함."""
    return bool({"cleartext", "ws_cleartext"} & set(map(str, row.get("tags") or []))) or row.get("kind") == "tls_failed"


def hooks_empty(hooks: Any) -> str:
    return hook_empty_text(hooks).replace("연결 버튼", "후킹 탭의 a 키")


def flows_empty(traffic: Any) -> str:
    return "트래픽 분석 비활성 (traffic.enabled: false)" if traffic is None else "플로우 없음 → 프록시 애드온 연결(xraygun proxy addon-path) 또는 내보내기 파일 가져오기(xraygun flows import)"


# ---------------------------------------------------------------- 점검 항목
def compact_value(x: Any) -> str:
    """점검 결과 data 의 값 하나: 목록은 앞의 몇 개와 '외 N건', 사전은 한 줄 JSON."""
    if isinstance(x, (list, tuple)):
        more = f" 외 {len(x) - DATA_LIST_LIMIT}건" if len(x) > DATA_LIST_LIMIT else ""
        return f"[{', '.join(map(compact_value, x[:DATA_LIST_LIMIT]))}{more}]"
    if isinstance(x, dict):
        return json.dumps(x, ensure_ascii=False, separators=(",", ":"), default=str)
    return "-" if x is None else str(x)


def compact_data(data: Any) -> str:
    """점검 결과 data 를 'key=value, …' 한 줄로. files 는 건수만(경로는 증적 파일 구역), 긴 경로는 줄 끝으로 보내 짧은 건수가 잘리지 않게 한다."""
    if not isinstance(data, dict):
        return ""
    parts = [f"files={len(v)}개" if k == "files" and isinstance(v, (list, tuple)) else f"{k}={compact_value(v)}" for k, v in data.items()]
    return ", ".join(sorted(parts, key=lambda p: cell_len(p) > DATA_LONG_PART))


def results_of(item: dict[str, Any], prefix: str = "") -> list[tuple[str, dict[str, Any]]]:
    """항목의 점검 결과 (이름, 결과)."""
    return [(str(k), r) for k, r in ((item.get("state") or {}).get("results") or {}).items() if isinstance(r, dict) and str(k).startswith(prefix)]


def specs_of(item: dict[str, Any], prefix: str = "") -> list[dict[str, Any]]:
    return [s for s in item.get("checks") or [] if isinstance(s, dict) and str(s.get("name") or "").startswith(prefix)]


def item_files(item: dict[str, Any]) -> list[dict[str, Any]]:
    """항목의 증적 파일 [{check, path}]. 옛 서버는 files 를 싣지 않으므로 점검 결과의 data.files 에서 만든다."""
    files = item.get("files")
    if isinstance(files, list):
        return [f for f in files if isinstance(f, dict) and isinstance(f.get("path"), str)]
    return [{"check": check, "path": path} for check, res in results_of(item) if isinstance(res.get("data"), dict)
            for path in res["data"].get("files") or [] if isinstance(path, str) and path.strip()]


def bound_hook_scripts(item: dict[str, Any], hooks: Any = None) -> set[str]:
    """항목에 연결된 후킹 스크립트: 점검 설정의 scripts, 결과 data 의 scripts, 스크립트가 스스로 적은 항목."""
    names: set[str] = set()
    for spec in specs_of(item, "hook."):
        refs = (spec.get("params") or {}).get("scripts") if isinstance(spec.get("params"), dict) else None
        names.update(str(ref).split(":", 1)[-1] for ref in ([refs] if isinstance(refs, str) else refs or []))
    for _, res in results_of(item, "hook."):
        if isinstance(res.get("data"), dict):
            names.update(map(str, res["data"].get("scripts") or []))
    for script in (hooks or {}).get("scripts") or [] if isinstance(hooks, dict) else []:
        if isinstance(script, dict) and item.get("id") and item["id"] in (script.get("items") or []):
            names.add(str(script.get("name")))
    return names


def item_events(item: dict[str, Any], events: Any, hooks: Any = None) -> list[dict[str, Any]]:
    """항목을 가리키거나 연결된 스크립트가 보낸 최근 후킹 이벤트 (최신순)."""
    iid, scripts, out = str(item.get("id") or ""), bound_hook_scripts(item, hooks), []
    for ev in reversed(list(events or [])):
        if isinstance(ev, dict) and ev.get("kind") != "summary":
            named = {*map(str, ev.get("items") or []), str(ev.get("item") or "")}
            if iid and iid in named or scripts and str(ev.get("script")) in scripts:
                out.append(ev)
                if len(out) >= OBSERVATION_LIMIT:
                    break
    return out


def hook_observation_lines(item: dict[str, Any], events: Any, hooks: Any = None) -> list[str]:
    """후킹 관찰: 최근 이벤트, 없으면 hook.* 결과의 증적 줄 (호출 경로를 적은 들여쓴 줄은 뺀다)."""
    picked = item_events(item, events, hooks)
    if picked:
        return [hook_event_line(ev) for ev in picked]
    out = []
    for name, res in results_of(item, "hook."):
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        label = ", ".join(map(str, data.get("scripts") or [])) or name
        out += [f"[{label}] {line}" for line in map(str, res.get("evidence") or []) if not line.startswith("    ")]
    return out[:OBSERVATION_LIMIT]


def flow_observation_lines(item: dict[str, Any]) -> list[str]:
    """트래픽 관찰: flow.* 결과의 증적 줄 (파일 안내 줄은 뺀다)."""
    return [f"[{name}] {line}" for name, res in results_of(item, "flow.") for line in map(str, res.get("evidence") or []) if not line.startswith("증적 파일:")][:OBSERVATION_LIMIT]


def pin_line(pin: dict[str, Any]) -> str:
    """점검자가 지정한 증적 하나: 종류, 자리, 이름, (메모)."""
    note = clip(pin.get("note"), 80)
    return " ".join(x for x in (PIN_KIND_KO.get(str(pin.get("kind")), str(pin.get("kind") or "-")), clip(pin.get("ref"), 120) or "-", clip(pin.get("label"), 120), f"({note})" if note else "") if x)
