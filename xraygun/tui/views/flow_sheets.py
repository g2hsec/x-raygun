"""통신 기록 하나의 글: 요청, 응답, 어느 앱이 보냈는지의 근거, 연결, 토큰. 서버와 캡처 세션의 글도 여기서 만든다.

본문은 받은 그대로 보인다. JSON 은 읽기 쉽게 줄만 나누고(값은 바꾸지 않음), 드러난 값은 노란 바탕으로 칠한다.
"""
from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, Callable, Iterable

from ... import exposure
from ...report import ATTRIBUTION_KO, CA_TRUST_KO, ENDED_REASON_KO, HOST_CLASS_KO, IMPORT_KIND_KO, MASK_MODE_KO, PLATFORM_KO, transport_label
from .. import lines
from ..names import flow_tags
from ..theme import ACCENT, FAIL, HEAD, INK, INK2, INK3, REVIEW
from ..widgets import Line, Link, Sheet, exposed, fit, flow, seg, value, width
from .feed import item_rows, pinned, size_text, when

if TYPE_CHECKING:
    from ..app import Shell

TOKENS = re.compile(r'"(?:[^"\\]|\\.)*"?|[{}\[\],:]|[^\s"{}\[\],:]+')
HIT = re.compile(r"\[(.+?)\] ([^:]+): ")                                  # 서버가 찾은 값: "[휴대폰번호] 요청 본문: …"
CLASSES = {"first_party": "앱 회사 서버", "app_static": "앱 회사 서버 (앱 코드에 주소가 있음)", "third_party_sdk": "외부 SDK 서버", "tracker": "추적 서비스", "os_noise": "운영체제 통신",
           "ip_literal": "IP로 직접 접속", "unknown": "분류하지 못함"}
LEVELS = {"exact": "확정", "strong": "가능성 높음", "probable": "가능성 중간", "weak": "가능성 낮음", "excluded": "대상 앱의 통신이 아님"}
METHODS = {"session": "캡처 세션 중에 기록됨", "listener": "대상 앱용 프록시 포트로 들어옴", "client_ip": "USB로 연결한 기기에서 들어옴", "foreground": "그때 앱이 화면에 떠 있었음",
           "ua:app": "User-Agent에 앱 이름이 있음", "sni": "연결 정보에 서버 이름만 있음", "hook_connect": "후킹에서 본 접속과 일치",
           "host_class:first_party": "앱 회사 서버로 접속", "host_class:app_static": "앱 코드에 있는 주소로 접속"}
OWNER = {"app": "대상 앱의 연결", "shared": "대상 앱과 UID를 함께 쓰는 앱의 연결", "other": "다른 앱의 연결, 판단에는 쓰지 않음", "unknown": "어느 앱인지 알 수 없는 UID, 판단에는 쓰지 않음"}
TUNNEL = {"app": "대상 앱만 쓰는 터널", "shared": "다른 앱도 쓰는 터널, 판단에는 쓰지 않음", "other": "대상 앱이 쓰지 않는 터널, 판단에는 쓰지 않음", "unknown": "대상 앱이 정해지지 않음, 판단에는 쓰지 않음"}


def _dict(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


def port_text(row: dict[str, Any]) -> str:
    port = lines.number(row.get("port"))
    return f":{port}" if port and port != {"https": 443, "wss": 443, "http": 80, "ws": 80}.get(str(row.get("scheme") or ""), 443) else ""


def address(row: dict[str, Any]) -> str:
    """목록 줄의 전체 주소. HTTP 가 아닌 연결은 서버와 포트."""
    host = str(row.get("host") or "-")
    return f"{row['scheme']}://{host}{port_text(row)}{row.get('path') or ''}" if row.get("scheme") else f"{host}{port_text(row)}"


def plain(row: dict[str, Any]) -> bool:
    return bool({"cleartext", "ws_cleartext"} & set(row.get("tags") or [])) or str(row.get("scheme") or "") in ("http", "ws")


def cipher(row: dict[str, Any]) -> tuple[str, str]:
    """암호화 칸: 없음, 실패, 버전."""
    if plain(row):
        return "없음", FAIL
    if failed(row):
        return "실패", FAIL
    version = re.sub(r"^TLSv(\d)$", r"TLS \1.0", str(row.get("tls_version") or "")).replace("TLSv", "TLS ")
    return (version or ("TLS" if row.get("scheme") == "https" or row.get("kind") == "tls_ok" else "-"), FAIL if "tls_legacy" in (row.get("tags") or []) else INK3)


def failed(row: dict[str, Any]) -> bool:
    return row.get("kind") == "tls_failed" or bool(row.get("tls_failed"))


def said(row: dict[str, Any]) -> str:
    """경로 칸. 내용이 없는 연결은 무엇을 본 것인지 적는다."""
    kind = str(row.get("kind") or "http")
    return {"tls_failed": "암호화 연결이 맺어지지 않음", "tls_ok": "암호화 연결만 확인됨", "tcp": f"소켓 통신, 포트 {row.get('port') or '-'}"}.get(kind) or str(row.get("path") or "/")


# ---------------------------------------------------------------- 본문
def laid_out(text: str, content_type: str = "") -> str:
    """JSON 을 여러 줄로 나눈 글. 문자열과 숫자는 받은 그대로 두고 그 사이의 줄바꿈과 들여쓰기만 새로 넣으므로 잘린 본문에도 쓸 수 있다."""
    if not text.lstrip().startswith(("{", "[")) or "\n" in text:
        return text
    if "json" not in content_type.lower():
        try:
            json.loads(text)
        except ValueError:
            return text
    out, depth, before = "", 0, ""
    for t in TOKENS.findall(text):
        if t in "}]":
            depth = max(0, depth - 1)
            out += t if before in ("{", "[") else "\n" + "  " * depth + t
        elif before in ("{", "[", ","):
            out += "\n" + "  " * depth + t
        else:
            out += t
        depth += t in ("{", "[")
        out += " " if t == ":" else ""
        before = t
    return out


def body(d: Sheet, side: dict[str, Any], full: Callable[[], Any]) -> None:
    """본문. 줄을 접어도 들여쓰기를 지킨다. 화면에는 앞부분만 받아 두므로 더 있으면 전체를 여는 줄을 붙인다."""
    b = _dict(side.get("body"))
    if not b.get("present"):
        return d.add([seg("본문 없음", INK3)], wide=True)
    size, text = lines.number(b.get("size")), str(b.get("preview") or "")
    about = ", ".join(t for t in (str(b.get("content_type") or ""), size_text(size) if b.get("size") is not None else "", str(b.get("encoding") or ""),
                                  "나누어 받는 응답이라 기록하지 않음" if b.get("streamed") else "", "저장 한도를 넘어 앞부분만 기록됨" if b.get("truncated") else "") if t)
    if about:
        d.add([seg(about, INK2)], wide=True)
    for line in laid_out(text, str(b.get("content_type") or "")).split("\n") if text else ["(글로 볼 수 없는 내용)"]:
        cut = len(line) - len(line.lstrip(" "))
        for part in flow(value(line[cut:], exposed(line[cut:])), max(12, d.w - 3 - cut)) or [[]]:
            d.add([seg(" " * cut), *part], wide=True)
    if size > len(text.encode("utf-8", "replace")) and not text.startswith("<binary"):
        d.add([seg("본문 전체 보기", ACCENT), seg(f"  {size_text(size)}", INK2)], wide=True, link=Link(full, "본문 전체 보기"))


def header_line(name: Any, text: Any) -> Line:
    """헤더 한 줄. 이름이 말해 주는 값(Cookie, Authorization …)은 이름을 보고 드러난 구간을 찾는다."""
    name, text = str(name), str(text if text is not None else "")
    spans = tuple((a, b) for a, b, _ in exposure.parts(name, text)[1]) or exposed(text)
    return [seg(f"{name}: ", INK3), *value(text, spans)]


def headers(d: Sheet, rows: Any) -> None:
    for h in rows if isinstance(rows, list) else []:
        if isinstance(h, (list, tuple)) and len(h) > 1:
            for n, part in enumerate(flow(header_line(h[0], h[1]), d.w - 5)):
                d.add([seg("  " if n else ""), *part], wide=True)


def full_text(side: dict[str, Any]) -> str:
    b = _dict(side.get("body"))
    return laid_out(str(b.get("text") if b.get("text") is not None else b.get("preview") or ""), str(b.get("content_type") or ""))


# ---------------------------------------------------------------- 요청과 응답
def request_sheet(sh: "Shell", row: dict[str, Any], flow_: dict[str, Any], w: int, items: Iterable[str], full: Callable[[], Any], raw: Callable[[], Any]) -> Sheet:
    d, req = Sheet(w, 12), _dict(flow_.get("request"))
    if req:
        method, path = str(req.get("method") or "GET"), str(req.get("path") or "/")
        for part in flow([seg(method + " ", ACCENT, "", "b"), *value(path, exposed(path)), seg(f" {req.get('http_version') or ''}", INK3)], d.w - 2):
            d.add(part, wide=True)
        rows = req.get("headers") or []
        if not any(str(h[0]).lower() in ("host", ":authority") for h in rows if h):
            headers(d, [["Host", f"{req.get('host') or row.get('host')}{port_text({**row, **req})}"]])
        headers(d, rows)
        d.add()
        body(d, req, full)
    else:
        about = f"{said(row)}. 프록시가 내용을 풀지 못해 요청은 없음" if row.get("kind") != "tcp" else "앱이 소켓으로 보낸 통신. HTTP가 아니라 요청 내용은 없음"
        for part in [*flow([seg(address(row), HEAD, "", "b")], d.w - 2), *flow([seg(about, INK2)], d.w - 2)]:
            d.add(part, wide=True)
    d.sec("주의할 점")
    for name, tone, about in flow_tags(flow_.get("tags") or row.get("tags") or []) or [("없음", INK3, "")]:
        for part in flow([seg(name, tone, "", "b" if tone in (FAIL, REVIEW) else ""), seg(f": {about}" if about else "", INK2)], d.body):
            d.add(part)
    hits = [m for m in (HIT.match(str(h)) for h in flow_.get("sensitive_hits") or []) if m]
    marks = [str(m) for m in flow_.get("markers") or []]
    if hits or marks:
        d.name = ("찾은 값", INK)
        for text in [*dict.fromkeys(f"{m[1]}, {m[2]}" for m in hits), *(f"등록한 시험 값 {m.removeprefix('marker:')}" for m in marks)]:
            d.text(text)
    d.sec("점검 항목")
    if not item_rows(d, sh, items):
        d.text("연결된 점검 항목 없음", INK3)
    tokens(d, flow_.get("jwt"))
    sender(d, _dict(flow_.get("attribution")))
    connection(d, sh, row, flow_)
    source(d, sh, row, flow_)
    d.text("기록 원문 보기 (JSON)", ACCENT, link=Link(raw, "기록 원문 보기"))
    return d


def response_sheet(row: dict[str, Any], flow_: dict[str, Any], w: int, full: Callable[[], Any]) -> Sheet:
    d, res, err = Sheet(w, 0), _dict(flow_.get("response")), _dict(flow_.get("error"))
    if res:
        d.add([seg(f"{res.get('http_version') or ''} ".lstrip(), INK3), seg(res.get("status") if res.get("status") is not None else "-", INK, "", "b"), seg(f" {res.get('reason') or ''}", INK2)], wide=True)
        headers(d, res.get("headers"))
        d.add()
        body(d, res, full)
    elif failed(row):
        d.text("앱이 프록시 인증서를 받아들이지 않았거나 암호화 연결이 맺어지지 않음. 인증서 고정이 적용된 서버일 수 있음.")
    else:
        d.text({"tls_ok": "암호화 연결만 확인됨. 응답 내용은 기록되지 않음.", "tcp": "소켓 통신이라 응답 내용은 기록되지 않음."}.get(str(row.get("kind")), "응답 없음"))
    if err.get("msg"):
        d.sec("오류")
        d.name = None
        d.text(f"오류: {err['msg']}", REVIEW, mark=False)
    ws = _dict(flow_.get("websocket"))
    if ws:
        d.add()
        samples = [s for s in ws.get("samples") or [] if isinstance(s, dict)]
        d.add([seg(f"주고받은 메시지 {lines.number(ws.get('messages'))}건", INK, "", "b"), seg(f"  앞의 {len(samples)}건" if lines.number(ws.get("messages")) > len(samples) else "", INK2)], wide=True)
        for s in samples:
            text = str(s.get("text") or "")
            for n, part in enumerate(flow(value(text, exposed(text)), max(12, d.w - 11)) or [[]]):
                d.add([seg(("보냄  " if s.get("from_client") else "받음  ") if not n else " " * 6, ACCENT if s.get("from_client") else INK2, "", "b"), *part], wide=True)
    return d


def tokens(d: Sheet, found: Any) -> None:
    """요청과 응답에 실린 JWT 의 내용."""
    for n, t in enumerate(t for t in found or [] if isinstance(t, dict)):
        if not n:
            d.sec("토큰 내용")
        d.text(", ".join(x for x in (str(t.get("where") or ""), f"서명 {t.get('alg') or '-'}" if t.get("signed") or t.get("alg") else "서명 없음", f"유효 시간 {t['age_hours']:g}시간" if isinstance(t.get("age_hours"), (int, float)) else "",
                                 f"만료 {when(t['exp'])}" if t.get("exp") else "만료 시각 없음") if x))
        if t.get("claims_text"):
            d.text(str(t["claims_text"]), INK2, mark=True)


def sender(d: Sheet, a: dict[str, Any]) -> None:
    """대상 앱이 보낸 통신인지와 그 근거. 연결 단위의 근거(소켓 소유자, 터널)가 다른 앱을 가리키면 나머지는 판단에 쓰이지 않는다."""
    if not a:
        return
    level, score = str(a.get("level") or "weak"), a.get("score")
    d.sec("보낸 앱")
    d.text(f"대상 앱: {LEVELS.get(level, ATTRIBUTION_KO.get(level, level))}" + (f" (점수 {score:g})" if isinstance(score, (int, float)) else ""), INK if level in ("exact", "strong") else REVIEW)
    for m in map(str, a.get("methods") or []):
        if m in METHODS:
            d.text(METHODS[m], INK2)
    owner, tunnel, hook = _dict(a.get("socket_owner")), _dict(a.get("wireguard")), _dict(a.get("hook_match"))
    stranger = owner.get("match") in ("other", "unknown")

    def row(name: str, facts: Iterable[Any], verdict: str) -> None:
        d.text(f"{name}: {', '.join(str(f) for f in facts if f)}", INK2)
        d.text(verdict, lead="→ ")
    if owner:
        packages = owner.get("packages") if isinstance(owner.get("packages"), list) else []
        row("소켓 소유자", (f"uid {owner.get('uid', '-')}", " ".join(map(str, packages)) or "앱 이름 모름", f"기기 {owner['local']}" if owner.get("local") else "", f"서버 {owner['remote']}" if owner.get("remote") else "",
                       owner.get("state"), owner.get("reason")), OWNER.get(str(owner.get("match")), str(owner.get("match") or "-")))
    if tunnel:
        row("WireGuard 터널", (f"피어 {tunnel.get('peer') or '-'}", f"포함 앱 {' '.join(map(str, tunnel.get('apps') or [])) or '-'}"),
            "소켓 소유자와 맞지 않음, 판단에는 쓰지 않음" if tunnel.get("match") == "app" and stranger else TUNNEL.get(str(tunnel.get("match")), str(tunnel.get("match") or "-")))
    if hook:
        gap = hook.get("delta_ms")
        row("후킹에서 본 접속", (hook.get("script"), hook.get("target"), hook.get("api"), f"이벤트 {hook.get('event') or '-'}", f"시각 차이 {gap:+g} ms" if isinstance(gap, (int, float)) else ""),
            "소켓 소유자나 터널과 맞지 않음, 판단에는 쓰지 않음" if stranger or tunnel.get("match") == "other" else "서버와 시각이 일치 (같은 연결이라는 증명은 아님)")
    if a.get("foreground_app"):
        d.text(f"그때 화면에 떠 있던 앱: {a['foreground_app']}", INK2)


def connection(d: Sheet, sh: "Shell", row: dict[str, Any], flow_: dict[str, Any]) -> None:
    client, server = _dict(flow_.get("client")), _dict(flow_.get("server"))
    d.sec("연결")
    kind = str(flow_.get("host_class") or row.get("host_class") or "unknown")
    d.text(f"{server.get('host') or row.get('host') or '-'}{', ' + str(server['ip']) if server.get('ip') else ''}, 포트 {server.get('port') or row.get('port') or '-'}")
    d.text(CLASSES.get(kind, HOST_CLASS_KO.get(kind, kind)), INK2)
    for name, side in (("앱과 프록시 사이", client), ("프록시와 서버 사이", server)):
        facts = [str(x) for x in (side.get("tls_version"), side.get("cipher"), side.get("alpn"), f"SNI {side['sni']}" if side.get("sni") else "") if x]
        if facts:
            d.text(f"{name}: {', '.join(facts)}", INK2)
    cert = [f"{name} {server[key]}" for key, name in (("cert_subject", "대상"), ("cert_issuer", "발급"), ("cert_fingerprint", "지문")) if server.get(key)]
    if cert:
        d.text(f"서버 인증서: {', '.join(cert)}", INK2)
    trust = str(flow_.get("ca_trust") or "unknown")
    platform = str(sh.state.platform or "")
    d.text(f"그때 프록시 CA: {CA_TRUST_KO.get(trust, trust)}{' (전체 신뢰 스위치 확인 필요)' if platform == 'ios' and trust == 'system' else ''}", INK2)
    if flow_.get("bypass_active"):
        d.text(f"우회 적용 중에 기록됨: {', '.join(map(str, flow_['bypass_active']))}", REVIEW)


def source(d: Sheet, sh: "Shell", row: dict[str, Any], flow_: dict[str, Any]) -> None:
    src = _dict(flow_.get("source"))
    d.sec("기록")
    count = lines.number(flow_.get("count"))
    d.text(", ".join(t for t in (when(row.get("ts")), str(row.get("id")), f"같은 기록 {count}회" if count > 1 else "") if t))
    kind = str(src.get("kind") or "")
    d.text(", ".join(str(t) for t in (f"{src.get('tool') or '-'} {src.get('version') or ''}".strip(), IMPORT_KIND_KO.get(kind, kind), src.get("file")) if t), INK2)
    d.text(f"캡처 세션 {flow_.get('session') or row.get('session') or '없음'}", INK2)
    mode = str(flow_.get("mask_mode") or "off")
    if mode != "off":
        d.text(f"기록할 때 값을 가림: {MASK_MODE_KO.get(mode, mode)}. 원문은 남아 있지 않음", REVIEW)
    got = pinned(sh, "flow", str(row.get("id")))
    if got:
        d.text(f"지정한 증적: {', '.join(got)}")


# ---------------------------------------------------------------- 서버와 세션
def host_sheet(h: dict[str, Any], w: int) -> Sheet:
    d, kind = Sheet(w, 12), str(h.get("class") or "unknown")

    def row(name: str, text: Any, fg: str = INK) -> None:
        d.name = (name, INK)
        d.text(text, fg)
    row("서버", str(h.get("host") or "-"))
    row("분류", CLASSES.get(kind, HOST_CLASS_KO.get(kind, kind)))
    row("요청", f"{lines.number(h.get('count'))}건, 내용 확인 {lines.number(h.get('decrypted'))}건")
    for name, key, about in (("평문 통신", "cleartext", "암호화하지 않은 통신"), ("연결 실패", "tls_failed", "암호화 연결이 맺어지지 않음"), ("개인정보", "sensitive", "개인정보나 비밀값 형식을 찾음")):
        n = lines.number(h.get(key))
        row(name, f"{n}건, {about}" if n else "없음", (FAIL if key == "cleartext" else REVIEW) if n else INK3)
    row("처음", when(h.get("first_ts")), INK2)
    row("마지막", when(h.get("last_ts")), INK2)
    row("캡처 세션", ", ".join(map(str, h.get("sessions") or [])) or "없음", INK2)
    return d


def session_sheet(s: dict[str, Any], w: int, platform: str) -> Sheet:
    d = Sheet(w, 12)
    proxy, trust = _dict(s.get("proxy")), str(s.get("ca_trust") or "unknown")

    def row(name: str, text: Any, fg: str = INK) -> None:
        if text not in (None, ""):
            d.name = (name, INK)
            d.text(text, fg)
    row("이름", s.get("name") or "-")
    row("번호", s.get("id"), INK2)
    ended = str(s.get("ended_reason") or "")
    row("기간", f"{when(s.get('started'))}부터 {when(s['ended']) + '까지, ' + ENDED_REASON_KO.get(ended, ended) if s.get('ended') else '진행 중'}{', 자동으로 시작됨' if s.get('auto') else ''}")
    row("요청", f"{lines.number(s.get('flows'))}건, 연결 실패 {lines.number(s.get('tls_failures'))}건")
    row("프록시 CA", CA_TRUST_KO.get(trust, trust) + (", 기기의 전체 신뢰 스위치 확인 필요" if platform == "ios" and trust == "system" else ""), REVIEW if trust == "unknown" else INK)
    if s.get("ca_fingerprint") or s.get("ca_hash"):
        row("CA 지문", f"{s.get('ca_fingerprint') or '-'}{', 해시 ' + str(s['ca_hash']) if s.get('ca_hash') else ''}", INK2)
    row("프록시", ", ".join(str(t) for t in (proxy.get("tool"), proxy.get("listen"), transport_label(proxy.get("transport"), s.get("platform")) if proxy.get("transport") else "") if t), INK2)
    reach = s.get("proxy_reachable")
    row("프록시 연결", "확인되지 않음, 프록시 실행과 주소 확인 필요" if reach is False else "", REVIEW)
    row("앱과 기기", ", ".join(str(t) for t in (s.get("app"), s.get("device"), PLATFORM_KO.get(str(s.get("platform")), s.get("platform"))) if t), INK2)
    row("시각 차이", f"기기와 PC 가 {lines.number(s.get('skew_ms')) / 1000:+.1f}초 다름" if lines.number(s.get("skew_ms")) else "", REVIEW)
    row("후킹 세션", s.get("hook_session_id"), INK2)
    return d


def session_marks(s: dict[str, Any], w: int) -> Sheet:
    """점검 중에 남긴 표시와 기기에서 바꾼 것."""
    d = Sheet(w, 12)
    d.name = ("표시", INK)
    for m in s.get("markers") or []:
        if isinstance(m, dict):
            what = "동의함" if m.get("kind") == "consent" else str(m.get("label") or "-")
            d.line([seg(f"{when(m.get('ts'))}  ", INK2), seg(what), seg(f" ({m['label']})" if m.get("kind") == "consent" and m.get("label") else "", INK2)], 2)
    if not s.get("markers"):
        d.text("없음. 개인정보 동의를 누른 때나 점검 단계를 a 메뉴에서 표시", INK3)
    d.sec("바꾼 설정")
    changes = [*(["TLS 최소 버전을 낮춤"] if s.get("tls_floor_lowered") else []), *map(str, s.get("tweaks") or []), *(f"우회 {b}" for b in s.get("bypass_active") or [])]
    for t in changes or ["없음"]:
        d.text(t, REVIEW if changes else INK3)
    d.sec("메모")
    d.text(s.get("notes") or "없음", INK if s.get("notes") else INK3)
    return d


def record(flow_: dict[str, Any]) -> str:
    return json.dumps(flow_, ensure_ascii=False, indent=2, default=str)


def content(side: dict[str, Any]) -> str:
    """복사할 글: 헤더와 본문."""
    head = "\n".join(f"{h[0]}: {h[1]}" for h in side.get("headers") or [] if isinstance(h, (list, tuple)) and len(h) > 1)
    text = str(_dict(side.get("body")).get("preview") or "")
    return "\n\n".join(t for t in (head, text) if t)


def names(tags: Iterable[Any], w: int) -> Line:
    """주의할 점 칸: 들어가는 만큼만, 급한 것부터."""
    out: Line = []
    for name, tone, _ in flow_tags(tags):
        part = ([seg(", ", INK3)] if out else []) + [seg(name if out else fit(name, w), tone)]
        if tone == INK2 or out and width(out) + width(part) > w:
            break
        out += part
    return out
