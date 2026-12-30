"""대시보드 트래픽 탭의 `보낸 앱`: 앱이 보낸 요청이라는 근거마다 관찰한 사실과 판단을 한 줄로 적는다 (traffic.js 의 senderLines).

근거 객체(socket_owner, wireguard, hook_match)는 flows/attribution.py 가 만들고, 어느 근거가 수준을 정하는지는 그 모듈의 규칙을 따른다.
화면은 판단에 쓰이지 않은 근거에 그 사실을 적어야 한다 (docs/SPEC.md 8절).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from test_web_shell import WEB, needs_node, run_node  # noqa: E402

from xraygun.flows import model  # noqa: E402
from xraygun.flows.attribution import ISOLATED_REASON, SDK_SANDBOX_REASON  # noqa: E402

pytestmark = needs_node
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
BAD_MARKS = re.compile(r"[!~！～〜]|->|=>|[←↔⇒]")
SOCKET_APP = {"uid": 10123, "packages": ["com.example.demoapp"], "local": "192.168.0.23:40562", "remote": "192.168.0.10:8080",
              "state": "ESTABLISHED", "match": "app", "ts": 1763460000.0}
OWNER_FACTS = "소켓 소유자: uid 10123, com.example.demoapp, 기기 192.168.0.23:40562, 서버 192.168.0.10:8080, ESTABLISHED"
TUNNEL = {"peer": "10.0.0.1", "apps": ["com.example.demoapp"], "match": "app", "mode": "wireguard"}
HOOK = {"script": "network_apis_android", "event": "hk-20261118-170102-4242:17", "api": "java.net.Socket.connect", "kind": "connect",
        "target": "api.demo.test:443", "delta_ms": -120}


def lines(*values: Any) -> list[list[list[str]]]:
    """근거마다 [사실, 판단]. 첫 줄(수준)과 판단이 없는 줄은 [글, ""]."""
    module = json.dumps((WEB / "js/tabs/traffic.js").as_uri())
    return run_node(f"const {{ senderLines }} = await import({module}); result = {json.dumps(values)}.map((one) => senderLines(one).map(({{ text, verdict = '' }}) => [text, verdict]));")


def test_every_evidence_object_of_the_server_has_a_line_with_facts_and_a_judgement():
    got, = lines({"level": "exact", "score": 1.0, "methods": ["session", "uid:com.example.demoapp", "hook_connect"], "socket_owner": SOCKET_APP, "wireguard": TUNNEL, "hook_match": HOOK})
    assert got == [
        ["대상 앱: 확정 (점수 1)", ""], ["캡처 세션 중에 기록됨", ""], ["후킹에서 본 접속과 일치", ""], [OWNER_FACTS, "대상 앱의 연결"],
        ["WireGuard 터널: 피어 10.0.0.1, 포함 앱 com.example.demoapp", "대상 앱만 쓰는 터널"],
        ["후킹에서 본 접속: 네트워크 접속, api.demo.test:443, java.net.Socket.connect, 이벤트 hk-20261118-170102-4242:17, 시각 차이 -120 ms",
         "서버와 시각이 일치 (같은 연결이라는 증명은 아님)"]]
    alone = lines(*({key: value} for key, value in (("socket_owner", SOCKET_APP), ("wireguard", TUNNEL), ("hook_match", HOOK))))
    assert set(model.ATTRIBUTION_EVIDENCE_KEYS) == {"socket_owner", "wireguard", "hook_match"} and [len(one) for one in alone] == [2, 2, 2]


def test_a_connection_of_another_app_leaves_the_other_evidence_unused():
    other = dict(SOCKET_APP, uid=10124, packages=["com.example.other"], match="other")
    got = lines({"socket_owner": other, "wireguard": dict(TUNNEL, apps=["com.example.other"], match="other"), "hook_match": dict(HOOK, delta_ms=250)},
                {"wireguard": dict(TUNNEL, apps=["com.example.other"], match="other"), "hook_match": HOOK}, {"wireguard": dict(TUNNEL, apps=["com.example.demoapp", "com.example.other"], match="shared"), "hook_match": HOOK})
    assert [one[1] for one in got[0][1:]] == ["다른 앱의 연결, 판단에는 쓰지 않음", "대상 앱이 쓰지 않는 터널, 판단에는 쓰지 않음", "소켓 소유자나 터널과 맞지 않음, 판단에는 쓰지 않음"]
    assert "시각 차이 +250 ms" in got[0][3][0]
    assert got[1][2][1] == "소켓 소유자나 터널과 맞지 않음, 판단에는 쓰지 않음"
    assert got[2][1] == ["WireGuard 터널: 피어 10.0.0.1, 포함 앱 com.example.demoapp com.example.other", "다른 앱도 쓰는 터널, 판단에는 쓰지 않음"] and got[2][2][1].startswith("서버와 시각이 일치")


def test_a_tunnel_declared_for_the_app_does_not_count_against_the_measured_owner():
    """대상 앱만 쓴다고 선언한 터널이라도 측정한 소켓 소유자가 다른 앱이나 모르는 UID 면 서비스는 선언을 쓰지 않는다."""
    got = lines(*({"socket_owner": dict(SOCKET_APP, match=match), "wireguard": TUNNEL} for match in ("other", "unknown", "app", "shared")), {"wireguard": TUNNEL})
    assert [one[-1][1] for one in got] == ["소켓 소유자와 맞지 않음, 판단에는 쓰지 않음"] * 2 + ["대상 앱만 쓰는 터널"] * 3


def test_missing_and_broken_evidence_adds_no_line():
    got = lines({"level": "probable", "score": 0.6, "methods": ["session", "listener"]}, {}, None, [], {"socket_owner": None, "wireguard": "x", "hook_match": []},
                {"socket_owner": {"uid": 10200, "packages": [], "match": "unknown"}})
    assert [one[0] for one in got[0]] == ["대상 앱: 가능성 중간 (점수 0.6)", "캡처 세션 중에 기록됨", "대상 앱용 프록시 포트로 들어옴"]
    assert got[2:4] == [[], []] and [len(one) for one in (got[1], got[4])] == [1, 1]
    assert got[5][1] == ["소켓 소유자: uid 10200, 앱 이름 모름", "어느 앱인지 알 수 없는 UID, 판단에는 쓰지 않음"]


def test_reason_for_sandbox_and_isolated_uids_stands_before_the_judgement():
    sandbox = SDK_SANDBOX_REASON.format(owner=10123)
    got = lines({"socket_owner": dict(SOCKET_APP, uid=20123, owner_uid=10123, reason=sandbox)}, {"socket_owner": dict(SOCKET_APP, uid=99012, packages=[], match="unknown", reason=ISOLATED_REASON)})
    assert got[0][1][0].startswith("소켓 소유자: uid 20123, ") and got[0][1][0].endswith(f"ESTABLISHED, {sandbox}") and got[0][1][1] == "대상 앱의 연결"
    assert got[1][1][0].startswith("소켓 소유자: uid 99012, 앱 이름 모름, ") and got[1][1][0].endswith(ISOLATED_REASON) and got[1][1][1].startswith("어느 앱인지 알 수 없는 UID")


def test_every_level_and_judgement_has_a_name_in_plain_words():
    matches = ("app", "shared", "other", "unknown")
    got = lines(*({"level": level} for level in model.ATTRIBUTION_LEVELS), *({"socket_owner": dict(SOCKET_APP, match=match)} for match in matches), *({"wireguard": dict(TUNNEL, match=match)} for match in matches))
    texts = [one[0][0].removeprefix("대상 앱: ") for one in got[:len(model.ATTRIBUTION_LEVELS)]] + [one[1][1] for one in got[len(model.ATTRIBUTION_LEVELS):]]
    assert len(set(texts)) == len(texts) and all(re.search(r"[가-힣]", text) for text in texts)
    assert not [text for text in (*texts, SDK_SANDBOX_REASON, ISOLATED_REASON) if POLITE.search(text) or BAD_MARKS.search(text)]
