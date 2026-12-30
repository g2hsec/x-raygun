"""iOS 신뢰 저장소(TrustStore.sqlite3) 점검 테스트 (xraygun/deviceproxy_ios.py, ca check --ssh 의 순수 함수·SSH 전송 계층).

합성 데이터베이스는 Apple Security 오픈소스의 CREATE TABLE 문을 그대로 쓴다 (trust/trustd/SecTrustStoreServer.c):
- Security-59306 계열: tsettings(sha1 …, PRIMARY KEY(sha1))
- Security-59754–60420 계열(및 61040 계열 기능 플래그 꺼짐): tsettings(sha256 …, PRIMARY KEY(sha256))
- Security-61040 계열 기능 플래그 켜짐·61439 계열: tsettings(sha256 …, uuid …, UNIQUE(sha256,uuid))
tset 은 CFPropertyListCreateXMLData 와 같은 XML 속성 목록(배열)으로 기록한다.

SSH 는 PATH 앞에 둔 ssh·scp 대역(파이썬 스크립트)이 원격 경로 /private/… 를 임시 디렉터리 아래 파일로 대응해 흉내 낸다 (POSIX 전용,
Windows 에서는 대역 시험 생략). 실제 기기·네트워크는 쓰지 않는다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ast
import hashlib
import json
import os
import plistlib
import re
import shutil
import sqlite3
import tempfile
import time
import uuid as uuidlib
from typing import Any

import pytest

from xraygun import deviceproxy_ios as dpi
from xraygun.deviceproxy import ca_identity, ca_identity_from_bytes

CERTS = ROOT / "tests" / "fixtures" / "certs"
MITM = ca_identity(CERTS / "mitmproxy_ca.pem")
OTHER = ca_identity(CERTS / "selfsigned_ca.pem")
UUID_TRUSTD = uuidlib.UUID("FFFFEEEE-DDDD-CCCC-BBBB-AAAA0000011A").bytes      # 시험용 uuid 값 (형식만 사용)
UUID_MOBILE = uuidlib.UUID("FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5").bytes
SMIME_OID = "1.2.840.113635.100.1.8"
POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="ssh·scp 대역은 POSIX 셸 스크립트")

APPLE_SCHEMAS: dict[str, str] = {
    "sha1": ("CREATE TABLE tsettings(sha1 BLOB NOT NULL DEFAULT '',subj BLOB NOT NULL DEFAULT '',tset BLOB,data BLOB,PRIMARY KEY(sha1));"
             "CREATE INDEX isubj ON tsettings(subj);"),
    "sha256": ("CREATE TABLE tsettings(sha256 BLOB NOT NULL DEFAULT '',subj BLOB NOT NULL DEFAULT '',tset BLOB,data BLOB,PRIMARY KEY(sha256));"
               "CREATE INDEX isubj ON tsettings(subj);"),
    "sha256-uuid": ("CREATE TABLE tsettings(sha256 BLOB NOT NULL DEFAULT '',subj BLOB NOT NULL DEFAULT '',tset BLOB,data BLOB,"
                    "uuid BLOB NOT NULL DEFAULT '',UNIQUE(sha256,uuid));CREATE INDEX isubj ON tsettings(subj);"),
}


def tset_xml(array: Any) -> bytes:
    """Apple 과 같은 XML 속성 목록 (배열 또는 시험용 비배열 값)."""
    return plistlib.dumps(array, fmt=plistlib.FMT_XML)


FULL = tset_xml([])
SSL_UNSPECIFIED = tset_xml([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_RESULT: 4}, {}])


def build_trust_store(path: Path, schema: str, rows: list[dict[str, Any]], *, wal: bool = False) -> Path:
    """합성 TrustStore.sqlite3: rows = [{der, tset, uuid?, digest?}] (digest 를 주면 키 열에 그 값을 그대로 기록)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    con = sqlite3.connect(str(path))
    if wal:
        con.execute("PRAGMA journal_mode=WAL")
    con.executescript(APPLE_SCHEMAS[schema])
    key = "sha1" if schema == "sha1" else "sha256"
    for row in rows:
        der = row["der"]
        digest = row.get("digest", hashlib.sha1(der).digest() if key == "sha1" else hashlib.sha256(der).digest())
        cols = [key, "subj", "tset", "data"] + (["uuid"] if schema == "sha256-uuid" else [])
        vals = [digest, row.get("subj", b"\x30\x00"), row.get("tset"), der] + ([row.get("uuid", UUID_TRUSTD)] if schema == "sha256-uuid" else [])
        con.execute(f"INSERT INTO tsettings({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)
    con.commit()
    con.close()
    return path


def mutated(identity) -> bytes:
    """같은 주체·다른 지문 인증서 (서명 BIT STRING 마지막 바이트 변경, 해석은 가능)."""
    der = bytearray(identity.der)
    der[-1] ^= 0xFF
    return bytes(der)


# ---------------------------------------------------------------------------- 다이제스트·tset·평가 규칙

def test_ca_digests_match_hashlib_for_pem_and_der():
    pem, der = ca_identity(CERTS / "selfsigned_ca.pem"), ca_identity(CERTS / "selfsigned_ca.der")
    assert dpi.ca_digests(pem) == dpi.ca_digests(der) == dpi.ca_digests(der.der)
    assert dpi.ca_digests(MITM) == {"sha1": hashlib.sha1(MITM.der).hexdigest(), "sha256": MITM.sha256}
    with pytest.raises(ValueError):
        dpi.ca_digests(b"")


def test_decode_tset_accepts_xml_and_binary_arrays_and_rejects_everything_else():
    xml = dpi.decode_tset(tset_xml([{dpi.TS_RESULT: 3}]))
    assert xml.constraints == [{dpi.TS_RESULT: 3}] and xml.error is None and xml.format == "xml"
    binary = dpi.decode_tset(plistlib.dumps([], fmt=plistlib.FMT_BINARY))
    assert binary.constraints == [] and binary.format == "binary"
    assert dpi.decode_tset(tset_xml([]).decode("utf-8")).constraints == []          # TEXT 로 저장된 경우
    for blob, needle in ((None, "비어 있음"), (b"", "비어 있음"), (tset_xml({dpi.TS_RESULT: 1}), "배열 아님"),
                         (b"<plist><array><dict>", "해석 실패"), (b"\x00\x01garbage", "해석 실패")):
        out = dpi.decode_tset(blob)
        assert out.constraints is None and needle in out.error and "앵커 아님" in out.error, blob
    big = dpi.decode_tset(b"x" * (dpi.MAX_TSET_BYTES + 1))
    assert big.constraints is None and "크기 상한" in big.error


@pytest.mark.parametrize("value, expected", [
    (None, 1), (1, 1), (2, 2), (3, 3), (4, 4), (0, 0), (7, 7), (True, 1), (3.0, 3), (3.5, 1), (2 ** 40, 1), ("3", 1), (-1, -1),
])
def test_result_value_follows_secpvcgettrustsettingsresult(value, expected):
    """kSecTrustSettingsResult: 없음·숫자 아님(CFBoolean 포함)·SInt32 손실 변환이면 TrustRoot(1) 기본값."""
    constraint = {} if value is None else {dpi.TS_RESULT: value}
    assert dpi.result_value(constraint) == expected


@pytest.mark.parametrize("constraint, expected", [
    ({}, "yes"),
    ({dpi.TS_POLICY: dpi.SSL_POLICY_OID}, "yes"),
    ({dpi.TS_POLICY: SMIME_OID}, "no"),
    ({dpi.TS_POLICY_NAME: "sslServer"}, "yes"),
    ({dpi.TS_POLICY_NAME: "sslClient"}, "no"),
    ({dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_NAME: "sslServer"}, "yes"),
    ({dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_NAME: "sslClient"}, "no"),
    ({dpi.TS_POLICY: b"\x2a\x86"}, "no"),                                           # 문자열 아닌 정책 값
    ({dpi.TS_POLICY_STRING: "api.example.test"}, "no"),                             # 정책 없이 문자열만: policyIX=-1
    ({dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test"}, "maybe"),
    ({dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: 7}, "no"),
    ({dpi.TS_KEY_USAGE: dpi.KEY_USE_ANY}, "yes"),
    ({dpi.TS_KEY_USAGE: -1}, "no"),                                                  # SInt64 -1 은 0xffffffff 와 다름
    ({dpi.TS_KEY_USAGE: 8}, "maybe"),
    ({dpi.TS_KEY_USAGE: "any"}, "no"),
    ({dpi.TS_POLICY_OPTIONS: {"SSLHostname": "x"}}, "no"),                          # 정책 옵션 사전은 일치로 보지 않음
    ({dpi.TS_APPLICATION: b"app"}, "yes"),                                           # iOS 는 Application 무시
    ({dpi.TS_ALLOWED_ERROR: -2147409654, dpi.TS_RESULT: 4}, "yes"),
])
def test_ssl_server_match_mirrors_secpvcmeetsconstraint(constraint, expected):
    assert dpi.ssl_server_match(constraint) == expected


def test_evaluate_tls_trust_core_rules():
    """빈 배열·첫 일치 사전·Deny/Unspecified·TrustAsRoot 와 자체 서명 여부 (SecPVCIsAnchorPerConstraints)."""
    ev = dpi.evaluate_tls_trust
    assert ev([], self_signed=True).outcome == "trust"
    assert ev([], self_signed=False).outcome == "invalid"
    assert ev(None, self_signed=True).outcome == "invalid"
    first = ev([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_RESULT: 4}, {}], self_signed=True)
    assert (first.outcome, first.index, first.result) == ("unspecified", 0, 4) and "#1" in first.reason
    skip = ev([{dpi.TS_POLICY: SMIME_OID, dpi.TS_RESULT: 4}, {}], self_signed=True)
    assert (skip.outcome, skip.index, skip.result) == ("trust", 1, 1)               # S/MIME 제약은 TLS 와 무관, 다음 사전이 결정
    assert ev([{dpi.TS_RESULT: 3}], self_signed=True).outcome == "deny"
    assert ev([{dpi.TS_RESULT: 2}], self_signed=True).outcome == "invalid"           # 루트에 TrustAsRoot 는 앵커 아님
    assert ev([{dpi.TS_RESULT: 2}], self_signed=False).outcome == "trust"
    assert ev([{dpi.TS_RESULT: 1}], self_signed=False).outcome == "invalid"          # 비루트에 TrustRoot 는 앵커 아님
    options_only = ev([{dpi.TS_POLICY_OPTIONS: {}, dpi.TS_RESULT: 1}], self_signed=True)
    assert options_only.outcome == "invalid" and options_only.reason == "일치하는 제약 없음 (제약 1개) → 앵커 아님"
    assert ev(["문자열", {}], self_signed=True).outcome == "trust"                   # 사전 아닌 원소는 건너뜀
    assert ev([{dpi.TS_KEY_USAGE: dpi.KEY_USE_ANY}], self_signed=True).outcome == "trust"
    assert ev([{dpi.TS_RESULT: 0}], self_signed=True).outcome == "invalid"
    assert ev([{dpi.TS_RESULT: 9}], self_signed=True).outcome == "invalid"


def test_evaluate_tls_trust_conditional_constraints():
    """호스트 이름·키 용도 조건 사전: 결과가 일반 호스트와 다르고 한쪽이 신뢰면 조건부, 모두 앵커 아니면 일반 결과."""
    ev = dpi.evaluate_tls_trust
    host_only = ev([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test", dpi.TS_RESULT: 1}], self_signed=True)
    assert host_only.outcome == "conditional" and host_only.conditional == (0,)
    deny_one_host = ev([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test", dpi.TS_RESULT: 3}, {}], self_signed=True)
    assert deny_one_host.outcome == "conditional" and deny_one_host.index == 1
    same = ev([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test"}, {}], self_signed=True)
    assert same.outcome == "trust" and "같은 판단" in same.reason
    never = ev([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test", dpi.TS_RESULT: 4}], self_signed=True)
    assert never.outcome == "invalid" and "앵커 아님" in never.reason
    usage = ev([{dpi.TS_KEY_USAGE: 8, dpi.TS_RESULT: 1}], self_signed=True)
    assert usage.outcome == "conditional"


def test_constraint_lines_and_json_are_readable_and_json_safe():
    constraint = {dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test", dpi.TS_KEY_USAGE: dpi.KEY_USE_ANY,
                  dpi.TS_ALLOWED_ERROR: -2147409654, dpi.TS_RESULT: 3, "blob": b"\x01\x02"}
    text = dpi.describe_constraint(constraint)
    assert "정책 TLS(1.2.840.113635.100.1.3)" in text and "호스트 api.example.test" in text and "키 용도 전체" in text
    assert "결과 Deny(3)" in text and "기본값" not in text
    assert dpi.describe_constraint({}) == "결과 TrustRoot(1) 기본값"
    assert "사전 아님" in dpi.describe_constraint("x")
    payload = dpi.constraints_json([constraint, {"when": __import__("datetime").datetime(2026, 1, 2, 3, 4, 5)}])
    json.dumps(payload)
    assert payload[0]["blob"] == "0102" and payload[1]["when"].startswith("2026-01-02T03:04:05")


# ---------------------------------------------------------------------------- 저장소 사본 읽기

@pytest.mark.parametrize("schema", list(APPLE_SCHEMAS))
def test_read_trust_store_detects_each_apple_schema(tmp_path, schema):
    path = build_trust_store(tmp_path / "TrustStore.sqlite3", schema,
                             [{"der": MITM.der, "tset": FULL, "uuid": UUID_TRUSTD}, {"der": OTHER.der, "tset": SSL_UNSPECIFIED, "uuid": b""}])
    snap = dpi.read_trust_store(path)
    assert snap.schema == schema and snap.total == 2 and len(snap.rows) == 2 and not snap.truncated
    assert snap.columns[:4] == (["sha1"] if schema == "sha1" else ["sha256"]) + ["subj", "tset", "data"]
    first = snap.rows[0]
    want = hashlib.sha1(MITM.der).hexdigest() if schema == "sha1" else MITM.sha256
    assert first.digest == want and first.data == MITM.der and first.tset == FULL
    if schema == "sha256-uuid":
        assert first.uuid == "FFFFEEEE-DDDD-CCCC-BBBB-AAAA0000011A" and snap.rows[1].uuid == ""
    else:
        assert first.uuid is None
    assert snap.to_dict()["schema_ko"] == dpi.SCHEMA_KO[schema]


def test_read_trust_store_rejects_non_databases_and_foreign_tables(tmp_path):
    junk = tmp_path / "junk.sqlite3"
    junk.write_bytes(b"not a sqlite database" * 50)
    with pytest.raises(dpi.TrustStoreError, match="SQLite 데이터베이스 아님"):
        dpi.read_trust_store(junk)
    other = tmp_path / "other.sqlite3"
    con = sqlite3.connect(str(other))
    con.execute("CREATE TABLE cert(x)")
    con.commit()
    con.close()
    with pytest.raises(dpi.TrustStoreError, match="tsettings 표 없음"):
        dpi.read_trust_store(other)
    odd = tmp_path / "odd.sqlite3"
    con = sqlite3.connect(str(odd))
    con.execute("CREATE TABLE tsettings(md5 BLOB, tset BLOB)")
    con.commit()
    con.close()
    with pytest.raises(dpi.TrustStoreError, match="열 구성 미확인: md5, tset"):
        dpi.read_trust_store(odd)
    with pytest.raises(dpi.TrustStoreError, match="사본 없음"):
        dpi.read_trust_store(tmp_path / "absent.sqlite3")


def test_read_trust_store_sees_rows_that_live_only_in_the_wal_sidecar(tmp_path):
    """trustd 가 WAL 로 기록 중인 저장소: 주 파일과 -wal 을 함께 복사해야 최근 행이 보인다 (-shm 은 받지 않고 SQLite 가 재생성)."""
    device = tmp_path / "device" / "TrustStore.sqlite3"
    device.parent.mkdir(parents=True)
    con = sqlite3.connect(str(device))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.executescript(APPLE_SCHEMAS["sha256"])
    con.execute("INSERT INTO tsettings(sha256,subj,tset,data) VALUES (?,?,?,?)", (hashlib.sha256(MITM.der).digest(), b"s", FULL, MITM.der))
    con.commit()
    try:
        assert Path(str(device) + "-wal").stat().st_size > 0
        with_wal, without_wal = tmp_path / "with", tmp_path / "without"
        with_wal.mkdir()
        without_wal.mkdir()
        for name in ("TrustStore.sqlite3", "TrustStore.sqlite3-wal"):
            shutil.copyfile(device.parent / name, with_wal / name)
        shutil.copyfile(device, without_wal / "TrustStore.sqlite3")
        assert dpi.classify_trust(dpi.read_trust_store(with_wal / "TrustStore.sqlite3"), MITM)["state"] == "full"
        with pytest.raises(dpi.TrustStoreError, match="tsettings 표 없음"):          # 표 생성까지 WAL 에만 있음
            dpi.read_trust_store(without_wal / "TrustStore.sqlite3")
    finally:
        con.close()


def test_read_trust_store_caps_the_rows_it_parses(tmp_path, monkeypatch):
    rows = [{"der": MITM.der, "tset": FULL}, {"der": OTHER.der, "tset": FULL}, {"der": mutated(OTHER), "tset": FULL}]
    path = build_trust_store(tmp_path / "TrustStore.sqlite3", "sha256", rows)
    monkeypatch.setattr(dpi, "MAX_ROWS", 2)
    snap = dpi.read_trust_store(path)
    assert snap.total == 3 and len(snap.rows) == 2 and snap.truncated and snap.to_dict()["truncated"] is True


# ---------------------------------------------------------------------------- 판정

def _classify(tmp_path: Path, schema: str, rows: list[dict[str, Any]], identity=MITM) -> dict[str, Any]:
    return dpi.classify_trust(dpi.read_trust_store(build_trust_store(tmp_path / f"{schema}.sqlite3", schema, rows)), identity)


@pytest.mark.parametrize("schema", list(APPLE_SCHEMAS))
def test_classify_full_partial_absent_on_every_schema(tmp_path, schema):
    full = _classify(tmp_path / "f", schema, [{"der": MITM.der, "tset": FULL}, {"der": OTHER.der, "tset": SSL_UNSPECIFIED}])
    assert (full["state"], full["detail"], full["ca_trust"]) == ("full", "trust", "system")
    assert full["matches"][0]["tls"]["outcome"] == "trust" and full["matches"][0]["constraint_lines"] == []
    partial = _classify(tmp_path / "p", schema, [{"der": MITM.der, "tset": SSL_UNSPECIFIED}])
    assert (partial["state"], partial["detail"], partial["ca_trust"]) == ("partial", "unspecified", "none")
    assert partial["matches"][0]["constraint_lines"][0].startswith("정책 TLS(") and partial["matches"][0]["tls"]["index"] == 0
    absent = _classify(tmp_path / "a", schema, [{"der": OTHER.der, "tset": FULL}])
    assert (absent["state"], absent["detail"], absent["ca_trust"], absent["matches"]) == ("absent", "no-row", "none", [])
    denied = _classify(tmp_path / "d", schema, [{"der": MITM.der, "tset": tset_xml([{dpi.TS_RESULT: 3}])}])
    assert (denied["state"], denied["detail"], denied["ca_trust"]) == ("partial", "deny", "none")
    broken = _classify(tmp_path / "b", schema, [{"der": MITM.der, "tset": tset_xml({dpi.TS_RESULT: 1})}])
    assert (broken["state"], broken["detail"]) == ("partial", "invalid") and "배열 아님" in broken["matches"][0]["tset_error"]


def test_classify_matches_by_der_when_the_key_column_differs_and_flags_same_subject_certificates(tmp_path):
    by_data = _classify(tmp_path / "x", "sha256", [{"der": MITM.der, "tset": FULL, "digest": b"\x00" * 32}])
    assert by_data["state"] == "full" and by_data["matches"][0]["digest"] == "00" * 32
    as_text = _classify(tmp_path / "t", "sha256", [{"der": MITM.der, "tset": FULL, "digest": MITM.sha256.upper()}])
    assert as_text["state"] == "full"                                                # TEXT 16진수 키도 일치
    regenerated = mutated(MITM)
    assert ca_identity_from_bytes(regenerated).subject == MITM.subject
    other = _classify(tmp_path / "o", "sha256", [{"der": regenerated, "tset": FULL}])
    assert other["state"] == "absent" and len(other["same_subject_other"]) == 1
    lines = dpi.result_lines(other, MITM)
    assert any(line.startswith("동일 주체의 다른 인증서 등록 (SHA-256 ") and line.endswith("→ 프록시 CA 재생성 여부 확인") for line in lines)


def test_classify_uuid_rows_that_disagree_stay_undecided(tmp_path):
    """uuid 형식에서 같은 인증서의 행이 도메인별로 다르면 판정 미확정 (도메인 대응은 실기기 미검증) → ca_trust=unknown."""
    rows = [{"der": MITM.der, "tset": FULL, "uuid": UUID_TRUSTD}, {"der": MITM.der, "tset": SSL_UNSPECIFIED, "uuid": UUID_MOBILE}]
    result = _classify(tmp_path, "sha256-uuid", rows)
    assert (result["state"], result["detail"], result["ca_trust"]) == ("partial", "uuid-conflict", "unknown")
    assert {m["uuid"] for m in result["matches"]} == {"FFFFEEEE-DDDD-CCCC-BBBB-AAAA0000011A", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5"}
    agree = _classify(tmp_path / "agree", "sha256-uuid", [{"der": MITM.der, "tset": FULL, "uuid": UUID_TRUSTD},
                                                          {"der": MITM.der, "tset": FULL, "uuid": UUID_MOBILE}])
    assert (agree["state"], agree["ca_trust"]) == ("full", "system")
    lines = dpi.result_lines(result, MITM)
    assert "iOS 신뢰 상태: 같은 인증서의 uuid 별 신뢰 설정 상이 → 판정 미확정 (도메인 대응 실기기 미검증)" in lines
    assert lines[-2] == "CA 신뢰 판정: ca_trust=unknown (판정 미확정) → 기기 설정 확인 후 xraygun flows session update --ca-trust system|none"


def test_classify_rows_that_disagree_without_uuid_column_stay_undecided(tmp_path):
    """uuid 열 없는 형식에서 키 열로 일치한 행과 DER 로 일치한 행의 평가가 다르면 행별 상이 → ca_trust=unknown."""
    rows = [{"der": MITM.der, "tset": FULL}, {"der": MITM.der, "tset": SSL_UNSPECIFIED, "digest": b"\x01" * 32}]
    result = _classify(tmp_path, "sha256", rows)
    assert (result["state"], result["detail"], result["ca_trust"]) == ("partial", "row-conflict", "unknown")
    lines = dpi.result_lines(result, MITM)
    assert "iOS 신뢰 상태: 같은 인증서의 행별 신뢰 설정 상이 → 판정 미확정 (저장소 사본 확인)" in lines
    assert dpi.next_step_line(result) is None and not any("uuid" in line for line in lines)


def test_classify_conditional_trust_is_not_recorded(tmp_path):
    tset = tset_xml([{dpi.TS_POLICY: dpi.SSL_POLICY_OID, dpi.TS_POLICY_STRING: "api.example.test", dpi.TS_RESULT: 1}])
    result = _classify(tmp_path, "sha256", [{"der": MITM.der, "tset": tset}])
    assert (result["state"], result["detail"], result["ca_trust"]) == ("partial", "conditional", "unknown")
    assert "iOS 신뢰 상태: 등록·호스트별 조건부 신뢰 → 판정 미확정 (인증서 신뢰 설정 화면 확인)" in dpi.result_lines(result, MITM)
    assert dpi.next_step_line(result) is None                                        # 미확정: 기록 명령만 안내


def test_result_lines_follow_fact_then_judgement_and_name_the_unverified_part(tmp_path):
    full = _classify(tmp_path / "f", "sha256", [{"der": MITM.der, "tset": FULL}])
    lines = dpi.result_lines(full, MITM)
    assert lines[0].startswith("프록시 CA 식별: SHA-1=99:7C:19:2B") and "SHA-256=69:73:93:F4" in lines[0]
    assert lines[1].startswith("주체 CN=mitmproxy, O=mitmproxy / 발급자 CN=mitmproxy")
    assert "저장소 형식: tsettings(sha256·subj·tset·data) sha256 키 형식, 등록 인증서 1개" in lines
    assert "프록시 CA 등록: 행 1/1" in lines and "신뢰 설정: 빈 배열 (제약 없음)" in lines
    assert "TLS 서버 평가: 빈 배열 → 자체 서명 루트를 모든 정책에 신뢰 (제약 없는 앵커)" in lines
    assert "iOS 신뢰 상태: 등록·전체 신뢰 → 프록시 CA 로 앱 TLS 가로채기 가능 (NETWORK-06 단계 조건)" in lines
    assert lines[-2] == "CA 신뢰 판정: ca_trust=system (iOS 전체 신뢰) → 캡처 세션 기록 (xraygun flows session update --ca-trust system)"
    assert lines[-1] == dpi.UNVERIFIED_NOTE and "실기기 미검증" in lines[-1]
    partial = _classify(tmp_path / "p", "sha256", [{"der": MITM.der, "tset": SSL_UNSPECIFIED}])
    plines = dpi.result_lines(partial, MITM)
    assert "신뢰 설정 제약 #1: 정책 TLS(1.2.840.113635.100.1.3), 결과 Unspecified(4)" in plines
    assert "신뢰 설정 제약 #2: 결과 TrustRoot(1) 기본값" in plines
    assert "TLS 서버 평가: 첫 일치 제약 #1 결과 Unspecified(4) → 신뢰 미지정, 앵커 아님" in plines
    assert "iOS 신뢰 상태: 등록·전체 신뢰 아님(신뢰 미지정) → 앱 TLS 에서 미신뢰 (NETWORK-04 단계 조건)" in plines
    assert plines[-2] == "CA 신뢰 판정: ca_trust=none (전체 신뢰 아님) → 캡처 세션 기록 (xraygun flows session update --ca-trust none)"
    assert plines[-3] == ("NETWORK-06 단계 전환 시: 설정 > 일반 > 정보 > 인증서 신뢰 설정 → 루트 인증서 전체 신뢰 활성화 후 "
                          "xraygun ca check --ssh 재확인")
    assert dpi.next_step_line(full) is None and not any(line.startswith("NETWORK-06 단계 전환 시") for line in lines)
    absent = _classify(tmp_path / "a", "sha256", [])
    alines = dpi.result_lines(absent, MITM)
    assert "프록시 CA 등록: 없음 (등록 인증서 0개 중 일치 0개)" in alines
    assert alines[-2] == "CA 신뢰 판정: ca_trust=none (미등록) → 캡처 세션 기록 (xraygun flows session update --ca-trust none)"
    assert alines[-3].startswith("NETWORK-06 단계 전환 시: CA 프로파일 설치(xraygun proxy guide --ios) → ")
    for line in lines + plines + alines:
        assert not _rule_violation(line), line


# ---------------------------------------------------------------------------- SSH 대상·명령 조립

def test_parse_ssh_target_accepts_user_host_port_forms(tmp_path):
    t = dpi.parse_ssh_target("root@192.168.0.20")
    assert (t.user, t.host, t.port, t.key, t.display) == ("root", "192.168.0.20", 22, None, "root@192.168.0.20:22")
    assert dpi.parse_ssh_target("192.168.0.20:2222").to_dict() == {"user": "root", "host": "192.168.0.20", "port": 2222, "key": None,
                                                                   "display": "root@192.168.0.20:2222"}
    assert dpi.parse_ssh_target("iphone.local", user="mobile").destination == "mobile@iphone.local"
    assert dpi.parse_ssh_target("mobile@iphone", user="mobile").user == "mobile"
    key = tmp_path / "id_ed25519"
    key.write_text("시험용 키 자리표시\n", encoding="utf-8")
    assert dpi.parse_ssh_target("root@10.0.0.2", key=str(key)).key == str(key.resolve())


@pytest.mark.parametrize("spec, user, needle", [
    ("", None, "SSH 대상 형식 오류"),
    ("root@", None, "SSH 대상 형식 오류"),
    ("@host", None, "SSH 대상 형식 오류"),
    ("root@-oProxyCommand=touch", None, "SSH 대상 형식 오류"),
    ("-oProxyCommand=touch", None, "SSH 대상 형식 오류"),
    ("root@fe80::1", None, "SSH 대상 형식 오류"),
    ("root@[::1]:22", None, "SSH 대상 형식 오류"),
    ("root@host name", None, "SSH 대상 형식 오류"),
    ("root@a@b", None, "SSH 대상 형식 오류"),
    ("root@host:", None, "SSH 대상 형식 오류"),
    ("root@host:0", None, "SSH 포트 범위 오류: 0 → 1–65535 정수"),
    ("root@host:65536", None, "SSH 포트 범위 오류"),
    ("root@host:22x", None, "SSH 포트 범위 오류"),
    ("-oX@host", None, "SSH 사용자 형식 오류"),
    ("host", "-oProxyCommand=x", "SSH 사용자 형식 오류"),
    ("root@host", "mobile", "SSH 사용자 불일치: --ssh 의 root 와 --ssh-user mobile → 한 곳에만 지정"),
])
def test_parse_ssh_target_rejects_injection_and_bad_values(spec, user, needle):
    with pytest.raises(ValueError) as e:
        dpi.parse_ssh_target(spec, user=user)
    assert needle in str(e.value)
    assert not _rule_violation(str(e.value))


def test_parse_ssh_target_requires_an_existing_key_file(tmp_path):
    with pytest.raises(ValueError, match="SSH 키 파일 없음"):
        dpi.parse_ssh_target("root@host", key=str(tmp_path / "absent_key"))
    with pytest.raises(ValueError, match="SSH 키 파일 없음"):
        dpi.parse_ssh_target("root@host", key=str(tmp_path))                        # 디렉터리


def test_ssh_and_scp_argv_are_batch_publickey_only_and_keep_host_key_checks(tmp_path):
    key = tmp_path / "k"
    key.write_text("x", encoding="utf-8")
    target = dpi.parse_ssh_target("mobile@192.168.0.20:2222", key=str(key))
    ssh = dpi.ssh_argv(target, "cat /x", ssh="ssh")
    scp = dpi.scp_argv(target, dpi.TRUST_STORE_PATH, ".", scp="scp")
    for argv in (ssh, scp):
        joined = " ".join(argv)
        assert "BatchMode=yes" in joined and "PreferredAuthentications=publickey" in joined and "PasswordAuthentication=no" in joined
        assert "ConnectTimeout=10" in joined and f"-i {key.resolve()} -o IdentitiesOnly=yes" in joined
        # 호스트 키 자동 수락 없음: 명령행 StrictHostKeyChecking=yes 가 사용자 ssh 설정의 accept-new·no 를 덮어씀 (known_hosts 위치는 그대로)
        assert argv[argv.index("StrictHostKeyChecking=yes") - 1] == "-o" and "UserKnownHostsFile" not in joined
        assert "accept-new" not in joined and "StrictHostKeyChecking=no" not in joined
        assert argv.index("--") < len(argv) - 2
    assert ssh[:4] == ["ssh", "-T", "-p", "2222"] and ssh[-2:] == ["mobile@192.168.0.20", "cat /x"]
    assert scp[:4] == ["scp", "-q", "-P", "2222"] and scp[-2:] == [f"mobile@192.168.0.20:{dpi.TRUST_STORE_PATH}", "."]
    many = dpi.scp_argv(target, [dpi.TRUST_STORE_PATH, dpi.TRUST_STORE_PATH + "-wal"], "out", scp="scp")
    assert many[-3:] == [f"mobile@192.168.0.20:{dpi.TRUST_STORE_PATH}", f"mobile@192.168.0.20:{dpi.TRUST_STORE_PATH}-wal", "out"]


@pytest.mark.parametrize("stderr, kind, needle", [
    ("ssh: connect to host 192.168.0.20 port 22: Connection refused", "refused", "SSH 연결 거부 (root@192.168.0.20:22)"),
    ("ssh: connect to host 192.168.0.20 port 22: Connection timed out", "timeout", "SSH 연결 시간 초과"),
    ("ssh: connect to host 192.168.0.20 port 22: No route to host", "unreachable", "SSH 대상 도달 불가"),
    ("ssh: Could not resolve hostname iphone: Name or service not known", "resolve", "SSH 호스트 이름 해석 실패 (192.168.0.20)"),
    ("root@192.168.0.20: Permission denied (publickey,password).", "auth", "SSH 키 인증 실패"),
    ("Load key \"/k\": incorrect passphrase supplied to decrypt private key", "auth", "ssh-add 로 에이전트 등록"),
    ("Host key verification failed.", "hostkey", "ssh -p 22 root@192.168.0.20 로 1회 접속해 지문 확인"),
    ("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed.", "hostkey-changed", "ssh-keygen -R 192.168.0.20"),
    ("kex_exchange_identification: Connection closed by remote host", "closed", "SSH 연결 종료"),
    ("subsystem request failed on channel 0\nscp: Connection closed", "tool-missing", "기기 파일 전송 수단 없음"),
    ("sh: scp: not found", "tool-missing", "기기 OpenSSH 패키지"),
    ("zsh: command not found: scp", "tool-missing", "기기 OpenSSH 패키지"),
    (f"scp: {dpi.TRUST_STORE_PATH}*: No such file or directory", "missing", "기기에 신뢰 저장소 파일 없음"),
    (f"cat: {dpi.TRUST_STORE_PATH}: Operation not permitted", "denied", "기기 파일 읽기 거부"),
    (f"scp: {dpi.TRUST_STORE_PATH}: Permission denied", "denied", "root 계정으로 재시도 (--ssh root@192.168.0.20)"),
    ("something odd happened", "other", "SSH 명령 실패 (종료 코드 7, root@192.168.0.20:22) → something odd happened"),
    ("", "other", "stderr 없음"),
])
def test_classify_ssh_failure_maps_openssh_messages_to_korean_diagnostics(stderr, kind, needle):
    err = dpi.classify_ssh_failure(7, stderr, dpi.parse_ssh_target("root@192.168.0.20"))
    assert err.kind == kind and needle in str(err) and err.returncode == 7
    assert not _rule_violation(str(err)) or kind == "other"


# ---------------------------------------------------------------------------- ssh·scp 대역

SHIM = r'''
"""ssh/scp 대역 (xraygun 시험용): 원격 경로 /private/... 를 XRAYGUN_FAKE_SSH_ROOT 아래 파일로 대응한다."""
import json, os, re, shutil, subprocess, sys, time
from pathlib import Path

PROG = globals().get("FAKE_PROG") or Path(sys.argv[0]).name
ROOT = Path(os.environ.get("XRAYGUN_FAKE_SSH_ROOT", "/nonexistent"))
MODE = os.environ.get("XRAYGUN_FAKE_SSH_MODE", "ok")
LOG = os.environ.get("XRAYGUN_FAKE_SSH_LOG")
if LOG:
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"prog": PROG, "argv": sys.argv[1:], "cwd": os.getcwd()}) + "\n")
args, rest, i = sys.argv[1:], [], 0
while i < len(args):
    a = args[i]
    if a == "--":
        rest = args[i + 1:]
        break
    if a in ("-p", "-P", "-o", "-i", "-l"):
        i += 2
        continue
    if a.startswith("-"):
        i += 1
        continue
    rest = args[i:]
    break
host = rest[0].split(":", 1)[0].split("@")[-1] if rest else "?"
CONN = {
    "refused": "ssh: connect to host %s port 22: Connection refused" % host,
    "timeout": "ssh: connect to host %s port 22: Connection timed out" % host,
    "unreachable": "ssh: connect to host %s port 22: No route to host" % host,
    "resolve": "ssh: Could not resolve hostname %s: Name or service not known" % host,
    "auth": "root@%s: Permission denied (publickey,password,keyboard-interactive)." % host,
    "hostkey": "No ED25519 host key is known for %s and you have requested strict checking.\nHost key verification failed." % host,
    "hostkey-changed": "@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.",
    "closed": "kex_exchange_identification: Connection closed by remote host\nConnection closed by %s port 22" % host,
}
if MODE in CONN:
    sys.stderr.write(CONN[MODE] + "\n")
    sys.exit(255)
if MODE == "hang":
    pidfile = os.environ.get("XRAYGUN_FAKE_SSH_PIDFILE")
    if pidfile:
        Path(pidfile).write_text(str(os.getpid()))
    time.sleep(60)
    sys.exit(0)


def local(remote):
    return ROOT / remote.lstrip("/")


if PROG == "scp":
    sources, dst = rest[:-1], rest[-1]               # 원격 경로 여러 개 + 로컬 대상 (OpenSSH scp 와 같은 인자 순서)
    remotes = [src.split(":", 1)[1] for src in sources]
    if MODE == "nosftp":
        sys.stderr.write("subsystem request failed on channel 0\nscp: Connection closed\n")
        sys.exit(255)
    if MODE == "noscp":
        sys.stderr.write("sh: scp: not found\n")
        sys.exit(1)
    if MODE == "denied":
        for remote in remotes:
            sys.stderr.write("scp: %s: Operation not permitted\n" % remote)
        sys.exit(1)
    failed = False
    for remote in remotes:
        if MODE == "noglob" and "*" in remote:        # 원격 와일드카드를 확장하지 않는 scp (파일이 있어도 없음으로 보고)
            sys.stderr.write("scp: %s: No such file or directory\n" % remote)
            failed = True
            continue
        pattern = local(remote)
        matches = sorted(pattern.parent.glob(pattern.name)) if pattern.parent.is_dir() else []
        if not matches:
            sys.stderr.write("scp: %s: No such file or directory\n" % remote)
            failed = True
            continue
        for m in matches:
            if MODE == "partial" and m.name.endswith("-wal"):
                sys.stderr.write("scp: %s: Permission denied\n" % ("/" + str(m.relative_to(ROOT))))
                failed = True
                continue
            target = Path(dst) / m.name if Path(dst).is_dir() else Path(dst)
            if MODE == "slowcopy":                    # 큰 파일을 조금씩 쓰는 전송 (받는 동안 크기 감시 확인용)
                with open(m, "rb") as src_fo, open(target, "wb") as out_fo:
                    while True:
                        block = src_fo.read(256 * 1024)
                        if not block:
                            break
                        out_fo.write(block)
                        out_fo.flush()
                        time.sleep(0.05)
            else:
                shutil.copyfile(m, target)
    sys.exit(1 if failed else 0)
command = " ".join(rest[1:])
if MODE == "denied" and "cat" in command:
    sys.stderr.write("cat: /private/var/protected/trustd/private/TrustStore.sqlite3: Operation not permitted\n")
    sys.exit(1)
command = re.sub(r"(^|[\s'\"])/private/", lambda m: m.group(1) + str(ROOT) + "/private/", command)
env = dict(os.environ, PATH="/usr/bin:/bin")          # 원격 셸 PATH (시험이 로컬 PATH 를 대역 디렉터리로 좁혀도 cat 사용)
proc = subprocess.run(["/bin/sh", "-c", command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
sys.stdout.buffer.write(proc.stdout)
sys.stderr.write(proc.stderr.decode("utf-8", "replace").replace(str(ROOT), ""))
sys.exit(proc.returncode)
'''


class FakeSsh:
    """PATH 앞에 둘 ssh·scp 대역과 기기 파일 시스템(root/private/…) 묶음."""

    def __init__(self, base: Path, monkeypatch, *, programs: tuple[str, ...] = ("ssh", "scp")) -> None:
        self.base, self.monkeypatch = base, monkeypatch
        self.bin = base / "bin"
        self.root = base / "device"
        self.log = base / "ssh.log"
        self.bin.mkdir(parents=True, exist_ok=True)
        self.root.mkdir(parents=True, exist_ok=True)
        shim = base / "fake_ssh.py"
        shim.write_text(SHIM, encoding="utf-8")
        for prog in programs:
            path = self.bin / prog
            path.write_text(f"#!{sys.executable}\nimport runpy\nrunpy.run_path({str(shim)!r}, init_globals={{'FAKE_PROG': {prog!r}}}, "
                            "run_name='__main__')\n", encoding="utf-8")
            path.chmod(0o755)
        monkeypatch.setenv("PATH", str(self.bin) + os.pathsep + os.environ.get("PATH", ""))
        monkeypatch.setenv("XRAYGUN_FAKE_SSH_ROOT", str(self.root))
        monkeypatch.setenv("XRAYGUN_FAKE_SSH_LOG", str(self.log))
        monkeypatch.delenv("XRAYGUN_FAKE_SSH_MODE", raising=False)

    def mode(self, value: str) -> None:
        self.monkeypatch.setenv("XRAYGUN_FAKE_SSH_MODE", value)

    @property
    def store(self) -> Path:
        return self.root / dpi.TRUST_STORE_PATH.lstrip("/")

    def install(self, schema: str, rows: list[dict[str, Any]], **kwargs: Any) -> Path:
        return build_trust_store(self.store, schema, rows, **kwargs)

    def calls(self) -> list[dict[str, Any]]:
        if not self.log.is_file():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture()
def fake_ssh(tmp_path, monkeypatch):
    return FakeSsh(tmp_path / "fake", monkeypatch)


@POSIX_ONLY
def test_fetch_with_scp_copies_the_store_and_its_wal_and_drops_shm(fake_ssh, tmp_path):
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    for suffix, data in (("-wal", b"wal-bytes"), ("-shm", b"shm-bytes")):
        Path(str(fake_ssh.store) + suffix).write_bytes(data)
    target = dpi.parse_ssh_target("root@192.168.0.20")
    out = tmp_path / "copy"
    fetched = dpi.SshTransport(target).fetch_trust_store(out)
    assert fetched.method == "scp" and fetched.path == out / "TrustStore.sqlite3" and fetched.sidecars == ["-wal"]
    assert fetched.sha256 == hashlib.sha256(fake_ssh.store.read_bytes()).hexdigest() and fetched.size == fake_ssh.store.stat().st_size
    assert not (out / "TrustStore.sqlite3-shm").exists() and (out / "TrustStore.sqlite3-wal").read_bytes() == b"wal-bytes"
    calls = fake_ssh.calls()
    assert [c["prog"] for c in calls] == ["scp"] and calls[0]["argv"][-4:-1] == [                # 정확한 세 이름 (와일드카드 없음)
        f"root@192.168.0.20:{dpi.TRUST_STORE_PATH}", f"root@192.168.0.20:{dpi.TRUST_STORE_PATH}-wal",
        f"root@192.168.0.20:{dpi.TRUST_STORE_PATH}-journal"]
    assert Path(calls[0]["cwd"]).resolve() == out.resolve() and calls[0]["argv"][-1] == "."
    assert fetched.to_dict() == {"method": "scp", "bytes": fetched.size, "sha256": fetched.sha256, "sidecars": ["-wal"], "notes": []}


@POSIX_ONLY
@pytest.mark.parametrize("mode", ["nosftp", "noscp"])
def test_fetch_falls_back_to_ssh_cat_when_the_device_lacks_scp_or_sftp_server(fake_ssh, tmp_path, mode):
    fake_ssh.install("sha256-uuid", [{"der": MITM.der, "tset": FULL}])
    Path(str(fake_ssh.store) + "-wal").write_bytes(b"w" * 10)
    fake_ssh.mode(mode)
    fetched = dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20:2222")).fetch_trust_store(tmp_path / "c")
    assert fetched.method == "ssh-cat" and fetched.sidecars == ["-wal"]
    assert fetched.path.read_bytes() == fake_ssh.store.read_bytes()
    assert fetched.notes and fetched.notes[0].startswith("scp 전송 불가(") and fetched.notes[0].endswith("→ ssh 원격 cat 으로 사본 수신")
    progs = [c["prog"] for c in fake_ssh.calls()]
    assert progs[0] == "scp" and progs[1:] == ["ssh", "ssh", "ssh"]                 # 주 파일 + -wal + -journal 확인
    assert all(c["argv"][:4] == ["-T", "-p", "2222", "-o"] for c in fake_ssh.calls()[1:])


@POSIX_ONLY
def test_fetch_uses_ssh_cat_when_scp_is_missing_locally(tmp_path, monkeypatch):
    fake = FakeSsh(tmp_path / "fake", monkeypatch, programs=("ssh",))
    fake.install("sha256", [{"der": MITM.der, "tset": FULL}])
    monkeypatch.setenv("PATH", str(fake.bin))                                       # 시스템 scp 도 가림
    fetched = dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert fetched.method == "ssh-cat" and fetched.notes == ["scp 전송 불가(로컬 scp 실행 파일 없음) → ssh 원격 cat 으로 사본 수신"]
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "d")
    assert e.value.kind == "tool-missing" and str(e.value) == dpi.SSH_BIN_MISSING and "Windows" in str(e.value)


@POSIX_ONLY
@pytest.mark.parametrize("mode, kind", [
    ("refused", "refused"), ("timeout", "timeout"), ("unreachable", "unreachable"), ("resolve", "resolve"), ("auth", "auth"),
    ("hostkey", "hostkey"), ("hostkey-changed", "hostkey-changed"), ("closed", "closed"), ("denied", "denied"),
])
def test_fetch_failures_carry_korean_diagnostics(fake_ssh, tmp_path, mode, kind):
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    fake_ssh.mode(mode)
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert e.value.kind == kind, (mode, str(e.value), e.value.detail)
    assert str(e.value) == dpi.SSH_FAILURE_KO[kind].format(dest="root@192.168.0.20:22", host="192.168.0.20", port=22, user="root",
                                                           path=dpi.TRUST_STORE_PATH)


@POSIX_ONLY
def test_fetch_reports_a_missing_store_and_a_denied_cat(fake_ssh, tmp_path, monkeypatch):
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert e.value.kind == "missing" and "iOS 14 미만 기기는 다른 위치(실기기 미검증)" in str(e.value)
    assert [c["prog"] for c in fake_ssh.calls()] == ["scp", "ssh"]                 # scp 의 파일 없음은 원격 cat 으로 재확인 후 확정
    target = dpi.parse_ssh_target("mobile@192.168.0.20")
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(target, scp=str(tmp_path / "no-such-scp")).fetch_trust_store(tmp_path / "d")
    assert e.value.kind == "tool-missing" and str(e.value).startswith("no-such-scp 실행 파일 없음 → OpenSSH 클라이언트 설치")
    cat_only = FakeSsh(tmp_path / "cat-only", monkeypatch, programs=("ssh",))          # 로컬 scp 없음 → 원격 cat 경로
    cat_only.install("sha256", [{"der": MITM.der, "tset": FULL}])
    monkeypatch.setenv("PATH", str(cat_only.bin))
    cat_only.mode("denied")
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(target).fetch_trust_store(tmp_path / "e")
    assert e.value.kind == "denied" and "데이터 볼트 보호(trustd 전용 권한)" in str(e.value)
    assert [c["prog"] for c in cat_only.calls()] == ["ssh"]


@POSIX_ONLY
def test_exact_name_scp_does_not_depend_on_remote_glob_expansion(fake_ssh, tmp_path):
    """정확한 세 이름만 요청하므로 원격 와일드카드를 확장하지 않는 scp(noglob 대역)도 그대로 받는다. 없는 부속 파일(-journal)은 정상으로
    보고 메모를 남기지 않는다."""
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    Path(str(fake_ssh.store) + "-wal").write_bytes(b"w")
    fake_ssh.mode("noglob")
    fetched = dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert fetched.method == "scp" and fetched.sidecars == ["-wal"] and fetched.path.read_bytes() == fake_ssh.store.read_bytes()
    assert fetched.notes == [] and [c["prog"] for c in fake_ssh.calls()] == ["scp"]
    assert dpi.SCP_RECHECK_NOTE.endswith("→ ssh 원격 cat 으로 재확인")                        # 주 파일 없음 보고는 cat 으로 재확인 (아래 시험)


@POSIX_ONLY
def test_partial_scp_copy_keeps_the_main_file_with_a_note(fake_ssh, tmp_path):
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    Path(str(fake_ssh.store) + "-wal").write_bytes(b"")
    fake_ssh.mode("partial")
    fetched = dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert fetched.method == "scp" and fetched.sidecars == []
    assert fetched.notes[0].startswith("부속 파일 일부 복사 실패 (scp: ") and fetched.notes[0].endswith("→ 최근 변경 누락 가능")


@POSIX_ONLY
def test_hung_ssh_is_killed_at_the_timeout(fake_ssh, tmp_path, monkeypatch):
    pidfile = tmp_path / "shim.pid"
    monkeypatch.setenv("XRAYGUN_FAKE_SSH_PIDFILE", str(pidfile))
    fake_ssh.mode("hang")
    started = time.monotonic()
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20"), timeout=1.5).fetch_trust_store(tmp_path / "c")
    assert e.value.kind == "command-timeout" and "SSH 명령 시간 초과 (1초, root@192.168.0.20:22)" in str(e.value)
    assert time.monotonic() - started < 20
    pid = int(pidfile.read_text())
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        pytest.fail(f"대역 프로세스 {pid} 가 시간 초과 후에도 남아 있음")


@POSIX_ONLY
def test_oversized_store_is_refused(fake_ssh, tmp_path, monkeypatch):
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    monkeypatch.setattr(dpi, "MAX_STORE_BYTES", 1024)
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert e.value.kind == "too-large" and "크기 상한(1KB) 초과" in str(e.value)


@POSIX_ONLY
@pytest.mark.parametrize("schema", list(APPLE_SCHEMAS))
def test_ios_ca_check_end_to_end_cleans_its_temporary_copy(fake_ssh, tmp_path, monkeypatch, schema):
    fake_ssh.install(schema, [{"der": OTHER.der, "tset": FULL}, {"der": MITM.der, "tset": FULL}], wal=False)
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    result = dpi.ios_ca_check(MITM, dpi.parse_ssh_target("root@192.168.0.20"))
    assert list(scratch.iterdir()) == []                                             # 사본 삭제
    assert (result["platform"], result["method"], result["state"], result["ca_trust"]) == ("ios", "ssh", "full", "system")
    assert result["record_command"] == "xraygun flows session update --ca-trust system"
    assert result["identity"]["sha1"] == hashlib.sha1(MITM.der).hexdigest() and result["identity"]["sha256"] == MITM.sha256
    assert result["target"]["display"] == "root@192.168.0.20:22" and result["remote_path"] == dpi.TRUST_STORE_PATH
    assert result["transfer"]["method"] == "scp" and result["store"]["schema"] == schema and result["store"]["rows"] == 2
    text = "\n".join(result["lines"])
    assert f"iOS 신뢰 저장소 사본: root@192.168.0.20:22 {dpi.TRUST_STORE_PATH} (scp, " in text
    json.dumps(result)                                                               # --json 출력 가능
    fake_ssh.install(schema, [{"der": MITM.der, "tset": SSL_UNSPECIFIED}])
    partial = dpi.ios_ca_check(MITM, dpi.parse_ssh_target("root@192.168.0.20"))
    assert (partial["state"], partial["ca_trust"], partial["record_command"]) == ("partial", "none",
                                                                                   "xraygun flows session update --ca-trust none")


@POSIX_ONLY
def test_ios_ca_check_reads_a_wal_mode_store_through_the_shim(fake_ssh, tmp_path):
    """기기 저장소가 WAL 모드이고 최근 행이 -wal 에만 있을 때 scp 와일드카드 사본으로 판정한다."""
    store = fake_ssh.store
    store.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(store))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.executescript(APPLE_SCHEMAS["sha256-uuid"])
    con.execute("INSERT INTO tsettings(sha256,subj,tset,data,uuid) VALUES (?,?,?,?,?)",
                (hashlib.sha256(MITM.der).digest(), b"s", FULL, MITM.der, UUID_TRUSTD))
    con.commit()
    try:
        result = dpi.ios_ca_check(MITM, dpi.parse_ssh_target("root@192.168.0.20"))
        assert result["state"] == "full" and "-wal" in result["transfer"]["sidecars"]
        assert "WAL 포함" in "\n".join(result["lines"])
    finally:
        con.close()


# ---------------------------------------------------------------------------- 손상·악의적 사본, 전송 크기 상한 (RV:flows-ios A4·A8)

def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def hostile_cert(extension: bytes = b"") -> bytes:
    """빈 Extension SEQUENCE(또는 지정 내용)를 담은 최소 인증서 DER (서명 없음, 해석기 경계 시험용)."""
    name = _tlv(0x30, _tlv(0x31, _tlv(0x30, _tlv(0x06, bytes([0x55, 0x04, 0x03])) + _tlv(0x0C, b"Hostile Row"))))
    validity = _tlv(0x30, _tlv(0x17, b"200101000000Z") + _tlv(0x17, b"300101000000Z"))
    exts = _tlv(0xA3, _tlv(0x30, _tlv(0x30, extension)))
    tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01") + _tlv(0x30, b"") + name + validity + name + _tlv(0x30, b"") + exts)
    return _tlv(0x30, tbs + _tlv(0x30, b"") + _tlv(0x03, b"\x00"))


def test_hostile_certificate_rows_do_not_stop_classification(tmp_path):
    """A4(a): 다른 행의 data 가 빈 Extension SEQUENCE(또는 OID 없는 Extension)인 인증서여도 판정은 계속된다 (그 행은 인증서 아님으로 처리)."""
    for ext in (b"", _tlv(0x04, b"x") + _tlv(0x04, b"y")):
        with pytest.raises(ValueError, match="Extension 구조 오류"):
            ca_identity_from_bytes(hostile_cert(ext))
        store = build_trust_store(tmp_path / ext.hex() / "TrustStore.sqlite3", "sha256",
                                  [{"der": hostile_cert(ext), "tset": FULL}, {"der": MITM.der, "tset": FULL}])
        result = dpi.classify_trust(dpi.read_trust_store(store), MITM)
        assert (result["state"], result["ca_trust"], result["same_subject_other"]) == ("full", "system", [])
        json.dumps(result)


def test_deeply_nested_or_self_referencing_tsets_are_refused_before_further_processing(tmp_path):
    """A4(b): 크기 상한 안의 깊은 중첩(XML, expat 은 비재귀)·순환·공유 참조 확장(바이너리 plist) tset 은 해석 생략 (재귀 한도·지수 시간 없음)."""
    deep = (b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">' + b"<array>" * 5000 + b"</array>" * 5000 + b"</plist>")
    assert len(deep) < dpi.MAX_TSET_BYTES
    expanding: list = []
    for _ in range(60):
        expanding = [expanding, expanding]                                         # 공유 참조: 바이너리 plist 61개 객체, 순회 시 2^60 노드
    cyclic: list = []
    cyclic.append(cyclic)                                                          # 자기 참조 배열
    started = time.monotonic()
    for blob in (deep, plistlib.dumps(expanding, fmt=plistlib.FMT_BINARY), plistlib.dumps(cyclic, fmt=plistlib.FMT_BINARY)):
        assert len(blob) < dpi.MAX_TSET_BYTES
        out = dpi.decode_tset(blob)
        assert out.constraints is None and ("tset 구조 상한(중첩 32단계·값 10000개) 초과" in out.error or "해석 실패" in out.error), out.error
        store = build_trust_store(tmp_path / hashlib.sha1(blob).hexdigest() / "TrustStore.sqlite3", "sha256", [{"der": MITM.der, "tset": blob}])
        result = dpi.classify_trust(dpi.read_trust_store(store), MITM)
        assert (result["state"], result["detail"], result["ca_trust"]) == ("partial", "invalid", "none")
        assert result["matches"][0]["tset_error"] == out.error and result["matches"][0]["constraints"] is None
        json.dumps(result)
        assert any("신뢰 설정: tset" in line for line in dpi.result_lines(result, MITM))
    assert time.monotonic() - started < 10
    nested: list = []
    cursor = nested
    for _ in range(5000):
        nxt: list = []
        cursor.append(nxt)
        cursor = nxt
    converted = dpi.constraints_json(nested)                                       # decode_tset 을 거치지 않은 값도 재귀 한도 오류 없음
    depth, node = 0, converted
    while isinstance(node, list) and node:
        node, depth = node[0], depth + 1
    assert node == dpi.CONSTRAINT_DEPTH_NOTE and depth == dpi.MAX_TSET_DEPTH
    assert dpi.constraints_json([float("nan"), float("inf")]) == ["nan", "inf"]
    line = dpi.describe_constraint({dpi.TS_POLICY: "1.2.3", dpi.TS_POLICY_STRING: "h" * 5000, dpi.TS_ALLOWED_ERROR: list(range(2000))})
    assert len(line) < 500 and "…" in line                                         # 거대 값은 요약 줄에서 잘림


class _CopyTransport:
    """기기 대신 로컬 사본을 내려받기 결과로 주는 전송 대역 (POSIX 대역 없이 ios_ca_check 통합 경로 시험)."""

    def __init__(self, store: Path) -> None:
        self.store = store

    def fetch_trust_store(self, dest_dir, *, remote_path: str = dpi.TRUST_STORE_PATH):
        dest = Path(dest_dir) / dpi.TRUST_STORE_NAME
        shutil.copyfile(self.store, dest)
        return dpi.FetchResult(path=dest, method="scp", size=dest.stat().st_size, sha256="0" * 64, remote_path=remote_path)


def test_ios_ca_check_turns_unexpected_parser_failures_into_a_korean_trust_store_error(tmp_path, monkeypatch):
    """A4(c): 사본 해석·판정 중 예상하지 못한 오류(해석기 결함·비정상 구조)는 추적 정보가 아니라 TrustStoreError 한국어 문구로."""
    store = build_trust_store(tmp_path / "s" / "TrustStore.sqlite3", "sha256", [{"der": MITM.der, "tset": FULL}])
    target = dpi.parse_ssh_target("root@192.168.0.20")
    assert dpi.ios_ca_check(MITM, target, transport=_CopyTransport(store))["state"] == "full"

    def broken(*_a, **_k):
        raise IndexError("list index out of range")

    monkeypatch.setattr(dpi, "classify_trust", broken)
    with pytest.raises(dpi.TrustStoreError) as e:
        dpi.ios_ca_check(MITM, target, transport=_CopyTransport(store))
    assert str(e.value) == dpi.TRUST_STORE_PARSE_ERROR.format(err="IndexError") and not _rule_violation(str(e.value))
    monkeypatch.setattr(dpi, "classify_trust", lambda *_a, **_k: (_ for _ in ()).throw(RecursionError("deep")))
    with pytest.raises(dpi.TrustStoreError, match="비정상 행 구조 \\(RecursionError\\)"):
        dpi.ios_ca_check(MITM, target, transport=_CopyTransport(store))


def test_bounded_runner_streams_stdout_to_a_file_and_stops_at_the_limit(tmp_path):
    """A8 (근본 원인): 원격 cat 출력은 상한까지만 읽어 파일로 바로 기록하고 넘으면 프로세스를 멈춘다 (전체를 메모리에 모으지 않음).
    scp 처럼 파일로 내려받는 전송은 받는 동안 파일 크기를 감시해 상한에서 멈춘다."""
    writer = [sys.executable, "-c", "import sys\nfor _ in range(64): sys.stdout.buffer.write(b'x' * 131072)\nsys.stdout.flush()"]
    whole = dpi._run_bounded(writer, timeout=30)
    assert whole.returncode == 0 and len(whole.stdout) == 64 * 131072
    sink_path = tmp_path / "out.bin"
    with open(sink_path, "wb") as fo:
        streamed = dpi._run_bounded(writer, timeout=30, sink=fo, limit=64 * 131072)
    assert streamed.stdout == b"" and sink_path.stat().st_size == 64 * 131072        # 상한 정확히 같으면 허용, 메모리에는 없음
    with open(sink_path, "wb") as fo, pytest.raises(dpi.OutputLimitExceeded) as e:
        dpi._run_bounded(writer, timeout=30, sink=fo, limit=1024 * 1024)
    assert e.value.limit == 1024 * 1024 and sink_path.stat().st_size <= 1024 * 1024
    grow = tmp_path / "grow"
    grow.mkdir()
    pidfile = tmp_path / "grow.pid"
    grower = [sys.executable, "-c", (
        "import os, sys, time\n"
        f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        f"fo = open({str(grow / 'big')!r}, 'wb')\n"
        "for _ in range(400):\n    fo.write(b'y' * 65536); fo.flush(); time.sleep(0.01)\n")]
    started = time.monotonic()
    with pytest.raises(dpi.OutputLimitExceeded):
        dpi._run_bounded(grower, timeout=60, limit=512 * 1024, watch=lambda: dpi._largest_file(grow))
    assert time.monotonic() - started < 3 and (grow / "big").stat().st_size < 400 * 65536
    pid = int(pidfile.read_text())
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            break
        time.sleep(0.05)
    else:
        pytest.fail(f"감시 상한 초과 뒤에도 프로세스 {pid} 가 남아 있음")


def test_largest_file_sees_the_size_of_a_file_still_being_written(tmp_path):
    """실기기 회귀(Windows): 디렉터리 항목의 크기는 파일을 닫을 때까지 0 이라 내려받는 중의 상한 검사가 동작하지 않았다."""
    with open(tmp_path / "TrustStore.sqlite3", "wb") as fo:
        fo.write(b"x" * 300_000)
        fo.flush()
        assert dpi._largest_file(tmp_path) == 300_000
    assert dpi._largest_file(tmp_path / "absent") == 0


@POSIX_ONLY
def test_oversized_sidecars_and_slow_large_copies_are_refused_before_parsing(fake_ssh, tmp_path, monkeypatch):
    """A8: 부속 파일(-wal)도 파일별 상한을 적용하고 해석 전에 거부한다. 받는 동안 상한을 넘으면 scp 를 멈춘다."""
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    monkeypatch.setattr(dpi, "MAX_STORE_BYTES", 256 * 1024)
    with open(str(fake_ssh.store) + "-wal", "wb") as fo:
        fo.truncate(2 * 1024 * 1024)                                               # 2 MiB 희소 -wal (상한 256 KiB)
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "c")
    assert e.value.kind == "too-large" and f"({dpi.TRUST_STORE_PATH}-wal)" in str(e.value)
    Path(str(fake_ssh.store) + "-wal").unlink()
    with open(fake_ssh.store, "ab") as fo:
        fo.truncate(4 * 1024 * 1024)                                               # 4 MiB 주 파일을 조금씩 받는 scp
    fake_ssh.mode("slowcopy")
    started = time.monotonic()
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "d")
    assert e.value.kind == "too-large" and f"({dpi.TRUST_STORE_PATH})" in str(e.value)
    partial = tmp_path / "d" / dpi.TRUST_STORE_NAME
    assert not partial.exists() or partial.stat().st_size < 4 * 1024 * 1024          # 끝까지 받기 전에 멈춤
    assert time.monotonic() - started < 10


@POSIX_ONLY
def test_ssh_cat_fallback_streams_each_file_within_the_cap(fake_ssh, tmp_path, monkeypatch):
    """A8: scp 가 없는 기기의 원격 cat 은 파일별로 상한까지만 읽어 바로 기록한다 (CompletedProcess 에 본문 없음). 상한을 넘는 주 파일은
    too-large, 부분 사본은 남기지 않는다."""
    fake_ssh.install("sha256", [{"der": MITM.der, "tset": FULL}])
    Path(str(fake_ssh.store) + "-wal").write_bytes(b"w" * 10)
    fake_ssh.mode("noscp")
    seen: list[tuple[str, bool, int]] = []

    def recording(argv, **kwargs):
        res = dpi._run_bounded(argv, **kwargs)
        seen.append((argv[-1], kwargs.get("sink") is not None, len(res.stdout)))
        return res

    transport = dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20"), runner=recording)
    fetched = transport.fetch_trust_store(tmp_path / "c")
    assert fetched.method == "ssh-cat" and fetched.sidecars == ["-wal"] and fetched.path.read_bytes() == fake_ssh.store.read_bytes()
    cats = [entry for entry in seen if "cat " in entry[0]]
    assert len(cats) == 3 and all(has_sink and size == 0 for _cmd, has_sink, size in cats)
    monkeypatch.setattr(dpi, "MAX_STORE_BYTES", 64 * 1024)
    with open(fake_ssh.store, "ab") as fo:
        fo.truncate(8 * 1024 * 1024)
    with pytest.raises(dpi.SshError) as e:
        dpi.SshTransport(dpi.parse_ssh_target("root@192.168.0.20")).fetch_trust_store(tmp_path / "e")
    assert e.value.kind == "too-large" and "크기 상한(64KB) 초과" in str(e.value)
    assert not (tmp_path / "e" / dpi.TRUST_STORE_NAME).exists() or (tmp_path / "e" / dpi.TRUST_STORE_NAME).stat().st_size <= 64 * 1024


# ---------------------------------------------------------------------------- 표현 규칙

POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")
FORBIDDEN_ARROWS = re.compile("[←↔⇒]|->|=>")
HANGUL = re.compile(r"[가-힣]")


def _rule_violation(text: str) -> bool:
    """한국어 문구 규칙: 서술형 종결·이모지·금지 단어·→ 외 화살표·느낌표·물결표 금지."""
    if POLITE.search(text) or EMOJI.search(text) or FORBIDDEN_WORDS.search(text) or FORBIDDEN_ARROWS.search(text):
        return True
    return bool(HANGUL.search(text) and ("!" in text or "~" in text))


def test_module_strings_follow_the_writing_rules():
    """deviceproxy_ios.py 의 모든 문자열 상수(독스트링 포함)와 주석: 서술형 종결·이모지·금지 단어·금지 화살표·느낌표·물결표 없음."""
    path = ROOT / "xraygun" / "deviceproxy_ios.py"
    source = path.read_text(encoding="utf-8")
    literals = [(node.lineno, node.value) for node in ast.walk(ast.parse(source))
                if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    assert len(literals) > 100
    bad = [f"{lineno}: {text[:80]!r}" for lineno, text in literals if _rule_violation(text)]
    comments = [f"{n}: {line.strip()[:80]!r}" for n, line in enumerate(source.splitlines(), 1)
                if "#" in line and _rule_violation(line.split("#", 1)[1])]
    assert not bad and not comments, "\n".join(bad + comments)
    for template in dpi.SSH_FAILURE_KO.values():
        assert "→" in template and not _rule_violation(template)


# ---------------------------------------------------------------------------- P14-5(c): 로컬 사본 (--db)

def test_local_copy_is_copied_with_its_sidecars_and_the_original_is_left_untouched(tmp_path):
    """백업·덤프에서 꺼낸 사본(이름 무관, 예: 백업의 해시 파일 이름)과 같은 디렉터리의 -wal·-journal 을 임시 디렉터리로 복사해 해석한다.
    원본 파일은 바뀌지 않고 원본 옆에 -shm 도 생기지 않는다 (SQLite 가 원본을 쓰기로 열지 않음)."""
    backup = tmp_path / "backup" / "3d0d7e5fb2ce288813306e4d4636395e047a3d28"
    build_trust_store(backup, "sha256", [{"der": MITM.der, "tset": FULL}], wal=True)
    con = sqlite3.connect(str(backup))                                        # 체크포인트 없이 WAL 에만 남은 행 (사본에 -wal 필요)
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("INSERT INTO tsettings(sha256, subj, tset, data) VALUES (?, ?, ?, ?)",
                (hashlib.sha256(OTHER.der).digest(), b"\x30\x00", FULL, OTHER.der))
    con.commit()
    keep = sqlite3.connect(str(backup))                                       # 연결을 열어 둔 채 복사 → -wal 이 남은 상태 재현
    files = sorted(p.name for p in backup.parent.iterdir())
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in backup.parent.iterdir() if not p.name.endswith("-shm")}
    out = tmp_path / "copy"
    fetched = dpi.copy_local_trust_store(backup, out)
    assert fetched.method == "file" and fetched.remote_path == str(backup) and fetched.sidecars == ["-wal"]
    assert sorted(p.name for p in out.iterdir()) == ["TrustStore.sqlite3", "TrustStore.sqlite3-wal"]
    snapshot = dpi.read_trust_store(fetched.path)
    assert snapshot.total == 2                                                # WAL 에만 있던 행까지 반영
    assert sorted(p.name for p in backup.parent.iterdir()) == files
    assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in backup.parent.iterdir() if not p.name.endswith("-shm")} == before
    keep.close()
    con.close()


def test_local_copy_rejects_missing_paths_directories_and_oversized_files(tmp_path, monkeypatch):
    with pytest.raises(dpi.TrustStoreError) as e:
        dpi.copy_local_trust_store(tmp_path / "absent.sqlite3", tmp_path / "a")
    assert str(e.value).startswith("신뢰 저장소 사본 파일 없음: ") and "→" in str(e.value)
    with pytest.raises(dpi.TrustStoreError):
        dpi.copy_local_trust_store(tmp_path, tmp_path / "b")                 # 디렉터리
    big = tmp_path / "big.sqlite3"
    big.write_bytes(b"\0" * 4096)
    monkeypatch.setattr(dpi, "MAX_STORE_BYTES", 1024)
    with pytest.raises(dpi.TrustStoreError) as e:
        dpi.copy_local_trust_store(big, tmp_path / "c")
    assert str(e.value) == f"신뢰 저장소 사본 크기 상한(1KB) 초과: {big} → 다른 파일 지정 여부 확인"


def test_ios_ca_check_file_judges_like_the_ssh_path_and_names_the_local_source(tmp_path):
    """--db 판정: 결과 모양은 SSH 경로와 같고 method 'file'·source_path (target·remote_path 없음), 사본 줄은 로컬 파일 경로, 전체 신뢰가 아닐 때
    재확인 안내는 새 사본의 --db."""
    store = build_trust_store(tmp_path / "dump" / "TrustStore.sqlite3", "sha256-uuid", [{"der": MITM.der, "tset": FULL}])
    result = dpi.ios_ca_check_file(MITM, store)
    assert (result["platform"], result["method"], result["state"], result["ca_trust"]) == ("ios", "file", "full", "system")
    assert result["source_path"] == str(store) and "target" not in result and "remote_path" not in result
    assert result["record_command"] == "xraygun flows session update --ca-trust system" and result["transfer"]["method"] == "file"
    assert any(line.startswith(f"iOS 신뢰 저장소 사본: 로컬 파일 {store} (file, ") for line in result["lines"])
    assert dpi.LOCAL_COPY_NOTE in result["lines"]
    absent = build_trust_store(tmp_path / "dump2" / "ts.db", "sha1", [])
    result = dpi.ios_ca_check_file(MITM, absent)
    assert result["state"] == "absent" and result["ca_trust"] == "none"
    step = dpi.next_step_line(result)
    assert step.endswith("새 사본으로 xraygun ca check --db 재확인") and "--ssh" not in step
    assert dpi.next_step_line(dict(result, method="ssh")).endswith("xraygun ca check --ssh 재확인")
    junk = tmp_path / "junk.sqlite3"
    junk.write_bytes(b"not sqlite" * 100)
    with pytest.raises(dpi.TrustStoreError) as e:
        dpi.ios_ca_check_file(MITM, junk)
    assert "SQLite 데이터베이스 아님" in str(e.value)
