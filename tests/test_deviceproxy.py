"""기기 프록시·CA 도우미 시험 (DESIGN §9.2 test_deviceproxy, R3 §1·§2·§6).

subject_hash_old 벡터(78d5a501·c8750f0d·6187b673)와 openssl 교차 확인, PEM/DER 판별·지문·CA 플래그, PROXY_HOST_RX, FakeAdbProxy 부분
문자열 응답으로 settings·adb reverse·date +%s·프로브 출력·ca_check 분기, ca push 파일, 주입 스크립트(해시·경로·롤백, 금지 명령 없음,
sh -n 통과), 확인 토큰 관문, device_state.json, host_lan_addresses, DemoAdb 응답 기반 전체 흐름, iOS 안내 문구 규칙.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import dataclasses
import hashlib
import json
import re
import shlex
import shutil
import subprocess

import pytest

from xraygun import deviceproxy as dp
from xraygun.checks.adb import AdbError
from xraygun.checks.demo import DEMO_BOOT_ID, DEMO_CA_HASH, DEMO_CA_PEM, HTTP_PROXY, PROBE_REPLY, ZYGOTE64_PID, DemoAdb
from xraygun.deviceproxy import (APEX_CACERTS, CA_STATE_KO, PROXY_HOST_RX, SYSTEM_CACERTS, TRANSPORT_KO, CaIdentity, android_ca_check,
                                android_ca_dry_run, android_ca_install, android_ca_install_script, android_ca_push, android_ca_uninstall,
                                android_proxy_clear, android_proxy_probe, android_proxy_restore, android_proxy_set, android_proxy_status,
                                ca_identity, ca_identity_from_bytes, cert_fingerprint_sha256, demo_ca_file, fingerprint_display,
                                host_lan_addresses, ios_guidance, load_device_state, parse_proxy_target, save_device_state,
                                subject_hash_old, validate_proxy_target)
from tests.fakes.deviceproxy_fakes import FakeAdbProxy, responder

CERTS = ROOT / "tests" / "fixtures" / "certs"
SELF_PEM = CERTS / "selfsigned_ca.pem"
SELF_DER = CERTS / "selfsigned_ca.der"
MITM_PEM = CERTS / "mitmproxy_ca.pem"
MITM_CER = CERTS / "mitmproxy_ca.cer"
OPENSSL = shutil.which("openssl")
SHELLS = [sh for sh in ("dash", "bash", "sh") if shutil.which(sh)]

# ISRG Root X1 (Let's Encrypt 루트, 공개 인증서): subject_hash_old 6187b673 (R3 §2.2 검증값)
ISRG_ROOT_X1 = b"""-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
"""
# CA:FALSE, keyUsage digitalSignature 인 EC 리프 인증서 (주입 거부 경로 시험용, 개인 키는 생성 직후 폐기)
LEAF_PEM = b"""-----BEGIN CERTIFICATE-----
MIIByTCCAXCgAwIBAgIUXkdw7S+g2RSRVGrwiO2FXk2ELggwCgYIKoZIzj0EAwIw
NDEaMBgGA1UEAwwRbGVhZi5leGFtcGxlLnRlc3QxFjAUBgNVBAoMDXgtcmF5Z3Vu
IHRlc3QwHhcNMjYxMjI0MDk1ODMxWhcNMzYxMjIxMDk1ODMxWjA0MRowGAYDVQQD
DBFsZWFmLmV4YW1wbGUudGVzdDEWMBQGA1UECgwNeC1yYXlndW4gdGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABI2Y9AQZr9tcsedrgDSU27NcwNoJb1xbIcdj
bndaeHOacTUsvFpSWZPUWVSL94wGDQ1GegorpZADXpuZc9DJ2fyjYDBeMB0GA1Ud
DgQWBBRfpxyokeCm9NUjxBa/gmKktc6t3zAfBgNVHSMEGDAWgBRfpxyokeCm9NUj
xBa/gmKktc6t3zAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjO
PQQDAgNHADBEAiBgRECZsAg5NEErRA3DjyfrmpAx+XjAIFf6W8r+aGM0iQIgXB0B
V4idwY4rsYE+AYdjeUMtzttjB+5a/hcrjU/B/Eg=
-----END CERTIFICATE-----
"""

POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오|해요)")
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
BAD_MARKS = re.compile(r"->|=>|⇒|↔|←|~|!")
FORBIDDEN_WORDS = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트")


def assert_writing(lines: list[str]) -> None:
    """사용자 노출 문구 규칙: 서술형 종결·픽토그램·→ 외 화살표·물결표·느낌표·금지 단어 없음."""
    for line in lines:
        assert not POLITE.search(line), line
        assert not EMOJI.search(line), line
        assert not BAD_MARKS.search(line), line
        assert not FORBIDDEN_WORDS.search(line), line


def settings_device(initial: dict[str, str] | None = None):
    """settings get/put/delete global 를 상태로 흉내 내는 응답기 (ProxyTracker 의 숨은 키 갱신은 하지 않는 단순형)."""
    state = dict(initial or {})

    def handle(cmd: str) -> str:
        parts = shlex.split(cmd)
        if parts[1] == "get":
            return state.get(parts[3], "null") + "\n"
        if parts[1] == "put":
            state[parts[3]] = parts[4]
            return ""
        return f"Deleted {1 if state.pop(parts[3], None) is not None else 0} rows\n"

    return state, handle


@pytest.fixture
def mitm() -> CaIdentity:
    return ca_identity(MITM_PEM)


@pytest.fixture
def demo_adb() -> DemoAdb:
    adb = DemoAdb(seed=3)
    adb._tick = lambda: 0
    return adb


# ---------------------------------------------------------------------------- CA 식별 (표준 라이브러리 DER 해석)

@pytest.mark.parametrize("data,expected", [
    (SELF_PEM.read_bytes(), "78d5a501"), (SELF_DER.read_bytes(), "78d5a501"), (MITM_PEM.read_bytes(), "c8750f0d"),
    (MITM_CER.read_bytes(), "c8750f0d"), (ISRG_ROOT_X1, "6187b673"), (DEMO_CA_PEM, DEMO_CA_HASH)])
def test_subject_hash_old_vectors(data, expected):
    assert subject_hash_old(data) == expected
    assert DEMO_CA_HASH == "c4aa7c3e"


@pytest.mark.skipif(not OPENSSL, reason="openssl 없음")
@pytest.mark.parametrize("name,data", [("self.der", SELF_DER.read_bytes()), ("mitm.pem", MITM_PEM.read_bytes()), ("isrg.pem", ISRG_ROOT_X1),
                                       ("demo.pem", DEMO_CA_PEM), ("leaf.pem", LEAF_PEM)])
def test_hash_fingerprint_and_flags_match_openssl(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    form = "DER" if name.endswith(".der") else "PEM"
    out = subprocess.run([OPENSSL, "x509", "-inform", form, "-in", str(path), "-noout", "-subject_hash_old", "-fingerprint", "-sha256",
                          "-ext", "basicConstraints,keyUsage"], capture_output=True, text=True, check=True).stdout
    ident = ca_identity(path)
    assert ident.hash == out.split()[0]
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", out).group(1)
    assert fingerprint_display(ident.sha256) == fp and ident.sha256 == fp.replace(":", "").lower()
    assert ident.is_ca is ("CA:TRUE" in out)
    assert ident.key_cert_sign is (("Certificate Sign" in out) if "Key Usage" in out else None)


def test_pem_der_detection_fingerprint_and_flags(tmp_path):
    pem, der = ca_identity(SELF_PEM), ca_identity(SELF_DER)
    assert (pem.format, der.format) == ("pem", "der") and pem.sha256 == der.sha256 == hashlib.sha256(SELF_DER.read_bytes()).hexdigest()
    assert pem.is_ca is True and pem.key_cert_sign is None and pem.subject == "CN=xraygun test CA, O=x-raygun, C=KR" and pem.self_signed
    assert pem.not_after == "2036-12-21T09:58:31Z" and pem.not_before and pem.problems() == []
    mitm_ident = ca_identity(MITM_CER)
    assert mitm_ident.is_ca is True and mitm_ident.key_cert_sign is True and mitm_ident.subject == "CN=mitmproxy, O=mitmproxy"
    assert cert_fingerprint_sha256(MITM_PEM.read_bytes()) == cert_fingerprint_sha256(MITM_CER.read_bytes()) == mitm_ident.sha256
    isrg = ca_identity_from_bytes(ISRG_ROOT_X1)
    assert isrg.subject == "C=US, O=Internet Security Research Group, CN=ISRG Root X1" and isrg.not_after == "2035-06-04T11:04:38Z"
    leaf = ca_identity_from_bytes(LEAF_PEM)
    assert leaf.is_ca is False and leaf.key_cert_sign is False and len(leaf.problems()) == 2
    assert any("CA:FALSE" in line for line in leaf.lines())
    # PEM 재부호화는 인증서만 담고 DER 은 원본과 같다
    assert ca_identity_from_bytes(pem.pem()).sha256 == pem.sha256 and b"PRIVATE" not in pem.pem()
    assert set(pem.to_dict()) >= {"hash", "sha256", "subject", "issuer", "not_after", "is_ca", "key_cert_sign", "format"}
    assert_writing(pem.lines() + leaf.lines() + mitm_ident.lines())


def test_private_key_bundle_is_detected_and_never_reencoded(tmp_path):
    bundle = tmp_path / "mitmproxy-ca.pem"
    bundle.write_bytes(b"-----BEGIN PRIVATE KEY-----\nTUlJQ2VjZ0lCQURBTkJna3Foa2lH\n-----END PRIVATE KEY-----\n" + MITM_PEM.read_bytes())
    ident = ca_identity(bundle)
    assert ident.private_key_present and ident.hash == "c8750f0d"
    assert any("개인 키 포함 파일" in line for line in ident.lines())
    assert b"PRIVATE KEY" not in ident.pem()


def test_ca_identity_errors_are_korean(tmp_path):
    with pytest.raises(ValueError, match="인증서 파일 없음"):
        ca_identity(tmp_path / "missing.pem")
    junk = tmp_path / "junk.pem"
    junk.write_bytes(b"not a certificate at all")
    with pytest.raises(ValueError, match="인증서 해석 실패"):
        ca_identity(junk)
    truncated = tmp_path / "cut.der"
    truncated.write_bytes(SELF_DER.read_bytes()[:200])
    with pytest.raises(ValueError, match="인증서 해석 실패"):
        ca_identity(truncated)
    with pytest.raises(ValueError):
        subject_hash_old(b"\x30\x03\x02\x01")


def test_demo_ca_file_matches_the_simulated_device(tmp_path):
    path = demo_ca_file(tmp_path / "flows")
    assert path.read_bytes() == DEMO_CA_PEM and demo_ca_file(tmp_path / "flows") == path
    ident = ca_identity(path)
    assert ident.hash == DEMO_CA_HASH and ident.is_ca and ident.key_cert_sign and ident.subject == "CN=x-raygun Demo Proxy CA, O=x-raygun demo"


# ---------------------------------------------------------------------------- 프록시 대상 검증

@pytest.mark.parametrize("host", ["127.0.0.1", "192.168.0.10", "pc.local", "proxy-1.lan", "localhost"])
def test_proxy_host_accepted(host):
    assert PROXY_HOST_RX.match(host)
    assert validate_proxy_target(host, "8080") == (host, 8080)


@pytest.mark.parametrize("host", ["::1", "[fe80::1]", "fe80::1", "bad_host", "-lead.example", "a..b", "", "host name"])
def test_proxy_host_rejected_with_korean_message(host):
    with pytest.raises(ValueError) as e:
        validate_proxy_target(host, 8080)
    assert str(e.value) == dp.PROXY_HOST_ERROR and "IPv6 리터럴 불가" in str(e.value)
    assert_writing([str(e.value)])


@pytest.mark.parametrize("port", [0, 65536, "x", None, True, -1])
def test_proxy_port_rejected(port):
    with pytest.raises(ValueError, match="1 이상 65535 이하 정수"):
        validate_proxy_target("127.0.0.1", port)


def test_parse_proxy_target():
    assert parse_proxy_target(" 127.0.0.1:8080 ") == ("127.0.0.1", 8080)
    with pytest.raises(ValueError, match="HOST:PORT"):
        parse_proxy_target("127.0.0.1")
    with pytest.raises(ValueError, match="IPv6"):
        parse_proxy_target("[::1]:8080")
    assert TRANSPORT_KO == {"usb": "USB(adb reverse)", "wifi": "Wi-Fi 프록시", "wireguard": "WireGuard 터널", "manual": "수동"}


# ---------------------------------------------------------------------------- FakeAdbProxy: 상태·설정·해제·복구

def test_fake_adb_proxy_substring_dispatch(tmp_path):
    local = tmp_path / "f.bin"
    local.write_bytes(b"\x01\x02")
    fake = FakeAdbProxy(shell=[("settings get", "null\n"), ("boom", AdbError("x"))], run={"reverse --list": "UsbFfs tcp:1 tcp:1\n"},
                        exec_out={"cat /a": b"A"}, uid=0)
    assert fake.shell("settings get global http_proxy") == "null\n" and fake.shell("id -u") == "0\n" and fake.shell("other") == ""
    with pytest.raises(AdbError):
        fake.shell("boom now")
    assert fake.run(["reverse", "--list"]).startswith("UsbFfs") and fake.run(["push", str(local), "/data/local/tmp/f.bin"]) == ""
    assert fake.pushed == {"/data/local/tmp/f.bin": b"\x01\x02"} and fake.exec_out(["cat", "/a"]) == b"A" and fake.exec_out(["x"]) == b""
    assert fake.ran("settings get") and fake.index("other") == 2 and fake.run_called("reverse", "--list")
    fake.add_shell("other", "first\n")
    assert fake.shell("other") == "first\n" and responder({"a": lambda c: c.upper()})("xa") == "XA" and fake.available() == (True, "ok")


def test_proxy_status_reads_settings_reverse_dumpsys_and_skew():
    _state, handle = settings_device({"http_proxy": "127.0.0.1:8080", "global_http_proxy_host": "127.0.0.1",
                                      "global_http_proxy_port": "8080", "global_http_proxy_exclusion_list": ".corp.example"})
    fake = FakeAdbProxy(shell=[("settings ", handle), ("dumpsys connectivity", "  LinkProperties{InterfaceName: wlan0 HttpProxy: [10.0.0.2] 3128 xl=[] }\n"),
                               ("dumpsys wifi", ""), ("date +%s", "1700000005\n")], run={"reverse --list": ""})
    st = android_proxy_status(fake, now=lambda: 1700000000.0)
    assert st["global_proxy"] == "127.0.0.1:8080" and st["host"] == "127.0.0.1" and st["port"] == 8080 and st["reverse"] == []
    assert st["device_epoch"] == 1700000005 and st["device_skew_s"] == 5 and st["network_proxies"] == ["wlan0 10.0.0.2:3128"]
    joined = "\n".join(st["lines"])
    assert "전역 HTTP 프록시 설정: 127.0.0.1:8080 (settings global http_proxy)" in joined
    assert "adb reverse 항목 소실 → 재등록 필요" in joined and "기기·호스트 시각 차이 5초" in joined and "예외 목록: .corp.example" in joined
    assert "네트워크별 프록시(Wi-Fi 설정): wlan0 10.0.0.2:3128" in joined
    assert [c for c in fake.commands if c.startswith("settings")] == [f"settings get global {k}" for k in dp.PROXY_KEYS]
    assert_writing(st["lines"])
    quiet = FakeAdbProxy(shell=[("settings ", settings_device()[1]), ("date +%s", "1700000001\n")],
                         run={"reverse --list": "UsbFfs tcp:8080 tcp:8080\nemulator-5554 tcp:9000 tcp:9001\n"})
    st2 = android_proxy_status(quiet, now=lambda: 1700000000.0)
    assert st2["global_proxy"] is None and "전역 프록시 미설정" in st2["lines"] and st2["device_skew_s"] == 1
    assert st2["reverse"] == [{"remote": "tcp:8080", "local": "tcp:8080"}, {"remote": "tcp:9000", "local": "tcp:9001"}]
    assert not any("시각 차이" in line for line in st2["lines"])
    broken = FakeAdbProxy(shell=[("settings", AdbError("settings: not found")), ("date", AdbError("x"))], run={"reverse": AdbError("no usb")})
    st3 = android_proxy_status(broken)
    assert st3["errors"] and st3["device_skew_s"] is None and st3["reverse_ok"] is False
    assert any("adb reverse 조회 실패" in line for line in st3["lines"])


def test_proxy_set_validates_before_any_device_command():
    fake = FakeAdbProxy()
    with pytest.raises(ValueError, match="IPv6"):
        android_proxy_set(fake, "::1", 8080)
    with pytest.raises(ValueError, match="65535"):
        android_proxy_set(fake, "127.0.0.1", 70000)
    assert fake.commands == [] and fake.runs == []


def test_proxy_set_usb_records_state_and_probes(tmp_path):
    state, handle = settings_device({"http_proxy": "10.0.0.9:3128"})
    fake = FakeAdbProxy(shell=[("settings ", handle), ("nc -w 3", PROBE_REPLY)], run={"reverse --list": ""})
    res = android_proxy_set(fake, "ignored.example", 8080, usb=True, evidence_dir=tmp_path)
    assert res["ok"] and res["target"] == "127.0.0.1:8080" and res["reverse_added"] == [8080] and state["http_proxy"] == "127.0.0.1:8080"
    assert fake.run_called("reverse", "tcp:8080", "tcp:8080")
    put = fake.index("settings put global http_proxy 127.0.0.1:8080")
    assert 0 <= put < fake.index("nc -w 3 127.0.0.1 8080") and fake.commands[put + 1] == "settings get global http_proxy"
    assert res["probe"]["status"] == "reachable" and res["probe"]["server"] == "mitmproxy 12.3.1"
    saved = load_device_state(tmp_path)
    assert saved["proxy"]["original"]["http_proxy"] == "10.0.0.9:3128" and saved["proxy"]["applied"] == "127.0.0.1:8080" and saved["reverse"] == [8080]
    joined = "\n".join(res["lines"])
    assert "USB 전송 구성: adb reverse tcp:8080 → 호스트 8080, 기기 프록시 127.0.0.1:8080" in joined and "프록시 도달성 확인" in joined
    # 두 번째 설정: 도구 적용 전 값은 최초 기록 유지, 기존 reverse 는 재사용
    fake.run_map.insert(0, ("reverse --list", "UsbFfs tcp:8080 tcp:8080\n"))
    res2 = android_proxy_set(fake, "127.0.0.1", 8080, usb=True, evidence_dir=tmp_path, probe=False)
    assert res2["reverse_added"] == [] and "adb reverse tcp:8080 기존 항목 사용" in res2["lines"] and res2["probe"] is None
    assert load_device_state(tmp_path)["proxy"]["original"]["http_proxy"] == "10.0.0.9:3128"
    assert_writing(res["lines"] + res2["lines"])


def test_proxy_set_readback_mismatch_is_reported():
    fake = FakeAdbProxy(shell=[("settings get global http_proxy", "null\n")])
    res = android_proxy_set(fake, "192.168.0.10", 8080, probe=False)
    assert not res["ok"] and any("재확인 불일치" in line for line in res["lines"])


def test_proxy_set_interrupt_restores_previous_value(tmp_path):
    state, handle = settings_device({"http_proxy": "10.0.0.9:3128"})

    def probe_interrupted(cmd):
        raise KeyboardInterrupt

    fake = FakeAdbProxy(shell=[("settings ", handle), ("nc -w", probe_interrupted)], run={"reverse --list": ""})
    with pytest.raises(KeyboardInterrupt):
        android_proxy_set(fake, "127.0.0.1", 8080, usb=True, evidence_dir=tmp_path)
    assert state["http_proxy"] == "10.0.0.9:3128" and fake.run_called("reverse", "--remove", "tcp:8080")
    saved = load_device_state(tmp_path)
    assert "proxy" not in saved and saved["reverse"] == []


def test_proxy_set_adb_failure_rolls_back_device_writes_and_record(tmp_path):
    """RD-07: adb reverse 또는 settings put 이 실패하면 적용된 것만 되돌리고 device_state.json 이 적용되지 않은 프록시·reverse 를 주장하지 않는다."""
    state, handle = settings_device({"http_proxy": "10.0.0.9:3128"})
    fake = FakeAdbProxy(shell=[("settings ", handle)], run=[("reverse --list", ""), ("reverse tcp:8925 tcp:8925", AdbError("adb reverse 실패: device offline"))])
    with pytest.raises(AdbError, match="device offline"):
        android_proxy_set(fake, "127.0.0.1", 8925, usb=True, evidence_dir=tmp_path)
    assert state["http_proxy"] == "10.0.0.9:3128" and not fake.ran("settings put global http_proxy 127.0.0.1:8925")
    saved = load_device_state(tmp_path)
    assert "proxy" not in saved and saved["reverse"] == []
    # settings put 실패: 등록한 reverse 는 제거되고 http_proxy 는 건드리지 않은 상태로 남는다
    def put_fails(cmd):
        if "settings put global http_proxy" in cmd:
            raise AdbError("adb shell 실패: settings: permission denied")
        return handle(cmd)

    second = FakeAdbProxy(shell=[("settings ", put_fails)], run={"reverse --list": ""})
    with pytest.raises(AdbError, match="permission denied"):
        android_proxy_set(second, "127.0.0.1", 8925, usb=True, evidence_dir=tmp_path)
    assert second.run_called("reverse", "tcp:8925", "tcp:8925") and second.run_called("reverse", "--remove", "tcp:8925")
    assert load_device_state(tmp_path).get("reverse") == [] and "proxy" not in load_device_state(tmp_path)
    # 되돌리기도 실패(adb 단절)하면 기록은 남겨 xraygun proxy restore 가 정리할 수 있게 한다
    dead = FakeAdbProxy(shell=[("settings put", AdbError("adb shell 실패: device offline")), ("settings ", handle)],
                        run=[("reverse --list", ""), ("--remove", AdbError("adb reverse --remove 실패: device offline"))])
    with pytest.raises(AdbError, match="device offline"):
        android_proxy_set(dead, "127.0.0.1", 8926, usb=True, evidence_dir=tmp_path)
    assert load_device_state(tmp_path)["reverse"] == [8926]


def phone(serial: str, settings: dict[str, str]):
    state, handle = settings_device(settings)
    return state, FakeAdbProxy(shell=[("getprop ro.serialno", serial + "\n"), ("settings ", handle)], run={"reverse --list": ""})


def test_proxy_restore_never_writes_the_value_of_another_device(tmp_path):
    first, a = phone("AAAA1111", {"http_proxy": "10.0.0.9:3128"})
    second, b = phone("BBBB2222", {})
    android_proxy_set(a, "127.0.0.1", 8080, usb=True, evidence_dir=tmp_path, probe=False)
    res = android_proxy_restore(b, load_device_state(tmp_path), evidence_dir=tmp_path)
    assert "http_proxy" not in second and not b.ran("settings put") and not b.run_called("reverse", "--remove", "tcp:8080")
    assert "복구할 프록시 기록 없음" in res["lines"][0] and "AAAA1111" in res["lines"][1]
    android_proxy_set(b, "192.168.0.10", 8080, evidence_dir=tmp_path, probe=False)      # 두 기기의 기록은 섞이지 않는다
    android_proxy_clear(b, evidence_dir=tmp_path)
    assert not b.run_called("reverse", "--remove", "tcp:8080")
    res = android_proxy_restore(a, load_device_state(tmp_path), evidence_dir=tmp_path)
    assert res["restored"] == first["http_proxy"] == "10.0.0.9:3128" and a.run_called("reverse", "--remove", "tcp:8080")
    assert_writing(res["lines"])


def test_proxy_restore_returns_the_value_the_user_set_last(tmp_path):
    state, adb = phone("AAAA1111", {"http_proxy": "10.0.0.9:3128"})
    android_proxy_set(adb, "192.168.0.10", 8080, evidence_dir=tmp_path, probe=False)
    android_proxy_clear(adb, evidence_dir=tmp_path)
    android_proxy_set(adb, "192.168.0.10", 8081, evidence_dir=tmp_path, probe=False)    # 해제한 뒤 그대로: 처음 값을 유지
    assert load_device_state(tmp_path)["proxy"]["original"]["http_proxy"] == "10.0.0.9:3128"
    android_proxy_clear(adb, evidence_dir=tmp_path)
    state["http_proxy"] = "10.0.0.77:3128"                                              # 사용자가 다른 프록시로 바꿈
    android_proxy_set(adb, "192.168.0.10", 8080, evidence_dir=tmp_path, probe=False)
    android_proxy_restore(adb, load_device_state(tmp_path), evidence_dir=tmp_path)
    assert state["http_proxy"] == "10.0.0.77:3128"


def test_ca_scripts_leave_no_copies_on_the_device(mitm):
    script = android_ca_install_script(mitm, 34, [1234])
    traps = [line for line in script.splitlines() if line.startswith("trap '")]
    assert len(traps) == 2 and all('rm -rf "$COPY"' in line for line in traps)
    assert script.index(traps[0]) < script.index('mkdir -p "$COPY"') < script.index(traps[1]) < script.index("mount -t tmpfs")
    assert "rm -rf /data/local/tmp/xraygun-ca-copy" in dp._uninstall_script([1234])  # noqa: SLF001


def test_proxy_clear_order_and_tool_reverse_ports(tmp_path):
    save_device_state(tmp_path, {"proxy": {"original": {"http_proxy": None}, "applied": "127.0.0.1:8080"}, "reverse": [8080, 9090]})
    fake = FakeAdbProxy(shell=[("settings get global global_http_proxy_host", "\n")],
                        run=[("--remove tcp:9090", AdbError("adb reverse --remove 실패: adb: error: listener 'tcp:9090' not found"))])
    res = android_proxy_clear(fake, evidence_dir=tmp_path)
    put, get, delete = (fake.index("settings put global http_proxy :0"), fake.index("settings get global global_http_proxy_host"),
                        fake.index("settings delete global http_proxy"))
    assert 0 <= put < get < delete and res["ok"] and res["reverse_removed"] == [8080, 9090]
    assert "전역 HTTP 프록시 해제 완료 (http_proxy=:0 기록 → 키 삭제)" in res["lines"] and "adb reverse tcp:9090 이미 없음" in res["lines"]
    saved = load_device_state(tmp_path)
    assert saved["reverse"] == [] and saved["proxy"]["applied"] is None and "original" in saved["proxy"]
    stuck = FakeAdbProxy(shell=[("settings get global global_http_proxy_host", "10.0.0.2\n")])
    res2 = android_proxy_clear(stuck, ports=[])
    assert not res2["ok"] and "해제 확인 실패" in res2["lines"][0] and not stuck.runs
    assert_writing(res["lines"] + res2["lines"])


def test_proxy_restore_previous_value_or_clear(tmp_path):
    state, handle = settings_device({"http_proxy": "127.0.0.1:8080"})
    fake = FakeAdbProxy(shell=[("settings ", handle)])
    save_device_state(tmp_path, {"proxy": {"original": {"http_proxy": "10.0.0.9:3128"}}, "reverse": [8080], "ca_install": {"hash": "x"}})
    res = android_proxy_restore(fake, load_device_state(tmp_path), evidence_dir=tmp_path)
    assert res["ok"] and res["restored"] == "10.0.0.9:3128" and state["http_proxy"] == "10.0.0.9:3128" and res["reverse_removed"] == [8080]
    assert "전역 HTTP 프록시 복구: 10.0.0.9:3128 (도구 적용 전 값)" in res["lines"]
    assert any("시스템 CA 주입 기록 존재" in line for line in res["lines"])
    saved = load_device_state(tmp_path)
    assert "proxy" not in saved and saved["reverse"] == [] and saved["ca_install"] == {"hash": "x"}
    cleared = FakeAdbProxy(shell=[("settings get global global_http_proxy_host", "\n")])
    res2 = android_proxy_restore(cleared, {"proxy": {"original": {"http_proxy": "null"}}})
    assert res2["ok"] and cleared.ran("settings put global http_proxy :0") and cleared.ran("settings delete global http_proxy")
    assert "미설정 (http_proxy=:0 기록 → 키 삭제)" in res2["lines"][0]
    nothing = android_proxy_restore(FakeAdbProxy(), {})
    assert nothing["lines"] == ["복구할 프록시 기록 없음 (device_state.json)"]
    assert_writing(res["lines"] + res2["lines"] + nothing["lines"])


# ---------------------------------------------------------------------------- 도달성 프로브

@pytest.mark.parametrize("output,status,fragment", [
    (PROBE_REPLY, "reachable", "HTTP 응답 수신 (mitmproxy 12.3.1)"),
    ("HTTP/1.1 200 OK\r\n\r\n<html>burp</html>", "reachable", "HTTP 응답 수신 (HTTP 200)"),
    ("nc: connect: Connection refused\n", "refused", "연결 거부 → adb reverse tcp:8080 등록·호스트 리스너 실행 확인"),
    ("nc: Timeout\n", "timeout", "시간 초과 → Wi-Fi 클라이언트 격리 또는 방화벽 확인, USB(adb reverse) 전환 권고"),
    ("HTTP/1.1 502 Bad Gateway\r\nServer: mitmproxy 12.3.1\r\n\r\nRequest destination unknown.", "dnat", "DNAT 대상이 mitmproxy regular 모드"),
    ("nc: connect: No route to host\n", "unreachable", "경로 없음"),
    ("nc: bad address 'proxy.lan'\n", "dns", "호스트 이름 해석 실패"),
    ("", "no-response", "프록시 응답 없음"),
    ("something odd\n", "error", "프록시 프로브 실패: something odd"),
])
def test_probe_output_classification(output, status, fragment):
    fake = FakeAdbProxy(shell={"nc -w 3": output})
    res = android_proxy_probe(fake, "127.0.0.1", 8080)
    assert res["status"] == status and fragment in res["line"] and res["ok"] is (status == "reachable")
    cmd = fake.commands[0]
    assert cmd.startswith("(printf 'GET http://probe.invalid/ HTTP/1.0\\r\\nHost: probe.invalid\\r\\n\\r\\n'; sleep 3 2>/dev/null &) | nc -w 3 127.0.0.1 8080 2>&1")
    assert "-z" not in cmd and cmd.endswith("| head -c 300")
    assert_writing([res["line"]])


def test_probe_keeps_the_input_open_until_the_reply_arrives():
    """입력이 먼저 끝나면 adb reverse 가 연결 종료로 전달해, 동작하는 프록시도 응답 없음으로 나온다."""
    fake = FakeAdbProxy(shell={"nc -w 3": PROBE_REPLY})
    assert android_proxy_probe(fake, "127.0.0.1", 8082)["status"] == "reachable"
    sender, _, receiver = fake.commands[0].partition(" | nc -w ")
    assert sender.startswith("(printf ") and sender.endswith("; sleep 3 2>/dev/null &)"), "요청 뒤 입력 유지, sleep 은 배경 실행"
    assert receiver.startswith("3 127.0.0.1 8082 ")


def test_probe_wifi_refused_hint_and_dev_tcp_fallback():
    res = android_proxy_probe(FakeAdbProxy(shell={"nc -w": "nc: connect: Connection refused\n"}), "192.168.0.10", 8080)
    assert res["line"] == "프록시 도달 실패: 연결 거부 → 리스너 바인딩 주소·포트 확인"
    missing = FakeAdbProxy(shell=[("nc -w 3", "/system/bin/sh: nc: inaccessible or not found\n"),
                                  ("/dev/tcp/", "mksh: /dev/tcp/127.0.0.1/8080: create: No such file or directory\n")])
    res2 = android_proxy_probe(missing, "127.0.0.1", 8080)
    assert res2["status"] == "no-tool" and "/dev/tcp 미지원(mksh)" in res2["line"] and "exec 3<>/dev/tcp/127.0.0.1/8080" in missing.commands[1]
    bash_like = FakeAdbProxy(shell=[("nc -w 3", "sh: nc: not found\n"), ("/dev/tcp/", PROBE_REPLY)])
    assert android_proxy_probe(bash_like, "127.0.0.1", 8080)["status"] == "reachable"
    hung = FakeAdbProxy(shell={"nc -w": AdbError("adb shell 실패: Command timed out after 15 seconds")})
    res3 = android_proxy_probe(hung, "127.0.0.1", 8080)
    assert res3["status"] == "no-response" and "15초" in res3["line"]
    adb_fail = android_proxy_probe(FakeAdbProxy(shell={"nc -w": AdbError("device offline")}), "127.0.0.1", 8080)
    assert adb_fail["status"] == "error" and "device offline" in adb_fail["line"]
    with pytest.raises(ValueError):
        android_proxy_probe(FakeAdbProxy(), "fe80::1", 8080)
    assert_writing([res["line"], res2["line"], res3["line"], adb_fail["line"]])


# ---------------------------------------------------------------------------- CA 신뢰 확인 분기

def ca_device(ident: CaIdentity, *, sdk: int = 34, apex_count: str = "141\n", apex_has: bool | bytes = True, system_has: bool | bytes = False,
              root: bool = True, user_added: str = "9a5ba575.0\n", user_bytes: bytes = b"", removed: str = "", zygote_visible: bool = True,
              certs_enabled: str = "\n") -> FakeAdbProxy:
    h = ident.hash

    def listing(directory: str, present: bool | bytes) -> str:
        return (f"-rw-r--r-- 1 root root 1172 2024-05-01 10:00 {directory}/{h}.0\n" if present
                else f"ls: {directory}/{h}.*: No such file or directory\n")

    shell = [("getprop ro.build.version.sdk", f"{sdk}\n"), ("getprop system.certs.enabled", certs_enabled), ("| wc -l", apex_count),
             (f"ls -l {APEX_CACERTS}/{h}.*", listing(APEX_CACERTS, apex_has)), (f"ls -l {SYSTEM_CACERTS}/{h}.*", listing(SYSTEM_CACERTS, system_has)),
             ("su -c id", "uid=0(root) gid=0(root) context=u:r:magisk:s0\n" if root else "/system/bin/sh: su: inaccessible or not found\n"),
             ("cacerts-added", user_added), ("cacerts-removed", removed), ("pidof zygote64", f"{ZYGOTE64_PID}\n"),
             ("nsenter", f"-rw-r--r-- 1 root root 1172 2024-05-01 10:00 {APEX_CACERTS if sdk >= 34 else SYSTEM_CACERTS}/{h}.0\n"
              if zygote_visible else f"ls: {APEX_CACERTS if sdk >= 34 else SYSTEM_CACERTS}/{h}.0: No such file or directory\n")]
    exec_out = [(f"cat {APEX_CACERTS}/{h}.0", apex_has if isinstance(apex_has, bytes) else ident.pem()),
                (f"cat {SYSTEM_CACERTS}/{h}.0", system_has if isinstance(system_has, bytes) else ident.pem()),
                (f"cacerts-added/{h}.0", user_bytes)]
    return FakeAdbProxy(shell=shell, exec_out=exec_out)


def test_ca_check_sdk34_apex_installed_and_visible_in_zygote(mitm):
    fake = ca_device(mitm)
    res = android_ca_check(fake, mitm)
    assert res["sdk"] == 34 and res["apex_entries"] == 141 and res["effective_dir"] == APEX_CACERTS
    assert res["system"]["state"] == "installed" and res["stores"][SYSTEM_CACERTS]["state"] == "absent"
    assert res["root"] == "su" and res["user"]["state"] == "absent" and res["zygote"] == {"checked": True, "pids": [300], "visible": True}
    assert res["ca_trust"] == "system"
    joined = "\n".join(res["lines"])
    assert f"시스템 CA 저장소 위치: {APEX_CACERTS} (Android 14 이상, Conscrypt APEX)" in joined
    assert f"프록시 CA 신뢰 상태: 시스템 저장소 설치 ({APEX_CACERTS}), 사용자 저장소 미설치" in joined
    assert f"시스템 CA 주입 검증: zygote 마운트 네임스페이스에서 {mitm.hash}.0 확인" in joined and "ca_trust=system (시스템 저장소)" in joined
    assert fake.ran(f"su -c 'nsenter --mount=/proc/300/ns/mnt -- ls -l {APEX_CACERTS}/{mitm.hash}.0' 2>&1")
    assert fake.ran("su -c 'ls /data/misc/user/0/cacerts-added' 2>&1") and ["cat", f"{APEX_CACERTS}/{mitm.hash}.0"] in fake.exec_calls
    assert_writing(res["lines"])


def test_ca_check_sdk33_uses_system_dir_only(mitm):
    fake = ca_device(mitm, sdk=33, apex_has=False, system_has=True)
    res = android_ca_check(fake, mitm)
    assert res["effective_dir"] == SYSTEM_CACERTS and res["apex_entries"] is None and res["system"]["state"] == "installed"
    assert not fake.ran("| wc -l") and not fake.ran(f"ls -l {APEX_CACERTS}") and res["ca_trust"] == "system"
    assert f"시스템 CA 저장소 위치: {SYSTEM_CACERTS} (Android 13 이하)" in res["lines"]


def test_ca_check_sdk34_empty_apex_or_override_falls_back_to_system(mitm):
    res = android_ca_check(ca_device(mitm, apex_count="0\n", apex_has=False, system_has=True), mitm)
    assert res["effective_dir"] == SYSTEM_CACERTS and res["system"]["state"] == "installed"
    res2 = android_ca_check(ca_device(mitm, certs_enabled="true\n", apex_has=True, system_has=False), mitm)
    assert res2["system_certs_enabled"] and res2["effective_dir"] == SYSTEM_CACERTS and res2["system"]["state"] == "absent"


def test_ca_check_different_cert_with_same_hash(mitm):
    other = ca_identity(SELF_PEM).pem()
    res = android_ca_check(ca_device(mitm, apex_has=other), mitm)
    assert res["system"]["state"] == "installed-but-different-cert" and res["ca_trust"] == "none"
    assert "동일 해시의 다른 인증서 존재 → 프록시 CA 재생성 여부 확인" in res["lines"]
    assert res["system"]["files"][0]["match"] is False


def test_ca_check_injection_not_visible_in_zygote(mitm):
    res = android_ca_check(ca_device(mitm, zygote_visible=False), mitm)
    assert res["zygote"]["visible"] is False and res["ca_trust"] == "none"
    assert any("zygote 마운트 네임스페이스에서" in line and "미확인" in line for line in res["lines"])


@pytest.mark.parametrize("probe_out", ["nsenter: /proc/300/ns/mnt: Permission denied\n", "/system/bin/sh: nsenter: inaccessible or not found\n",
                                       "", "nsenter: /proc/300/ns/mnt: No such file or directory\n"])
def test_ca_check_probe_failure_does_not_downgrade_the_install_verdict(mitm, probe_out):
    """RD-06: nsenter 가 네임스페이스에 들어가지 못한 출력(Permission denied·부재·빈 출력·pid 소멸)은 '미적용 주입' 이 아니라 '확인 불가' 다:
    ca_trust 는 저장소 기준(system)으로 두고 su 권한 확인을 안내한다."""
    fake = ca_device(mitm)
    fake.add_shell("nsenter", probe_out)
    res = android_ca_check(fake, mitm)
    assert res["system"]["state"] == "installed" and res["zygote"]["checked"] is False and res["zygote"]["visible"] is None
    assert res["zygote"]["pids"] == [300] and res["ca_trust"] == "system"
    expected = (probe_out.strip().splitlines() or ["출력 없음"])[0]
    assert f"zygote 네임스페이스 확인 불가 ({expected}) → su 권한(nsenter 실행 가능 여부) 확인, 신뢰 상태는 저장소 기준으로 판정" in res["lines"]
    assert not any("앱 미적용" in line for line in res["lines"]) and "ca_trust=system (시스템 저장소)" in "\n".join(res["lines"])
    assert_writing(res["lines"])
    raising = ca_device(mitm)
    raising.add_shell("nsenter", AdbError("adb shell 실패: device offline"))
    res2 = android_ca_check(raising, mitm)
    assert res2["zygote"]["checked"] is False and res2["ca_trust"] == "system" and any("확인 불가" in line for line in res2["lines"])


def test_classify_zygote_probe_outputs():
    target = f"{APEX_CACERTS}/abcd1234.0"
    assert dp._classify_zygote_probe(f"-rw-r--r-- 1 root root 1172 2024-05-01 10:00 {target}\n", target) == {"checked": True, "visible": True}
    assert dp._classify_zygote_probe(f"ls: {target}: No such file or directory\n", target) == {"checked": True, "visible": False}
    assert dp._classify_zygote_probe("ls: x: No such file or directory\n", target) == {"checked": True, "visible": False}
    denied = dp._classify_zygote_probe("nsenter: /proc/300/ns/mnt: Permission denied\n", target)
    assert denied == {"checked": False, "visible": None, "error": "nsenter: /proc/300/ns/mnt: Permission denied"}
    assert dp._classify_zygote_probe("", target) == {"checked": False, "visible": None, "error": "출력 없음"}


def test_ca_check_user_store_and_removed_and_no_root(mitm):
    user_dev = ca_device(mitm, apex_has=False, user_added=f"9a5ba575.0\n{mitm.hash}.0\n", user_bytes=mitm.der)
    user = android_ca_check(user_dev, mitm)
    assert user["user"]["state"] == "installed" and user["ca_trust"] == "user" and dp.USER_STORE_NOTE in user["lines"]
    # 안내대로 기록하면 CA 확인 기록(해시·지문)까지 남아야 한다: 값을 직접 지정하는 명령은 신뢰 단계만 저장한다
    assert any("ca_trust=user" in line and "xraygun flows session update --ca-trust auto" in line for line in user["lines"])
    assert ["su", "-c", f"cat /data/misc/user/0/cacerts-added/{mitm.hash}.0"] in user_dev.exec_calls     # 지문 비교는 su 경유 읽기
    other_user = android_ca_check(ca_device(mitm, apex_has=False, user_added=f"{mitm.hash}.0\n", user_bytes=b"junk"), mitm)
    assert other_user["user"]["state"] == "installed-but-different-cert" and other_user["ca_trust"] == "none"
    removed = android_ca_check(ca_device(mitm, removed=f"{mitm.hash}.0\n"), mitm)
    assert removed["system"]["state"] == "disabled" and removed["ca_trust"] == "none" and any("비활성" in l for l in removed["lines"])
    no_root = android_ca_check(ca_device(mitm, apex_has=False, root=False), mitm)
    assert no_root["root"] is None and no_root["ca_trust"] == "unknown" and no_root["user"]["state"] == "unknown"
    assert any("루트 셸 없음" in line for line in no_root["lines"])
    rooted_absent = android_ca_check(ca_device(mitm, apex_has=False), mitm)
    assert rooted_absent["ca_trust"] == "none"
    assert CA_STATE_KO["installed-but-different-cert"] == "다른 인증서"
    assert_writing(user["lines"] + removed["lines"] + no_root["lines"])


# ---------------------------------------------------------------------------- ca push·주입 스크립트·토큰

def test_ca_push_sends_hash_pem_and_tool_cer(tmp_path, mitm):
    fake = FakeAdbProxy()
    res = android_ca_push(fake, mitm, MITM_PEM, tool="Burp Suite")
    hash_path, cer_path = f"/data/local/tmp/{mitm.hash}.0", "/sdcard/Download/burp-suite-ca.cer"
    assert set(fake.pushed) == {hash_path, cer_path}
    assert fake.pushed[cer_path] == mitm.der and fake.pushed[cer_path][:1] == b"\x30"            # DER 바이트
    assert fake.pushed[hash_path].startswith(b"-----BEGIN CERTIFICATE-----") and ca_identity_from_bytes(fake.pushed[hash_path]).sha256 == mitm.sha256
    assert fake.ran(f"chmod 444 {hash_path}") and [f["remote"] for f in res["files"]] == [hash_path, cer_path]
    assert any("Download/burp-suite-ca.cer 선택" in line for line in res["lines"])
    plain = android_ca_push(FakeAdbProxy(), CaIdentity("c8750f0d", mitm.sha256, mitm.subject, mitm.issuer, mitm.not_after, True), MITM_CER)
    assert plain["hash"] == "c8750f0d" and plain["files"][1]["remote"] == "/sdcard/Download/mitmproxy-ca.cer"
    with pytest.raises(ValueError):
        android_ca_push(FakeAdbProxy(), dataclasses.replace(mitm, der=b""))
    assert_writing(res["lines"])


def test_install_script_contents_and_forbidden_commands(mitm):
    script = android_ca_install_script(mitm, 34, [300, 301])
    for needle in (mitm.hash, f"/data/local/tmp/{mitm.hash}.0", APEX_CACERTS, SYSTEM_CACERTS, "mount -t tmpfs tmpfs", "chcon u:object_r:system_file:s0",
                   "chown root:root", "chmod 644", 'Z_PIDS="300 301"', "nsenter --mount=/proc/$Z/ns/mnt", "mount --bind $SYS $APEX",
                   "umount -l", "# 롤백", dp.INSTALL_OK_MARK, "set -e"):
        assert needle in script, needle
    for word in ("remount", "avbctl", "magisk", "iptables", "disable-verity"):
        assert word not in script.lower(), word
    body = script.split("# 롤백")[0]
    assert body.index("trap 'umount -l") < body.index("mount -t tmpfs") < body.index("trap - EXIT") < body.index(dp.INSTALL_OK_MARK)
    pre14 = android_ca_install_script(mitm, 33, [300])
    assert "nsenter --mount" not in pre14.split("# 롤백")[0] and "mount --bind" not in pre14 and "mount -t tmpfs" in pre14
    with pytest.raises(ValueError):
        android_ca_install_script(dataclasses.replace(mitm, hash="x; reboot"), 34, [300])
    evil = android_ca_install_script(dataclasses.replace(mitm, subject="CN=evil\nreboot\n$(id)"), 34, [300])
    assert "\nreboot" not in evil and "$(id)" not in evil
    lines = [line for line in script.splitlines() if line.startswith("#") and re.search(r"[가-힣]", line)]
    assert_writing(lines)


@pytest.mark.skipif(not SHELLS, reason="호스트 sh 없음")
@pytest.mark.parametrize("sdk", [33, 34])
def test_install_and_uninstall_scripts_are_valid_posix_sh(mitm, sdk):
    for text in (android_ca_install_script(mitm, sdk, [300]), dp._uninstall_script([300])):
        for sh in SHELLS:
            res = subprocess.run([sh, "-n", "-c", text], capture_output=True, text=True)
            assert res.returncode == 0, (sh, res.stderr)


def test_dry_run_issues_token_and_install_gate(tmp_path, mitm):
    fake = ca_device(mitm, apex_has=False)
    fake.add_shell("for c in nsenter", "ok:nsenter\nok:mount\nok:umount\nok:chcon\nok:pidof\n")
    fake.add_shell("ps -A -o PID,PPID,NAME", "PID PPID NAME\n300 1 zygote64\n4100 300 com.example.app\n4200 300 com.other\n5000 1 init\n")
    dry = android_ca_dry_run(fake, mitm, evidence_dir=tmp_path, now=1000.0)
    assert dry["ok"] and re.fullmatch(r"[0-9a-f]{8}", dry["token"]) and dry["expires"] == 1600.0 and dry["app_pids"] == [4100, 4200]
    record = json.loads((tmp_path / "flows" / "ca_install.token").read_text(encoding="utf-8"))
    assert record["sha256"] == mitm.sha256 and record["token"] == dry["token"] and record["zygote_pids"] == [300] and record["sdk"] == 34
    joined = "\n".join(dry["lines"])
    assert f"확인 토큰: {dry['token']} (10분 유효) → xraygun ca install --confirm {dry['token']}" in joined
    assert dp.PERSISTENCE_NOTE in joined and dp.NO_DISK_NOTE in joined and "롤백: su -c 'umount -l" in joined
    assert "실행 중 앱 프로세스 2개 네임스페이스 재마운트 대상: 4100 4200" in joined and not fake.pushed      # 기기 쓰기 없음
    assert_writing(dry["lines"])
    with pytest.raises(ValueError, match="불일치"):
        android_ca_install(fake, mitm, "deadbeef", evidence_dir=tmp_path, now=1100.0)
    with pytest.raises(ValueError, match="만료"):
        android_ca_install(fake, mitm, dry["token"], evidence_dir=tmp_path, now=1601.0)
    with pytest.raises(ValueError, match="다른 CA 파일"):
        android_ca_install(fake, ca_identity(SELF_PEM), dry["token"], evidence_dir=tmp_path, now=1100.0)
    with pytest.raises(ValueError, match="토큰 없음"):
        android_ca_install(fake, mitm, dry["token"], evidence_dir=tmp_path / "other", now=1100.0)
    assert not fake.pushed and not any("xraygun_ca.sh" in c for c in fake.commands)


def test_dry_run_refuses_token_without_root_or_for_non_ca(tmp_path, mitm):
    no_root = ca_device(mitm, root=False)
    dry = android_ca_dry_run(no_root, mitm, evidence_dir=tmp_path, now=1000.0)
    assert not dry["ok"] and dry["token"] is None and dp.NO_ROOT_NOTE in dry["lines"]
    assert not (tmp_path / "flows" / "ca_install.token").exists()
    leaf = ca_identity_from_bytes(LEAF_PEM)
    dry2 = android_ca_dry_run(ca_device(leaf), leaf, evidence_dir=tmp_path, now=1000.0)
    assert not dry2["ok"] and any("CA 인증서 아님" in line for line in dry2["lines"])
    with pytest.raises(ValueError, match="CA 인증서 아님"):
        android_ca_install(FakeAdbProxy(), leaf, "00000000", evidence_dir=tmp_path)
    assert_writing(dry["lines"] + dry2["lines"])


# ---------------------------------------------------------------------------- 기기 상태 파일·호스트 주소

def test_device_state_round_trip_and_corruption(tmp_path):
    assert load_device_state(tmp_path) == {"schema": dp.DEVICE_STATE_SCHEMA}
    path = save_device_state(tmp_path, {"proxy": {"original": {"http_proxy": "10.0.0.1:8080"}}, "reverse": ["9090", 8080, 8080]})
    assert path == tmp_path / "flows" / "device_state.json" == dp.device_state_path(tmp_path)
    data = load_device_state(tmp_path)
    assert data["schema"] == "xraygun.device_state/1" and data["reverse"] == [8080, 9090] and data["proxy"]["original"]["http_proxy"] == "10.0.0.1:8080"
    assert data["updated"] and [p.name for p in path.parent.iterdir()] == ["device_state.json"]      # 임시 파일 없음
    path.write_text("{not json", encoding="utf-8")
    assert load_device_state(tmp_path) == {"schema": dp.DEVICE_STATE_SCHEMA}
    path.write_text("[1, 2]", encoding="utf-8")
    assert load_device_state(tmp_path) == {"schema": dp.DEVICE_STATE_SCHEMA}


def test_host_lan_addresses_excludes_loopback(monkeypatch):
    real = host_lan_addresses()
    assert all(not ip.startswith("127.") and ip != "0.0.0.0" for ip in real)

    class FakeSocket:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def connect(self, addr):
            assert addr == ("10.255.255.255", 1)

        def getsockname(self):
            return ("10.0.0.5", 50000)

    monkeypatch.setattr(dp.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("127.0.1.1", 0)), (2, 1, 6, "", ("192.168.0.23", 0)),
                                                                    (2, 1, 6, "", ("169.254.3.4", 0)), (2, 1, 6, "", ("203.0.113.7", 0))])
    monkeypatch.setattr(dp.socket, "socket", FakeSocket)
    assert host_lan_addresses() == ["10.0.0.5", "192.168.0.23", "203.0.113.7"]

    def broken(*args, **kwargs):
        raise OSError("no network")

    monkeypatch.setattr(dp.socket, "getaddrinfo", broken)
    monkeypatch.setattr(dp.socket, "socket", broken)
    assert host_lan_addresses() == []


# ---------------------------------------------------------------------------- DemoAdb 응답 기반 전체 흐름

def test_demo_proxy_status_set_probe_clear_restore(tmp_path, demo_adb):
    st = android_proxy_status(demo_adb)
    assert st["global_proxy"] == HTTP_PROXY and st["reverse"] == [] and abs(st["device_skew_s"]) <= 1 and st["network_proxies"]
    res = android_proxy_set(demo_adb, "127.0.0.1", 8080, usb=True, evidence_dir=tmp_path)
    assert res["ok"] and res["probe"]["status"] == "reachable" and res["probe"]["server"] == "mitmproxy 12.3.1"
    after = android_proxy_status(demo_adb)
    assert after["global_proxy"] == "127.0.0.1:8080" and after["reverse"] == [{"remote": "tcp:8080", "local": "tcp:8080"}]
    assert not any("항목 소실" in line for line in after["lines"])
    assert android_proxy_probe(demo_adb, "10.1.2.3", 8080)["status"] == "timeout"
    assert android_proxy_probe(demo_adb, "127.0.0.1", 9999)["status"] == "refused"
    cleared = android_proxy_clear(demo_adb, evidence_dir=tmp_path)
    assert cleared["ok"] and cleared["reverse_removed"] == [8080] and demo_adb.run(["reverse", "--list"]) == ""
    assert demo_adb.shell("settings get global http_proxy").strip() == "null"
    assert demo_adb.shell("settings get global global_http_proxy_host").strip() == ""
    restored = android_proxy_restore(demo_adb, load_device_state(tmp_path), evidence_dir=tmp_path)
    assert restored["ok"] and demo_adb.shell("settings get global http_proxy").strip() == HTTP_PROXY
    assert "proxy" not in load_device_state(tmp_path)
    skewed = DemoAdb(seed=1, clock_skew_s=7)
    st2 = android_proxy_status(skewed)
    assert 6 <= st2["device_skew_s"] <= 8 and any("시각 차이" in line for line in st2["lines"])
    assert_writing(st["lines"] + res["lines"] + after["lines"] + cleared["lines"] + restored["lines"] + st2["lines"])


@pytest.mark.parametrize("sdk,effective", [(None, SYSTEM_CACERTS), (34, APEX_CACERTS)])
def test_demo_ca_check_trusts_demo_ca(tmp_path, sdk, effective):
    adb = DemoAdb(seed=1, sdk=sdk)
    ident = ca_identity(demo_ca_file(tmp_path))
    res = android_ca_check(adb, ident)
    assert res["effective_dir"] == effective and res["system"]["state"] == "installed" and res["root"] == "su"
    assert res["user"]["state"] == "absent" and res["user"]["listed"] == 1 and res["zygote"]["visible"] is True and res["ca_trust"] == "system"
    other = android_ca_check(adb, ca_identity(MITM_PEM))
    assert other["system"]["state"] == "absent" and other["ca_trust"] == "none"


def test_demo_full_install_cycle_and_reboot_detection(tmp_path, mitm, monkeypatch):
    adb = DemoAdb(seed=1, sdk=34, ca_installed=False)
    before = android_ca_check(adb, mitm)
    assert before["ca_trust"] == "none" and before["effective_dir"] == APEX_CACERTS
    pushed = android_ca_push(adb, mitm, MITM_PEM)
    assert adb._files[f"/sdcard/Download/mitmproxy-ca.cer"] == mitm.der and pushed["ok"]
    dry = android_ca_dry_run(adb, mitm, evidence_dir=tmp_path, now=2000.0)
    assert dry["ok"] and dry["zygote_pids"] == [ZYGOTE64_PID] and dry["app_pids"] == [12345, 12346]
    assert dry["tools"] == {"nsenter": True, "mount": True, "umount": True, "chcon": True, "pidof": True}
    res = android_ca_install(adb, mitm, dry["token"], evidence_dir=tmp_path, now=2100.0)
    assert res["ok"] and res["success_mark"] and res["ca_trust"] == "system" and res["log"].startswith("flows/ca_install_")
    log = (tmp_path / res["log"]).read_text(encoding="utf-8")
    assert dp.INSTALL_OK_MARK in log and "## 스크립트" in log and mitm.hash in log
    assert not (tmp_path / "flows" / "ca_install.token").exists()               # 토큰 1회용
    with pytest.raises(ValueError, match="토큰 없음"):
        android_ca_install(adb, mitm, dry["token"], evidence_dir=tmp_path, now=2101.0)
    state = load_device_state(tmp_path)
    assert state["ca_install"]["hash"] == mitm.hash and state["ca_install"]["method"] == "tmpfs" and state["ca_install"]["boot_id"]
    assert not any("재부팅 감지" in line for line in android_ca_check(adb, mitm, state=state)["lines"])
    monkeypatch.setattr("xraygun.checks.demo.DEMO_BOOT_ID", "00000000-1111-2222-3333-444444444444")
    assert any("기기 재부팅 감지" in line for line in android_ca_check(adb, mitm, state=state)["lines"])
    gone = android_ca_uninstall(adb, evidence_dir=tmp_path)
    assert gone["ok"] and gone["remaining"] == 0 and "ca_install" not in load_device_state(tmp_path)
    assert android_ca_check(adb, mitm)["system"]["state"] == "absent"
    assert_writing(dry["lines"] + res["lines"] + gone["lines"] + pushed["lines"])


def test_install_failure_and_uninstall_without_root(tmp_path, mitm):
    fake = ca_device(mitm, apex_has=False)
    fake.add_shell("for c in nsenter", "ok:nsenter\nok:mount\nok:umount\nok:chcon\nok:pidof\n")
    fake.add_shell("sh /data/local/tmp/xraygun_ca.sh", "cp: /data/local/tmp/xraygun-ca-copy: Read-only file system\n")
    dry = android_ca_dry_run(fake, mitm, evidence_dir=tmp_path, now=10.0)
    res = android_ca_install(fake, mitm, dry["token"], evidence_dir=tmp_path, now=20.0)
    assert not res["ok"] and not res["success_mark"] and any("시스템 CA 주입 실패: 성공 표지 없음" in line for line in res["lines"])
    assert set(fake.pushed) == {f"/data/local/tmp/{mitm.hash}.0", "/data/local/tmp/xraygun_ca.sh"}
    assert "ca_install" not in load_device_state(tmp_path)
    assert not (tmp_path / "flows" / "ca_install.token").exists()          # 스크립트를 보낸 뒤에는 실패해도 1회용 토큰 폐기 (재사용 불가)
    with pytest.raises(ValueError, match="확인 토큰 없음"):
        android_ca_install(fake, mitm, dry["token"], evidence_dir=tmp_path, now=30.0)
    unrooted = android_ca_uninstall(ca_device(mitm, root=False))
    assert not unrooted["ok"] and "재부팅" in unrooted["lines"][-1]
    leftover = ca_device(mitm)
    leftover.add_shell("xraygun_ca_uninstall.sh", "XRAYGUN_CA_UNINSTALL remaining:2\n")
    res2 = android_ca_uninstall(leftover)
    assert not res2["ok"] and res2["remaining"] == 2 and "잔존 → 기기 재부팅으로 원복" in res2["lines"][0]
    assert_writing(res["lines"] + unrooted["lines"] + res2["lines"])


# ---------------------------------------------------------------------------- iOS 안내

@pytest.mark.parametrize("tool,url", [("mitmproxy", "http://mitm.it"), ("burp", "http://burpsuite"), ("caido", "http://192.168.0.23:8080/ca.crt")])
def test_ios_guidance_steps_and_writing_rules(tool, url):
    lines = ios_guidance(tool, listen="192.168.0.23:8080")
    joined = "\n".join(lines)
    assert lines[0].startswith("iOS 는 프록시·CA 설정 CLI 미지원") and f"Safari 로 {url} 접속" in joined
    for needle in ("설정 > Wi-Fi > (i) > 프록시 구성 > 수동 → 서버 192.168.0.23, 포트 8080", "설정 > 일반 > VPN 및 기기 관리 > 설치",
                   "설정 > 일반 > 정보 > 인증서 신뢰 설정 → 루트 인증서 전체 신뢰 활성화 (수동 확인 필수)", "iproxy 2222 22",
                   "ssh -R 8080:localhost:8080 mobile@localhost -p 2222", "GlobalHTTPProxy 프로파일은 감독(supervised) 기기 전용",
                   "flows session start --tweak ssl-kill-switch"):
        assert needle in joined, needle
    assert lines[-1] == "신뢰 상태 기록: xraygun flows session update --ca-trust system|none"
    assert_writing(lines)
    bare = ios_guidance(tool, platform_note=False)
    assert not bare[0].startswith("iOS 는") and "<호스트 LAN 주소>" in bare[0] and len(bare) == len(lines) - 1


# ---------------------------------------------------------------------------- 검토 지적 회귀 (FIX-flows)

@pytest.mark.parametrize("listen,lan,server,note", [
    ("127.0.0.1:8080", ["192.168.0.50"], "192.168.0.50", True),
    ("localhost:9090", ["10.0.0.7"], "10.0.0.7", True),
    ("[::1]:8080", [], "<호스트 LAN 주소>", True),
    ("0.0.0.0:8081", ["192.168.0.50"], "192.168.0.50", False),
    ("192.168.0.23:8080", ["10.9.9.9"], "192.168.0.23", False),
])
def test_ios_guidance_never_points_the_iphone_at_its_own_loopback(listen, lan, server, note):
    """FL-15: 루프백·미지정 리스너면 Wi-Fi 프록시 서버·CA 주소에 호스트 LAN 주소(없으면 자리표시)를 쓰고 127.0.0.1 은 USB 대안 줄에만 남긴다."""
    lines = ios_guidance("caido", listen=listen, lan=lan)
    port = listen.rsplit(":", 1)[1]
    joined = "\n".join(lines)
    assert f"수동 → 서버 {server}, 포트 {port}" in joined and f"Safari 로 http://{server}:{port}/ca.crt 접속" in joined
    assert ("(루프백) → iPhone 접근 불가, mitmdump --listen-host 0.0.0.0" in joined) is note
    usb = next(line for line in lines if line.startswith("USB 전송 대안"))
    assert f"ssh -R {port}:localhost:{port}" in usb and f"Wi-Fi 프록시 127.0.0.1:{port}" in usb
    for line in lines:
        if not line.startswith(("USB 전송 대안", "프록시 리스너")):
            assert "127.0.0.1" not in line and "localhost:" not in line and "[::1]" not in line, line
    assert_writing(lines)


def test_proxy_status_skew_line_does_not_claim_a_correction():
    """FL-16: adb 로 잰 시각 차이는 기록·참고용 → '귀속 창 보정 적용' 같은 거짓 주장 없이 사실과 실제 보정 주체(후킹 hello)를 적는다."""
    fake = FakeAdbProxy(shell=[("settings ", settings_device()[1]), ("date +%s", "1700000012\n")], run={"reverse --list": ""})
    st = android_proxy_status(fake, now=lambda: 1700000000.0)
    line = next(text for text in st["lines"] if "시각 차이" in text)
    assert st["device_skew_s"] == 12 and line == dp.SKEW_NOTE.format(s=12) and "귀속 창 보정 적용" not in line
    # D12: 보정 범위는 hook.observe/hook.probe 의 판정 창·증적 줄뿐이다 (저장 이벤트·후킹 패널은 기기 시각) → '자동 보정' 같은 포괄 주장 없음
    assert "판정 창·증적 표시에서 호스트 시각 보정" in line and "저장 이벤트는 기기 시각 유지" in line and "자동 보정" not in line
    assert_writing([line])


def test_confirm_token_is_bound_to_the_reviewed_device_and_single_use(tmp_path, mitm):
    """SEC-17: dry-run 으로 검토한 기기(adb 일련번호·SDK)와 다른 기기에서는 확인 토큰을 받지 않으며, 스크립트 전송 후에는 결과와 상관없이 폐기."""
    def device(serial: str, sdk: int = 34) -> FakeAdbProxy:
        fake = ca_device(mitm, apex_has=False, sdk=sdk)
        fake.serial = serial
        fake.add_shell("for c in nsenter", "ok:nsenter\nok:mount\nok:umount\nok:chcon\nok:pidof\n")
        return fake

    reviewed, other = device("DEVICE-A-REVIEWED"), device("DEVICE-B-NEVER-DRY-RUN")
    dry = android_ca_dry_run(reviewed, mitm, evidence_dir=tmp_path, now=1000.0)
    record = json.loads((tmp_path / "flows" / "ca_install.token").read_text(encoding="utf-8"))
    assert dry["token"] and record["device"] == "DEVICE-A-REVIEWED" and record["sdk"] == 34
    with pytest.raises(ValueError, match="확인 토큰 발급 기기와 다른 기기 → --dry-run 재실행"):
        android_ca_install(other, mitm, dry["token"], evidence_dir=tmp_path, now=1100.0)
    assert other.pushed == {} and (tmp_path / "flows" / "ca_install.token").exists()          # 거부 시 기기 무변경·토큰 유지
    upgraded = device("DEVICE-A-REVIEWED", sdk=35)
    with pytest.raises(ValueError, match=r"확인 토큰 발급 이후 기기 SDK 변경\(34 → 35\)"):
        android_ca_install(upgraded, mitm, dry["token"], evidence_dir=tmp_path, now=1100.0)
    assert upgraded.pushed == {}
    res = android_ca_install(reviewed, mitm, dry["token"], evidence_dir=tmp_path, now=1100.0)
    assert set(reviewed.pushed) == {f"/data/local/tmp/{mitm.hash}.0", "/data/local/tmp/xraygun_ca.sh"} and "lines" in res
    assert not (tmp_path / "flows" / "ca_install.token").exists()
    with pytest.raises(ValueError, match="확인 토큰 없음"):
        android_ca_install(reviewed, mitm, dry["token"], evidence_dir=tmp_path, now=1101.0)


# ---------------------------------------------------------------------------- 시뮬레이션 기기 상태 공유 (E2E-10)

def test_demo_device_state_survives_fresh_instances_like_cli_calls(tmp_path):
    """E2E-10: 헬퍼가 evidence_dir 을 알면 DemoAdb 상태를 flows/demo_device.json 에 연결 → proxy set 뒤 새 인스턴스의 proxy status 가 설정값을,
    ca uninstall 뒤 새 인스턴스의 ca check 가 미설치를 본다 (CLI 호출마다 새 adb 인스턴스가 만들어지는 흐름). bind 메서드가 없는 실기기 백엔드는 무시."""
    res = dp.android_proxy_set(DemoAdb(seed=1), "127.0.0.1", 8080, usb=True, evidence_dir=tmp_path)
    assert res["ok"] and (tmp_path / "flows" / "demo_device.json").is_file()
    status = dp.android_proxy_status(DemoAdb(seed=2), evidence_dir=tmp_path)
    assert (status["host"], status["port"]) == ("127.0.0.1", 8080)
    assert dp.android_proxy_probe(DemoAdb(seed=5), "127.0.0.1", 8080, evidence_dir=tmp_path)["ok"]      # reverse 가 공유되어 도달
    assert dp.android_proxy_status(DemoAdb(seed=3))["host"] == "192.168.0.10"                         # 미연결 인스턴스: 초기값
    assert dp.android_ca_uninstall(DemoAdb(seed=1), evidence_dir=tmp_path)["ok"]
    ident = dp.ca_identity(dp.demo_ca_file(tmp_path / "flows"))
    assert dp.android_ca_check(DemoAdb(seed=4), ident, evidence_dir=tmp_path)["ca_trust"] == "none"
    assert dp.android_ca_check(DemoAdb(seed=4), ident)["ca_trust"] == "system"                         # 연결 없는 인스턴스: 기본 상태
    cleared = dp.android_proxy_clear(DemoAdb(seed=6), evidence_dir=tmp_path)
    assert cleared["ok"] and cleared["reverse_removed"] == [8080]
    assert dp.android_proxy_status(DemoAdb(seed=7), evidence_dir=tmp_path)["host"] is None

    class RealLike:
        def shell(self, cmd, timeout=20):
            return "null\n"

    dp.bind_demo_device(RealLike(), tmp_path)                                                           # 메서드 없음 → 무시
    dp.bind_demo_device(DemoAdb(seed=8), None)                                                          # 증적 디렉터리 없음 → 무시


# ---------------------------------------------------------------------------- 소켓 소유자 조회 (트래픽 귀속, P13 F3)

PROC_NET_SAMPLE = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 25386 1 0000000000000000 100 0 0 10 0\n"
    "   1: 1700A8C0:9E72 0A00A8C0:1F90 01 00000000:00000000 02:000008E9 00000000 10123        0 81234 2 0000000000000000 20 4 30 10 -1\n"
    "   2: 1700A8C0:9E6B 0A00A8C0:1F90 06 00000000:00000000 03:00000D45 00000000     0        0 0 3 0000000000000000\n"
    "garbage that is not a socket row\n"
    "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
    "   0: 0000000000000000FFFF00001700A8C0:9E74 0000000000000000FFFF00000A00A8C0:1F90 01 00000000:00000000 00:00000000 00000000"
    " 10123        0 81240 1 0000000000000000 20 4 30 10 -1\n"
    "   1: B80D0120000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "  1000        0 999 1 0000000000000000 100 0 0 10 0\n"
    "   2: ZZZZ:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 7 1\n"
)


def test_parse_proc_net_tcp_decodes_ipv4_mapped_ipv6_and_time_wait_rows():
    rows = dp.parse_proc_net_tcp(PROC_NET_SAMPLE)
    assert len(rows) == 5                                                       # 머리글·잡음·16진 오류 줄 제외
    assert rows[0] == {"local_ip": "127.0.0.1", "local_port": 5037, "remote_ip": "0.0.0.0", "remote_port": 0, "state": "LISTEN",
                       "uid": 1000, "inode": 25386}
    assert rows[1] == {"local_ip": "192.168.0.23", "local_port": 40562, "remote_ip": "192.168.0.10", "remote_port": 8080,
                       "state": "ESTABLISHED", "uid": 10123, "inode": 81234}
    assert (rows[2]["state"], rows[2]["uid"], rows[2]["inode"]) == ("TIME_WAIT", 0, 0)
    assert (rows[3]["local_ip"], rows[3]["local_port"], rows[3]["remote_ip"]) == ("192.168.0.23", 40564, "192.168.0.10")   # ::ffff: 사상 → IPv4
    assert (rows[4]["local_ip"], rows[4]["local_port"]) == ("2001:db8::1", 443)
    assert dp.parse_proc_net_tcp("") == [] and dp._has_proc_header(PROC_NET_SAMPLE) and not dp._has_proc_header("cat: /proc/net/tcp: Permission denied")
    demo_rows = dp.parse_proc_net_tcp(DemoAdb(seed=1).shell(dp.PROC_NET_TCP_CMD))
    assert {(r["local_port"], r["uid"]) for r in demo_rows if r["state"] == "ESTABLISHED"} >= {(40562, 10123), (40571, 10124), (40580, 1010126)}


def test_uid_package_maps_from_pm_and_dumpsys_with_app_id_fallback():
    pm = ("package:android uid:1000\npackage:com.android.settings uid:1000\npackage:com.example.demoapp uid:10123\n"
          "package:com.example.multi uid:10124,1010124\nError: Unknown option: -U\n")
    uids = dp.parse_pm_uids(pm)
    assert uids == {1000: ["android", "com.android.settings"], 10123: ["com.example.demoapp"], 10124: ["com.example.multi"],
                    1010124: ["com.example.multi"]}
    dump = ("  Package [com.example.old] (a1b2c3):\n    userId=10050\n    versionName=1.0\n  Package [com.example.new] (d4e5f6):\n"
            "    appId=10051\n  Package [com.example.noid] (g7h8):\n    versionName=2.0\n")
    assert dp.parse_dumpsys_uids(dump) == {10050: ["com.example.old"], 10051: ["com.example.new"]}
    assert dp.packages_for_uid(uids, 10123) == ["com.example.demoapp"]
    assert dp.packages_for_uid(uids, 1010123) == ["com.example.demoapp"]                       # 같은 appId (업무 프로필 사본)
    assert dp.packages_for_uid(uids, 10999) == [] and dp.parse_pm_uids("") == {}


def test_android_socket_table_reads_as_shell_then_falls_back_to_root_and_reports_denial():
    shell = dp.android_socket_table(DemoAdb(seed=1))
    assert shell["access"] == "shell" and shell["error"] is None and any(r["uid"] == 10123 for r in shell["rows"])
    root_cmd = f"su -c '{dp.PROC_NET_TCP_ROOT}' 2>&1"
    assert dp.PROC_NET_TCP_ROOT == "cat /proc/net/tcp /proc/net/tcp6 /proc/sys/kernel/random/boot_id"     # 소켓 표 + 기기 식별 값 (한 명령)
    root_su = FakeAdbProxy(shell=[("su -c 'cat /proc/net/tcp /proc/net/tcp6", PROC_NET_SAMPLE + "6F0C3E9A-1B2D-4C6E-8F7A-9B0C1D2E3F4A\n"),
                                  ("su -c id", "uid=0(root) gid=0(root)\n"), ("cat /proc/net/tcp", "")])
    su = dp.android_socket_table(root_su)
    assert su["access"] == "su" and len(su["rows"]) == 5 and su["boot_id"] == "6f0c3e9a-1b2d-4c6e-8f7a-9b0c1d2e3f4a"
    assert root_su.commands == [dp.PROC_NET_TCP_CMD, "id -u", "su -c id 2>&1", root_cmd]
    again = dp.android_socket_table(root_su, access="su")                                   # 확인한 경로 재사용: id·su -c id·shell 시도 생략
    assert again["access"] == "su" and root_su.commands[-1] == root_cmd and len(root_su.commands) == 5
    adb_root = FakeAdbProxy(shell=[("sh -c 'cat /proc/net/tcp /proc/net/tcp6", PROC_NET_SAMPLE), ("cat /proc/net/tcp", "")], uid=0)
    root_table = dp.android_socket_table(adb_root)
    assert root_table["access"] == "adb-root" and root_table["boot_id"] is None                # boot_id 줄 없음 (읽기 거부) → 식별 값 없음
    denied = dp.android_socket_table(FakeAdbProxy(shell=[("su -c id", "/system/bin/sh: su: inaccessible or not found\n")]))
    assert denied == {"rows": [], "access": None, "boot_id": None, "error": dp.SOCKET_TABLE_DENIED}
    broken = dp.android_socket_table(FakeAdbProxy(shell=[("cat /proc/net/tcp", AdbError("adb shell 실패: device offline"))]))
    assert broken["access"] is None and broken["error"] == "adb shell 실패 (adb shell 실패: device offline)"
    restricted = DemoAdb(seed=1, proc_net_root_only=True)
    assert dp._has_proc_header(restricted.shell(dp.PROC_NET_TCP_CMD)) is False and dp.android_socket_table(restricted)["access"] == "su"
    assert dp.android_socket_table(DemoAdb(seed=1))["boot_id"] == DEMO_BOOT_ID
    assert dp.android_socket_table(DemoAdb(seed=1, boot_id="00000000-1111-2222-3333-444444444444"))["boot_id"] == "00000000-1111-2222-3333-444444444444"
    assert dp.parse_boot_id("garbage\n12345\n") is None and dp.parse_boot_id("") is None
    assert "→" in dp.SOCKET_TABLE_DENIED and not re.search(r"[가-힣](합니다|습니다|입니다|세요)", dp.SOCKET_TABLE_DENIED)


def test_android_package_uids_merges_users_and_falls_back_to_dumpsys_for_old_pm():
    demo = dp.android_package_uids(DemoAdb(seed=1), users=[10, 0])
    assert demo[10123] == ["com.example.demoapp"] and demo[1010126] == ["com.example.workapp"] and demo[1000] == ["android", "com.android.settings"]
    old = FakeAdbProxy(shell=[("pm list packages -U", "Error: Unknown option: -U\n"),
                              ("dumpsys package packages", "  Package [com.example.legacy] (abc):\n    userId=10077\n")])
    assert dp.android_package_uids(old) == {10077: ["com.example.legacy"]}
    assert old.commands == ["pm list packages -U 2>/dev/null", dp.DUMPSYS_UIDS_CMD]
    gone = FakeAdbProxy(shell=[("pm list", AdbError("adb shell 실패")), ("dumpsys", AdbError("adb shell 실패"))])
    assert dp.android_package_uids(gone, users=[10]) == {}
    for cmd in (dp.PROC_NET_TCP_CMD, dp.DUMPSYS_UIDS_CMD, "pm list packages -U --user 10 2>/dev/null"):
        DemoAdb(seed=1).shell(cmd)                                                           # DemoAdb 가 호스트 sh 로 구문 검사 (실기기 깨짐 방지)
