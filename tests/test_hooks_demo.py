"""DemoFrida 고정 파일·재생 테스트 (DESIGN §5.7, §9.2 test_hooks_demo).

1부: xraygun/demo/hooks/<platform>/<script>.jsonl 고정 파일 검증 — 한 줄 = {"t", "message", "data"} 또는 드라이버 분리 지시
{"t", "detach", "crash"}; 모든 메시지는 xraygun.hook/1 스키마를 지키되 내장 고정 파일마다 의도된 잘못된 메시지 1건과 file 1건을 포함하고,
태그는 §5.6 어휘 안에 있으며, 비밀값은 마스킹된 형태만 있고, 한국어 문구는 표현 규칙을 따른다.
2부: DemoFrida 재생 (가상 시간): 부착 → 고정 파일 재생 → hook.observe 판정, 프로브 시나리오(finding → process-terminated 분리 → 재부착 →
hook.probe pass), make_hooks 데모 분기(custom_demo.js 복사), 엔진 자동 연결.
2차 물결 고정 파일(tests/test_builtin_scripts_{android,ios}.py::FIXTURES)도 같은 검증을 거친다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import dataclasses
import json
import re

import pytest

import xraygun.hooks as hooks_pkg
from xraygun.hooks import demo
from xraygun.hooks.protocol import ITEM_RX, TAG_RX, TEXT_MIME_RX, HookEvent, mask_event, parse_message
from tests.fakes import hooks_fakes

from xraygun.checklist import Checklist  # noqa: E402
from xraygun.checks import CheckContext, get_check  # noqa: E402
from xraygun.config import demo_project  # noqa: E402
from xraygun.engine import Engine  # noqa: E402
from xraygun.models import CheckItem, CheckSpec, Target  # noqa: E402
from tests.fakes import FakeClock  # noqa: E402
from tests.test_builtin_scripts_android import FIXTURES as ANDROID_SECOND_WAVE, VOCAB as ANDROID_VOCAB  # noqa: E402
from tests.test_builtin_scripts_ios import FIXTURES as IOS_SECOND_WAVE, VOCAB as IOS_VOCAB  # noqa: E402
from tests.test_hook_checks import CRYPTO01, SPECS, assert_wording  # noqa: E402

FIXTURE_ROOT = ROOT / "xraygun" / "demo" / "hooks"
# 첫 물결(§5.6 S1) + 2차 물결 고정 파일이 있는 스크립트 (tests/test_builtin_scripts_*.py::FIXTURES)
ANDROID_SCRIPTS = ["crypto_params_android", "storage_writes_android", "logging_android", "network_apis_android", "trust_eval_android",
                   "pinning_observe_android", "root_detection_android", "hook_detection_probe_android"] + list(ANDROID_SECOND_WAVE)
IOS_SCRIPTS = ["keychain_access_ios", "logging_ios", "pinning_observe_ios", "hook_detection_probe_ios"] + list(IOS_SECOND_WAVE)
FIXTURES = [("android", s) for s in ANDROID_SCRIPTS + ["custom_demo"]] + [("ios", s) for s in IOS_SCRIPTS + ["custom_demo"]]
PROBES = {"hook_detection_probe_android", "hook_detection_probe_ios"}
COMMON_TAGS = {"sensitive", "raw", "unsupported", "undetermined"}
# §5.6 고정 태그 어휘 (첫 물결 12개 + 데모 사용자 스크립트)
VOCAB: dict[str, set[str]] = {
    "storage_writes_android": {"prefs-write", "plaintext", "plaintext-sensitive", "encrypted-prefs", "crypto-op", "encoding-op", "sqlite-write", "file-create"},
    "logging_android": {"log", "sensitive", "verbose", "verbose-platform", "pii-candidate", "marker"},
    "crypto_params_android": {"cipher", "ecb", "ecb-default", "broken-alg", "asymmetric", "weak-hash", "raw-key", "iv-seen", "iv-reuse", "iv-fixed", "key-multiuse",
                              "provider-explicit", "insecure-random", "secure-random", "keystore-param"},
    "network_apis_android": {"url", "cleartext", "loopback", "plain-socket", "weak-tls", "proxy-set", "auth-header", "connect"},
    "trust_eval_android": {"trust-eval", "custom-tm", "accept-all", "proceed", "hostname-verifier-true"},
    "pinning_observe_android": {"pin-config", "pin-ok", "pin-fail"},
    "root_detection_android": {"root-check", "root-check-file", "root-check-exec", "root-check-prop", "root-check-package", "root-check-native",
                               "root-check-generic"},
    "hook_detection_probe_android": {"probe-callback"},
    "keychain_access_ios": {"keychain", "always", "this-device-only", "not-this-device-only", "synchronizable", "secure-enclave", "user-presence",
                            "keychain-bound"},
    "logging_ios": {"log", "sensitive", "verbose", "os-log", "pii-candidate", "marker"},
    "pinning_observe_ios": {"pin-config", "pin-ok", "pin-fail", "manual-pin-compare"},
    "hook_detection_probe_ios": {"probe-callback"},
    "custom_demo": {"prefs-write"},
}
VOCAB.update({name: ANDROID_VOCAB[name] for name in ANDROID_SECOND_WAVE})
VOCAB.update({name: IOS_VOCAB[name] for name in IOS_SECOND_WAVE})
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
FORBIDDEN = re.compile(r"(?<![A-Za-z])AI(?![A-Za-z])|인공지능|스마트|[←↔⇒]|~")
HANGUL_EXCLAMATION = re.compile(r"[가-힣].*!|!.*[가-힣]")        # 느낌표는 한국어 문구에서만 금지 (Module!symbol 백트레이스 표기는 허용)


def fixture_path(platform: str, script: str) -> Path:
    return FIXTURE_ROOT / platform / f"{script}.jsonl"


def load_lines(platform: str, script: str) -> list[dict]:
    return [json.loads(line) for line in fixture_path(platform, script).read_text(encoding="utf-8").splitlines() if line.strip()]


def parsed(platform: str, script: str) -> list:
    return [parse_message(script, entry["message"], None) for entry in load_lines(platform, script) if isinstance(entry.get("message"), dict)]


def events_of(platform: str, script: str, kind: str = "evidence") -> list:
    return [pm.event for pm in parsed(platform, script) if pm.kind == kind and pm.event is not None]


# ---------------------------------------------------------------------------- 1부: 고정 파일

def test_fixture_files_exist_for_every_first_wave_script_and_custom_demo():
    for platform, script in FIXTURES:
        assert fixture_path(platform, script).is_file(), (platform, script)
    assert sorted(p.stem for p in (FIXTURE_ROOT / "android").glob("*.jsonl")) == sorted(ANDROID_SCRIPTS + ["custom_demo"])
    assert sorted(p.stem for p in (FIXTURE_ROOT / "ios").glob("*.jsonl")) == sorted(IOS_SCRIPTS + ["custom_demo"])
    assert (FIXTURE_ROOT / "custom_demo.js").is_file()


@pytest.mark.parametrize("platform,script", FIXTURES, ids=[f"{p}/{s}" for p, s in FIXTURES])
def test_fixture_lines_are_schema_valid_with_one_invalid_and_one_file_message(platform, script):
    lines = load_lines(platform, script)
    assert lines and all(set(entry) >= {"t"} for entry in lines)
    times = [float(entry["t"]) for entry in lines]
    assert times == sorted(times) and times[0] >= 0
    kinds: list[str] = []
    detaches = [entry for entry in lines if "detach" in entry]
    for entry in lines:
        if "detach" in entry:
            assert entry["detach"] == "process-terminated" and entry["crash"]["summary"] == "demo RASP: hook detected"
            assert "message" not in entry
            continue
        assert set(entry) == {"t", "message", "data"} and entry["data"] is None
        payload = entry["message"]["payload"]
        assert payload["schema"] == "xraygun.hook/1" and payload["script"] == script and isinstance(payload["seq"], int)
        pm = parse_message(script, entry["message"], None)
        kinds.append(pm.kind)
        if pm.kind == "evidence":
            assert set(pm.event.tags) <= VOCAB[script] | COMMON_TAGS, (script, pm.event.tags)
            assert all(TAG_RX.match(t) for t in pm.event.tags) and all(ITEM_RX.match(i) for i in pm.event.items)
            assert pm.event.api and isinstance(pm.event.args, list)
        if pm.kind == "file":
            assert pm.data and pm.event.name and TEXT_MIME_RX.match(pm.event.mime)   # 텍스트 MIME (text/*, application/json …)
    assert kinds[0] == "progress" and "hello" not in kinds        # hello 는 DemoFridaDriver 가 로드 시 직접 보낸다
    if script == "custom_demo":
        assert kinds.count("invalid") == 0 and kinds.count("verdict") == 1 and "file" not in kinds
    else:
        assert kinds.count("invalid") == 1 and kinds.count("file") == 1, kinds
        assert kinds.count("evidence") >= 4 or script in PROBES
    assert (len(detaches) == 1) == (script in PROBES)
    if script in PROBES:
        assert float(detaches[0]["t"]) == 3.0 and kinds.count("finding") == 2
        assert all(e.status == "fail" and e.test and e.items == ["RESILIENCE-10"] for e in events_of(platform, script, "finding"))
        for ev in events_of(platform, script):
            assert ev.args == [] and ev.tags == ["probe-callback"] and "ret_len" in ev.extra   # 길이·해시만 전달


@pytest.mark.parametrize("platform,script", FIXTURES, ids=[f"{p}/{s}" for p, s in FIXTURES])
def test_fixture_text_holds_raw_fictitious_values_and_follows_the_writing_rules(platform, script):
    text = fixture_path(platform, script).read_text(encoding="utf-8")
    assert not EMOJI.search(text) and not POLITE.search(text), script
    for entry in load_lines(platform, script):
        for value in _strings(entry):
            assert not FORBIDDEN.search(value) and not HANGUL_EXCLAMATION.search(value), (script, value)
            assert "<masked:" not in value and "<marker:" not in value, (script, value)      # 스크립트의 기본 출력(원문)과 같은 형태의 가상 값
    for pm in parsed(platform, script):
        if pm.kind in ("finding", "verdict", "log"):
            text = pm.event.summary or pm.event.msg or ""
            assert "→" in text or pm.kind == "log", (script, text)


def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return []


def test_fixtures_exercise_the_designed_tag_sequences():
    crypto = {t for e in events_of("android", "crypto_params_android") for t in e.tags}
    assert {"ecb-default", "ecb", "broken-alg", "weak-hash", "iv-reuse", "iv-fixed", "raw-key", "keystore-param", "insecure-random"} <= crypto
    storage = events_of("android", "storage_writes_android")
    token = [e for e in storage if e.api.endswith("putString") and e.args and e.args[0] == "auth_token"]
    assert token and set(token[0].tags) == {"prefs-write", "plaintext", "plaintext-sensitive"}
    assert mask_event(token[0]).args[1].startswith("<masked:")        # 고정 파일은 원문 → 수집기가 [키, 값] 쌍 규칙으로 가린다
    assert any("encrypted-prefs" in e.tags for e in storage) and any("file-create" in e.tags for e in storage) and any("sqlite-write" in e.tags for e in storage)
    logging = events_of("android", "logging_android")
    assert any(e.args[:2] == ["Auth", "token=Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u"] and "sensitive" in e.tags for e in logging) and any("verbose" in e.tags for e in logging)
    network = {t for e in events_of("android", "network_apis_android") for t in e.tags}
    assert {"cleartext", "weak-tls", "plain-socket", "auth-header", "url", "connect"} <= network
    trust = events_of("android", "trust_eval_android")
    assert not any("accept-all" in e.tags for e in trust) and any("hostname-verifier-true" in e.tags for e in trust) and any("proceed" in e.tags for e in trust)
    assert any(e.api == "com.example.demoapp.UnsafeTrustManager.checkServerTrusted" and e.ret == "returned" for e in trust)
    pinning = {t for e in events_of("android", "pinning_observe_android") for t in e.tags}
    assert pinning == {"pin-config", "pin-ok", "pin-fail"}
    root = events_of("android", "root_detection_android")
    assert any(e.api == "java.io.File.exists" and e.args == ["/system/xbin/su"] and "root-check-file" in e.tags for e in root)
    assert {"root-check-exec", "root-check-prop", "root-check-package", "root-check-native"} <= {t for e in root for t in e.tags}
    keychain = events_of("ios", "keychain_access_ios")
    assert any(e.api == "SecItemAdd" and "always" in e.tags and "synchronizable" in e.tags for e in keychain)
    assert any("secure-enclave" in e.tags and "user-presence" in e.tags for e in keychain)
    # 리뷰 수정 F-3: 인증 컨텍스트를 붙인 조회는 user-presence·authContext= 로 남고, 사용 조건 태그가 있는 이벤트만 CRYPTO-12 를 힌트로 지목
    assert any(e.api == "SecItemCopyMatching" and e.tags == ["keychain", "user-presence"] and "authContext=kSecUseOperationPrompt" in e.args for e in keychain)
    assert all(("CRYPTO-12" in e.items) == bool({"keychain-bound", "user-presence", "secure-enclave"} & set(e.tags)) for e in keychain)
    assert all(e.items[:2] == ["STORAGE-05", "STORAGE-01"] for e in keychain)
    ios_log = events_of("ios", "logging_ios")
    assert any("sensitive" in e.tags for e in ios_log) and any("os-log" in e.tags for e in ios_log)
    ios_pin = {t for e in events_of("ios", "pinning_observe_ios") for t in e.tags}
    assert ios_pin == {"pin-config", "pin-ok", "pin-fail", "manual-pin-compare"}
    # iOS 도 Android 와 같은 항목(NETWORK-03/04, PRIVACY-09)에 판정 근거를 낸다 (관측 없는 대기 요약이 아니라 review·fail 판정)
    ios_net = {t for e in events_of("ios", "network_apis_ios") for t in e.tags}
    assert {"cleartext", "weak-tls", "validation-off", "plain-tcp-80", "auth-header", "url", "connect"} <= ios_net
    ios_trust = events_of("ios", "trust_eval_ios")
    assert any("accept-all" in e.tags for e in ios_trust) and any("custom-anchor" in e.tags for e in ios_trust) and any("trust-eval" in e.tags for e in ios_trust)
    assert any(e.api == "+[NSURLCredential credentialForTrust:]" and "evaluated=false" in e.args for e in ios_trust)
    ios_sdk = events_of("ios", "sdk_data_ios")
    assert any("marker" in e.tags and e.args[:1] == ["alice@demo.test"] for e in ios_sdk) and any("pii-pattern" in e.tags for e in ios_sdk)
    for platform in ("android", "ios"):
        verdicts = events_of(platform, "custom_demo", "verdict")
        assert len(verdicts) == 1 and verdicts[0].item == "STORAGE-01" and verdicts[0].status == "review" and "→" in verdicts[0].summary


# ---------------------------------------------------------------------------- 2부: DemoFrida 재생 (가상 시간)

def demo_target(tmp_path: Path, platform: str = "android") -> Target:
    return Target(platform=platform, package=demo.DEMO_PACKAGE, device="demo", evidence_dir=str(tmp_path / "evidence"))


def demo_config(tmp_path: Path, platform: str = "android", **overrides):
    cfg = demo_project(platform).hooks
    return dataclasses.replace(cfg, scripts_dir=str(tmp_path / "hooks"), **overrides)


def make_ctx(svc, item: str, platform: str = "android") -> CheckContext:
    return CheckContext(target=Target(platform=platform, package=demo.DEMO_PACKAGE, device="demo"),
                        item=CheckItem(id=item, group=item.split("-")[0], title=item), state={}, hooks=svc)


class DemoRun:
    """DemoFrida + VirtualTime + FakeEngineBridge 를 한 루프 안에서 돌리는 도우미."""

    def __init__(self, tmp_path: Path, platform: str = "android", builtin: str = "all", mask_mode: str = "off") -> None:
        self.vt = hooks_fakes.VirtualTime(FakeClock())
        self.target = demo_target(tmp_path, platform)
        self.cfg = demo_config(tmp_path, platform, builtin=builtin)
        demo.copy_demo_custom_script(self.cfg.scripts_dir)
        self.svc = demo.DemoFrida(self.target, self.cfg, evidence_dir=self.target.evidence_dir, project_dir=tmp_path, clock=self.vt.clock,
                                  sleep=self.vt.sleep, schedule=self.vt.schedule, driver_clock=self.vt.now, mask_mode=mask_mode)
        self.bridge = hooks_fakes.FakeEngineBridge({}, platform=platform, target=self.target, evidence_dir=self.target.evidence_dir)
        self.task: asyncio.Task | None = None

    async def start(self, seconds: float = 1.0) -> None:
        self.task = asyncio.create_task(self.svc.run(self.bridge))
        await self.wait_for(lambda: self.svc.status()["state"] not in ("idle", "connecting"))
        await self.vt.advance(seconds)

    async def wait_for(self, pred, timeout: float = 10.0) -> None:
        """카탈로그 준비(asyncio.to_thread)처럼 실시간으로 끝나는 단계와 가상 시간 대기(스크립트 적용 사이의 sleep)를 함께 기다린다:
        반복마다 가상 시간을 0.1초 전진시키고 10ms 이하로 실시간 양보한다 (실시간 대기 총량 1초 이하)."""
        for _ in range(int(timeout / 0.1)):
            await self.vt.advance(0.1)
            if pred():
                return
            await asyncio.sleep(0.01)
        raise AssertionError(f"조건 미충족: {self.svc.status()['state']} / {self.svc.status()['detail']}")

    async def stop(self) -> None:
        await self.svc.stop()
        if self.task is not None:
            await asyncio.wait_for(self.task, timeout=5)


def test_every_builtin_script_passes_the_demo_syntax_check():
    """시연 드라이버의 구문 검사는 정규식을 알아보지 못하고 중괄호만 센다. 정규식 안에서 짝이 없는 중괄호는 \\x7b 로 적어야 시연에서도 스크립트가 적재된다."""
    paths = sorted((Path(hooks_pkg.__file__).parent / "builtin").glob("*.js"))
    assert {"logging_android", "logging_ios", "storage_writes_android"} <= {path.stem for path in paths}
    assert {path.stem: error for path in paths if (error := demo._check_braces(path.read_text(encoding="utf-8")))} == {}


def test_demo_replay_fills_the_buffers_and_hook_observe_decides_from_them(tmp_path):
    async def scenario():
        run = DemoRun(tmp_path)
        await run.start()
        assert run.svc.status()["state"] == "attached", run.svc.status()["detail"]
        await run.vt.advance(6.0)
        svc = run.svc
        status = svc.status()
        loaded = {s["name"] for s in svc.scripts() if s["state"] == "loaded"}
        assert {"crypto_params_android", "storage_writes_android", "logging_android", "root_detection_android", "custom_demo"} <= loaded
        assert "hook_detection_probe_android" not in loaded          # 프로브는 autorun: false
        assert status["counts"]["invalid"] == 1                          # 규약에 어긋난 메시지의 경고가 스크립트마다 쌓이지 않는다
        assert status["counts"]["file"] >= 7 and status["counts"]["evidence"] >= 40
        assert status["counts"]["hello"] == len(loaded)                  # 스크립트당 hello 1건 (고정 파일에는 hello 없음)
        results = {}
        for item, params in (("CRYPTO-01", CRYPTO01), ("STORAGE-01", SPECS["STORAGE-01"]), ("STORAGE-07", SPECS["STORAGE-07"]),
                             ("NETWORK-01", SPECS["NETWORK-01"]), ("RESILIENCE-01", SPECS["RESILIENCE-01"]), ("NETWORK-06", SPECS["NETWORK-06"]),
                             ("NETWORK-04", SPECS["NETWORK-04"])):
            res = get_check("hook.observe").fn(make_ctx(svc, item), dict(params))
            assert_wording(res)
            results[item] = res
        assert results["CRYPTO-01"].status == "fail" and "ECB" in results["CRYPTO-01"].summary
        assert results["STORAGE-01"].status == "fail" and results["STORAGE-01"].data["counts"]["fail"] >= 3
        assert results["STORAGE-07"].status == "fail"
        assert results["NETWORK-01"].status == "fail"
        assert results["RESILIENCE-01"].status == "pass"
        assert results["NETWORK-06"].status == "review" and results["NETWORK-04"].status == "review"
        assert any(line.startswith("증적 파일: hooks/") for line in results["CRYPTO-01"].evidence)
        session = status["session_id"]
        assert (tmp_path / "evidence" / "hooks" / session / "crypto_params_android.jsonl").is_file()
        pins = [e for e in svc.events(["storage_writes_android"]) if e.kind == "file"]
        assert pins and pins[0].path and (tmp_path / "evidence" / pins[0].path).is_file()
        await run.stop()

    asyncio.run(scenario())


def test_demo_probe_scenario_fails_then_terminates_and_reconnects(tmp_path):
    async def scenario():
        run = DemoRun(tmp_path)
        await run.start()
        svc, vt = run.svc, run.vt
        await vt.advance(2.0)
        probe_fn = get_check("hook.probe").fn
        before = probe_fn(make_ctx(svc, "RESILIENCE-10"), {"grace_seconds": 20, "auto_load": False})
        assert before.status == "review" and before.summary.startswith("프로브 미적용")
        session_before = svc.status()["session_id"]
        # 엔진처럼 워커 스레드에서 플러그인을 실행: auto_load 가 svc.command("probe") 코루틴을 서비스 루프에 스레드 안전하게 예약한다
        requested = await asyncio.to_thread(probe_fn, make_ctx(svc, "RESILIENCE-10"), {"auto_load": True, "delay_seconds": 0, "grace_seconds": 20})
        assert requested.status == "review" and requested.summary.startswith("프로브 자동 적용 요청"), requested.summary
        await run.wait_for(lambda: svc.status()["probe_active"])
        await vt.advance(2.0)
        during = probe_fn(make_ctx(svc, "RESILIENCE-10"), {"grace_seconds": 20})
        assert during.status == "fail" and "Cipher.doFinal" in during.summary
        await vt.advance(1.5)
        status = svc.status()
        assert status["state"] == "detached" and status["signals"]["probe_outcome"] == "terminated"
        assert status["detached"]["reason"] == "process-terminated"
        after = probe_fn(make_ctx(svc, "RESILIENCE-10"), {"grace_seconds": 20})
        assert after.status == "pass" and "reason=process-terminated" in after.summary and "demo RASP: hook detected" in "\n".join(after.evidence)
        assert_wording(after)
        observe = get_check("hook.observe").fn(make_ctx(svc, "CRYPTO-01"), dict(CRYPTO01))
        assert observe.status == "fail" and any(line.startswith("세션 분리(") for line in observe.evidence)
        await vt.advance(12.0)
        status = svc.status()
        assert status["state"] == "attached" and status["session_id"] == session_before and status["reconnects"] == 1
        assert True in run.bridge.reachable_changes
        await run.stop()

    asyncio.run(scenario())


def test_make_hooks_demo_branch_copies_custom_demo_and_lists_it(tmp_path):
    target = demo_target(tmp_path)
    cfg = demo_config(tmp_path)
    svc = hooks_pkg.make_hooks(target, cfg, evidence_dir=target.evidence_dir, project_dir=tmp_path)
    assert isinstance(svc, hooks_pkg.HookService) and svc.description.startswith("demo(")
    copied = tmp_path / "hooks" / "custom_demo.js"
    assert copied.read_bytes() == (FIXTURE_ROOT / "custom_demo.js").read_bytes()
    stamp = copied.stat().st_mtime_ns
    hooks_pkg.make_hooks(target, cfg, evidence_dir=target.evidence_dir, project_dir=tmp_path)
    assert copied.stat().st_mtime_ns == stamp                  # 내용이 같으면 다시 쓰지 않음
    assert hooks_pkg.make_hooks(target, dataclasses.replace(cfg, enabled=False), evidence_dir=None, project_dir=tmp_path) is None
    svc.build_catalogue()
    entry = next(s for s in svc.scripts() if s["name"] == "custom_demo")
    assert entry["origin"] == "project" and entry["mode"] == "custom" and entry["items"] == ["STORAGE-01"] and entry["autorun"] is True
    builtin = {s["name"] for s in svc.scripts() if s["origin"] == "builtin"}
    assert builtin >= set(ANDROID_SCRIPTS)
    assert (FIXTURE_ROOT.parent.parent / "demo" / "hooks").is_dir() and not (FIXTURE_ROOT / "hooks").exists()


def _engine_items() -> Checklist:
    items = [
        CheckItem(id="STORAGE-01", group="STORAGE", title="민감 데이터 저장"),
        CheckItem(id="CRYPTO-01", group="CRYPTO", title="암호 모드", method="hybrid",
                  checks=[CheckSpec("hook.observe", dict(CRYPTO01), interval=30, timeout=30)]),
    ]
    return Checklist(name="demo-hooks", version="1", groups=[{"id": "STORAGE", "title": "S"}, {"id": "CRYPTO", "title": "C"}], items=items)


def test_engine_autobinds_custom_demo_once_the_catalogue_is_built(tmp_path):
    target = demo_target(tmp_path)
    cfg = demo_config(tmp_path)

    async def scenario():
        svc = hooks_pkg.make_hooks(target, cfg, evidence_dir=target.evidence_dir, project_dir=tmp_path)
        svc.build_catalogue()                                   # run() 전 카탈로그 준비 (아래 xfail 테스트가 다루는 통합 간극)
        eng = Engine(_engine_items(), target, hooks=svc, run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await asyncio.sleep(0.02)
        specs = [s for s in eng.items["STORAGE-01"].checks if s.name == "hook.observe"]
        logs = [l["msg"] for l in eng.logs if l.get("category") == "hook"]
        await eng.stop()
        return specs, logs, eng.items["STORAGE-01"].method

    specs, logs, method = asyncio.run(scenario())
    assert len(specs) == 1 and specs[0].params == {"scripts": ["custom_demo"], "absent_status": "review"} and method == "hybrid"
    assert "사용자 스크립트 자동 연결: custom_demo → STORAGE-01 (hook.observe)" in logs


def test_engine_autobinds_custom_demo_at_start_without_help(tmp_path):
    """HookService.scripts() 는 run() 전에 호출되면 카탈로그를 지연 구성하므로 Engine.start() 의 자동 연결이 사용자 스크립트를 본다."""
    target = demo_target(tmp_path)
    cfg = demo_config(tmp_path)

    async def scenario():
        svc = hooks_pkg.make_hooks(target, cfg, evidence_dir=target.evidence_dir, project_dir=tmp_path)
        eng = Engine(_engine_items(), target, hooks=svc, run_on_start=False, device_poll=0, watch_inputs=False)
        await eng.start()
        await asyncio.sleep(0.02)
        specs = [s for s in eng.items["STORAGE-01"].checks if s.name == "hook.observe"]
        await eng.stop()
        return specs

    specs = asyncio.run(scenario())
    assert len(specs) == 1 and specs[0].params["scripts"] == ["custom_demo"]


# ---------------------------------------------------------------------------- 수정 회귀 (FIX-hooks: SEC-01 수집기 마스킹, M4 멱등)

# storage_writes_android 고정 파일은 스크립트 측 마스킹이 빠진 값을 일부러 담는다 → 수집기(호스트) 마스킹이 최종 책임임을 시연
RAW_FIXTURE_SECRETS = ("hunter2!x", "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u", "rT8sK2mQ9vX4bN7cL1pZ6wH3jF5gD0aE8yU2iO4q")


def test_storage_fixture_raw_values_are_masked_by_the_collector():
    lines = fixture_path("android", "storage_writes_android").read_text(encoding="utf-8")
    assert all(secret in lines for secret in RAW_FIXTURE_SECRETS)
    for ev in events_of("android", "storage_writes_android"):
        masked = mask_event(ev)
        assert not any(secret in json.dumps(masked.to_dict(), ensure_ascii=False) for secret in RAW_FIXTURE_SECRETS)
    token = [e for e in events_of("android", "storage_writes_android") if e.args[:1] == ["auth_token"]][0]
    assert mask_event(token).args == ["auth_token", "<masked:28>"]


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_collector_masking_is_idempotent_over_every_fixture_event(platform):
    """M4: 이미 가린 자리표시자·sha256 해시 식별자는 다시 마스킹해도 그대로 (복원 재생과 라이브 이벤트가 같은 키로 병합)."""
    for script in sorted(p.stem for p in (FIXTURE_ROOT / platform).glob("*.jsonl")):
        for pm in parsed(platform, script):
            if pm.event is None:
                continue
            fields = ("api", "args", "ret", "summary", "msg", "module", "mime", "name", "extra", "tags", "backtrace")
            once = mask_event(pm.event).to_dict()
            twice = mask_event(HookEvent.from_dict(json.loads(json.dumps(once)))).to_dict()
            assert {k: twice[k] for k in fields} == {k: once[k] for k in fields}, (platform, script, once.get("api"))


def test_demo_replay_never_stores_raw_fixture_secrets(tmp_path):
    """mask_mode full: 고정 파일의 원문 비밀값이 이벤트·저장 파일 어디에도 없다."""
    async def scenario():
        run = DemoRun(tmp_path, mask_mode="full")
        await run.start()
        await run.vt.advance(6.0)
        blob = json.dumps([e.to_dict() for e in run.svc.events(None, limit=10**6)], ensure_ascii=False)
        assert "<masked:28>" in blob and not any(secret in blob for secret in RAW_FIXTURE_SECRETS)
        await run.stop()
        stored = [p for p in (tmp_path / "evidence" / "hooks").rglob("*") if p.is_file()]
        assert any(p.name == "storage_writes_android.jsonl" for p in stored)
        assert any(p.name.endswith("auth_prefs_snapshot.xml.txt") for p in stored)
        for path in stored:
            text = path.read_text(encoding="utf-8", errors="replace")
            assert not any(secret in text for secret in RAW_FIXTURE_SECRETS), path
    asyncio.run(scenario())


def test_demo_replay_keeps_raw_fixture_values_in_off_mode_with_the_same_facts(tmp_path):
    """mask_mode off: 비밀값이 원문으로 남고, 스크립트별 이벤트 수·API·태그·항목·판정은 full 과 같다."""
    async def scenario(mode: str):
        root = tmp_path / mode
        root.mkdir()
        run = DemoRun(root, mask_mode=mode)
        await run.start()
        await run.vt.advance(6.0)
        events = run.svc.events(None, limit=10**6)
        await run.stop()
        stored = "".join(p.read_text(encoding="utf-8", errors="replace") for p in (root / "evidence" / "hooks").rglob("*") if p.is_file())
        return events, stored

    (off, off_text), (full, _text) = asyncio.run(scenario("off")), asyncio.run(scenario("full"))
    blob = json.dumps([e.to_dict() for e in off], ensure_ascii=False)
    assert all(secret in blob or secret in off_text for secret in RAW_FIXTURE_SECRETS) and RAW_FIXTURE_SECRETS[1] in blob and RAW_FIXTURE_SECRETS[1] in off_text
    def facts(events):
        return sorted((e.script, e.kind, e.api or "", e.tags, e.items, e.status or "", e.count) for e in events)

    assert facts(off) == facts(full)


def test_demo_frida_ios_version_matches_the_demo_ios_backend():
    """VERIFY-r2: 시연 iOS 기기는 하나다 → DemoFrida(hello osVersion)와 checks.ios.DemoIos(ProductVersion)가 같은 버전을 보고한다
    (ios.screenshot 가 쓰는 16 이하 범위)."""
    from xraygun.checks.ios import DemoIos

    assert demo.DEMO_PARAMS["ios"]["os"]["version"] == DemoIos().info("ProductVersion") == "16.7.10"
