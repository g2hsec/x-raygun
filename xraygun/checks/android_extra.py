"""Android 추가 정적·동적 점검 플러그인.

정적: manifest.nsc(Network Security Config), manifest.fileprovider(FileProvider 공유 경로)
동적(adb): adb.emulator_detection, adb.sqlite_scan, adb.file_permissions, adb.clipboard,
          adb.screenshot, adb.proxy_settings
모든 플러그인은 입력 미비 시 skip, 도구 오류 시 error 를 돌려주며 예외를 밖으로 내보내지 않는다.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import time
import xml.etree.ElementTree as ET
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable

from .. import known
from ..models import single_line
from . import android_storage as storage
from . import code_scope
from .adb import (DATA_DIR_MARK, PHONE_RX, AdbError, _get_adb, _param_bool, _safe, alike_lines, app_pid, found_names, known_spans, resolve_user, scan_sensitive,  # noqa: F401
                  searched_names, sensitive_name, shell_uid, since_line)
from .android_manifest import A, Component, ManifestInfo, _bool, find_res_xml, is_weak_level, load_manifest, manifest_gap, protection_level, resource_roots
from .base import CheckContext, errored, failed, passed, register, review, skipped, supported

DIRS_MARK = "__DIRS__"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
# <root-path> 로 앱의 데이터 디렉터리 전체(또는 그 상위)를 가리키는 경로
ROOT_DATA_RX = re.compile(r"data(?:/(?:data|user(?:_de)?(?:/\d+)?)(?:/[^/]+)?)?")
# 앱이 저장한 값이 모이는 폴더 전체. files 폴더와 cache 폴더의 밖이므로 데이터 디렉터리 전체와 같이 본다. 그 안의 파일 하나나 다른 폴더는 내용을 확인한다
PRIVATE_DIR_RX = re.compile(r"data/(?:data|user(?:_de)?/\d+)/[^/]+/(shared_prefs|databases|app_webview(?:/Default)?)")
DB_EXTENSIONS = (".db", ".sqlite", ".sqlite3", ".db3")
FILEPROVIDER_META = "android.support.FILE_PROVIDER_PATHS"
FILEPROVIDER_PATH_TAGS = ("root-path", "files-path", "cache-path", "external-path",
                          "external-files-path", "external-cache-path", "external-media-path")
EMULATOR_PROPS = ("ro.kernel.qemu", "ro.boot.qemu", "ro.hardware", "ro.product.model", "ro.product.device",
                  "ro.product.manufacturer", "ro.build.characteristics", "ro.build.fingerprint")
# toybox(`-rw-rw---- 1 u0_a1 u0_a1 20480 2024-05-01 10:00 app.db`)와 구형 toolbox(링크 수 없음) `ls -l` 공통
LS_LONG = re.compile(r"^([-dlcbps][rwxsStT-]{9})\s+(?:\d+\s+)?\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+(.+)$")
CLIP_TEXT = re.compile(r"\{T:(.*?)\}", re.S)
# ClipData.Item.toShortString 항목: {T:텍스트} {H:HTML T:텍스트} {U:content://...} {U(content)}(비공개) {I:Intent}
CLIP_ITEM_RX = re.compile(r"\{([^{}]*)\}")


# NSC 의 문제 가운데 항목이 묻는 약점만 취약의 근거로 쓴다. 여기 없는 항목은 모든 문제를 근거로 쓴다
NSC_WEAKNESS = {"NETWORK-01": "cleartext", "NETWORK-05": "user_anchors", "NETWORK-06": "expired"}
PINNING_ITEMS = {"NETWORK-06"}        # 인증서 피닝 구현 여부를 판정하는 항목: pin-set 이 없으면 NSC 만으로 양호로 두지 않는다
ECH_OFF = {"disabled", "off", "none", "false"}
EMULATOR_HOSTS = {"10.0.2.2", "10.0.3.2"}        # 에뮬레이터(기본 AVD, Genymotion) 안에서 본 개발 PC 의 주소


def _true(v: str | None) -> bool:
    return str(v).strip().lower() in ("true", "1") if v is not None else False


def _running(pid: int | None) -> str:
    return f"앱 프로세스: {'실행 중 (pid ' + str(pid) + ')' if pid else '미실행'}"


# =============================================================================
# manifest.nsc
# =============================================================================

def _near_host(host: str) -> bool:
    """휴대폰 자신이나 에뮬레이터를 띄운 PC 의 주소인지. 이름에 localhost·127.0.0.1 이 들어 있을 뿐인 도메인과 사설망 주소는 실제 서버이다."""
    host = host.removesuffix(".")
    if host == "localhost" or host.endswith(".localhost") or host in EMULATOR_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _reached_hosts(cfg: ET.Element) -> list[str]:
    """설정의 평문 허용이 미치는 도메인: 직접 적은 것과, 값을 적지 않아 물려받는 중첩 domain-config 의 것."""
    hosts = [(d.text or "").strip().lower() for d in cfg.findall("domain")]
    for nested in cfg.findall("domain-config"):
        hosts += _reached_hosts(nested) if nested.get("cleartextTrafficPermitted") is None else []
    return hosts


def parse_nsc(path: str | Path) -> dict[str, Any]:
    """Network Security Config XML 분석 결과.

    cleartext: cleartextTrafficPermitted="true" 인 설정 목록, cleartext_hosts: 그 설정마다 평문이 허용되는 도메인(base-config 는 빈 목록),
    user_anchors: 비디버그 사용자 CA 신뢰,
    custom_anchors: 앱 내장 CA, pin_sets: pin-set 요약, expired/expiring: 만료·만료 임박 pin-set,
    debug_overrides/debug_user_anchor: debug-overrides 존재·사용자 CA 포함 여부, has_base: base-config 존재,
    base_anchors: base-config 의 trust-anchors 선언 여부, opt_outs: 인증서 투명성(CT)·ECH 를 명시적으로 끈 설정,
    unresolved: 해석하지 못한 값(@bool 참조 등), empty_pins: pin 이 없는 pin-set, override_pins: pin-set 을 무시하는 앵커,
    pin_rules: 도메인별 피닝 적용 여부 [(도메인, 하위 포함, 적용)] (중첩 domain-config 는 상위의 pin-set 을 물려받는다).
    """
    root = ET.parse(str(path)).getroot()
    out: dict[str, Any] = {"cleartext": [], "cleartext_hosts": [], "user_anchors": [], "custom_anchors": [], "pin_sets": [],
                           "expired": [], "expiring": [], "debug_overrides": False, "debug_user_anchor": False,
                           "has_base": False, "base_cleartext": None, "domain_configs": 0, "root": root.tag,
                           "base_anchors": False, "opt_outs": [], "unresolved": [], "empty_pins": [], "override_pins": [],
                           "pin_rules": []}
    today = date.today()

    def handle(cfg: ET.Element, label: str, in_debug: bool) -> None:
        if cfg.tag in ("base-config", "domain-config") and _true(cfg.get("cleartextTrafficPermitted")):
            hosts = _reached_hosts(cfg)
            nested = hosts[len(cfg.findall("domain")):]
            out["cleartext"].append(label + (f", 중첩 설정이 물려받음[{', '.join(nested)}]" if nested else ""))
            out["cleartext_hosts"].append(hosts)
        permitted = cfg.get("cleartextTrafficPermitted")
        if permitted is not None and _bool(permitted) is None:
            out["unresolved"].append(f"{label}: cleartextTrafficPermitted={permitted}")
        for ct in [] if in_debug else cfg.findall("certificateTransparency"):
            if _bool(ct.get("enabled")) is False:
                out["opt_outs"].append(f'{label}: certificateTransparency enabled="{ct.get("enabled")}" → 인증서 투명성(CT) 검증 해제')
        for ech in [] if in_debug else cfg.findall("domainEncryption"):
            shown = ", ".join(f'{k.rsplit("}", 1)[-1]}="{v}"' for k, v in ech.attrib.items())
            if any(str(v).strip().lower() in ECH_OFF for v in ech.attrib.values()):
                out["opt_outs"].append(f"{label}: domainEncryption {shown} → ECH 해제, 접속 도메인(SNI) 노출")
        for anchors in cfg.findall("trust-anchors"):
            for cert in anchors.findall("certificates"):
                src = cert.get("src", "")
                desc = f'{label}: certificates src="{src}"' + (" overridePins=true" if _true(cert.get("overridePins")) else "")
                if not in_debug and _true(cert.get("overridePins")):
                    out["override_pins"].append(desc)
                if src == "user":
                    if in_debug:
                        out["debug_user_anchor"] = True
                    else:
                        out["user_anchors"].append(desc)
                elif src != "system":
                    out["custom_anchors"].append(desc)
        for pin_set in cfg.findall("pin-set"):
            exp = (pin_set.get("expiration") or "").strip()
            pins = sum(1 for p in pin_set.findall("pin") if (p.text or "").strip())
            if not pins:
                out["empty_pins"].append(f"{label}: pin-set 에 pin 값 없음 → 피닝 미적용")
                continue
            out["pin_sets"].append(f"{label}: pin {pins}개" + (f", 만료 {exp}" if exp else ", 만료일 미지정"))
            if exp:
                try:
                    exp_date = datetime.strptime(exp, "%Y-%m-%d").date()
                except ValueError:
                    out["expired"].append(f"{label}: pin-set expiration 형식 오류({exp})")
                    continue
                if exp_date < today:
                    out["expired"].append(f"{label}: pin-set 만료({exp})")
                elif (exp_date - today).days <= 30:
                    out["expiring"].append(f"{label}: pin-set 만료 임박({exp})")

    base = root.find("base-config")
    if base is not None:
        out["has_base"] = True
        out["base_cleartext"] = base.get("cleartextTrafficPermitted")
        out["base_anchors"] = base.find("trust-anchors") is not None
        handle(base, "base-config", False)
    for cfg in root.iter("domain-config"):
        out["domain_configs"] += 1
        domains = [(d.text or "").strip() + ("(+하위)" if _true(d.get("includeSubdomains")) else "")
                   for d in cfg.findall("domain")]
        handle(cfg, "domain-config[" + (", ".join(domains) or "-") + "]", False)

    def pin_rules(parent: ET.Element, inherited: bool) -> None:
        for cfg in parent.findall("domain-config"):
            pin_set = cfg.find("pin-set")
            pinned = inherited if pin_set is None else any((p.text or "").strip() for p in pin_set.findall("pin"))
            out["pin_rules"] += [((d.text or "").strip().lower(), _true(d.get("includeSubdomains")), pinned) for d in cfg.findall("domain")]
            pin_rules(cfg, pinned)

    pin_rules(root, False)
    debug = root.find("debug-overrides")
    if debug is not None:
        out["debug_overrides"] = True
        handle(debug, "debug-overrides", True)
    return out


def _host_name(value: str) -> str:
    """api_hosts 항목(host, host:port, URL)에서 호스트 이름만."""
    return re.sub(r"^[a-z][a-z0-9+.\-]*://", "", value.strip().lower()).split("/", 1)[0].rsplit(":", 1)[0]


def is_pinned(host: str, rules: list[tuple[str, bool, bool]]) -> bool:
    """호스트에 적용되는 domain-config(가장 구체적인 도메인)의 피닝 여부."""
    host = _host_name(host)
    matched = [(len(domain), domain == host, pinned) for domain, subdomains, pinned in rules
               if domain == host or (subdomains and domain and host.endswith(f".{domain}"))]
    return max(matched)[2] if matched else False


@register("manifest.nsc", "Network Security Config(res/xml) 평문 허용·신뢰 앵커·pin-set 점검", ("android",))
@_safe
def check_nsc(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    ref = info.network_security_config_ref
    target_sdk = info.target_sdk if info.target_sdk is not None else "?"
    ev = [f"{info.source}: networkSecurityConfig={ref or '미지정'}, usesCleartextTraffic={info.cleartext}, targetSdk={target_sdk}"]
    if not ref:
        return review("networkSecurityConfig 미사용 → 평문 허용·신뢰 앵커·피닝이 플랫폼 기본값에 의존, 도메인별 보호 정책 부재 여부 확인", ev)
    path = find_res_xml(ctx, ref)
    if path is None:
        return review(f"networkSecurityConfig={ref} 참조되나 res/xml 파일 미확인 → 디코딩된 리소스(apktool res/xml) 경로 지정 후 재점검",
                      ev + [f"탐색 경로: {', '.join(resource_roots(ctx)) or '-'}"])
    try:
        nsc = parse_nsc(path)
    except (ET.ParseError, OSError) as e:
        return errored(f"NSC 파일 분석 실패: {path}: {e}", ev)
    ev.append(f"NSC 파일: {path} (domain-config {nsc['domain_configs']}개)")
    near = [bool(hosts) and all(map(_near_host, hosts)) for hosts in nsc["cleartext_hosts"]]          # 외부 서버로 나가지 않는 평문 허용
    ev += [f'cleartextTrafficPermitted="true": {c}' + (" → 기기 안·에뮬레이터 주소만 해당" if inside else "") for c, inside in zip(nsc["cleartext"], near)]
    ev += [f"사용자 CA 신뢰: {a}" for a in nsc["user_anchors"]]
    ev += [f"앱 내장 CA: {a}" for a in nsc["custom_anchors"]]
    ev += nsc["expired"] + nsc["expiring"]
    ev += nsc["opt_outs"] + nsc["empty_pins"] + [f"해석하지 못한 값: {u}" for u in nsc["unresolved"]]
    ev += [f"pin-set: {p}" for p in nsc["pin_sets"]] or ["pin-set 없음 → 인증서 피닝 미설정"]
    if nsc["debug_overrides"]:
        ev.append("debug-overrides 선언" + (' (certificates src="user")' if nsc["debug_user_anchor"] else "")
                  + (" → debuggable=true 빌드이므로 실제 적용됨" if info.debuggable else ""))
    if not nsc["has_base"]:
        ev.append("base-config 미선언 → 미지정 도메인은 플랫폼 기본값 적용(targetSdk 28 이상 평문 차단, 24 이상 사용자 CA 불신)")
    # base-config 에 평문 허용 값이 없으면 NSC 에 없는 도메인은 플랫폼 기본값을 따른다: targetSdk 27 까지는 허용, 28 부터 차단
    # (https://developer.android.com/privacy-and-security/security-config). NSC 가 있으므로 usesCleartextTraffic 은 이 값을 바꾸지 못한다
    defaulted = nsc["root"] == "network-security-config" and nsc["base_cleartext"] is None
    unset = "base-config 에 cleartextTrafficPermitted 없음" if nsc["has_base"] else "base-config 미선언"
    weakness = NSC_WEAKNESS.get(ctx.item.id)
    problems: dict[str, str] = {}
    if count := len(nsc["cleartext"]) - (sum(near) if weakness in (None, "cleartext") else 0):
        problems["cleartext"] = f'cleartextTrafficPermitted="true" {count}건'
    if defaulted and info.target_sdk is not None and info.target_sdk < 28:
        ev.append(f"cleartextTrafficPermitted=true(플랫폼 기본값): {unset}, targetSdk {target_sdk} → NSC 에 없는 모든 도메인")
        default_open = f"{unset}·targetSdk 28 미만({target_sdk})이라 NSC 에 없는 도메인은 평문 통신 기본 허용"
        problems["cleartext"] = ", ".join(filter(None, (problems.get("cleartext"), default_open)))
    if nsc["user_anchors"]:
        problems["user_anchors"] = f"비디버그 trust-anchors 사용자 CA 신뢰 {len(nsc['user_anchors'])}건"
    if nsc["expired"]:
        problems["expired"] = f"pin-set 만료 {len(nsc['expired'])}건"
    data = {"pin_sets": len(nsc["pin_sets"]), "cleartext": nsc["cleartext"], "user_anchors": len(nsc["user_anchors"])}
    if problems and (weakness is None or weakness in problems):
        return failed(", ".join(problems.values()) + " → 평문 가로채기 또는 사용자 설치 CA 를 이용한 중간자 공격 가능", ev, **data)
    # 설정이 확인되지 않았거나 플랫폼 기본값에 기대는 경우: 근거가 남는 항목부터 확인필요로 둔다. (관련 항목, 요약), 관련 항목이 비면 모든 항목
    doubts: list[tuple[str, str]] = []
    if nsc["root"] != "network-security-config":
        doubts.append(("", f"NSC 파일의 루트 요소가 <{nsc['root']}> → network-security-config 형식의 원본 파일 확인"))
    if nsc["unresolved"]:
        doubts.append(("NETWORK-01", f"NSC 값 {len(nsc['unresolved'])}건 미해석 → res/values 의 bool 리소스에서 실제 평문 허용 여부 확인"))
    if nsc["debug_overrides"]:
        doubts.append(("NETWORK-05", "debug-overrides 선언 → 디버그 빌드에서 사용자 CA 신뢰, 릴리스 빌드 제외 여부 확인"))
    if defaulted and info.target_sdk is None:
        doubts.append(("NETWORK-01", f"{unset}·targetSdk 미확인 → targetSdk 28 미만이면 NSC 에 없는 도메인은 평문 통신 기본 허용, "
                                     "apktool.yml 의 targetSdkVersion 확인"))
    if not nsc["base_anchors"] and (info.target_sdk is None or info.target_sdk < 24):
        doubts.append(("NETWORK-05", f"base-config 의 trust-anchors 미선언, targetSdk {target_sdk} → 24 미만이면 사용자 CA 기본 신뢰, 실제 신뢰 앵커 확인"))
    if nsc["opt_outs"]:
        data["opt_outs"] = nsc["opt_outs"]
        names = "·".join(n for n, key in (("인증서 투명성(CT)", "certificateTransparency"), ("ECH", "domainEncryption"))
                         if any(key in o for o in nsc["opt_outs"]))
        doubts.append(("", f"{names} 명시적 해제 {len(nsc['opt_outs'])}건 → 해제 사유와 대상 도메인 확인"))
    if ctx.item.id in PINNING_ITEMS and nsc["override_pins"]:
        doubts.append((ctx.item.id, f"overridePins=true 신뢰 앵커 {len(nsc['override_pins'])}건 → 해당 앵커의 인증서는 pin-set 검증 제외, 앵커 범위 확인"))
    if ctx.item.id in PINNING_ITEMS and nsc["empty_pins"]:
        doubts.append((ctx.item.id, f"pin 값이 없는 pin-set {len(nsc['empty_pins'])}건 → 피닝 미적용, 대상 도메인의 pin 값 확인"))
    if any(near):
        local = list(dict.fromkeys(host for hosts, inside in zip(nsc["cleartext_hosts"], near) if inside for host in hosts))
        emulated = [host in EMULATOR_HOSTS for host in local]
        scope = "에뮬레이터의 PC 주소" if all(emulated) else "기기 안 주소와 에뮬레이터의 PC 주소" if any(emulated) else "기기 안 주소"
        doubts.insert(0, ("NETWORK-01", f'cleartextTrafficPermitted="true" 대상이 {scope}뿐({code_scope.shorten(local, 5)}) → '
                          + ("개발용 설정 잔존, 배포 빌드에서 제거 여부 확인" if any(emulated) else "외부 서버의 평문 허용 아님, 로컬 서버를 쓰는 기능인지 개발용 설정 잔존인지 확인")))
    own = "; ".join(text for item, text in doubts if weakness is None or item in ("", ctx.item.id))           # 이 항목의 확인 사유가 다른 항목의 사유에 가리지 않게 한다
    if problems:                                                 # 다른 항목의 약점은 이 항목의 취약도 양호도 증명하지 않는다
        others = ", ".join(problems.values())
        return review(f"{others}; {own}" if own else f"{others} → 이 항목의 약점이 아닌 NSC 문제, 이 항목에 미치는 영향은 수동 확인", ev, **data)
    blocked = f"NSC 에 없는 도메인은 targetSdk {target_sdk} 의 기본값으로 평문 차단" if defaulted and info.target_sdk is not None else ""
    if doubts:
        return review((own or doubts[0][1]) + (f" ({blocked})" if blocked and weakness == "cleartext" else ""), ev, **data)
    if ctx.item.id in PINNING_ITEMS:
        if not nsc["pin_sets"]:
            # 코드(CertificatePinner 등)로 피닝하는 앱을 막지 않도록 보조 근거로만 남긴다: 확정은 코드·트래픽 행
            return supported("NSC 에 pin-set 없음 → NSC 기준 피닝 미설정, 코드 피닝과 트래픽 점검 결과로 확정", ev, **data)
        pinned = list(dict.fromkeys(domain + ("(+하위)" if sub else "") for domain, sub, on in nsc["pin_rules"] if on))
        hosts = list(dict.fromkeys(_host_name(h) for h in ctx.target.api_hosts or [] if h.strip()))
        left = [h for h in hosts if not is_pinned(h, nsc["pin_rules"])]
        data["pinned_domains"] = pinned
        ev.append(f"피닝 대상 도메인: {', '.join(pinned) or '-'}; 앱 API 호스트: {', '.join(hosts) or '미지정'}")
        if not hosts or left:
            why = f"앱 API 호스트 {code_scope.shorten(left)} 미포함" if left else "앱 API 호스트 미지정으로 적용 범위 미확인"
            scope = f"pin-set 도메인 {len(pinned)}개({code_scope.shorten(pinned)})" if pinned else "pin-set 이 적용되는 도메인 없음"
            return supported(f"{scope}, {why} → 코드 피닝과 트래픽 점검 결과로 확정", ev, **data)
    state = f"평문 허용·사용자 CA 신뢰·만료 pin-set 없음({'pin-set 설정' if nsc['pin_sets'] else 'pin-set 없음'}){f', {blocked}' if blocked else ''}"
    if note := code_scope.dart_network_note(ctx.target):
        return supported(f"{state} → 플랫폼 통신에만 적용, Dart 통신은 트래픽 점검으로 확정", ev + [note], **data)
    return passed(f"{state} → NSC 정책 적정", ev, **data)


# =============================================================================
# manifest.fileprovider
# =============================================================================

def parse_fileprovider_paths(path: str | Path, unknown: list[str] | None = None) -> list[tuple[str, str, str | None]]:
    """FileProvider 경로 XML → [(태그, name, path)]. unknown 을 주면 알 수 없는 태그를 채운다."""
    root = ET.parse(str(path)).getroot()
    entries: list[tuple[str, str, str | None]] = []
    for el in root:
        if el.tag not in FILEPROVIDER_PATH_TAGS:
            if unknown is not None and isinstance(el.tag, str):
                unknown.append(el.tag)
            continue
        name = el.get("name") or el.get(A + "name") or ""
        p = el.get("path") if el.get("path") is not None else el.get(A + "path")
        entries.append((el.tag, name, p))
    return entries


def _path_reach(path: str) -> str:
    """FileProvider 경로의 도달 범위: above(기준 디렉터리 자체보다 위) | outside(기준 밖의 다른 경로) | whole(기준 전체) | ''(하위로 한정).

    FileProvider 는 기준 디렉터리에 path 를 붙인 뒤 정규화하므로 '..' 구간은 실제로 상위 디렉터리를 가리킨다.
    """
    inner: list[str] = []
    climbed = False
    for seg in path.strip().replace("\\", "/").split("/"):
        if seg == "..":
            climbed = climbed or not inner
            inner = inner[:-1]
        elif seg not in ("", "."):
            inner.append(seg)
    return ("outside" if inner else "above") if climbed else ("" if inner else "whole")


def _root_reach(path: str) -> str:
    """<root-path> 가 공유하는 큰 범위: 파일시스템 전체(/), 앱의 데이터 디렉터리 전체, 설정·DB·WebView 저장소 폴더 전체.
    그보다 좁은 경로이면 빈 문자열 (루트의 '..' 는 루트이다)."""
    inner: list[str] = []
    for seg in path.strip().replace("\\", "/").split("/"):
        if seg == "..":
            inner = inner[:-1]
        elif seg not in ("", "."):
            inner.append(seg)
    if not inner:
        return "기기 파일시스템 전체(/)"
    if ROOT_DATA_RX.fullmatch("/".join(inner)):
        return "앱 데이터 디렉터리(/data) 전체"
    private = PRIVATE_DIR_RX.fullmatch("/".join(inner))
    return f"앱 데이터의 {private[1]} 폴더 전체" if private else ""


def _provider_guard(info: ManifestInfo, c: Component) -> str:
    """exported provider 의 읽기와 쓰기에 모두 필요한 권한. 권한이 없거나 누구나 얻을 수 있는 수준(normal·dangerous)이면 빈 문자열 (manifest.exported 와 같은 규칙)."""
    base = info.app_permission if c.permission is None else c.permission
    needed = [base if p is None else p for p in (c.read_permission, c.write_permission)]
    if not all(needed) or any(is_weak_level(protection_level(info, p)) for p in needed if p):
        return ""
    return ", ".join(dict.fromkeys(p for p in needed if p))


def is_fileprovider(c: Component) -> bool:
    return c.kind == "provider" and (c.name.endswith("FileProvider") or FILEPROVIDER_META in c.meta_data)


@register("manifest.fileprovider", "FileProvider 공유 경로 범위(root-path 등)와 exported 여부", ("android",))
@_safe
def check_fileprovider(ctx: CheckContext, params: dict) -> Any:
    info, r = load_manifest(ctx)
    if r:
        return r
    providers = [c for c in info.components if is_fileprovider(c)]
    total_providers = sum(1 for c in info.components if c.kind == "provider")
    if not providers:
        ev = [f"{info.source}: provider {total_providers}개 중 FileProvider 0개"]
        if gap := manifest_gap(info):
            return review(f"FileProvider 선언 미발견, {gap[0]} → {gap[1]}", ev)
        # 경로를 생성자로 지정한 하위 클래스는 이름·meta-data 로 구분되지 않는다
        granting = [c.name for c in info.components if c.kind == "provider" and c.grant_uri_permissions]
        if granting:
            return review(f"grantUriPermissions=true provider {len(granting)}개 → FileProvider 하위 클래스 여부와 공유 경로 확인",
                          ev + [f"[provider] {n} grantUriPermissions=true, FILE_PROVIDER_PATHS meta-data 없음" for n in granting])
        return passed("FileProvider 선언 없음 → 파일 공유 경로 노출 요인 없음", ev)
    ev: list[str] = []
    fails: list[str] = []
    reviews: list[str] = []
    for c in providers:
        ev.append(f"[provider] {c.name} authorities={c.authorities or '-'} exported={str(c.exported).lower()} "
                  f"grantUriPermissions={str(c.grant_uri_permissions).lower()}")
        if c.exported and (guard := _provider_guard(info, c)):
            reviews.append(f"{c.name}: exported=true, permission={guard} → 권한을 선언한 앱과 보호 수준 확인")
        elif c.exported:
            fails.append(f"{c.name}: exported=true, 권한 보호 없음 → 모든 앱이 공유 경로의 파일에 접근 가능")
        elif raw := info.unresolved.get(f"{c.name}@exported"):
            reviews.append(f"{c.name}: exported={raw} 참조 값 미해석 → res/values 의 bool 리소스 확인")
        ref = c.meta_data.get(FILEPROVIDER_META)
        if not ref:
            reviews.append(f"{c.name}: FILE_PROVIDER_PATHS meta-data 없음 → 경로 설정 수동 확인")
            continue
        path = find_res_xml(ctx, ref)
        if path is None:
            reviews.append(f"{c.name}: {ref} 경로 파일 미확인 → res/xml 수동 확인")
            continue
        try:
            unknown: list[str] = []
            entries = parse_fileprovider_paths(path, unknown)
        except (ET.ParseError, OSError) as e:
            return errored(f"FileProvider 경로 파일 분석 실패: {path}: {e}", ev)
        ev.append(f"경로 파일: {path} ({len(entries)}개 항목)")
        if unknown:
            reviews.append(f"{c.name}: 알 수 없는 경로 태그 {', '.join(sorted(set(unknown)))} → 공유 범위 수동 확인")
        elif not entries:
            reviews.append(f"{c.name}: 경로 항목 0개 → 원본 경로 파일 확인")
        for tag, name, p in entries:
            shown = "." if p is None else p
            line = f'  <{tag} name="{name}" path="{shown}">'
            if tag == "root-path":
                if wide := _root_reach(shown):
                    fails.append(f'{c.name}: <root-path path="{shown}"> → {wide} 공유 가능')
                    line += f" → {wide}"
                else:
                    reviews.append(f'{c.name}: <root-path path="{shown}"> → 파일시스템 루트(/) 기준의 지정 경로 공유, 대상 파일 확인')
                    line += " → 지정 경로"
            elif (reach := _path_reach(shown)) == "above":
                fails.append(f'{c.name}: <{tag} path="{shown}"> → 기준 디렉터리의 상위 전체 공유')
                line += " → 상위 디렉터리"
            elif reach == "outside" and tag in ("files-path", "cache-path") and (wide := _root_reach(f"data/data/{info.package or '-'}/{tag.removesuffix('-path')}/{shown}")):
                fails.append(f'{c.name}: <{tag} path="{shown}"> → {wide} 공유 가능')
                line += f" → {wide}"
            elif reach == "outside":
                reviews.append(f'{c.name}: <{tag} path="{shown}"> → 기준 디렉터리 밖의 경로 공유, 대상 파일 확인')
                line += " → 기준 디렉터리 밖"
            elif reach == "whole":
                reviews.append(f'{c.name}: <{tag} path="{shown}"> → 디렉터리 전체 공유, 범위 축소 여부 확인')
                line += " → 광범위"
            ev.append(line)
    ev += fails + reviews
    if fails:
        return failed(f"FileProvider 위험 설정 {len(fails)}건 → 내부 파일 또는 전체 파일시스템이 content URI 로 외부 노출 가능", ev,
                      providers=[c.name for c in providers])
    if reviews:
        what = "광범위 경로" if all("디렉터리 전체 공유" in x for x in reviews) else "확인 필요 설정"
        return review(f"FileProvider {what} {len(reviews)}건 → 공유 범위 축소 필요 여부 확인", ev,
                      providers=[c.name for c in providers])
    return passed(f"FileProvider {len(providers)}개 경로 제한 적정, exported=false → 파일 공유 범위 한정", ev,
                  providers=[c.name for c in providers])


# =============================================================================
# adb.emulator_detection
# =============================================================================

def emulator_indicators(adb: Any) -> tuple[list[str], dict[str, str], int]:
    """getprop 기반 에뮬레이터 지표 수집. 반환: (지표 목록, 속성값, getprop 실패 횟수)."""
    props: dict[str, str] = {}
    failures = 0
    for p in EMULATOR_PROPS:
        try:
            props[p] = adb.shell(f"getprop {p}").strip()
        except AdbError:
            props[p] = ""
            failures += 1
    ind: list[str] = []
    if props["ro.kernel.qemu"] == "1":
        ind.append("ro.kernel.qemu=1")
    elif props["ro.boot.qemu"] == "1":
        ind.append("ro.boot.qemu=1")
    hw = props["ro.hardware"].lower()
    if hw and any(k in hw for k in ("goldfish", "ranchu", "cutf", "vbox", "ttvm", "android_x86")):
        ind.append(f"ro.hardware={props['ro.hardware']}")
    model = props["ro.product.model"].lower()
    if any(k in model for k in ("sdk", "emulator", "android sdk built for")):
        ind.append(f"ro.product.model={props['ro.product.model']}")
    device = props["ro.product.device"].lower()
    if device.startswith(("generic", "emulator", "vbox")):
        ind.append(f"ro.product.device={props['ro.product.device']}")
    if "genymotion" in props["ro.product.manufacturer"].lower():
        ind.append(f"ro.product.manufacturer={props['ro.product.manufacturer']}")
    if "emulator" in props["ro.build.characteristics"].lower():
        ind.append(f"ro.build.characteristics={props['ro.build.characteristics']}")
    fp = props["ro.build.fingerprint"].lower()
    if fp.startswith(("generic", "google/sdk", "unknown")):
        ind.append(f"ro.build.fingerprint={props['ro.build.fingerprint'][:60]}")
    return ind, props, failures


@register("adb.emulator_detection", "에뮬레이터 환경에서 앱이 정상 실행되는지 확인 (에뮬레이터 탐지 동작 여부)", ("android",))
@_safe
def adb_emulator_detection(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    ind, props, failures = emulator_indicators(adb)
    if failures == len(EMULATOR_PROPS):
        return errored("getprop 조회 실패 → adb shell 명령 실행 가능 여부 확인")
    pid = app_pid(adb, ctx.target.package, resolve_user(ctx, adb)[0])
    if not ind:
        return review("에뮬레이터 흔적 없음(실기기 추정) → 에뮬레이터에서 앱을 실행해 탐지 동작 재점검",
                      [f"ro.hardware={props['ro.hardware'] or '?'}, ro.product.model={props['ro.product.model'] or '?'}",
                       _running(pid)], indicators=[], pid=pid)
    ev = [f"에뮬레이터 지표: {i}" for i in ind] + [_running(pid)]
    if pid:
        return failed("에뮬레이터 환경에서 앱이 종료·차단 없이 실행 중 → 에뮬레이터 탐지 미구현 또는 우회 가능", ev,
                      indicators=ind, pid=pid)
    return review("에뮬레이터 환경에서 앱 미실행 → 앱 실행 후 탐지에 의한 종료 여부 확인", ev, indicators=ind, pid=None)


# =============================================================================
# adb.sqlite_scan
# =============================================================================

def db_entries(listing: str) -> list[tuple[str, int | None]]:
    """databases 디렉터리 목록(`ls -l` 또는 `ls -1`) → [(DB 파일명, 크기 또는 None)]. journal/wal/shm·디렉터리 제외."""
    entries: list[tuple[str, int | None]] = []
    seen: set[str] = set()
    for raw in listing.splitlines():
        line = raw.strip()
        if not line or re.match(r"^total \d+$", line):
            continue
        m = LS_LONG.match(line)
        if m:
            if m.group(1)[0] != "-":
                continue  # 디렉터리·심볼릭 링크
            name, size = m.group(3).strip(), int(m.group(2))
        else:
            name, size = line.split()[-1], None
        if name in (".", "..") or name.endswith((":", "-journal", "-wal", "-shm")):
            continue
        if (name.lower().endswith(DB_EXTENSIONS) or "." not in name) and name not in seen:
            seen.add(name)
            entries.append((name, size))
    return entries


def wal_files(listing: str) -> dict[str, int | None]:
    """databases 목록의 WAL 파일 (`<db>-wal` → 크기 또는 None). 체크포인트 전의 최근 기록이 담기므로 include_wal 스캔 대상."""
    found: dict[str, int | None] = {}
    for raw in listing.splitlines():
        line = raw.strip()
        if not line or re.match(r"^total \d+$", line):
            continue
        m = LS_LONG.match(line)
        if m:
            if m.group(1)[0] != "-":
                continue
            name, size = m.group(3).strip(), int(m.group(2))
        else:
            name, size = line.split()[-1], None
        if name.endswith("-wal"):
            found[name] = size
    return found


def is_sensitive_column(name: str) -> bool:
    """컬럼명을 토큰으로 나누어 민감 여부 판정 (checks.adb.sensitive_name: pin_code, userPin, password_hash 는 민감,
    account_id, fcm_token, map_pin, display_name 은 비민감)."""
    return sensitive_name(name) is not None


def sensitive_tables(text: str, stop: Callable[[], bool] | None = None) -> list[tuple[str, list[str]]]:
    """CREATE TABLE 문에서 민감 컬럼명을 가진 테이블 추출. 손상된 파일에는 닫는 괄호가 없을 수 있어 문장마다 살펴보는 범위를 제한한다."""
    found: list[tuple[str, list[str]]] = []
    heads = re.compile(r"CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s*\(", re.I)
    m = heads.search(text)
    while m and not (stop and stop()):
        following = heads.search(text, m.end())
        limit = min(following.start() if following else len(text), m.end() + 65536)
        depth = 1
        end = limit
        for mark in re.compile(r"[()]").finditer(text, m.end(), limit):
            depth += 1 if mark.group() == "(" else -1
            if not depth:
                end = mark.start()
                break
        cols: list[str] = []
        for part in text[m.end():end].split(","):
            tokens = part.strip().split(None, 1)
            if not tokens:
                continue
            name = tokens[0].strip('`"[]')
            if name.upper() in ("PRIMARY", "UNIQUE", "FOREIGN", "CONSTRAINT", "CHECK"):
                continue
            if is_sensitive_column(name) and name not in cols:
                cols.append(name)
        if cols:
            found.append((m.group(1), cols))
        m = following
    return found


@register("adb.sqlite_scan", "앱 데이터 디렉터리의 모든 SQLite DB(확장자 무관, WAL·저널 포함) 민감 컬럼·민감 패턴", ("android",))
@_safe
def adb_sqlite_scan(ctx: CheckContext, params: dict) -> Any:
    """params: patterns, max_bytes(파일당 읽기 상한, 64 MiB), max_total_bytes(1회 실행 읽기 상한, 128 MiB), include_wal(기본 true).

    파일 머리말로 SQLite 를 찾고(databases, files, app_webview, user_de 등 위치 무관) 본문·WAL·롤백 저널의 사본을 PC 의 임시
    디렉터리에서 열어 표 단위로 판정한다. 삭제된 레코드와 열리지 않는 파일은 바이트 검색으로 보완한다. 읽지 못했거나 일부만 읽었거나
    SQLite 가 아닌 DB 파일(SQLCipher 추정 등)이 있으면 양호로 판정하지 않는다. DB 와 앱 설정
    파일에 로그인 흔적이 없으면 미발견은 보조 근거다.
    """
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    include_wal = _param_bool(params.get("include_wal"), True)
    user, user_note = resolve_user(ctx, adb)
    listing, how = storage.list_app_data(adb, pkg, user)
    if listing is None:
        return review(f"앱 데이터 디렉터리 접근 불가({how}) → 루팅 기기 또는 debuggable 빌드에서 databases/*.db 수동 확인")
    storage.clear_leftovers()
    scan = storage.StorageScan(ctx, storage.Reader(adb, how, pkg, user), params, mode="sqlite", seconds=150,
                               file_bytes=storage.DB_FILE_BYTES, run_bytes=storage.DB_RUN_BYTES, include_wal=include_wal)
    scan.run(listing, relist=lambda: storage.list_app_data(adb, pkg, user)[0])
    databases = [e for e in scan.entries if e.record["kind"] == "SQLite"]
    others = [e for e in scan.entries if e.record.get("non_sqlite")]
    unread = [e for e in scan.of(storage.UNREAD) if e not in others]
    broken = [e for e in unread if e.record.get("failed")]
    shown = [_db_label(e.file.name) for e in databases + others + [e for e in broken if storage.is_db_place(e.file.path)]]
    wals = [f"{_db_label(e.file.name)}-wal" for e in databases if e.record.get("wal", "").startswith("wal 포함")]     # 실제로 읽은 WAL 만
    data = {"databases": shown[:storage.LISTED_FILES], "user": user, "read_failed": len(broken), "non_sqlite": len(others),
            "wal": sorted(wals), "unread": len(scan.of(storage.UNREAD)) + len(listing.problems), "files_checked": len(listing.files),
            "hits": scan.total("fail")}
    ev = [f"접근 방식: {how}, Android 사용자 {user_note}",
          f"DB 파일 {len(shown)}개: {storage.shorten(shown, 10)}" + (f" (WAL {len(wals)}개 포함 스캔)" if wals else "") if shown
          else f"DB 목록: 없음 (파일 {len(listing.files)}개의 머리말 확인)",
          scan.summary_line()]
    for e in databases:
        rec = e.record
        notes = [n for n in [rec.get("wal", ""), *rec["notes"]] if n]
        ev.append(f"{_db_label(e.file.name)}: {e.file.size} bytes, SQLite 3 형식, 테이블 {rec.get('tables', 0)}개 {rec.get('rows', 0)}행 조회"
                  + "".join(f", {n}" for n in notes)
                  + f", 민감 패턴 {storage.count_found(rec, 'hit')}건, 민감 컬럼·키 {storage.count_found(rec, 'column', 'key', 'weak')}건"
                  + (f", 미판정 부분: {rec['why']}" if rec["why"] else ""))
        ev += [f"  {x['text']}" + (f" 외 {x['n'] - 1}건" if x["n"] > 1 else "")
               for x in sorted(rec["found"], key=lambda x: x["level"])[:storage.FILE_FINDINGS]]
        left = sum(not x["same"] for x in rec["found"][storage.FILE_FINDINGS:]) + sum((rec.get("more") or {}).values())
        if left > 0:
            ev.append(f"  발견 {left}건 추가 (증적 줄 상한으로 생략)")
    ev += [f"{_db_label(e.file.name)}: {e.file.size} bytes, SQLite 헤더 없음({e.record['why']}) → SQLCipher 암호화 또는 비 SQLite 형식 추정"
           for e in others[:storage.FILE_FINDINGS]]
    if others:
        ev.append(f"암호화 추정 DB 의 키 보관 여부: adb.prefs_plaintext 에 '{storage.DB_KEY_NOTE}' 증적이 있는지 확인 → 키가 같은 앱 데이터에 평문이면 DB 암호화 무력화")
    ev += [x["text"] for x in scan.name_found[:5]] + scan.unread_lines(listing.problems)
    missing = data["unread"]
    if data["hits"]:
        rest = storage.aside_note(scan.total("review"), missing)
        return failed(f"SQLite DB 에 평문 민감 데이터 추정 {data['hits']}건{rest} → 기기 접근 시 자격증명·개인정보 직접 노출", ev, **data)
    if broken:
        reason = broken[0].record["why"]
        if len(broken) == len([f for f in listing.files if f.size]):
            return errored(f"파일 {len(broken)}개 모두 읽기 실패({reason}) → 접근 방식({how})의 exec-out 읽기 명령·권한 확인", ev, **data)
        return review(f"파일 {len(broken)}개 읽기 실패({reason}) → 읽기 실패 파일의 형식·내용 수동 확인", ev, **data)
    parts = [f"DB 파일 {len(others)}개가 비 SQLite 형식"] if others else []
    if missing > len(others):
        parts.append(f"일부 또는 전부 미판정 {missing - len(others)}개")
    closed = scan.total("review", "sealed")
    weak = scan.total("review") - closed
    if closed:
        parts.append(f"암호문·해시로 보이는 민감 키 {closed}건")
    if weak:
        parts.append(f"확인할 저장 항목 {weak}건(민감 컬럼·세션 쿠키·개인정보)")
    if parts:
        todo = (["SQLCipher 여부·파일 형식"] if others else []) + (["미판정 파일"] if missing > len(others) else []) \
            + (["저장 값의 민감성"] if weak else []) + (["암호화 여부와 키 보관 위치"] if closed else [])
        return review(f"{', '.join(parts)} → {', '.join(todo)} 수동 확인", ev, **data)
    if not any(f.size for f in listing.files):
        return review("앱이 저장한 파일 없음 → 로그인 등 주요 기능 수행 후 재점검", ev, **data)
    if not databases:
        return supported(f"파일 {len(listing.files)}개 중 SQLite DB 파일 없음 → 현재 저장된 DB 없음, 다른 형식의 파일은 adb.prefs_plaintext 결과로 판정",
                         ev, **data)
    sealed, note, more = storage.sealed_values(databases)
    clean = f"SQLite DB {len(databases)}개에서 민감 패턴·민감 컬럼 없음"
    note += " (WAL 포함)" if wals else ""
    data["sealed"], ev = sealed, [*ev, *more]
    own = [e for e in databases if not storage.sdk_database(e.file.name)]
    if not own:
        return supported(f"{clean} → SDK·WebView 가 만든 DB 뿐이며 앱이 저장한 DB 없음, 다른 형식의 파일은 adb.prefs_plaintext 결과로 판정{note}", ev, **data)
    if not sum(e.record.get("own", 0) for e in own):
        return review(f"앱 DB {len(own)}개에 저장된 행 없음 → 로그인 등 주요 기능 수행 후 재점검", ev, **data)
    # 도시 목록·원격 구성·이름을 모르는 SDK 의 DB 는 로그인 전에도 행이 많다. 사용자 자료가 저장된 뒤의 DB 인지는 행 수가 아니라 로그인 흔적으로 정한다
    signed = scan.signed(own) or storage.settings_sign(ctx, scan.reader, listing)
    ev.append(f"DB·설정 파일의 로그인 흔적: {signed or '없음'}")
    if not signed:
        return supported(f"{clean}, 로그인 흔적 없음 → 로그인·주요 기능 수행 후 재점검하여 확정{note}", ev, **data)
    return passed(f"{clean} → 평문 민감 데이터 미확인{note}", ev, **data)


def _db_label(name: str) -> str:
    """databases 디렉터리의 DB 는 파일명만, 그 외 위치는 경로 전체."""
    return name.removeprefix("databases/")


# =============================================================================
# adb.file_permissions
# =============================================================================

PUBLIC_SECONDS, PUBLIC_LINES = 60, 30           # 공용 폴더에서 민감 표시를 찾는 시간과 증적 줄의 상한


def world_accessible(perms: str) -> tuple[bool, bool]:
    return perms[7] == "r", perms[8] == "w"


def closed_folder(name: str, dirs: dict[str, str]) -> str:
    """다른 앱이 이 파일까지 들어가지 못하게 막는 상위 디렉터리와 그 권한. 없으면 빈 문자열.

    파일의 권한이 열려 있어도 앱 데이터 디렉터리(targetSdk 28 이상은 0700)와 그 아래 디렉터리에 진입 권한(x)이 있어야 읽을 수 있다.
    dirs: 목록에 나온 디렉터리의 권한(1단계까지). 앱 데이터 디렉터리의 권한을 모르면 들어갈 수 있다는 근거가 없다.
    """
    top = "user_de" if name.startswith("user_de/") else "."
    inner = name.removeprefix("user_de/")
    first = ("user_de/" if top == "user_de" else "") + inner.split("/", 1)[0] if "/" in inner else top
    for folder in (top, first):
        mode = dirs.get(folder)
        if mode is None and folder == top:
            return f"{folder} (권한 미확인)"
        if mode is not None and mode[9:10] not in ("x", "t"):
            return f"{mode} {folder}"
    return ""


# 권한만 훑어보는 스크립트. 점검은 checks.android_storage 의 전체 목록을 쓰며, 이 스크립트는 기기 셸 문법 시험과 시뮬레이션에 남긴다
FIND_WORLD_SCRIPT = ("find . -type f \\( -perm -004 -o -perm -002 \\) -exec ls -l {} \\; 2>/dev/null; "
                     f"echo {DIRS_MARK}; ls -ld . shared_prefs files databases cache 2>/dev/null")


def external_failure_note(error: str) -> str:
    """외부 저장소 `ls` 실패(AdbError 문구)를 사람이 읽는 증적 한 줄로. 디렉터리 없음(정상)과 권한·기타 오류를 구분."""
    detail = error.split("실패:", 1)[-1].strip() if "실패:" in error else error.strip()
    low = detail.lower()
    if "permission denied" in low:
        return "외부 저장소 조회 불가(Permission denied) → 파일 관리자 또는 루팅 기기에서 /sdcard/Android/data 수동 확인"
    if not detail or "no such file" in low or "출력 없음" in detail:
        return "외부 저장소 앱 디렉터리 없음 (Android/data·Android/media 에 앱 디렉터리 미생성)"
    return f"외부 저장소 조회 실패: {detail[:100]}"


def _public_marks(ctx: CheckContext, adb: Any, user: int, limit: int) -> tuple[int, int, int, list[str]]:
    """공용 폴더에서 점검자가 민감하다고 표시한 값과 자리만 찾는다 → (취약 건수, 확인할 건수, 읽지 못한 파일 수, 증적).

    공용 폴더는 자동으로 판정하지 않지만 저장소 화면은 앱이 만든 파일을 보여 주므로, 거기서 한 표시가 판정에서 빠지지 않게 한다.
    """
    from ..stores.parse import marked
    from ..stores.sources import DeviceSource, batches

    if not known.mark_ids():
        return 0, 0, 0, []
    source = DeviceSource(adb, ctx.target.package, user)
    files = [f for f in source.public().files if known.marking() or known.marks_of(f.path)]
    found: list[tuple[str, str, int]] = []
    unread: list[str] = []
    deadline = time.monotonic() + PUBLIC_SECONDS
    for group in batches(files):
        limit -= sum(f.cost for f in group)
        if limit < 0 or time.monotonic() > deadline or ctx.cancelled():
            unread += [storage.shown_name(f.place[1]) for f in group]
            continue
        for f, got in zip(group, source.read(group)):
            name = storage.shown_name(f.place[1])
            if got.data is None:
                unread += [name] if got.reason != "gone" else []
                continue
            found += [(m.level, storage.mark_text(m, name), m.count) for m in marked(f.path, got.data, platform="android", cut=got.cut, sides=got.sides)]
    found.sort(key=lambda x: x[0] != "fail")
    lines = [text + (f" 외 {n - 1}건" if n > 1 else "") for _, text, n in found[:PUBLIC_LINES]]
    lines += [f"공용 폴더에서 민감 표시 {len(found) - PUBLIC_LINES}건 추가 (증적 줄 상한으로 생략)"] if len(found) > PUBLIC_LINES else []
    lines += [f"공용 폴더 파일 {len(unread)}개를 읽지 못해 민감 표시 미확인: {storage.shorten(unread)}"] if unread else []
    return sum(n for level, _, n in found if level == "fail"), sum(n for level, _, n in found if level != "fail"), len(unread), lines


@register("adb.file_permissions", "앱 데이터 디렉터리 world-readable/writable 파일과 외부 저장소 앱 파일(목록·내용)", ("android",))
@_safe
def adb_file_permissions(ctx: CheckContext, params: dict) -> Any:
    """params: patterns, max_bytes(외부 저장소 파일당 읽기 상한, 16 MiB), max_total_bytes(1회 실행 읽기 상한, 64 MiB).

    내부는 /data/user 와 /data/user_de 의 모든 파일 권한을, 외부 저장소는 앱 디렉터리의 전체 목록과 파일 내용을 판정한다.
    """
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    user, user_note = resolve_user(ctx, adb)
    ext, via, error = storage.list_external(adb, pkg, user)
    external = [f.name for f in ext.files] if ext else []
    ext_unread = len(ext.problems) if ext else 1
    ext_lines: list[str] = []
    leaks = unsure = 0
    if ext and ext.files:
        ext_lines.append(f"외부 저장소 앱 파일 {len(external)}개: {storage.shorten(external, 8)}")
        scan = storage.StorageScan(ctx, storage.Reader(adb, external=via), params, mode="all", seconds=90)
        scan.run(ext, relist=lambda: storage.list_external(adb, pkg, user, via)[0])
        leaks, unsure = scan.total("fail"), scan.total("review")
        ext_unread += len(scan.of(storage.UNREAD))
        ext_lines += [f"외부 저장소 내용: {scan.summary_line()}"] + scan.finding_lines(30) + scan.unread_lines(ext.problems)
        if ext.problems:
            ext_lines.append(external_failure_note(error))
    elif ext and not ext.problems:
        ext_lines.append(external_failure_note("") if len(ext.absent) == len(storage.EXTERNAL_ROOTS)
                         else "외부 저장소 앱 디렉터리 존재, 저장된 파일 없음")
    else:                                           # 목록을 얻지 못함: 디렉터리 없음과 구분해 미판정으로 남긴다
        ext_lines.append(external_failure_note(error) if "permission denied" in error.lower()
                         else f"외부 저장소 조회 실패: {error.split('실패:', 1)[-1].strip()[:100] or '응답 없음'}")
    told, doubt, missed, lines = _public_marks(ctx, adb, user, int(params.get("max_total_bytes", storage.RUN_BYTES)))
    leaks, unsure, ext_unread = leaks + told, unsure + doubt, ext_unread + missed
    ext_lines += [*lines, storage.PUBLIC_FOLDER_NOTE]

    listing, how = storage.list_app_data(adb, pkg, user)
    data = {"external": external[:storage.LISTED_FILES], "external_count": len(external), "external_hits": leaks,
            "external_unsure": unsure, "external_unread": ext_unread, "user": user}
    leaked = f"외부 저장소 파일에 평문 민감정보 추정 {leaks}건{storage.aside_note(unsure, ext_unread)}"
    unsure_fact = f"외부 저장소 파일에 확인할 저장 항목 {unsure}건"
    beside = f", {unsure_fact}" if unsure else ""        # 다른 사유로 판정한 요약에도 외부 저장소에서 찾은 것을 남긴다
    if listing is None:
        if leaks:
            return failed(f"{leaked} → 저장소 접근 권한이 있는 앱·PC 연결로 노출", ext_lines, world=[], **data)
        return review(f"앱 데이터 디렉터리 접근 불가({how}){beside} → 루팅 기기에서 ls -lR /data/user/{user}/{pkg} 수동 확인",
                      ext_lines, **data)
    world: list[str] = []
    shut: list[str] = []            # 권한은 열려 있으나 상위 디렉터리가 막혀 다른 앱이 들어갈 수 없는 파일
    shutters: dict[str, int] = {}
    dirs = {name: mode for mode, name in listing.dirs}
    for f in listing.files:
        readable, writable = world_accessible(f.mode)
        if readable or writable:
            tag = "world-readable" + ("/writable" if writable else "") if readable else "world-writable"
            closed = closed_folder(f.name, dirs)
            (shut if closed else world).append(f"{f.mode} {f.name} ({tag})")
            if closed:
                shutters[closed] = shutters.get(closed, 0) + 1
    ev = ([f"접근 방식: {how}, Android 사용자 {user_note}", f"내부 파일 {len(listing.files)}개의 권한 확인 (user_de 포함)"]
          + [f"디렉터리: {mode} {name}" for mode, name in listing.dirs[:20]]
          + [f"파일: {w}" for w in world[:40]] + ([f"파일 {len(world) - 40}개 추가 (증적 줄 상한으로 생략)"] if len(world) > 40 else [])
          + [f"다른 앱의 진입 권한이 없는 디렉터리: {folder}, 그 아래의 world-readable/writable 파일 {n}개" for folder, n in list(shutters.items())[:10]]
          + [f"진입할 수 없는 파일: {w}" for w in shut[:20]] + ([f"진입할 수 없는 파일 {len(shut) - 20}개 추가 (증적 줄 상한으로 생략)"] if len(shut) > 20 else [])
          + ([f"권한 미확인 경로 {len(listing.problems)}건: {storage.shorten(listing.problems)}"] if listing.problems else []) + ext_lines)
    data = {"world": world, "shut": shut, **data}
    facts = [f"앱 데이터 디렉터리에 world-readable/writable 파일 {len(world)}개"] if world else []
    facts += [leaked] if leaks else [unsure_fact] if unsure else []
    if world or leaks:
        impact = (["다른 앱이 내부 데이터 읽기·변조 가능"] if world else []) + (["저장소 접근 권한이 있는 앱·PC 연결로 노출"] if leaks else [])
        return failed(f"{', '.join(facts)} → {', '.join(impact)}", ev, **data)
    if listing.problems:
        return review(f"내부 경로 {len(listing.problems)}건의 권한 미확인{beside} → 해당 경로의 파일 권한 수동 확인", ev, **data)
    inside = f"world-readable/writable 파일 {len(shut)}개는 상위 디렉터리에 다른 앱의 진입 권한 없음" if shut else "내부 파일 권한 적정"
    if external:
        rest = f"(미판정 {ext_unread}개)" if ext_unread else ""
        if unsure:
            return review(f"{inside}, 외부 저장소 앱 파일 {len(external)}개{rest}에서 확인할 저장 항목 {unsure}건 → 저장 값의 민감성·암호화 여부 수동 확인", ev, **data)
        return review(f"{inside}, 외부 저장소 앱 파일 {len(external)}개{rest} → 외부 저장소 파일의 민감 데이터 포함 여부 확인", ev, **data)
    if ext_unread:
        return review(f"{inside}, 외부 저장소 조회 실패 → 외부 저장소의 앱 파일 유무 수동 확인", ev, **data)
    if shut:
        return review(f"{inside} → 현재 다른 앱은 읽을 수 없음, 파일 권한을 넓힌 코드와 저장 값 확인", ev, **data)
    if not listing.files:
        return review("앱이 저장한 파일 없음 → 로그인 등 주요 기능 수행 후 재점검", ev, **data)
    return supported(f"내부 파일 {len(listing.files)}개에 world-readable/writable 없음, 외부 저장소 앱 파일 없음 → 파일 권한에 의한 노출 없음, "
                     "공용 폴더(Download·Pictures 등)에 저장한 파일은 hook.observe 의 외부 저장소 기록으로 판정", ev, **data)


# =============================================================================
# adb.clipboard
# =============================================================================

def clip_items(out: str) -> list[tuple[str, str]]:
    """dumpsys clipboard 의 ClipData 항목을 [(종류, 내용)] 로 분해. 종류: T(텍스트)·H(HTML)·U(URI)·I(Intent).

    Android 12 이상은 ClipData.toString() 이 내용 대신 길이만 남기므로({T:12} {H:40} {U(content)}) 내용이 숫자만으로 보인다.
    """
    items: list[tuple[str, str]] = []
    clip_line = next((line for line in out.splitlines() if "mPrimaryClip=" in line), out)
    for body in CLIP_ITEM_RX.findall(clip_line):
        body = body.strip()
        if not body:
            continue
        m = re.search(r"(?:^|\s)H:(.*?)(?=\sT:|\sU[:(]|\sI:|$)", body, re.S)
        if m:
            items.append(("H", m.group(1).strip()))
        m = re.search(r"(?:^|\s)T:(.*?)(?=\sU[:(]|\sI:|$)", body, re.S)
        if m:
            items.append(("T", m.group(1).strip()))
        m = re.search(r"(?:^|\s)U[:(](.*?)\)?(?=\sI:|$)", body, re.S)
        if m:
            items.append(("U", m.group(1).strip()))
        m = re.search(r"(?:^|\s)I:(.*)$", body, re.S)
        if m:
            items.append(("I", m.group(1).strip()))
    return items


def _only_phones(lines: list[str]) -> bool:
    """민감정보로 찾은 근거가 휴대폰 번호뿐인지 (고객센터 번호일 수 있다. clipboard_android 의 contact-or-code 와 같은 규칙). 번호의 자리에 비밀번호로 볼 수 있는
    글을 넣어, 비밀값의 이름과 함께 적은 것은 그대로 센다. 점검자가 등록한 값과 같은 번호도 센다."""
    return not scan_sensitive("\n".join(PHONE_RX.sub("Ab9#x", line) for line in lines), max_hits=1) and not any(m.level == "fail" for line in lines for m in known_spans(line))


def _device_sdk(ctx: CheckContext, adb: Any) -> int | None:
    cached = ctx.state.get("_sdk")
    if cached is not None:
        return int(cached) if cached else None
    try:
        raw = adb.shell("getprop ro.build.version.sdk").strip()
    except AdbError:
        raw = ""
    sdk = int(raw) if raw.isdigit() else None
    ctx.state["_sdk"] = sdk or 0
    return sdk


def _uid_packages(ctx: CheckContext, adb: Any, uid: int) -> list[str]:
    """그 uid 를 쓰는 패키지. 여럿이면 uid 를 함께 쓰는 앱들이고(sharedUserId), 조회하지 못하면 빈 목록이다."""
    from ..deviceproxy import android_package_uids, packages_for_uid
    return packages_for_uid(android_package_uids(adb, users=[resolve_user(ctx, adb)[0]]), uid)


@register("adb.clipboard", "클립보드(dumpsys clipboard) 민감정보 모니터링 (누적, Android 12 이상 길이 치환 감지)", ("android",))
@_safe
def adb_clipboard(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    since = since_line(ctx.state)   # 누적 수치의 기준 시각 (첫 실행에 기록, 초기화 시 재시작) → 모든 결과의 첫 증적 줄
    try:
        out = adb.shell("dumpsys clipboard")
    except AdbError as e:
        return errored(str(e), [since])
    low = out.lower()
    if not out.strip() or "can't find service" in low or "permission denial" in low or "securityexception" in low:
        first = out.strip().splitlines()[0][:120] if out.strip() else "출력 없음"
        return review("dumpsys clipboard 조회 불가 → 기기에서 클립보드 내용 직접 확인", [since, first])
    items = clip_items(out)
    texts = [v for k, v in items if k == "T" and v]
    non_text = [(k, v) for k, v in items if k != "T"]
    # Android 12 이상: dumpsys 가 내용을 길이로 치환({T:12}) → 숫자만 남은 텍스트는 내용이 아니라 길이
    digits_only = bool(texts) and all(re.fullmatch(r"\d+", t) for t in texts)
    sdk = _device_sdk(ctx, adb) if digits_only else None
    redacted = digits_only and (sdk is None or sdk >= 31)
    patterns = params.get("patterns")
    found = [] if redacted else scan_sensitive("\n".join(texts) if texts else out, patterns, max_hits=10)
    label = re.search(r'ClipData \{ [^"{}]*"([^"]*)"', out)
    if texts and label and not found and not redacted and not patterns:          # 앱이 복사하면서 적은 이름(label)이 값의 뜻을 말한다: 계좌번호, password
        said = f"{label.group(1)}: "
        named = [said + line for line in "\n".join(texts).splitlines()]
        found = [hit.replace(f"] {said}", "] ", 1) for hit in scan_sensitive("\n".join(named), max_hits=10)]
    else:
        said, named = "", []
    # 점검 대상 앱이 복사한 글만 취약의 근거로 쓴다: 클립보드에는 다른 앱이 복사한 글도 남아 있다
    owner = re.search(r"mPrimaryClipPackage=(\S+)", out) or re.search(r"mPrimaryClipUid=(\d+)", out)
    owners = [owner.group(1)] if owner else []
    if found and owner and owner.group(0).startswith("mPrimaryClipUid"):          # 번호만 적는 기기: 패키지 이름을 찾아 비교하고, 찾지 못하면 어느 앱인지 모른다
        owners = _uid_packages(ctx, adb, int(owner.group(1)))
    mine = owners == [ctx.target.package]
    shown_owner = "" if not owner else owner.group(1) if owners == [owner.group(1)] else ", ".join([*owners, f"uid {owner.group(1)}"])
    copied = ("\n".join(texts) if texts else out).splitlines()
    phones = bool(found) and not patterns and _only_phones(copied + ([f"{label.group(1)}: {line}" for line in copied] if label else []))
    unsure = found if phones or not mine else []
    # 취약으로 확정할 수 없는 번호와 값. 이름표가 비밀값의 이름이면 암호문과 해시도 여기에 든다
    alike = [] if redacted or patterns or found else (alike_lines(("\n".join(texts) if texts else out).splitlines(), limit=10)
                                                      or [line.replace(f"] {said}", "] ", 1) for line in alike_lines(named, limit=10)])
    # 같은 클립 내용이 유지되는 동안은 재집계하지 않음 (내용 해시가 바뀐 경우에만 새 노출로 계산). HTML·URI 항목과 소유 패키지도 포함
    key_src = "\n".join(f"{k}:{v}" for k, v in items) + (f"\n{owner.group(1)}" if owner else "")
    clip_key = hashlib.sha1(key_src.encode("utf-8", "replace")).hexdigest() if items else ""
    changed = clip_key != ctx.state.get("last_clip")
    ctx.state["last_clip"] = clip_key
    hits = found if changed and not unsure else []
    polls = ctx.state.get("polls", 0) + 1
    ctx.state["polls"] = polls
    total = ctx.state.get("total_hits", 0) + len(hits)
    ctx.state["total_hits"] = total
    recent = (ctx.state.get("recent", []) + [f"{datetime.now().strftime('%H:%M:%S')} {h}" for h in hits])[-int(params.get("keep", 20)):]
    ctx.state["recent"] = recent
    if redacted:
        current = f"텍스트 {texts[0]}자 (내용 비공개: Android 12 이상 dumpsys 길이 치환)"
    elif texts:
        current = single_line(texts[0])[:200]
    elif non_text:
        current = "텍스트 항목 없음 (" + ", ".join(f"{k}:{len(v)}자" for k, v in non_text) + ")"
    else:
        current = "(비어 있음)"
    repeat = " (직전 조회와 동일한 내용, 재집계 제외)" if found and not unsure and not changed else ""
    ev = [since, f"현재 클립보드: {current}" + (f" (label={label.group(1)})" if label else "")
          + (f" (소유 {shown_owner})" if owner else ""),
          f"누적 탐지 {total}건 (이번 {len(hits)}건), 조회 {polls}회{repeat}"] + recent
    if non_text and not redacted:
        ev.append("텍스트 외 항목: " + ", ".join(f"{k}:{single_line(v)[:200] if v else '-'}" for k, v in non_text))
    data = {"new": len(hits), "total": total, "redacted": redacted, "items": [k for k, _ in items]}
    # 항목이 패턴을 지정했으면 그 패턴만 찾은 것이다 → 민감정보라고 적지 않고 찾은 패턴의 이름을 적는다 (adb.logcat_sensitive 와 같은 표현)
    if total and patterns:
        names = found_names([line.partition(" ")[2] for line in recent]) or searched_names(patterns)
        return failed(f"클립보드에 지정 패턴({names}) 일치 {total}건 → 다른 앱의 클립보드 읽기로 해당 내용 유출 가능", ev, **data)
    if total:
        return failed(f"클립보드에 민감정보 추정 문자열 노출 {total}건 → 다른 앱의 클립보드 읽기로 유출 가능", ev, **data)
    if unsure:
        what = f"지정 패턴({found_names(unsure) or searched_names(patterns)}) 일치" if patterns else "휴대폰 번호" if phones else "민감정보 추정 문자열"
        if mine:
            said = f"클립보드에 {what} {len(unsure)}건 → 누구의 번호인지 확인"
        elif owners and ctx.target.package not in owners:
            said = f"다른 앱({shown_owner})이 복사한 클립보드에 {what} {len(unsure)}건 → 점검 대상 앱의 복사 동작 수행 후 재확인"
        else:
            said = f"클립보드에 {what} {len(unsure)}건, 복사한 앱 미확인 → 점검 대상 앱이 복사한 값인지 확인"
        return review(said, ev + unsure, unsure=len(unsure), **data)
    if alike:
        return review(f"클립보드에 이름 없이 적은 번호, 암호문·해시로 보이는 값, 등록한 값과 같은 문자열 {len(alike)}건 → 값의 뜻 수동 확인", ev + alike, alike=len(alike), **data)
    if redacted:
        return review(f"클립보드 내용이 길이로 치환됨(T:{texts[0]}, Android 12 이상 dumpsys 비공개) → Frida 로 "
                      "ClipboardManager.setPrimaryClip 후킹 또는 기기에서 직접 확인", ev, **data)
    if not texts and non_text:
        return review("클립보드에 텍스트 외 항목(HTML·URI·Intent)만 존재 → 항목 내용의 민감정보 포함 여부 직접 확인", ev, **data)
    if not texts:
        return supported("클립보드 비어 있음 → 조회 시점에 노출 미발견, 민감 화면의 복사 동작 수행 후 재확인", ev, **data)
    searched = f"지정 패턴({searched_names(patterns)})" if patterns else "민감 패턴"
    return supported(f"클립보드 텍스트에 {searched} 없음 → 조회 시점에 {'해당 내용' if patterns else '노출'} 미발견, 민감 화면의 복사 동작 수행 후 재확인",
                     ev, **data)


# =============================================================================
# adb.screenshot
# =============================================================================

_FOCUS_RX = re.compile(r"mCurrentFocus=Window\{\S+ u\d+ ([^}]+)\}")
_FOCUSED_APP_RX = re.compile(r"mFocusedApp=.*?\bu\d+ ([\w.]+)/")
# 앱 창의 제목은 `패키지/액티비티`, 앱에 딸린 대화 상자·옵션 메뉴는 앞에 종류가 붙는다 (AtchDlg:, Panel:, Sys2038:)
_WINDOW_OWNER_RX = re.compile(r"^(?:(?:AtchDlg|Panel|Sys\d+):)?([A-Za-z]\w*(?:\.\w+)+)(?:/|$)")
_SYSTEM_WINDOWS = ("NotificationShade", "StatusBar", "Keyguard", "Bouncer")      # 앱 위를 덮는 알림창·잠금 화면


def _other_app_focused(adb: Any, package: str | None) -> bool:
    """포커스 창이 점검 앱의 것이 아니면 True. 제목에 패키지가 없는 창(팝업, Compose 메뉴 등)은 포커스 앱(mFocusedApp)으로 정하고, 그래도 알 수
    없으면(출력 없음, 전환 중) False. 포커스 줄은 Android 10 부터 displays, 그 이전에는 windows 출력에 있다."""
    try:
        out = adb.shell("{ dumpsys window displays; dumpsys window windows; } 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp'") or ""
    except AdbError:
        return False
    apps = _FOCUSED_APP_RX.findall(out)
    owners: list[str] = []
    for title in _FOCUS_RX.findall(out):
        named = _WINDOW_OWNER_RX.match(title)
        owners += [named.group(1)] if named else [title] if title in _SYSTEM_WINDOWS else apps
    return bool(owners and package) and package not in owners


@register("adb.screenshot", "현재 화면 캡처를 evidence_dir/screenshots 에 저장 (최근 N개 보관)", ("android",))
@_safe
def adb_screenshot(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    base = ctx.evidence_dir or ctx.target.evidence_dir
    if not base:
        return skipped("evidence_dir 미설정 (target.evidence_dir 확인)")
    keep = max(1, int(params.get("keep", 20)))
    if _other_app_focused(adb, ctx.target.package):
        return review("다른 앱 화면이 전면에 있음 → 점검 앱을 전면에 띄운 뒤 재점검", ["화면 캡처 생략 (점검 대상이 아닌 앱의 화면은 저장하지 않음)"])
    try:
        data = adb.exec_out(["screencap", "-p"], timeout=30)
    except AdbError as e:
        return errored(str(e))
    if not data.startswith(PNG_MAGIC):
        return errored(f"screencap 출력이 PNG 형식이 아님 ({len(data)} bytes) → 화면 잠금·권한 상태 확인")
    shots = Path(base) / "screenshots"
    shots.mkdir(parents=True, exist_ok=True)
    pkg = (ctx.target.package or "app").replace("/", "_")
    path = shots / f"{pkg}_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.png"
    path.write_bytes(data)
    files = sorted(p for p in shots.glob(f"{pkg}_*.png"))
    removed = 0
    for old in files[:-keep]:
        try:
            old.unlink()
            removed += 1
        except OSError:
            pass
    kept = len(files) - removed
    pid = app_pid(adb, ctx.target.package, resolve_user(ctx, adb)[0])
    ctx.log(f"스크린샷 저장: {path}", "info")
    try:
        rel = path.resolve().relative_to(Path(base).resolve()).as_posix()
    except ValueError:
        rel = path.name
    ev = [f"저장 경로: {path}", f"크기: {len(data)} bytes", f"보관 {kept}개 (keep={keep}, 삭제 {removed}개)", _running(pid)]
    # data.files: evidence_dir 기준 상대 경로 (대시보드가 GET /evidence/<상대 경로> 로 제공)
    return review("화면 캡처 저장 → 민감정보 표시·마스킹 여부 수동 확인", ev, path=str(path), kept=kept, files=[rel])


# =============================================================================
# adb.proxy_settings
# =============================================================================

def _unset(v: str | None) -> bool:
    return v is None or v.strip() in ("", "null", ":0", "0")


# ProxyInfo.toString(): "[host] port xl=[...]" 또는 "PAC Script: http://.../proxy.pac" (LinkProperties 의 HttpProxy:, WifiConfiguration 의 HTTP proxy:)
_PROXY_HOST_RX = re.compile(r"(?:HttpProxy|HTTP proxy|mDefaultProxy|mGlobalProxy|ProxyInfo)\s*[:=]?\s*\[([^\]\s]+)\]\s*(\d{1,5})")
_PROXY_PAC_RX = re.compile(r"PAC Script:\s*(\S+)")
_IFACE_RX = re.compile(r"InterfaceName:\s*(\S+)")


def parse_network_proxies(connectivity: str, wifi: str) -> list[str]:
    """dumpsys connectivity(LinkProperties HttpProxy)·dumpsys wifi(IpConfiguration HTTP proxy) 출력의 네트워크별 프록시 목록.

    반환 예: ["wlan0 192.168.0.10:8080", "wifi 설정 PAC http://proxy/pac"]. 중복 제거, 최대 8개.
    """
    found: list[str] = []
    seen: set[str] = set()

    def add(desc: str) -> None:
        key = desc.split()[-1]  # host:port 또는 PAC URL 기준 중복 제거 (mDefaultProxy 와 LinkProperties 가 같은 프록시를 반복)
        if key not in seen and len(found) < 8:
            seen.add(key)
            found.append(desc)

    for line in connectivity.splitlines():
        if "HttpProxy" not in line and "Proxy" not in line:
            continue
        iface = _IFACE_RX.search(line)
        prefix = f"{iface.group(1)} " if iface else ""
        for m in _PROXY_HOST_RX.finditer(line):
            add(f"{prefix}{m.group(1)}:{m.group(2)}")
        for m in _PROXY_PAC_RX.finditer(line):
            add(f"{prefix}PAC {m.group(1)}")
    for line in wifi.splitlines():
        if "proxy" not in line.lower() and "PAC" not in line:
            continue
        for m in _PROXY_HOST_RX.finditer(line):
            add(f"wifi 설정 {m.group(1)}:{m.group(2)}")
        for m in _PROXY_PAC_RX.finditer(line):
            add(f"wifi 설정 PAC {m.group(1)}")
    return found


def _ca_listing_ok(out: str) -> bool:
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    return not any(("denied" in l.lower()) or ("not found" in l.lower()) or ("no such file" in l.lower())
                   or ("inaccessible" in l.lower()) or l.startswith("su:") for l in lines)      # su: -c 를 모르는 AOSP su 의 사용법 오류


@register("adb.proxy_settings", "HTTP 프록시(전역·네트워크별) 설정과 사용자 설치 CA(cacerts-added) 존재 여부 (정보)", ("android",))
@_safe
def adb_proxy_settings(ctx: CheckContext, params: dict) -> Any:
    """전역 프록시(settings global)와 Wi-Fi 설정 화면의 네트워크별 프록시(dumpsys connectivity / dumpsys wifi)를 모두 조회해
    둘 다 없을 때만 미설정으로 요약한다. 사용자 CA 디렉터리는 루팅(adb root 또는 su) 기기에서만 목록화하고 비루팅 기기는 확인 불가로 명시한다."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    failures = 0

    def query(cmd: str, timeout: int = 20) -> str | None:
        nonlocal failures
        try:
            return adb.shell(cmd, timeout=timeout).strip()
        except AdbError:
            failures += 1
            return None

    proxy = query("settings get global http_proxy")
    host = query("settings get global global_http_proxy_host")
    port = query("settings get global global_http_proxy_port")
    exclusion = query("settings get global global_http_proxy_exclusion_list")
    if failures >= 4:
        return errored("settings 조회 실패 → adb shell settings 명령 사용 가능 여부 확인")
    global_on = not _unset(proxy) or not _unset(host)
    global_desc = proxy if not _unset(proxy) else (f"{host}:{port}" if not _unset(host) else "")
    # 네트워크별 프록시: Wi-Fi 설정 화면의 '프록시 수동' 은 settings global 이 아니라 LinkProperties/WifiConfiguration 에 저장된다
    connectivity = query("dumpsys connectivity 2>/dev/null | grep -iE 'HttpProxy|Proxy' || true", timeout=30) or ""
    wifi = query("dumpsys wifi 2>/dev/null | grep -iE 'HTTP proxy|Proxy settings|PAC' || true", timeout=30) or ""
    network = parse_network_proxies(connectivity, wifi)
    proxy_on = global_on or bool(network)
    ev = [f"전역 프록시(settings global): http_proxy={proxy if proxy is not None else '조회 실패'}"
          + (f", global_http_proxy_host={host}, port={port}" if not _unset(host) else "")
          + (f", exclusion_list={exclusion}" if not _unset(exclusion) else ""),
          "네트워크별 프록시(dumpsys connectivity/wifi): " + (", ".join(network) if network else "없음")]
    # 사용자 설치 CA: /data/misc/user/<u>/cacerts-added 는 shell 권한으로 읽을 수 없어 루팅(adb root 또는 su) 기기에서만 목록화
    user, user_note = resolve_user(ctx, adb)
    ca_dir = f"/data/misc/user/{user}/cacerts-added"
    ca_files: list[str] = []
    root_shell = shell_uid(adb) == 0
    su_path = (query("which su 2>/dev/null") or "").strip()
    if not root_shell and not su_path:
        ca_note = "비루팅: 확인 불가"
    else:
        ca_note = "확인 불가(권한 부족)"
        cmds = ([f"ls {ca_dir} 2>&1"] if root_shell else []) + [f"su -c 'ls {ca_dir}' 2>&1", f"su 0 ls {ca_dir} 2>&1"]
        for cmd in cmds:
            out = query(cmd)
            if out is not None and f"{ca_dir}: No such file or directory" in out:
                ca_note = "0개 (디렉터리 없음)"           # 사용자 CA 를 설치한 적이 없는 기기 (권한 부족이면 Permission denied)
                break
            if out is None or not _ca_listing_ok(out):
                continue
            ca_files = [l.strip() for l in out.splitlines() if l.strip()]
            ca_note = f"{len(ca_files)}개" + (": " + ", ".join(ca_files[:5]) if ca_files else "")
            break
    ev.append(f"사용자 설치 CA({ca_dir}, Android 사용자 {user_note}): {ca_note}")
    if global_on and network:
        proxy_desc = f"전역 {global_desc}, 네트워크별 {'; '.join(network)}"
    elif global_on:
        proxy_desc = f"전역 {global_desc}"
    elif network:
        proxy_desc = f"네트워크별 {'; '.join(network)}"
    else:
        proxy_desc = ""
    summary_proxy = f"설정됨({proxy_desc})" if proxy_on else "미설정(전역·네트워크별 모두 없음)"
    # data.proxy: 대표 프록시(host:port). 전역이 있으면 전역, 없으면 첫 네트워크별 항목의 host:port
    primary = global_desc if global_on else (network[0].split()[-1] if network else None)
    return review(f"HTTP 프록시 {summary_proxy}, 사용자 CA {ca_note.split(':')[0]} → "
                  "점검용 프록시·CA 환경 정보, 앱의 프록시 우회·사용자 CA 불신 동작 확인", ev,
                  proxy=primary, proxy_desc=proxy_desc or None, global_proxy=global_desc or None, network_proxies=network,
                  user_ca=ca_files, rooted=bool(root_shell or su_path), user=user)
