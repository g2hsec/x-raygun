"""호스트 분류 (DESIGN §6.5): OS 잡음·SDK 접미사 데이터, 글롭 일치, 분류 순서, 추적 목록(DuckDuckGo TDS / Exodus / 평문) 로더.

분류 순서: 1차(first_party: 설정 → target.api_hosts → 정적 결과) → app_static → 제3자 SDK 접미사 → OS 잡음(+ignore_hosts) → 추적 목록 →
IP 리터럴 → 미분류. 목록은 코드가 아니라 데이터로 유지한다 (검증되지 않은 항목은 운영 중 보완).
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Iterable

OS_NOISE_SUFFIXES: tuple[str, ...] = (
    "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "play.googleapis.com", "android.clients.google.com",
    "android.googleapis.com", "clients*.google.com", "mtalk.google.com", "alt*-mtalk.google.com", "*.gvt1.com", "*.gvt2.com",
    "update.googleapis.com", "safebrowsing.googleapis.com", "time.android.com", "*.ntp.org", "ntp.*.com", "www.gstatic.com",
    "mesu.apple.com", "*.push.apple.com", "gsp*.ls.apple.com", "*.ls.apple.com", "gs-loc.apple.com", "captive.apple.com", "time.apple.com",
    "time-ios.apple.com", "ocsp*.apple.com", "*.mzstatic.com", "configuration.apple.com", "init.itunes.apple.com", "xp.apple.com",
    "gdmf.apple.com", "*.icloud.com", "pancake.apple.com", "token.safebrowsing.apple", "api.smoot.apple.com", "gateway.icloud.com",
    "*.apple-dns.net", "crl.apple.com", "valid.apple.com", "identity.apple.com", "setup.icloud.com",
    "probe.invalid", "mitm.it",                             # 도구의 도달성 프로브(deviceproxy.PROBE_REQUEST)·프록시 CA 내려받기
)
SDK_HOST_SUFFIXES: tuple[str, ...] = (
    "app-measurement.com", "firebaselogging-pa.googleapis.com", "firebaseinstallations.googleapis.com", "firebaseremoteconfig.googleapis.com",
    "firebase-settings.crashlytics.com", "*.crashlytics.com", "fcmregistrations.googleapis.com", "graph.facebook.com", "connect.facebook.net",
    "*.appsflyer.com", "*.adjust.com", "*.amplitude.com", "api.mixpanel.com", "*.mixpanel.com", "*.branch.io", "*.sentry.io", "*.onesignal.com",
    "*.braze.com", "*.segment.io", "*.segment.com", "*.bugsnag.com", "*.flurry.com", "*.kochava.com", "*.singular.net", "*.airbridge.io",
    "*.appcenter.ms", "*.hockeyapp.net", "*.newrelic.com", "*.nr-data.net", "*.datadoghq.com", "*.instabug.com", "*.leanplum.com",
    "*.clevertap.com", "*.moengage.com", "*.applovin.com", "*.unity3d.com", "*.doubleclick.net", "*.googlesyndication.com",
    "*.googleadservices.com", "*.google-analytics.com", "*.scorecardresearch.com", "*.adcolony.com", "*.vungle.com", "*.inmobi.com",
    "*.chartboost.com", "*.ironsrc.com", "*.supersonicads.com", "*.tapjoy.com", "*.mopub.com", "*.criteo.com", "*.smartlook.com",
    "*.uxcam.com", "*.hotjar.com", "*.intercom.io", "*.zendesk.com", "*.pendo.io", "*.mparticle.com", "*.tenjin.io",
)
# 인증서 상태 확인(OCSP)·폐지 목록(CRL)·AIA 배포 호스트: 설계상 평문 HTTP(응답은 서명 검증), OS·TLS 스택이 내는 요청이라 앱 평문 판정 대상이
# 아니다 (MASTG-TEST-0236 범위 밖). 주요 공개 CA 의 배포 호스트와 첫 레이블 관례(ocsp*, crl*)로 분류한다.
PKI_HOST_SUFFIXES: tuple[str, ...] = (
    "ocsp.pki.goog", "*.pki.goog", "ocsp.digicert.com", "ocsp.digicert.cn", "crl3.digicert.com", "crl4.digicert.com", "crl.digicert.cn",
    "cacerts.digicert.com", "cacerts.digicert.cn", "status.geotrust.com", "status.thawte.com", "status.rapidssl.com", "ocsp.thawte.com",
    "crl.thawte.com", "ocsp.geotrust.com", "crl.geotrust.com", "ocsp.rapidssl.com", "crl.rapidssl.com", "*.lencr.org",
    "ocsp.int-x3.letsencrypt.org", "ocsp.sectigo.com", "crl.sectigo.com", "crt.sectigo.com", "*.ocsp.sectigo.com", "*.crl.sectigo.com",
    "*.crt.sectigo.com", "ocsp.comodoca.com", "crl.comodoca.com", "crt.comodoca.com", "ocsp.comodoca4.com", "crl.comodoca4.com",
    "ocsp.usertrust.com", "crl.usertrust.com", "crt.usertrust.com", "ocsp.globalsign.com", "ocsp2.globalsign.com", "crl.globalsign.com",
    "crl.globalsign.net", "secure.globalsign.com", "*.amazontrust.com", "ocsp.entrust.net", "crl.entrust.net", "aia.entrust.net",
    "validation.identrust.com", "ocsp.identrust.com", "apps.identrust.com", "ocsp.godaddy.com", "crl.godaddy.com", "certificates.godaddy.com",
    "ocsp.starfieldtech.com", "crl.starfieldtech.com", "certificates.starfieldtech.com", "oneocsp.microsoft.com", "crl.microsoft.com",
    "ocsp.apple.com", "ocsp2.apple.com", "crl.apple.com", "certs.apple.com", "valid.apple.com", "ocsp.buypass.com", "crl.buypass.no",
    "ocsps.ssl.com", "crls.ssl.com", "ocsp.ssl.com", "crl.ssl.com", "ocsp*.actalis.it", "crl*.actalis.it", "ocsp.certum.pl", "crl.certum.pl",
    "*.ocsp-certum.com", "ocsp.d-trust.net", "crl.d-trust.net", "ocsp.swisssign.net", "crl.swisssign.net", "ocsp.quovadisglobal.com",
    "crl.quovadisglobal.com", "ocsp.netsol.com", "crl.netsol.com", "ocsp.telesec.de", "crl.telesec.de", "ocsp.trust-provider.com",
    "crl.trust-provider.com",
)
_PKI_LABEL_RX = re.compile(r"^(ocsp\d*|crl\d*)$")
_IPV4_RX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def normalize_host(host: Any) -> str:
    """소문자·공백 제거·포트 제거·끝 점 제거. IPv6 대괄호는 유지한다."""
    text = str(host or "").strip().lower()
    if text.startswith("["):
        end = text.find("]")
        return text[:end + 1] if end > 0 else text
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.rstrip(".")


def is_ip_literal(host: str) -> bool:
    text = normalize_host(host)
    if not text:
        return False
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True


def is_pki_host(host: str) -> bool:
    """OCSP·CRL·AIA 배포 호스트인지 (PKI_HOST_SUFFIXES 또는 첫 레이블 ocsp*/crl*). IP 리터럴은 아니다."""
    h = normalize_host(host)
    if not h or is_ip_literal(h):
        return False
    return match_host(h, PKI_HOST_SUFFIXES) or _PKI_LABEL_RX.match(h.split(".", 1)[0]) is not None


def match_host(host: str, patterns: Iterable[str]) -> bool:
    """호스트가 패턴(정확 일치, fnmatch 글롭, '*.x' 는 x 자체도 포함)과 일치하는지."""
    h = normalize_host(host)
    if not h:
        return False
    for pattern in patterns or ():
        p = normalize_host(pattern)
        if not p:
            continue
        if h == p or fnmatch.fnmatchcase(h, p) or (p.startswith("*.") and h == p[2:]):
            return True
    return False


def matching_pattern(host: str, patterns: Iterable[str]) -> str | None:
    h = normalize_host(host)
    for pattern in patterns or ():
        p = normalize_host(pattern)
        if p and (h == p or fnmatch.fnmatchcase(h, p) or (p.startswith("*.") and h == p[2:])):
            return str(pattern)
    return None


class TrackerList:
    """추적 도메인 목록 (traffic.tracker_list). DuckDuckGo Tracker Radar TDS({"trackers": {domain: ...}, "domains": {...}}), Exodus
    ({"trackers": [{"name", "network_signature"}]} 또는 그 목록), 평문(한 줄에 도메인/글롭 하나, # 주석) 을 읽는다."""

    def __init__(self, domains: Iterable[str] = (), regexes: Iterable[tuple[str, str]] = (), source: str | None = None) -> None:
        self.domains: dict[str, str] = {}
        for d in domains:
            key = normalize_host(d)
            if key:
                self.domains.setdefault(key, key)
        self.regexes: list[tuple[str, re.Pattern[str]]] = []
        for name, rx in regexes:
            try:
                self.regexes.append((str(name), re.compile(rx, re.I)))
            except re.error:
                continue
        self.source = source

    def __len__(self) -> int:
        return len(self.domains) + len(self.regexes)

    def __bool__(self) -> bool:
        return len(self) > 0

    def match(self, host: str) -> str | None:
        """호스트가 목록에 있으면 추적기 이름(또는 도메인), 아니면 None. 상위 도메인(접미사)도 비교한다."""
        h = normalize_host(host)
        if not h:
            return None
        labels = h.split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in self.domains:
                return self.domains[candidate]
        for pattern, rx in self.domains.items():
            if "*" in pattern and fnmatch.fnmatchcase(h, pattern):
                return rx
        for name, rx in self.regexes:
            if rx.search(h):
                return name
        return None

    @classmethod
    def load(cls, path: str | Path | None) -> "TrackerList":
        if not path:
            return cls()
        p = Path(path)
        text = p.read_text(encoding="utf-8", errors="replace")
        stripped = text.lstrip("﻿ \r\n\t")
        if stripped.startswith(("{", "[")):
            try:
                data = json.loads(stripped)
            except (ValueError, RecursionError) as e:
                raise ValueError(f"추적 목록 JSON 해석 실패: {p} ({e})") from e
            return cls.from_json(data, source=str(p))
        domains = [line.split("#", 1)[0].strip() for line in text.splitlines()]
        return cls([d for d in domains if d], source=str(p))

    @classmethod
    def from_json(cls, data: Any, source: str | None = None) -> "TrackerList":
        domains: list[str] = []
        regexes: list[tuple[str, str]] = []
        if isinstance(data, dict):
            trackers = data.get("trackers")
            if isinstance(trackers, dict):                      # DuckDuckGo TDS
                domains.extend(str(k) for k in trackers)
                extra = data.get("domains")
                if isinstance(extra, dict):
                    domains.extend(str(k) for k in extra)
            elif isinstance(trackers, list):                    # Exodus
                for entry in trackers:
                    if isinstance(entry, dict):
                        sig = entry.get("network_signature")
                        if sig:
                            regexes.append((str(entry.get("name") or sig), str(sig)))
            elif all(isinstance(v, (dict, str, list)) for v in data.values()) and "trackers" not in data:
                domains.extend(str(k) for k in data)
        elif isinstance(data, list):
            for entry in data:
                if isinstance(entry, str):
                    domains.append(entry)
                elif isinstance(entry, dict):
                    sig = entry.get("network_signature")
                    if sig:
                        regexes.append((str(entry.get("name") or sig), str(sig)))
                    elif entry.get("domain"):
                        domains.append(str(entry["domain"]))
        return cls(domains, regexes, source=source)


def classify_host(host: str, first_party: Iterable[str], tracker_set: Any = (), *, app_static: Iterable[str] = (),
                  ignore_hosts: Iterable[str] = (), sdk_suffixes: Iterable[str] = SDK_HOST_SUFFIXES,
                  os_noise: Iterable[str] = OS_NOISE_SUFFIXES) -> str:
    """HOST_CLASSES 중 하나. tracker_set 은 TrackerList 또는 패턴 목록."""
    h = normalize_host(host)
    if not h:
        return "unknown"
    if match_host(h, first_party):
        return "first_party"
    if match_host(h, app_static):
        return "app_static"
    if match_host(h, sdk_suffixes):
        tracker = _tracker_match(h, tracker_set)
        return "tracker" if tracker else "third_party_sdk"
    if match_host(h, os_noise) or match_host(h, ignore_hosts) or is_pki_host(h):
        return "os_noise"                                   # PKI 배포 호스트(OCSP·CRL)는 OS·TLS 스택 잡음으로 둔다
    if _tracker_match(h, tracker_set):
        return "tracker"
    if is_ip_literal(h):
        return "ip_literal"
    return "unknown"


def _tracker_match(host: str, tracker_set: Any) -> str | None:
    if not tracker_set:
        return None
    if hasattr(tracker_set, "match"):
        return tracker_set.match(host)
    return matching_pattern(host, tracker_set)


def tracker_name(host: str, tracker_set: Any) -> str | None:
    return _tracker_match(normalize_host(host), tracker_set)


__all__ = ["OS_NOISE_SUFFIXES", "SDK_HOST_SUFFIXES", "PKI_HOST_SUFFIXES", "normalize_host", "is_ip_literal", "is_pki_host", "match_host",
           "matching_pattern", "TrackerList", "classify_host", "tracker_name"]
