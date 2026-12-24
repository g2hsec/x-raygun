"""xraygun.flows — 프록시 트래픽 수집·분석 패키지 (DESIGN §6).

make_traffic(target, config, *, evidence_dir, project_dir) 가 FlowService 를 만든다 (traffic.enabled 가 false 면 None,
target.device == "demo" 면 DemoTraffic). 이 패키지는 mitmproxy 를 import 하지 않는다 (.mitm 가져오기만 mitmproxy.io 를 지연 import)
하며 xraygun.engine 도 import 하지 않는다 (EngineBridge 덕 타이핑).
"""
from __future__ import annotations

import os
from typing import Any

from .attribution import Attributor, level_for, score
from .demo import DemoTraffic, demo_traffic_dir
from .hosts import OS_NOISE_SUFFIXES, SDK_HOST_SUFFIXES, TrackerList, classify_host, match_host, normalize_host
from .masking import (MASKED_HEADERS, SENSITIVE_JSON_KEY_RX, TOKEN_PARAM_RX, derive_and_mask, extract_jwt_info, mask_body_text,
                      mask_headers, mask_url, match_markers, scan_binary_runs)
from .model import (ATTRIBUTION_KO, ATTRIBUTION_LEVELS, CA_TRUST_KO, CA_TRUST_VALUES, FLAG_KO, FLOW_KINDS, HOST_CLASS_KO, HOST_CLASSES,
                    IMPORT_KIND_KO, KIND_KO, REQUIRED_TRUST, SESSION_PARAM_RX, TAGS, TWEAKS, UNSESSIONED_WARNING, Body, CaptureSession,
                    Flow, FlowServiceError, ImportFileError, ImportReport, IngestQueueFull, IngestReport, SessionConflict,
                    SessionNotFound, SessionRequestError, flow_summary)
from .parsers import (IMPORT_KINDS, IMPORT_TIMEOUT_S, detect_kind, envelope_error, iter_burp_log, iter_burp_xml, iter_caido_csv,
                      iter_caido_json, iter_har, iter_mitm, normalize_event, parse_raw_http_message)
from .service import IMPORT_SCOPE_ERROR, FlowService
from .store import FlowStore


def make_traffic(target: Any, config: Any, *, evidence_dir: str | os.PathLike[str] | None = None,
                 project_dir: str | os.PathLike[str] | None = None, **kwargs: Any) -> FlowService | None:
    """트래픽 서비스 팩토리. config(TrafficConfig).enabled 가 false 면 None, target.device == "demo" 면 DemoTraffic(세션 cap-demo)."""
    if config is None or not getattr(config, "enabled", False):
        return None
    evidence = str(evidence_dir) if evidence_dir else (getattr(target, "evidence_dir", None) or None)
    project = str(project_dir) if project_dir else None
    if getattr(target, "device", None) == "demo":
        return DemoTraffic(target, config, evidence_dir=evidence, project_dir=project, **kwargs)
    return FlowService(target, config, evidence_dir=evidence, project_dir=project, **kwargs)


__all__ = ["make_traffic", "FlowService", "DemoTraffic", "FlowStore", "Attributor", "score", "level_for", "Flow", "Body", "CaptureSession",
           "IngestReport", "ImportReport", "FlowServiceError", "SessionConflict", "SessionNotFound", "SessionRequestError",
           "ImportFileError", "IngestQueueFull", "flow_summary", "FLOW_KINDS", "HOST_CLASSES", "ATTRIBUTION_LEVELS", "CA_TRUST_VALUES",
           "TAGS", "TWEAKS", "REQUIRED_TRUST", "SESSION_PARAM_RX", "KIND_KO", "HOST_CLASS_KO", "ATTRIBUTION_KO", "CA_TRUST_KO",
           "FLAG_KO", "IMPORT_KIND_KO", "UNSESSIONED_WARNING", "MASKED_HEADERS", "TOKEN_PARAM_RX", "SENSITIVE_JSON_KEY_RX",
           "derive_and_mask", "match_markers", "scan_binary_runs", "extract_jwt_info", "mask_headers", "mask_url", "mask_body_text",
           "detect_kind", "iter_har", "iter_burp_xml", "iter_burp_log", "iter_caido_json", "iter_caido_csv", "iter_mitm",
           "parse_raw_http_message", "normalize_event", "envelope_error", "IMPORT_KINDS", "IMPORT_TIMEOUT_S", "IMPORT_SCOPE_ERROR",
           "OS_NOISE_SUFFIXES", "SDK_HOST_SUFFIXES", "TrackerList", "match_host", "classify_host", "normalize_host", "demo_traffic_dir"]
