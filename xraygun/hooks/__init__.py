"""xraygun.hooks — Frida 런타임 계측(후킹) 서비스 패키지 (DESIGN §4).

make_hooks(target, config, *, evidence_dir, project_dir) 가 HookService 를 만든다 (hooks.enabled 가 false 면 None, target.device == "demo"
면 DemoFrida). 이 패키지는 모듈 수준에서 frida / frida_tools 를 import 하지 않는다: RealFridaDriver 가 run() 시점에 frida.aio 를
가져오고, 브리지 번들은 내장 사본(xraygun/hooks/bridges/) 을 쓰며 frida_tools 는 경로 탐색 대체 공급원일 뿐이다.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .bridges import (BRIDGE_LOADED_TYPE, ESM_MARKER, LAZY_PRELUDE, LOAD_BRIDGE_TYPE, BridgeBundles, assemble_source, is_esm_bundle,
                      wrap_prepend)
from .demo import DemoFrida, DemoFridaDriver, copy_demo_custom_script
from .doctor import probe_frida
from .driver import FridaDriver, FridaUnavailable, RealFridaDriver
from .protocol import (HOOK_SESSIONS_KEEP, SKEW_WARN_MS, UNSAFE_FILE_EXTENSIONS, BufferSnapshot, HookEvent, Router, ScriptBuffer,
                       SessionSignals, mask_event, mask_text, parse_message)
from .scripts import (EXAMPLE_SCRIPT_DISABLED, HOOKS_README, ORIGIN_KO, SCRIPT_MODE_KO, TEMPLATES, LintIssue, LintResult, ScriptMeta,
                      auto_builtin_set, builtin_catalog, lint_script, parse_header, render_template, resolve_ref, sanitize_name, scan_scripts)
from .service import (PROBE_GRACE_DEFAULT, SCRIPT_STATE_KO, STATE_KO, WAIT_POLL_SECONDS, HookCommandError, HookService, HookState, diagnose)


def make_hooks(target: Any, config: Any, *, evidence_dir: str | os.PathLike[str] | None, project_dir: str | os.PathLike[str] | None,
               markers: list[str] | None = None, mask_mode: str = "off") -> HookService | None:
    """후킹 서비스 팩토리. config.enabled 가 false 면 None. target.device == "demo" 면 DemoFrida (custom_demo.js 를 scripts_dir 로 복사).

    markers: traffic.pii_markers 값 (선택) → 후킹 페이로드 마스킹에서 <marker:k> 로 치환 (mask_mode off 는 치환 없음).
    mask_mode: traffic.mask_mode 값. off(기본) 는 관측 값을 원문으로 저장·표시, partial·full 은 `<masked:N>` 으로 치환.
    """
    if config is None or not getattr(config, "enabled", False):
        return None
    evidence = str(evidence_dir) if evidence_dir else (getattr(target, "evidence_dir", None) or None)
    project = Path(project_dir) if project_dir else None
    if getattr(target, "device", None) == "demo":
        copy_demo_custom_script(getattr(config, "scripts_dir", None))
        return DemoFrida(target, config, evidence_dir=evidence, project_dir=project, markers=markers, mask_mode=mask_mode)
    return HookService(target, config, driver=None, evidence_dir=evidence, project_dir=project, markers=markers, mask_mode=mask_mode)


__all__ = ["make_hooks", "HookService", "HookState", "HookCommandError", "STATE_KO", "SCRIPT_STATE_KO", "SCRIPT_MODE_KO", "ORIGIN_KO",
           "WAIT_POLL_SECONDS", "PROBE_GRACE_DEFAULT", "HOOK_SESSIONS_KEEP", "SKEW_WARN_MS", "UNSAFE_FILE_EXTENSIONS", "HookEvent",
           "BufferSnapshot", "SessionSignals", "ScriptBuffer", "Router", "parse_message", "mask_text", "mask_event", "DemoFrida",
           "DemoFridaDriver", "FridaDriver", "FridaUnavailable", "RealFridaDriver", "ScriptMeta", "LintIssue", "LintResult", "TEMPLATES",
           "HOOKS_README", "EXAMPLE_SCRIPT_DISABLED", "parse_header", "sanitize_name", "scan_scripts", "builtin_catalog",
           "auto_builtin_set", "resolve_ref", "lint_script", "render_template", "is_esm_bundle", "ESM_MARKER", "LAZY_PRELUDE",
           "LOAD_BRIDGE_TYPE", "BRIDGE_LOADED_TYPE", "BridgeBundles", "wrap_prepend", "assemble_source", "diagnose", "probe_frida"]
