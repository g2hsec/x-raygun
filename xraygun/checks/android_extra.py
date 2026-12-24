"""Android 추가 정적·동적 점검 플러그인.

정적: manifest.nsc(Network Security Config), manifest.fileprovider(FileProvider 공유 경로)
동적(adb): adb.emulator_detection, adb.sqlite_scan, adb.file_permissions, adb.clipboard,
          adb.screenshot, adb.proxy_settings
모든 플러그인은 입력 미비 시 skip, 도구 오류 시 error 를 돌려주며 예외를 밖으로 내보내지 않는다.
"""
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .adb import (DATA_DIR_MARK, AdbError, _get_adb, _param_bool, _safe, app_pid, external_dir, read_data_file,  # noqa: F401
                  read_failure_text, resolve_user, run_in_data_dir, scan_sensitive, sensitive_name, shell_quote, shell_uid,
                  since_line)
from .android_manifest import A, Component, find_res_xml, load_manifest, resource_roots
from .base import CheckContext, errored, failed, mask, passed, register, review, skipped

# DATA_DIR_MARK(run-as/su 스크립트 성공 표식)와 run_in_data_dir/read_data_file 은 checks.adb 에 정의되어 두 모듈이 공유한다.
DIRS_MARK = "__DIRS__"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SQLITE_MAGIC = b"SQLite format 3\x00"
DB_EXTENSIONS = (".db", ".sqlite", ".sqlite3", ".db3")
FILEPROVIDER_META = "android.support.FILE_PROVIDER_PATHS"
FILEPROVIDER_PATH_TAGS = ("root-path", "files-path", "cache-path", "external-path",
                          "external-files-path", "external-cache-path", "external-media-path")
EMULATOR_PROPS = ("ro.kernel.qemu", "ro.boot.qemu", "ro.hardware", "ro.product.model", "ro.product.device",
                  "ro.product.manufacturer", "ro.build.characteristics", "ro.build.fingerprint")
# 외부 저장소 앱 디렉터리 (사용자별 루트: /sdcard = 사용자 0, /storage/emulated/<u> = 다른 사용자, checks.adb.external_dir)
EXTERNAL_DIRS = ("{root}/Android/data/{pkg}/files", "{root}/Android/data/{pkg}/cache",
                 "{root}/Android/media/{pkg}", "{root}/{pkg}")
WAL_HEADER = 32          # SQLite WAL 파일 헤더 크기 (이후는 24바이트 프레임 헤더 + 페이지)
WAL_MAGIC = (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
LS_LINE = re.compile(r"^([-dlcbps][rwxsStT-]{9})\s+\S.*$")
# toybox(`-rw-rw---- 1 u0_a1 u0_a1 20480 2024-05-01 10:00 app.db`)와 구형 toolbox(링크 수 없음) `ls -l` 공통
LS_LONG = re.compile(r"^([-dlcbps][rwxsStT-]{9})\s+(?:\d+\s+)?\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+(.+)$")
CLIP_TEXT = re.compile(r"\{T:(.*?)\}", re.S)
# ClipData.Item.toShortString 항목: {T:텍스트} {H:HTML T:텍스트} {U:content://...} {U(content)}(비공개) {I:Intent}
CLIP_ITEM_RX = re.compile(r"\{([^{}]*)\}")


def _true(v: str | None) -> bool:
    return str(v).strip().lower() in ("true", "1") if v is not None else False


def _running(pid: int | None) -> str:
    return f"앱 프로세스: {'실행 중 (pid ' + str(pid) + ')' if pid else '미실행'}"


# =============================================================================
# manifest.nsc
# =============================================================================

def parse_nsc(path: str | Path) -> dict[str, Any]:
    """Network Security Config XML 분석 결과.

    cleartext: cleartextTrafficPermitted="true" 인 설정 목록, user_anchors: 비디버그 사용자 CA 신뢰,
    custom_anchors: 앱 내장 CA, pin_sets: pin-set 요약, expired/expiring: 만료·만료 임박 pin-set,
    debug_overrides/debug_user_anchor: debug-overrides 존재·사용자 CA 포함 여부, has_base: base-config 존재.
    """
    root = ET.parse(str(path)).getroot()
    out: dict[str, Any] = {"cleartext": [], "user_anchors": [], "custom_anchors": [], "pin_sets": [],
                           "expired": [], "expiring": [], "debug_overrides": False, "debug_user_anchor": False,
                           "has_base": False, "base_cleartext": None, "domain_configs": 0}
    today = date.today()

    def handle(cfg: ET.Element, label: str, in_debug: bool) -> None:
        if cfg.tag in ("base-config", "domain-config") and _true(cfg.get("cleartextTrafficPermitted")):
            out["cleartext"].append(label)
        for anchors in cfg.findall("trust-anchors"):
            for cert in anchors.findall("certificates"):
                src = cert.get("src", "")
                desc = f'{label}: certificates src="{src}"' + (" overridePins=true" if _true(cert.get("overridePins")) else "")
                if src == "user":
                    if in_debug:
                        out["debug_user_anchor"] = True
                    else:
                        out["user_anchors"].append(desc)
                elif src != "system":
                    out["custom_anchors"].append(desc)
        for pin_set in cfg.findall("pin-set"):
            exp = (pin_set.get("expiration") or "").strip()
            pins = len(pin_set.findall("pin"))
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
        handle(base, "base-config", False)
    for cfg in root.iter("domain-config"):
        out["domain_configs"] += 1
        domains = [(d.text or "").strip() + ("(+하위)" if _true(d.get("includeSubdomains")) else "")
                   for d in cfg.findall("domain")]
        handle(cfg, "domain-config[" + (", ".join(domains) or "-") + "]", False)
    debug = root.find("debug-overrides")
    if debug is not None:
        out["debug_overrides"] = True
        handle(debug, "debug-overrides", True)
    return out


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
    ev += [f'cleartextTrafficPermitted="true": {c}' for c in nsc["cleartext"]]
    ev += [f"사용자 CA 신뢰: {a}" for a in nsc["user_anchors"]]
    ev += [f"앱 내장 CA: {a}" for a in nsc["custom_anchors"]]
    ev += nsc["expired"] + nsc["expiring"]
    ev += [f"pin-set: {p}" for p in nsc["pin_sets"]] or ["pin-set 없음 → 인증서 피닝 미설정"]
    if nsc["debug_overrides"]:
        ev.append("debug-overrides 선언" + (' (certificates src="user")' if nsc["debug_user_anchor"] else "")
                  + (" → debuggable=true 빌드이므로 실제 적용됨" if info.debuggable else ""))
    if not nsc["has_base"]:
        ev.append("base-config 미선언 → 미지정 도메인은 플랫폼 기본값 적용(targetSdk 28 이상 평문 차단, 24 이상 사용자 CA 불신)")
    problems = []
    if nsc["cleartext"]:
        problems.append(f'cleartextTrafficPermitted="true" {len(nsc["cleartext"])}건')
    if nsc["user_anchors"]:
        problems.append(f"비디버그 trust-anchors 사용자 CA 신뢰 {len(nsc['user_anchors'])}건")
    if nsc["expired"]:
        problems.append(f"pin-set 만료 {len(nsc['expired'])}건")
    data = {"pin_sets": len(nsc["pin_sets"]), "cleartext": nsc["cleartext"], "user_anchors": len(nsc["user_anchors"])}
    if problems:
        return failed(", ".join(problems) + " → 평문 가로채기 또는 사용자 설치 CA 를 이용한 중간자 공격 가능", ev, **data)
    if nsc["debug_overrides"]:
        return review("debug-overrides 선언 → 디버그 빌드에서 사용자 CA 신뢰, 릴리스 빌드 제외 여부 확인", ev, **data)
    if not nsc["has_base"] and info.target_sdk is None:
        return review("base-config 미선언·targetSdk 미확인 → targetSdk 28 미만이면 NSC 에 없는 도메인은 평문 통신 허용, "
                      "apktool.yml 의 targetSdkVersion 확인", ev, **data)
    if not nsc["has_base"] and info.target_sdk < 28:
        return review("base-config 미선언·targetSdk 28 미만 → NSC 에 없는 도메인은 평문 통신 허용, 전체 도메인 정책 확인", ev, **data)
    pins = "pin-set 설정" if nsc["pin_sets"] else "pin-set 없음"
    return passed(f"평문 허용·사용자 CA 신뢰·만료 pin-set 없음({pins}) → NSC 정책 적정", ev, **data)


# =============================================================================
# manifest.fileprovider
# =============================================================================

def parse_fileprovider_paths(path: str | Path) -> list[tuple[str, str, str | None]]:
    """FileProvider 경로 XML → [(태그, name, path)]."""
    root = ET.parse(str(path)).getroot()
    entries: list[tuple[str, str, str | None]] = []
    for el in root:
        if el.tag not in FILEPROVIDER_PATH_TAGS:
            continue
        name = el.get("name") or el.get(A + "name") or ""
        p = el.get("path") if el.get("path") is not None else el.get(A + "path")
        entries.append((el.tag, name, p))
    return entries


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
        return passed("FileProvider 선언 없음 → 파일 공유 경로 노출 요인 없음",
                      [f"{info.source}: provider {total_providers}개 중 FileProvider 0개"])
    ev: list[str] = []
    fails: list[str] = []
    reviews: list[str] = []
    for c in providers:
        ev.append(f"[provider] {c.name} authorities={c.authorities or '-'} exported={str(c.exported).lower()} "
                  f"grantUriPermissions={str(c.grant_uri_permissions).lower()}")
        if c.exported:
            fails.append(f"{c.name}: exported=true → 모든 앱이 공유 경로의 파일에 접근 가능")
        ref = c.meta_data.get(FILEPROVIDER_META)
        if not ref:
            reviews.append(f"{c.name}: FILE_PROVIDER_PATHS meta-data 없음 → 경로 설정 수동 확인")
            continue
        path = find_res_xml(ctx, ref)
        if path is None:
            reviews.append(f"{c.name}: {ref} 경로 파일 미확인 → res/xml 수동 확인")
            continue
        try:
            entries = parse_fileprovider_paths(path)
        except (ET.ParseError, OSError) as e:
            return errored(f"FileProvider 경로 파일 분석 실패: {path}: {e}", ev)
        ev.append(f"경로 파일: {path} ({len(entries)}개 항목)")
        for tag, name, p in entries:
            shown = "." if p is None else p
            line = f'  <{tag} name="{name}" path="{shown}">'
            if tag == "root-path":
                fails.append(f"{c.name}: <root-path> 선언 → 기기 파일시스템 전체(/) 공유 가능")
                line += " → 전체 파일시스템"
            elif shown.strip() in (".", "", "/", "./"):
                reviews.append(f'{c.name}: <{tag} path="{shown}"> → 디렉터리 전체 공유, 범위 축소 여부 확인')
                line += " → 광범위"
            ev.append(line)
    ev += fails + reviews
    if fails:
        return failed(f"FileProvider 위험 설정 {len(fails)}건 → 내부 파일 또는 전체 파일시스템이 content URI 로 외부 노출 가능", ev,
                      providers=[c.name for c in providers])
    if reviews:
        return review(f"FileProvider 광범위 경로 {len(reviews)}건 → 공유 범위 축소 필요 여부 확인", ev,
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


def db_candidates(listing: str) -> list[str]:
    return [name for name, _ in db_entries(listing)]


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


def wal_frames_text(wal: bytes) -> str:
    """WAL 파일 바이트에서 헤더(32바이트)를 제외한 프레임(페이지 내용)의 평문 문자열."""
    return printable_text(wal[WAL_HEADER:]) if len(wal) > WAL_HEADER else ""


def printable_text(data: bytes) -> str:
    """바이너리에서 사람이 읽는 문자열만 남김 (비출력 바이트는 줄바꿈으로 치환)."""
    text = data.decode("utf-8", errors="ignore")
    return re.sub(r"[^\x20-\x7e -￿\n]+", "\n", text)


def is_sensitive_column(name: str) -> bool:
    """컬럼명을 토큰으로 나누어 민감 여부 판정 (checks.adb.sensitive_name: pin_code, userPin, password_hash 는 민감,
    account_id, fcm_token, map_pin, display_name 은 비민감)."""
    return sensitive_name(name) is not None


def sensitive_tables(text: str) -> list[tuple[str, list[str]]]:
    """CREATE TABLE 문에서 민감 컬럼명을 가진 테이블 추출."""
    found: list[tuple[str, list[str]]] = []
    for m in re.finditer(r"CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s*\(", text, re.I):
        start = m.end()
        depth = 1
        i = start
        while i < len(text) and depth:
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        body = text[start:i - 1]
        cols: list[str] = []
        for part in body.split(","):
            tokens = part.strip().split()
            if not tokens:
                continue
            name = tokens[0].strip('`"[]')
            if name.upper() in ("PRIMARY", "UNIQUE", "FOREIGN", "CONSTRAINT", "CHECK"):
                continue
            if is_sensitive_column(name) and name not in cols:
                cols.append(name)
        if cols:
            found.append((m.group(1), cols))
    return found


@register("adb.sqlite_scan", "앱 SQLite DB 파일 바이트 스캔 (민감 패턴·민감 컬럼, WAL 포함)", ("android",))
@_safe
def adb_sqlite_scan(ctx: CheckContext, params: dict) -> Any:
    """params: patterns, max_bytes(5 MB), include_wal(기본 true: `<db>-wal` 의 프레임을 함께 스캔).

    exec-out 은 종료 코드를 전달하지 않으므로 읽은 바이트가 오류 문구(Permission denied, su -c 이중 인용 등)이면 읽기 실패로
    기록해 error/review 로 낮추고, SQLite 헤더가 없는 파일은 양호가 아니라 review(SQLCipher 여부·형식 수동 확인)로 돌려준다.
    """
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    max_bytes = int(params.get("max_bytes", 5 * 1024 * 1024))
    include_wal = _param_bool(params.get("include_wal"), True)
    user, user_note = resolve_user(ctx, adb)
    listing, how = run_in_data_dir(adb, pkg, "ls -l databases 2>/dev/null", user=user)
    if listing is None:
        return review(f"앱 데이터 디렉터리 접근 불가({how}) → 루팅 기기 또는 debuggable 빌드에서 databases/*.db 수동 확인")
    entries = db_entries(listing)
    names = [n for n, _ in entries]
    access_line = f"접근 방식: {how}, Android 사용자 {user_note}"
    if not names:
        return passed("databases 디렉터리에 DB 파일 없음 → SQLite 평문 저장 대상 없음",
                      [access_line, "DB 목록: 없음"], databases=[], user=user)
    wals = wal_files(listing) if include_wal else {}
    ev = [access_line, f"DB 파일: {', '.join(names[:10])}" + (f" 외 {len(names) - 10}개" if len(names) > 10 else "")
          + (f" (WAL {len(wals)}개 포함 스캔)" if wals else "")]
    hits_total = 0
    non_sqlite = 0
    read_failed = 0
    failure_reasons: list[str] = []
    scanned = entries[:10]
    for name, size in scanned:
        rel = f"databases/{name}"
        try:
            # 기기 측 head -c 로 max_bytes 까지만 전송 (대용량 캐시 DB 를 매 주기 전부 끌어오지 않음)
            data = read_data_file(adb, pkg, how, rel, max_bytes=max_bytes, user=user)
        except AdbError as e:
            ev.append(f"{name}: 읽기 실패 ({str(e)[:80]})")
            read_failed += 1
            failure_reasons.append(str(e)[:80])
            continue
        failure = read_failure_text(data)
        if failure:
            ev.append(f"{name}: 읽기 실패 (기기 응답: {failure})")
            read_failed += 1
            failure_reasons.append(failure)
            continue
        truncated = (size is not None and size > max_bytes) or len(data) > max_bytes
        data = data[:max_bytes]
        shown_size = size if size is not None else len(data)
        if not data:
            ev.append(f"{name}: 0 bytes")
            continue
        if not data.startswith(SQLITE_MAGIC):
            non_sqlite += 1
            ev.append(f"{name}: {shown_size} bytes, SQLite 헤더 없음 → SQLCipher 암호화 또는 비 SQLite 형식(Realm·JSON 등) 추정")
            continue
        text = printable_text(data)
        wal_note = ""
        wal_name = f"{name}-wal"
        if wal_name in wals:
            try:
                wal = read_data_file(adb, pkg, how, f"databases/{wal_name}", max_bytes=max_bytes, user=user)
            except AdbError as e:
                wal, wal_note = b"", f", wal 읽기 실패({str(e)[:60]})"
            else:
                wal_failure = read_failure_text(wal)
                if wal_failure:
                    wal, wal_note = b"", f", wal 읽기 실패({wal_failure[:60]})"
            if wal:
                frames = wal_frames_text(wal[:max_bytes])
                if frames.strip():
                    text += "\n" + frames
                wal_note = f", wal 포함({wals[wal_name] if wals[wal_name] is not None else len(wal)} bytes" \
                           + ("" if wal[:4] in WAL_MAGIC else ", WAL 매직 없음") + ")"
        tables = sensitive_tables(text)
        # 레코드 바이트의 인접 컬럼(비밀번호 등)이 증적에 남지 않도록 일치 구간만 기록 (context=0)
        hits = scan_sensitive(text, params.get("patterns"), max_hits=20, context=0)
        ev.append(f"{name}: {shown_size} bytes{f' (max_bytes 초과분 제외, 앞 {len(data)} bytes 스캔)' if truncated else ''}, "
                  f"SQLite 3 형식{wal_note}, 민감 패턴 {len(hits)}건, 민감 컬럼 테이블 {len(tables)}개")
        ev += [f"  CREATE TABLE {t}: 민감 컬럼 {', '.join(cols)}" for t, cols in tables]
        ev += [f"  {h}" for h in hits]
        hits_total += len(hits) + len(tables)
    data_out = {"databases": names, "user": user, "read_failed": read_failed, "non_sqlite": non_sqlite,
                "wal": sorted(wals)}
    if hits_total:
        return failed(f"SQLite DB 에 평문 민감 데이터 추정 {hits_total}건 → 기기 접근 시 자격증명·개인정보 직접 노출", ev,
                      hits=hits_total, **data_out)
    if read_failed:
        reason = failure_reasons[0] if failure_reasons else "exec-out 오류"
        if read_failed == len(scanned):
            return errored(f"DB 파일 {read_failed}개 모두 읽기 실패({reason}) → 접근 방식({how})의 exec-out 읽기 명령·권한 확인",
                           ev, hits=0, **data_out)
        return review(f"DB 파일 {read_failed}개 읽기 실패({reason}), 나머지 {len(scanned) - read_failed}개 민감 패턴 없음 → "
                      "읽기 실패 파일 수동 확인", ev, hits=0, **data_out)
    if non_sqlite:
        return review(f"DB 파일 {non_sqlite}개가 비 SQLite 형식 → SQLCipher 여부·파일 형식 수동 확인", ev, hits=0, **data_out)
    return passed("SQLite DB 에서 민감 패턴·민감 컬럼 없음 → 평문 민감 데이터 미확인" + (" (WAL 포함)" if wals else ""), ev,
                  hits=0, **data_out)


# =============================================================================
# adb.file_permissions
# =============================================================================

def parse_ls_entries(text: str) -> list[tuple[str, str]]:
    """ls -l / ls -lR / find -exec ls -l 출력 → [(권한 문자열, 경로)]."""
    current = ""
    entries: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line:
            continue
        if line.endswith(":") and not LS_LINE.match(line):
            current = line[:-1].rstrip("/")
            continue
        m = LS_LINE.match(line)
        if not m:
            continue
        perms = m.group(1)
        name = line.split()[-1]
        if name in (".", ".."):
            continue
        if current and not name.startswith(("./", "/")):
            name = f"{current}/{name}"
        entries.append((perms, name))
    return entries


def world_accessible(perms: str) -> tuple[bool, bool]:
    return perms[7] == "r", perms[8] == "w"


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


@register("adb.file_permissions", "앱 데이터 디렉터리 world-readable/writable 파일과 외부 저장소 앱 파일", ("android",))
@_safe
def adb_file_permissions(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    user, user_note = resolve_user(ctx, adb)
    # 외부 저장소 앱 파일 목록 (권한 불필요). stderr 를 남겨 "디렉터리 없음" 과 "조회 실패" 를 구분한다.
    ext_cmd = "ls -la " + " ".join(d.format(root=external_dir(user), pkg=shell_quote(pkg)) for d in EXTERNAL_DIRS)
    external: list[str] = []
    try:
        ext_out = adb.shell(ext_cmd)
        for perms, name in parse_ls_entries(ext_out):
            if perms[0] == "-":
                external.append(name)
    except AdbError as e:
        external_note = external_failure_note(str(e))
    else:
        external_note = f"외부 저장소 앱 파일 {len(external)}개" + (": " + ", ".join(external[:8]) if external else "")

    out, how = run_in_data_dir(adb, pkg, FIND_WORLD_SCRIPT, user=user)
    if out is None:
        return review(f"앱 데이터 디렉터리 접근 불가({how}) → 루팅 기기에서 ls -lR /data/user/{user}/{pkg} 수동 확인",
                      [external_note], external=external)
    found_part, _, dirs_part = out.partition(DIRS_MARK)
    entries = parse_ls_entries(found_part)
    if not entries and found_part.strip():
        # find 가 ls -l 형식을 내지 못한 경우(toybox 미지원 등) 경로만 보고
        entries = [("?---------", line.strip()) for line in found_part.splitlines() if line.strip()]
    if not entries:
        # find -perm 미지원 환경 대비: ls -lR 로 재확인
        out2, _ = run_in_data_dir(adb, pkg, "ls -lR . 2>/dev/null", user=user)
        if out2:
            entries = [(p, n) for p, n in parse_ls_entries(out2) if p[0] == "-"]
    world: list[str] = []
    for perms, name in entries:
        if perms.startswith("?"):
            world.append(f"{name} (find -perm 검출)")
            continue
        readable, writable = world_accessible(perms)
        if readable or writable:
            tag = "world-readable" + ("/writable" if writable else "") if readable else "world-writable"
            world.append(f"{perms} {name} ({tag})")
    dir_lines = [f"{p} {n}" for p, n in parse_ls_entries(dirs_part)]
    ev = ([f"접근 방식: {how}, Android 사용자 {user_note}"] + [f"디렉터리: {d}" for d in dir_lines]
          + [f"파일: {w}" for w in world] + [external_note])
    if world:
        return failed(f"앱 데이터 디렉터리에 world-readable/writable 파일 {len(world)}개 → 다른 앱이 내부 데이터 읽기·변조 가능", ev,
                      world=world, external=external, user=user)
    if external:
        return review(f"내부 파일 권한 적정, 외부 저장소 앱 파일 {len(external)}개 → 외부 저장소 파일의 민감 데이터 포함 여부 확인", ev,
                      world=[], external=external, user=user)
    return passed("world-readable/writable 파일 없음, 외부 저장소 앱 파일 없음 → 파일 권한에 의한 노출 없음", ev,
                  world=[], external=[], user=user)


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
    found = [] if redacted else scan_sensitive("\n".join(texts) if texts else out, params.get("patterns"), max_hits=10)
    # 같은 클립 내용이 유지되는 동안은 재집계하지 않음 (내용 해시가 바뀐 경우에만 새 노출로 계산). HTML·URI 항목과 소유 패키지도 포함
    owner = re.search(r"mPrimaryClipPackage=(\S+)", out) or re.search(r"mPrimaryClipUid=(\S+)", out)
    key_src = "\n".join(f"{k}:{v}" for k, v in items) + (f"\n{owner.group(1)}" if owner else "")
    clip_key = hashlib.sha1(key_src.encode("utf-8", "replace")).hexdigest() if items else ""
    changed = clip_key != ctx.state.get("last_clip")
    ctx.state["last_clip"] = clip_key
    hits = found if changed else []
    polls = ctx.state.get("polls", 0) + 1
    ctx.state["polls"] = polls
    total = ctx.state.get("total_hits", 0) + len(hits)
    ctx.state["total_hits"] = total
    recent = (ctx.state.get("recent", []) + [f"{datetime.now().strftime('%H:%M:%S')} {h}" for h in hits])[-int(params.get("keep", 20)):]
    ctx.state["recent"] = recent
    label = re.search(r'ClipData \{ [^"{}]*"([^"]*)"', out)
    if redacted:
        current = f"텍스트 {texts[0]}자 (내용 비공개: Android 12 이상 dumpsys 길이 치환)"
    elif texts:
        current = mask(texts[0])
    elif non_text:
        current = "텍스트 항목 없음 (" + ", ".join(f"{k}:{len(v)}자" for k, v in non_text) + ")"
    else:
        current = "(비어 있음)"
    repeat = " (직전 조회와 동일한 내용, 재집계 제외)" if found and not changed else ""
    ev = [since, f"현재 클립보드: {current}" + (f" (label={label.group(1)})" if label else "")
          + (f" (소유 {owner.group(1)})" if owner else ""),
          f"누적 탐지 {total}건 (이번 {len(hits)}건), 조회 {polls}회{repeat}"] + recent
    if non_text and not redacted:
        ev.append("텍스트 외 항목: " + ", ".join(f"{k}:{mask(v) if v else '-'}" for k, v in non_text))
    data = {"new": len(hits), "total": total, "redacted": redacted, "items": [k for k, _ in items]}
    if total:
        return failed(f"클립보드에 민감정보 추정 문자열 노출 {total}건 → 다른 앱의 클립보드 읽기로 유출 가능", ev, **data)
    if redacted:
        return review(f"클립보드 내용이 길이로 치환됨(T:{texts[0]}, Android 12 이상 dumpsys 비공개) → Frida 로 "
                      "ClipboardManager.setPrimaryClip 후킹 또는 기기에서 직접 확인", ev, **data)
    if not texts and non_text:
        return review("클립보드에 텍스트 외 항목(HTML·URI·Intent)만 존재 → 항목 내용의 민감정보 포함 여부 직접 확인", ev, **data)
    if not texts:
        return passed("클립보드 비어 있음 → 노출 없음", ev, **data)
    return passed("클립보드 텍스트에 민감 패턴 없음 → 현재 노출 없음", ev, **data)


# =============================================================================
# adb.screenshot
# =============================================================================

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
                   or ("inaccessible" in l.lower()) for l in lines)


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
