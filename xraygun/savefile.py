"""점검자의 기록이 든 파일(상태 파일, 캡처 세션 목록)을 잃지 않고 읽는 보조 함수. 엔진과 트래픽 저장소가 함께 쓴다.

읽지 못한 파일을 빈 것으로 보고 시작하면 다음 저장이 그 기록을 덮어쓴다. 다른 프로그램이 잠근 파일은 잠시 기다려 다시 읽고(retry_io), 끝내 읽지 못하면
시작을 중단하며(StateFileError), 손상된 파일은 사본을 남긴 뒤에만 새로 쓴다(keep_copy)."""
from __future__ import annotations

import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

RETRY_DELAYS = (0.1, 0.2, 0.4, 0.8, 1.0)       # 읽기 재시도 간격(초), 합계 2.5초 (백신·편집기·동기화 프로그램의 짧은 잠금)
REPLACE_DELAYS = (0.02, 0.05, 0.1, 0.2, 0.4)       # 바꾸기 재시도 간격(초), 합계 0.77초
CLOSE_AND_RESTART = "이 파일을 연 프로그램(편집기, 백신, 동기화)을 닫고 읽기 권한 확인 후 다시 시작"


class StateFileError(RuntimeError):
    """저장된 기록을 지키려고 시작을 중단한 사유 한 줄. serve·start 는 이 문구만 출력하고 종료 코드 1 로 끝난다."""


def retry_io(action: Callable[[], Any]) -> Any:
    """action 을 RETRY_DELAYS 간격으로 다시 시도한다. 없는 파일은 바로 FileNotFoundError."""
    for delay in RETRY_DELAYS:
        try:
            return action()
        except FileNotFoundError:
            raise
        except OSError:
            time.sleep(delay)
    return action()


def replace(new: Path, path: Path) -> None:
    """다 쓴 새 파일을 제자리로 옮긴다. Windows 는 다른 프로그램(백신, 화면)이 둘 중 하나를 읽는 동안 권한 오류로 거절하므로 잠시 기다려 다시 한다."""
    for delay in REPLACE_DELAYS if os.name == "nt" else ():
        try:
            os.replace(new, path)
            return
        except PermissionError:
            time.sleep(delay)
    os.replace(new, path)


def reason(e: Exception, path: Path | None = None) -> str:
    """저장·읽기 오류의 사유. path 가 아닌 파일의 오류면 그 이름을 앞에 적는다."""
    if not isinstance(e, OSError):
        return f"{type(e).__name__}: {e}"
    text = "다른 프로그램이 사용 중이거나 권한 없음" if isinstance(e, PermissionError) else e.strerror or type(e).__name__
    name = e.filename2 or e.filename                     # 교체(replace) 오류는 대상이 filename2
    return text if not name or Path(name) == path else f"{Path(name).name}: {text}"


def refusal(what: str, path: Path, e: OSError, todo: str = CLOSE_AND_RESTART) -> StateFileError:
    return StateFileError(f"{what}: {path} ({reason(e, path)}) → {todo} (저장된 기록을 덮어쓰지 않도록 시작 중단)")


def keep_copy(path: Path, content: bytes, when: float | None = None) -> Path:
    """손상된 파일의 내용을 <파일>.<시각>.bak 으로 남긴다 → 사본 경로. 이미 있는 이름에는 쓰지 않아 이전 사본이 남고, 같은 내용의 사본이 있으면 새로
    만들지 않는다."""
    for old in path.parent.iterdir():
        if (old.name.startswith(f"{path.name}.") and old.suffix == ".bak" and old.name != f"{path.name}.bak"
                and old.stat().st_size == len(content) and old.read_bytes() == content):
            return old
    stamp, n = datetime.fromtimestamp(time.time() if when is None else when).strftime("%Y%m%d-%H%M%S"), 1
    while True:
        copy = path.with_name(f"{path.name}.{stamp}{f'-{n}' if n > 1 else ''}.bak")
        try:
            out = open(copy, "xb")
        except FileExistsError:
            n += 1
            continue
        try:
            with out:
                out.write(content)
        except OSError:
            copy.unlink(missing_ok=True)                 # 디스크 공간 부족 등으로 잘린 사본
            raise
        return copy
