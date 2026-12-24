"""`python -m xraygun ...` 진입점: 콘솔 스크립트 `xraygun` 과 같은 동작.

Windows 에서 venv 의 Scripts 디렉터리가 PATH 에 없을 때의 대체 실행 방법 (`py -m xraygun --version`).
"""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
