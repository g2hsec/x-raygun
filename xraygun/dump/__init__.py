"""앱 데이터·메모리 덤프 (`xraygun dump`).

- store: 덤프 디렉터리(evidence_dir/dump/<시각>_<종류>/)와 목록(manifest.json)
- session: 앱 프로세스에 읽기 전용 스크립트(agent.js)를 넣고 rpc 로 부르는 Frida 세션
- appfiles: 앱 파일 (Android 는 adb tar, iOS 는 앱 프로세스 안에서 읽기)
- memory: 메모리 검색·저장, DEX·모듈 저장, Keychain 조회
- runner: 종류별 실행 순서와 오류 처리 (CLI 가 부르는 진입점)
- service: 대시보드의 덤프 실행·중단과 지난 덤프 목록
- images: DEX 헤더 복구, Mach-O 복호화 결과 조립 (기기 없이 동작하는 함수)
"""
from .store import DumpError, DumpStore

__all__ = ["DumpError", "DumpStore"]
