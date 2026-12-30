"""후킹과 트래픽 화면에 보이는 한국어 이름: 내장 스크립트, 이벤트 태그, 통신 기록의 표시.

이름이 없는 스크립트나 태그(프로젝트에서 추가한 것)는 원래 이름을 그대로 보인다. 색은 태그 하나만으로 말할 수 있는 만큼만 준다:
붉은색은 그 자체로 약한 설정, 주황색은 내용을 확인할 것, 녹색은 보호 기능이 동작한 기록, 색 없음은 사실의 기록이다.
항목의 판정은 점검이 하고, 여기의 색은 판정이 아니다.
"""
from __future__ import annotations

from typing import Any, Iterable

from rich.cells import cell_len

from .theme import FAIL, INK2, PASS, REVIEW

SCRIPTS: dict[str, str] = {
    "accessibility": "접근성 보호 설정", "background_snapshot": "앱 전환 화면 가림", "backup_eligible": "백업에 들어가는 파일", "biometric": "지문, 얼굴 인증",
    "clipboard": "클립보드 복사", "crypto_params": "암호화 방식과 키", "custom_demo": "직접 추가한 스크립트", "debugger_detection": "디버거 탐지",
    "deeplink": "링크로 열린 화면", "emulator_detection": "가상 휴대폰 탐지", "enforced_update": "강제 업데이트", "entitlement_apis": "앱 권한 기능 사용",
    "external_storage": "외부 저장소에 쓴 파일", "file_protection": "파일 보호 등급", "hook_detection_probe": "후킹 탐지 시험", "identifiers": "기기 식별자 읽기",
    "implicit_intents": "다른 앱에 보낸 요청", "intent_results": "다른 앱에서 받은 결과", "jailbreak_detection": "탈옥 탐지", "keychain_access": "키체인 저장과 읽기",
    "logging": "로그 출력", "network_apis": "네트워크 접속", "notifications": "알림 표시", "pasteboard": "클립보드 복사", "permissions": "권한 요청",
    "pinning_observe": "인증서 고정", "protected_resources": "보호된 정보 접근", "random": "난수 생성", "root_detection": "루팅 탐지", "screen_lock": "화면 잠금 확인",
    "screenshot_flags": "화면 캡처 차단", "sdk_data": "외부 SDK로 보낸 값", "storage_writes": "저장소에 쓴 값", "strictmode": "개발용 검사 설정", "text_fields": "입력칸 설정",
    "trust_eval": "서버 인증서 검사", "virtual_device": "가상 기기 탐지", "webview_bridge": "웹 화면 연결 기능", "webview_cleanup": "웹 화면 데이터 삭제",
    "webview_debug": "웹 화면 디버그", "webview_file_access": "웹 화면의 파일 접근", "webview_settings": "웹 화면 설정", "webview_urlloading": "웹 화면에서 연 주소",
}

WEAK: dict[str, str] = {
    "plaintext-sensitive": "민감한 값 평문 저장", "cleartext": "평문 통신", "accept-all": "모든 인증서 허용", "hostname-verifier-true": "서버 이름 검사 안 함",
    "proceed": "인증서 오류 무시", "validation-off": "인증서 검사 끔", "broken-alg": "취약한 암호 방식", "ecb": "ECB 방식", "ecb-default": "ECB 방식(기본값)",
    "weak-tls": "지원 끝난 TLS", "iv-null": "비어 있는 초기값", "iv-fixed": "고정된 초기값", "iv-reuse": "초기값 재사용", "universal-access": "모든 출처 접근 허용",
    "always": "잠금 중에도 읽힘", "debug-enabled": "디버그 켜짐", "id-number": "주민·카드번호",
}
CHECK: dict[str, str] = {
    "sensitive": "민감한 값", "marker": "등록한 시험 값", "pii-pattern": "개인정보", "pii-candidate": "개인정보로 보이는 값", "plaintext": "평문 저장",
    "custom-tm": "직접 만든 인증서 검사", "custom-anchor": "직접 지정한 인증 기관", "plain-socket": "암호화 없는 소켓", "plain-tcp-80": "80번 포트 연결",
    "raw-key": "코드에서 만든 키", "weak-hash": "약한 해시", "low-rounds": "적은 반복 횟수", "insecure-random": "예측 가능한 난수", "key-multiuse": "키 하나를 여러 용도로 사용",
    "hardware-id": "기기 고유 번호", "advertising-id": "광고 ID", "lat-ignored": "광고 추적 제한 무시", "install-id": "설치 식별자", "account": "계정 정보",
    "js-on": "스크립트 실행 허용", "file-access": "파일 접근 허용", "file-url-access": "파일 주소 접근 허용", "content-access": "콘텐츠 접근 허용",
    "file-access-combo": "파일 출처 제한 해제와 스크립트 함께 허용", "content-access-combo": "콘텐츠 접근과 출처 제한 해제 함께 허용", "broad-read-access": "넓은 읽기 범위",
    "universal-relaxed": "출처 제한 완화", "verbose": "상세 로그", "event-bound": "결과만 확인하는 인증", "no-cryptoobject": "키와 묶이지 않은 인증",
    "not-this-device-only": "다른 기기로 옮겨짐", "synchronizable": "iCloud로 동기화", "protection-none": "파일 보호 없음", "backup-sensitive": "백업에 남는 민감한 값",
    "mutable-pi": "바꿀 수 있는 PendingIntent", "sensitive-extra": "요청에 실린 민감한 값", "path-separator": "파일 이름의 경로 문자", "dotdot": "상위 폴더 경로",
    "unvalidated": "주소 검사 안 보임", "unmasked": "가리지 않은 입력칸", "sensitive-field-unmasked": "가리지 않은 민감 입력칸", "secure-cleared": "화면 캡처 차단 해제",
    "contact-or-code": "연락처나 숫자뿐인 값", "personal-field": "개인정보 입력칸", "one-time-code": "인증번호 입력칸", "sensitive-view-not-protected": "접근성 서비스가 읽는 비밀번호", "sensitive-view-unconfirmed": "접근성 보호 확인할 화면 요소",
    "external-sensitive": "공용 공간의 민감한 값", "purpose-key-missing": "사용 목적 설명 없음", "fallback-passcode": "비밀번호로 대체 가능", "device-credential": "기기 잠금으로 대체 가능",
}
SAFE: dict[str, str] = {
    "pin-ok": "인증서 고정 통과", "pin-config": "인증서 고정 설정", "pin-fail": "고정된 인증서와 다름", "manual-pin-compare": "직접 비교하는 인증서 고정",
    "encrypted-prefs": "암호화한 설정", "encrypted-store": "암호화한 저장", "is-sensitive-flag": "민감 표시", "local-only": "이 기기에서만", "expires": "시간이 지나면 삭제",
    "this-device-only": "이 기기에만 보관", "secure-enclave": "보안 칩에 보관", "user-presence": "본인 확인 필요", "keychain-bound": "키체인에 묶인 인증",
    "cryptoobject": "키와 묶인 인증", "secure-random": "안전한 난수", "secure-set": "화면 캡처 차단", "overlay-protection": "겹친 화면 차단", "cover-added": "앱 전환 화면 가림",
    "validated": "주소 검사 있음", "excluded": "백업에서 뺌", "private-visibility": "잠금 화면에서 가림", "fallback-title-empty": "비밀번호 대체 단추 숨김",
}
FACT: dict[str, str] = {
    "prefs-write": "설정 저장", "sqlite-write": "DB 저장", "file-create": "파일 만듦", "file-write": "파일 저장", "userdefaults": "설정 저장", "coredata": "DB 저장",
    "clipboard": "클립보드", "pasteboard": "클립보드", "general": "공용 클립보드", "named": "이름 붙인 클립보드", "keychain": "키체인", "keystore-param": "키 저장소 조건",
    "cipher": "암호 방식", "crypto-op": "암호화", "encoding-op": "인코딩", "iv-seen": "초기값", "url": "접속 주소", "connect": "연결", "auth-header": "인증 헤더",
    "trust-eval": "인증서 검사", "log": "로그", "os-log": "시스템 로그", "sdk-call": "외부 SDK", "sdk-caller": "외부 SDK가 부름", "webview-setting": "웹 화면 설정",
    "file-load": "앱 안의 파일 열기", "content-load": "여는 주소", "bridge": "웹 화면 연결", "storage-on": "웹 저장소 사용", "cleanup": "데이터 삭제",
    "root-check": "루팅 검사", "root-check-file": "파일로 검사", "root-check-exec": "명령으로 검사", "root-check-prop": "시스템 속성으로 검사",
    "root-check-package": "설치된 앱으로 검사", "root-check-native": "네이티브 코드로 검사", "jb-check": "탈옥 검사", "jb-check-file": "파일로 검사",
    "jb-check-symlink": "바로가기로 검사", "jb-check-url": "앱 주소로 검사", "jb-check-fork": "프로세스 생성으로 검사", "jb-check-write": "쓰기로 검사",
    "jb-check-dyld": "라이브러리로 검사", "frida-port-check": "후킹 도구 포트 검사", "emu-check": "가상 휴대폰 검사", "dbg-check": "디버거 검사", "vd-check": "가상 기기 검사",
    "biometric": "생체 인증", "permission-request": "권한 요청", "deeplink": "받은 링크", "implicit": "받을 앱을 정하지 않은 요청", "input-type": "입력칸 종류",
    "external": "외부 저장소", "app-specific": "앱 전용 폴더", "shared": "공용 폴더", "hierarchy": "화면 구성", "strictmode": "개발용 검사", "idfa": "광고 ID", "idfv": "제공사 식별자",
}
TONES: tuple[tuple[dict[str, str], str], ...] = ((WEAK, FAIL), (CHECK, REVIEW), (SAFE, PASS), (FACT, INK2))

# 통신 기록의 표시: 이름, 색, 뜻
FLOWS: dict[str, tuple[str, str, str]] = {
    "cleartext": ("평문 통신", FAIL, "암호화하지 않은 통신이라 같은 망에서 내용을 볼 수 있음"),
    "ws_cleartext": ("평문 통신", FAIL, "암호화하지 않은 WebSocket 연결"),
    "tls_legacy": ("옛 TLS", FAIL, "지원이 끝난 암호화 버전"),
    "weak_cipher": ("약한 암호", FAIL, "안전하지 않은 암호 방식으로 연결"),
    "token_in_url": ("주소에 토큰", FAIL, "서버와 프록시의 접속 기록에 토큰이 남음"),
    "basic_auth": ("Basic 인증", FAIL, "아이디와 비밀번호가 요청마다 되돌릴 수 있는 형태로 실림"),
    "jwt_alg_none": ("서명 없는 토큰", FAIL, "토큰 내용을 바꿔도 서명으로 알 수 없음 (alg=none)"),
    "pii": ("개인정보", REVIEW, "주소, 헤더, 본문에서 개인정보나 비밀값 형식을 찾음"),
    "marker": ("등록한 시험 값", REVIEW, "점검용으로 등록한 값이 통신에 실림"),
    "third_party": ("외부 SDK", REVIEW, "앱 회사가 아닌 외부 서비스로 보낸 통신"),
    "plaintext_json": ("응답에 개인정보 항목", REVIEW, "JSON 응답에 이름, 전화번호 같은 개인정보 항목이 있음"),
    "consent_before": ("동의 전 전송", REVIEW, "동의 표식보다 먼저 보낸 통신"),
    "handshake_failed": ("연결 실패", REVIEW, "앱이 프록시 인증서를 거부했거나 암호화 연결이 맺어지지 않음"),
    "ip_literal": ("IP 직접 접속", REVIEW, "주소 이름 없이 IP로 접속해 어디인지 확인 필요"),
    "cookie_insecure": ("쿠키 Secure 없음", REVIEW, "평문 연결에도 쿠키가 실릴 수 있음"),
    "cookie_nohttponly": ("쿠키 HttpOnly 없음", REVIEW, "웹 화면의 스크립트가 쿠키를 읽을 수 있음"),
    "cookie_nosamesite": ("쿠키 SameSite 없음", REVIEW, "다른 사이트에서 시작한 요청에도 쿠키가 실릴 수 있음"),
    "no_store_missing": ("캐시 제한 없음", REVIEW, "민감한 응답이 기기에 캐시로 남을 수 있음 (Cache-Control: no-store 없음)"),
    "jwt_no_exp": ("만료 없는 토큰", REVIEW, "새어 나간 토큰을 계속 쓸 수 있음"),
    "jwt": ("JWT", INK2, "토큰 내용은 아래에 풀어 적음"),
    "decrypted": ("내용 확인됨", INK2, "프록시가 암호화를 풀어 내용을 기록함"),
    "version_check": ("버전 확인", INK2, "앱 버전과 업데이트 정보를 서버와 주고받음"),
}


def script_name(name: Any) -> str:
    """스크립트의 한국어 이름. 목록에 없으면 원래 이름."""
    text = str(name or "")
    return SCRIPTS.get(text.removesuffix("_android").removesuffix("_ios"), text)


def hook_tag(tag: Any) -> tuple[str, str]:
    """후킹 이벤트 태그의 이름과 색."""
    text = str(tag)
    return next(((names[text], tone) for names, tone in TONES if text in names), (text, INK2))


# 좁은 열에 넣을 짧은 이름. 온전한 이름은 호출 내용에 적힌다
BRIEF: dict[str, str] = {
    "민감한 값 평문 저장": "민감 값 평문", "서버 이름 검사 안 함": "서버 이름 무시", "모든 출처 접근 허용": "모든 출처 허용", "개인정보로 보이는 값": "개인정보 의심",
    "직접 만든 인증서 검사": "자체 인증서 검사", "직접 지정한 인증 기관": "자체 인증 기관", "키 하나를 여러 용도로 사용": "여러 용도의 키", "광고 추적 제한 무시": "추적 제한 무시",
    "스크립트 실행 허용": "스크립트 허용", "파일 주소 접근 허용": "파일 주소 허용", "파일 출처 제한 해제와 스크립트 함께 허용": "파일 출처 해제", "콘텐츠 접근과 출처 제한 해제 함께 허용": "콘텐츠 출처 해제",
    "결과만 확인하는 인증": "결과만 보는 인증", "키와 묶이지 않은 인증": "키 없는 인증", "다른 기기로 옮겨짐": "기기 이전 가능", "백업에 남는 민감한 값": "백업에 민감 값",
    "바꿀 수 있는 PendingIntent": "PendingIntent", "요청에 실린 민감한 값": "요청에 민감 값", "파일 이름의 경로 문자": "경로 문자", "주소 검사 안 보임": "검사 안 보임",
    "가리지 않은 입력칸": "안 가린 입력칸", "가리지 않은 민감 입력칸": "안 가린 입력칸", "화면 캡처 차단 해제": "캡처 차단 해제", "공용 공간의 민감한 값": "공용에 민감 값",
    "사용 목적 설명 없음": "사용 목적 없음", "비밀번호로 대체 가능": "비밀번호 대체", "기기 잠금으로 대체 가능": "기기 잠금 대체", "고정된 인증서와 다름": "고정 값과 다름",
    "직접 비교하는 인증서 고정": "직접 인증서 고정", "시간이 지나면 삭제": "시간 뒤 삭제", "키체인에 묶인 인증": "키체인 인증", "앱 전환 화면 가림": "전환 화면 가림",
    "잠금 화면에서 가림": "잠금 화면 가림", "비밀번호 대체 단추 숨김": "대체 단추 숨김", "이름 붙인 클립보드": "전용 클립보드", "앱 안의 파일 열기": "앱 파일 열기",
    "시스템 속성으로 검사": "속성으로 검사", "설치된 앱으로 검사": "설치 앱 검사", "네이티브 코드로 검사": "네이티브 검사", "프로세스 생성으로 검사": "프로세스 검사",
    "라이브러리로 검사": "라이브러리 검사", "후킹 도구 포트 검사": "후킹 포트 검사", "받을 앱을 정하지 않은 요청": "받을 앱 미지정",
    "연락처나 숫자뿐인 값": "연락처나 숫자", "접근성 서비스가 읽는 비밀번호": "읽히는 비밀번호", "접근성 보호 확인할 화면 요소": "접근성 확인 요소",
}


def brief(name: str, w: int) -> str:
    """폭 w 에 다 들어가지 않는 태그 이름은 짧은 이름으로."""
    return name if cell_len(name) <= w else BRIEF.get(name, name)


def hook_tags(tags: Iterable[Any]) -> list[tuple[str, str]]:
    """먼저 볼 태그부터 (이름, 색). 이름이 같은 태그는 한 번만."""
    rank = [tone for _, tone in TONES]
    return sorted(dict.fromkeys(map(hook_tag, tags)), key=lambda x: rank.index(x[1]))


def flow_tag(tag: Any) -> tuple[str, str, str]:
    """통신 기록 표시의 이름, 색, 뜻."""
    return FLOWS.get(str(tag), (str(tag), INK2, ""))


def flow_tags(tags: Iterable[Any]) -> list[tuple[str, str, str]]:
    rank, seen = (FAIL, REVIEW, INK2), {}
    for x in map(flow_tag, tags):
        seen.setdefault(x[0], x)
    return sorted(seen.values(), key=lambda x: rank.index(x[1]))
