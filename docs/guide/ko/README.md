# 가이드

[English](../en/README.md) | 한국어

x-raygun 을 설치하고, 앱을 점검하고, 결과를 보고서로 정리하는 방법을 장별로 설명한다. 도구의 소개와 빠른 시작은 [README](../../../README.md)에 있다.

처음이면 [설치](install.md), [기기 준비](devices.md), [설정 파일](configuration.md), [점검 순서와 화면](usage.md)을 차례로 읽는다. 기기가 없으면 `xraygun serve --demo android` 로 시뮬레이션 화면을 먼저 볼 수 있다.

## 시작하기

| 장 | 내용 |
|---|---|
| [설치](install.md) | 도구와 외부 프로그램 설치, 준비 상태 확인 |
| [기기 준비](devices.md) | Android 와 iPhone 연결, 앱 파일 준비, 점검 뒤 되돌리기 |
| [설정 파일](configuration.md) | `xraygun.yaml` 의 키와 기본값 |

## 점검하기

| 장 | 내용 |
|---|---|
| [점검 순서와 화면](usage.md) | 앱 하나를 점검하는 순서, 웹 대시보드와 터미널 화면 |
| [명령](commands.md) | 모든 명령과 옵션 |
| [후킹](hooks.md) | Frida 스크립트로 앱의 함수 호출 기록 |
| [트래픽과 프록시](traffic.md) | mitmproxy, Burp Suite, Caido 로 앱의 통신 수집과 점검 |
| [덤프와 iPhone 접속](dump.md) | 앱 데이터와 메모리 덤프, 탈옥 iPhone 에 SSH 접속 |

## 결과 읽기

| 장 | 내용 |
|---|---|
| [판정 기준](verdicts.md) | 판정의 뜻, 합치는 규칙, 직접 판정하는 방법 |
| [점검 항목과 표준](checks.md) | OWASP 표준 대응, 자동 판정과 수동 점검의 구분 |
| [보고서](reports.md) | Markdown 과 JSON 보고서 |
| [보안과 한계](security.md) | 점검 자료 관리, 결과를 믿을 수 있는 범위 |

## 확장과 개발

| 장 | 내용 |
|---|---|
| [항목과 플러그인 추가](extending.md) | 점검 항목, 찾는 패턴, 자동 점검 추가 |
| [구조와 개발](development.md) | 코드 구조, 시험, 함께 고칠 파일 |

## 참고 문서

| 문서 | 내용 |
|---|---|
| [점검 항목 목록](../../CHECKLIST.md) | 항목마다 표준 번호와 자동 점검 |
| [후킹 스크립트 작성](../../HOOKS.md) | 머리말, `xr.*` 도우미, 메시지 형식 |
| [설계](../../SPEC.md) | 데이터 모델, API, 플러그인 목록 |
