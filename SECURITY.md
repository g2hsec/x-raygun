# Security policy

## Reporting a vulnerability

Report a security problem in x-raygun through **Security > Report a vulnerability** on this repository's GitHub page. Do not open a public issue for it.

Include the version (`xraygun --version`), the operating system, the steps to reproduce, and what an attacker could do. Remove app data, device serial numbers and account details first.

## Things to know before you run it

- Use x-raygun only on apps and devices you are authorized to test.
- The dashboard and API have no login. They listen on `127.0.0.1` by default. `--host 0.0.0.0` exposes the raw evidence to everyone on the network.
- Evidence, captured traffic, dumps and reports contain passwords and personal data in plain text. See [Security and limits](docs/guide/en/security.md).
- A weakness that x-raygun finds in another app belongs to that app's owner. Report it there.

# 보안 정책

## 취약점 신고

x-raygun 의 보안 문제는 이 저장소 GitHub 화면의 **Security > Report a vulnerability** 로 알린다. 공개 이슈로 올리지 않는다.

버전(`xraygun --version`), 운영체제, 재현 순서, 공격자가 할 수 있는 일을 적는다. 앱 데이터, 기기 일련번호, 계정 정보는 지우고 보낸다.

## 실행하기 전에 알아 둘 점

- 점검 권한이 있는 앱과 기기에만 사용한다.
- 대시보드와 API 에는 로그인이 없다. 기본 주소는 `127.0.0.1` 이며, `--host 0.0.0.0` 을 쓰면 같은 네트워크의 누구나 증적 원문을 볼 수 있다.
- 증적, 통신 기록, 덤프, 보고서에는 비밀번호와 개인정보가 원문으로 남는다. [보안과 한계](docs/guide/ko/security.md) 참고.
- 이 도구로 찾은 다른 앱의 취약점은 그 앱의 운영자에게 알린다.
