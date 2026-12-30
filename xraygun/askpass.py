"""ssh 가 비밀번호를 물을 때 실행하는 도우미 (SSH_ASKPASS, ssh_session.py 가 준비한다).

비밀번호는 환경 변수(16진수)로 받아 표준 출력으로만 넘긴다. 명령줄·파일·로그에는 남기지 않는다. 16진수로 받는 이유: Git 의 ssh 는 환경 변수에서
경로처럼 보이는 값을 바꾸고, Windows 의 cmd 는 특수 문자를 해석한다. 비밀번호 질문이 아니면(호스트 키 확인 등) 답하지 않는다.
패키지를 불러오지 않고 파일 경로로 바로 실행된다 (python -I -S askpass.py "<질문>").
"""
import os
import sys

VALUE_ENV = "XRAYGUN_ASKPASS_VALUE"


def main(argv: list) -> int:
    value = os.environ.get(VALUE_ENV)
    if not value or "password" not in " ".join(argv).lower():
        return 1
    sys.stdout.buffer.write(bytes.fromhex(value) + b"\n")
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
