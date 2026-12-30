# Contributing

Issues and pull requests are welcome in Korean or English.

1. Set up the project and run the tests as described in [Architecture and development](docs/guide/en/development.md).
2. Add a regression test with every fix. A check must not report `양호` (Pass) when the evidence is incomplete.
3. Put an item that a tool cannot verify with certainty on the manual checklist. Do not add rules that guess from names.
4. After changing `xraygun/checklists/parts/*.yaml`, run `scripts/merge_checklist.py`, `scripts/validate_checklist.py` and `scripts/export_checklist.py`.
5. Never commit real app packages, evidence, `xraygun.yaml`, tokens, device serial numbers or personal data. Test data must be invented.

User-facing text in the product and the Korean documents follow the writing rules in `tests/test_core_tone.py`. When you change a guide, change both the Korean and the English version. `tests/test_docs.py` compares them.

Contributions are accepted under the [Apache License 2.0](LICENSE). Changes to the files that [NOTICE](NOTICE) lists as OWASP material are accepted under CC BY-SA 4.0.

# 기여 안내

이슈와 풀 리퀘스트는 한국어나 영어로 올린다.

1. [구조와 개발](docs/guide/ko/development.md)에 따라 환경을 만들고 시험을 실행한다.
2. 결함을 고치면 회귀 시험을 함께 추가한다. 근거가 부족한데 `양호` 로 판정하는 점검은 넣지 않는다.
3. 도구가 확실하게 확인할 수 없는 항목은 수동 점검표에 둔다. 이름으로 추측하는 규칙은 더하지 않는다.
4. `xraygun/checklists/parts/*.yaml` 을 고치면 `scripts/merge_checklist.py`, `scripts/validate_checklist.py`, `scripts/export_checklist.py` 를 실행한다.
5. 실제 앱 파일, 증적, `xraygun.yaml`, 토큰, 기기 일련번호, 개인정보는 올리지 않는다. 시험 자료는 지어낸 값만 쓴다.

화면과 문서의 한국어 문구는 `tests/test_core_tone.py` 의 규칙을 따른다. 가이드를 고칠 때는 한국어판과 영어판을 함께 고친다. `tests/test_docs.py` 가 두 판을 비교한다.

기여한 내용은 [Apache License 2.0](LICENSE)으로 받는다. [NOTICE](NOTICE)에 OWASP 자료로 적힌 파일의 변경은 CC BY-SA 4.0 으로 받는다.
