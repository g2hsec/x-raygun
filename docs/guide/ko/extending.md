# 항목과 플러그인 추가

점검 항목을 새로 넣거나 찾는 패턴을 바꾸고, 새 자동 점검을 Python 으로 만드는 방법을 설명한다. x-raygun 의 Git 저장소를 내려받아 개발용으로 설치하고([구조와 개발](development.md)), 명령은 그 폴더에서 실행한다.

| 하고 싶은 일 | 방법 |
|---|---|
| 앱의 함수 호출을 기존 항목에 연결 | `hooks/` 에 스크립트 추가. 체크리스트는 고치지 않음([후킹](hooks.md)) |
| 새 항목 추가, 찾을 패턴 변경 | 체크리스트 YAML 수정 |
| 지금 플러그인이 읽지 않는 정보 확인 | Python 플러그인 작성 |

## 항목 추가

`xraygun/checklists/parts/` 의 카테고리 파일에서 `items` 끝에 항목을 덧붙인다. 아래는 `04_network.yaml` 에 넣는 예이다.

```yaml
  - id: NETWORK-07
    group: NETWORK
    title: WebSocket 평문(ws://) 연결 사용
    masvs: MASVS-NETWORK-1
    maswe: [MASWE-0026]                  # 인용한 MASTG 테스트가 속한 MASWE 를 하나 이상 포함
    mastg: [MASTG-TEST-0235]
    mtop10: [M5]
    covers: [COMMON-05]
    platform: [android, ios]
    severity: high
    method: hybrid
    description: >
      앱이 WebSocket 연결에 TLS 가 없는 ws:// 스킴을 사용하는 약점. 전송 구간에서 메시지 도청·변조가 가능함.
    howto: |
      [공통] 프록시(Burp)로 WebSocket 핸드셰이크를 가로채 스킴과 TLS 적용 여부를 확인. 소스의 ws:// 리터럴 사용처 확인.
    checks:
      - name: source.grep
        params:
          support_only: true             # 찾지 못한 결과는 보조 근거로만 씀
          mode: match_is_fail
          fail_summary: 평문 WebSocket(ws://) 연결 리터럴 → 전송 구간 도청·변조 가능
          pass_summary: ws:// 리터럴 없음 → 런타임 연결 스킴은 프록시로 확인
          patterns:
            - {regex: '"ws://[^"]+"', desc: 평문 WebSocket URL}
      - name: ios.binary_strings
        params:
          support_only: true
          mode: match_is_fail
          scope: main                    # 주 실행 파일만. 네트워크 프레임워크 내부의 문자열 제외
          fail_summary: 평문 WebSocket(ws://) 연결 문자열 → 전송 구간 도청·변조 가능
          pass_summary: 주 실행파일에 ws:// 문자열 없음 → 런타임 연결 스킴은 프록시로 확인
          patterns:
            - {regex: 'ws://[A-Za-z0-9.-]+', desc: 평문 WebSocket URL}
      - name: adb.proxy_settings
        interval: 120                    # 실행이 끝난 뒤 다시 실행할 때까지의 초
        timeout: 60                      # 한 번 실행하는 시간의 상한(초)
    refs: [https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/]
```

`xraygun/knowledge/items/` 의 같은 이름 파일에 같은 ID 로 취약점 설명을 적는다. 화면과 보고서에 나오는 설명이며, 형식은 다른 항목을 따른다. 그다음 아래 명령을 순서대로 실행한다. 검증에 실패하면 고칠 곳을 출력하고 종료 코드 1로 끝난다.

```bash
python scripts/validate_checklist.py --part xraygun/checklists/parts/04_network.yaml   # 고친 파일 검증
python scripts/merge_checklist.py                                                      # mobile_masvs_ko.yaml 생성
python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml           # 전체 검증
python scripts/export_checklist.py                                                     # docs/CHECKLIST.md 다시 생성
pytest -q -p no:cacheprovider
```

- `--part` 는 그 카테고리의 표준 대응만, 전체 검증은 모든 MASWE, MASVS 와 `covers` 코드의 대응을 확인한다.
- `hooks/` 에 직접 만든 스크립트를 `checks` 에 적었으면 검증할 때 `--scripts-dir hooks` 를 붙인다.
- `python scripts/export_checklist.py --check` 는 문서가 최신인지만 확인한다.
- 항목 수가 적힌 시험은 `pytest` 에서 실패하므로 새 수로 고친다. 원래 실패하는 시험은 [구조와 개발](development.md)에 있다.

내장 체크리스트를 바꾸지 않으려면 `xraygun/checklists/mobile_masvs_ko.yaml` 을 복사해 고치고, `xraygun.yaml` 의 `checklist` 에 그 경로를 적는다. `xraygun items --checklist my_checklist.yaml` 로 읽히는지 확인한다.

### 항목의 키

| 키 | 내용 |
|---|---|
| `id`, `group` | `카테고리-두 자리 번호` 와 카테고리 |
| `masvs`, `maswe`, `mastg`, `mtop10` | 표준 ID. 없는 ID 는 오류, 폐기된 테스트는 경고. `mastg` 의 테스트가 속한 MASWE 가 `maswe` 에 있어야 함 |
| `covers` | 플랫폼 상세 점검 코드(`COMMON-05`, `AND-01` 등). 해당할 때만 적음. 코드 표는 [설계 4절](../../SPEC.md#4-체크리스트-yaml)에 있음 |
| `severity` | `high`, `medium`, `low`, `info`. 아래 기준 참고 |
| `method` | `auto`(자동 점검만), `manual`(`checks` 없음), `hybrid`(둘 다) |
| `howto` | 사람이 확인하는 방법. `manual` 과 `hybrid` 는 40자 이상 필수 |
| `manual_list` | `true` 이면 `취약` 이나 `오류` 가 되기 전까지 `수동 점검표` 에 둠. 의심할 근거는 점검표에 단서로 표시 |
| `refs` | `http://` 나 `https://` 주소 |

기기 상태에 따라 `확인필요` 가 나올 수 있는 항목은 `hybrid` 로 두고, 사람이 확정하는 기준이나 자동 점검이 안 될 때의 방법을 `howto` 에 적는다.

| 심각도 | 기준 |
|---|---|
| `high` | 민감정보 직접 노출, 인증·인가 우회, 통신 보호 없음, 디버그·백업 허용, 원격 코드나 명령 실행 |
| `medium` | 난독화·탐지·피닝 같은 보호 기능 없음, 설정 미흡, 지나친 권한 |
| `low` | 모범 사례를 따르지 않음, 정보 노출 가능성 |
| `info` | 구성 요소 목록과 환경 정보 |

### 점검의 주기와 시간

`checks` 의 원소에는 `name`, `params`, `interval`, `timeout` 만 쓸 수 있다. 한 항목에 같은 플러그인을 두 번 적을 수 없으므로 패턴이나 스크립트는 한 원소에 모은다.

| 키 | 값 | 권장 |
|---|---|---|
| `interval` | 5 이상의 초. 없으면 한 번만 실행 | 로그, 클립보드, 화면은 5–30, 기기 상태는 30–120, 소스 분석은 생략 |
| `timeout` | 5–3600초, 기본값 120 | 큰 DB 나 많은 파일을 읽는 점검은 길게(`adb.sqlite_scan` 은 300) |

대상 플랫폼에 맞지 않는 플러그인은 실행하지 않으므로 Android 와 iOS 점검을 한 항목에 함께 적어도 된다. 플러그인과 `params` 의 목록은 [점검 항목과 표준](checks.md)과 [설계 5절](../../SPEC.md#5-플러그인-api-와-로스터)에 있다.

### 문구 규칙

- 한국어 명사형으로 끝낸다. 존댓말, 이모지, 느낌표, 물결표는 오류이다. 화살표는 `→` 만 쓰고 범위는 `5–30` 처럼 적는다.
- 판정 문구는 `관찰한 사실 → 영향이나 할 일` 형식으로 쓴다. 예외는 `match_is_pass` 의 `pass_summary` 이며, 사실만 적고 `→` 를 넣지 않는다.
- 쉼표가 든 `desc` 는 따옴표로 감싼다. 감싸지 않으면 쉼표 뒤가 다른 키로 읽혀 오류가 난다.

## 패턴으로 찾기

`source.grep` 은 소스와 디컴파일 결과를, `ios.binary_strings` 는 iOS 실행 파일의 문자열을 찾는다. `patterns` 에는 정규식이나 `{regex, desc, flags}` 를 적는다. `flags` 는 대소문자를 무시하는 `i` 만 쓴다. 정규식은 작은따옴표로 감싸야 백슬래시가 그대로 남는다.

| `mode` | 찾으면 | 못 찾으면 (`absent_status`) | 필요한 문구 |
|---|---|---|---|
| `match_is_fail` | `취약` | `pass`(기본값), `review`, `fail` | `fail_summary`, `pass_summary` |
| `match_is_review` | `확인필요` | `pass`(기본값), `review`, `fail` | `fail_summary`, `pass_summary` |
| `match_is_pass` | `양호`. 보호 기능의 흔적 | `review`(기본값), `fail` | `pass_summary`, `absent_summary` |

`absent_summary` 는 못 찾았을 때의 문구이다. 앞의 두 모드에서 생략하면 `pass_summary` 를 쓴다.

못 찾았다는 사실은 안전하다는 증거가 아니다. 아래와 같이 정한다.

- 코드, 문자열, 저장된 파일에서 찾는 행에는 세 모드 모두 `support_only: true` 를 둔다. 보조 근거라는 뜻이며 이 행만으로는 항목이 `양호` 가 되지 않는다([판정 기준](verdicts.md)). 없으면 검증에서 오류가 난다. `evidence_only: true` 인 행과, `match_is_fail` 이나 `match_is_review` 에서 `absent_status` 가 `review` 나 `fail` 인 행에는 없어도 된다.
- 항목을 `양호` 로 만들 수 있는 행은 앱의 설정을 읽거나 값을 재는 점검뿐이다. 그런 점검을 새로 만들면 `tests/test_pass_by_absence.py` 의 목록에 이유와 함께 적는다.
- 찾아도, 못 찾아도 결론을 낼 수 없는 항목은 `match_is_review` 와 `absent_status: review` 를 함께 쓴다.
- 앱 코드가 없거나, 디컴파일에 실패했거나, 파일 수 상한을 넘으면 도구가 스스로 `확인필요` 로 둔다.

### 찾는 범위

| 키 | 뜻 |
|---|---|
| `exts` | 확장자. 기본값은 `.java`, `.kt`, `.smali`, `.xml`, `.js`, `.ts`, `.swift`, `.m`, `.h`, `.plist`, `.json`, `.properties`, `.gradle` 등 |
| `exclude_dirs` | 어디에 있든 제외할 폴더 이름. `.git`, `build`, `node_modules` 등은 기본으로 제외 |
| `exclude_prefixes` | 루트에서 시작하는 경로로 제외 (`sources/kotlin`) |
| `root` | `source_dir` 대신 찾을 폴더 |
| `max_hits`, `max_files` | 남길 증적 줄 수(50)와 읽을 파일 수(500,000) |
| `scope` | `ios.binary_strings` 전용. `all`(기본값)은 프레임워크와 앱 확장 포함, `main` 은 주 실행 파일만 |

`kotlin` 을 `exclude_dirs` 에 넣으면 앱 코드가 든 `app/src/main/kotlin` 까지 빠진다. 디컴파일한 표준 라이브러리는 `exclude_prefixes` 로 제외한다.

### 잘못된 판정 줄이기

아래 키는 따로 적지 않으면 `source.grep` 에서만 쓴다. 형식과 자세한 동작은 [설계 5절](../../SPEC.md#5-플러그인-api-와-로스터)에 있다.

| 키 | 쓰는 때 |
|---|---|
| `usage_patterns` | 못 찾았을 때 사람이 볼 곳을 알려 줄 행. 관련 API 의 호출을 넓게 적어 두면, 안전한지 알 수 없는 호출의 위치와 함께 `확인필요` |
| `review_patterns`, `review_summary` | 결과와 관계없이 따로 알려야 하는 코드. `ios.binary_strings` 에서도 사용 |
| `app_code_only: true` | 알려진 라이브러리의 코드를 앱의 사용으로 세지 않음. SDK 의 동작을 보는 항목에는 쓰지 않음 |
| `library_review: true` | 일치가 모두 라이브러리 코드이면 `취약` 대신 `확인필요`. `app_code_only` 와 함께 쓰면 라이브러리에만 있는 일치도 `확인필요` |
| `unknown_review: true` | 일치가 모두 앱 패키지 밖의 코드이면 `취약` 대신 `확인필요`. 그 코드가 실행되는지 알 수 없는 항목에 사용 |
| `harmless` | 이름은 민감해도 값이 해롭지 않은 일치를 `확인필요` 로 둠. `debug_build`, `other_token`, `cut_value`, `sealed_value` 등. 전체 이름은 설계 5절에 있음 |
| `typed_summary` | 화면에 입력한 비밀번호나 코드에 적은 비밀번호를 암호화하지 않고 저장하는 코드가 보이면 이 문구로 `취약`. `fail_as_review` 보다 먼저 적용 |
| `fail_as_review` | `취약` 을 `확인필요` 로 낮추고 그 까닭을 문구로 적음. `source.grep` 외에 `adb.prefs_plaintext`, `adb.sqlite_scan`, `ios.storage_scan` 에서도 사용 |
| `shipped_comments: true` | 에셋처럼 원문 그대로 배포되는 파일의 주석도 `취약` 의 근거로 셈 |
| `native_patterns`, `native_opaque: true` | 네이티브 코드로도 구현하는 기능. 암호와 난수처럼 라이브러리에 이름이 남지 않으면 둘 다 사용 |
| `script_patterns: true`, `smali_patterns: true` | 패턴이 JS·TS·Dart 나 smali 문법에서도 약점을 찾는다고 확인한 행. 없으면 그 코드에서 못 찾았을 때 `확인필요` |
| `framework_neutral: true` | 매니페스트처럼 플랫폼 선언만으로 판정이 끝나는 행. `ios.binary_strings` 에서도 사용 |
| `linked_frameworks` | `ios.binary_strings` 전용. 적은 시스템 프레임워크가 링크되어 있으면 못 찾아도 `확인필요` |

패턴 원소에도 조건을 붙일 수 있다.

- `patterns`: `exts`(적용할 확장자), `multiline: true`(여러 줄에 걸친 코드), `origin`(호출 대상이 보호된 저장소인지에 따라 구분), `where`(문자열과 주석 밖의 코드처럼 조건에 맞는 자리만 셈). `origin` 과 `where` 는 `match_is_fail` 의 `multiline` 원소에만 쓴다.
- `usage_patterns`, `review_patterns`: `safe`(제외할 안전한 형태), `requires`(파일에 함께 있어야 하는 정규식), `target_sdk_max`, `exts`, `library: true`(라이브러리 코드에서도 찾음), `unseen_class: true`(클래스 본문이 없을 때만 셈. 정규식에 `(?P<cls>...)` 그룹 필요).

참과 거짓은 `true`, `false` 로 적는다. `"yes"` 나 `1` 은 오류이다. 키나 값이 틀리면 검증 스크립트가 쓸 수 있는 값을 알려 준다.

## 후킹과 트래픽 점검 연결

`hook.observe` 는 후킹 기록을, `flow.*` 는 트래픽을 판정한다.

```yaml
    checks:
      - name: hook.observe
        interval: 30
        timeout: 30
        params:
          scripts: [storage_writes_android, storage_writes_ios]
          fail_tags: [plaintext-sensitive]
          review_tags: [plaintext]
          pass_tags: [encrypted-prefs, encrypted-store]
          other_status: review
          absent_status: review
          suspend_on: [bypass_root_*]
          summary_fail: 민감 키 평문 저장 호출 {k}건 ({apis}) → 기기 접근 시 자격증명·개인정보 직접 노출
          summary_review: 저장 호출 {n}건 관측 (판정 보류 {k}건; {tags}) → 저장 값 암호화 여부 수동 확인
          summary_pass: 저장 호출 {n}건 전부 암호화 저장소 경유 → 관측 범위 내 평문 저장 없음
      - name: flow.session
        interval: 30
        timeout: 60
        params:
          session: current
          jwt_max_age_hours: 24
```

| 규칙 | `hook.*` | `flow.*` |
|---|---|---|
| `interval` (필수) | 15–30초 | 20–60초 |
| `timeout` (필수) | 30초 이하 | 60초 이하 |

- 스크립트가 판정을 붙인 호출은 그 판정을 쓴다. 나머지는 `fail_tags`, 아는 비밀번호(`fail_known_secrets: true` 인 행에서 등록했거나 로그인할 때 본 비밀번호가 든 호출), `patterns`, `review_tags`, `undetermined` 태그, `pass_tags`, `other_status` 순서로 맞춰 보고 먼저 맞는 것으로 정한다. 스크립트가 모든 호출에 붙이는 태그를 앞쪽에 두면 `pass_tags` 까지 가지 않는다. 판정과 관계없는 호출은 `other_status: ignore` 로 뺀다.
- 태그는 스크립트가 실제로 내는 것만 쓴다. 목록은 [HOOKS.md 17절](../../HOOKS.md#17-내장-스크립트-카탈로그와-태그)에 있다.
- Android 와 iOS 를 함께 보는 항목은 두 플랫폼의 스크립트를 모두 적는다. 한쪽에 스크립트가 없으면 그 플랫폼에서는 건너뛰므로 `howto` 에 수동 방법을 적는다.
- 우회 스크립트는 `scripts` 에 적지 않는다. 켜져 있는 동안 판정을 보류할 이름을 `suspend_on` 에 적는다.
- 판정은 다른 점검이 하고 증적만 남기려면 `evidence_only: true` 를 쓴다.
- 문구에 쓸 수 있는 자리는 `{n} {k} {u} {d} {e} {s} {tags} {apis} {scripts}` 이다. 뜻은 [HOOKS.md 15절](../../HOOKS.md#15-자동-연결과-판정-규칙)에 있다.
- 스크립트에 넘길 값은 `params` 의 `args` 에 적는다. 사용자가 설정한 `hooks.params` 보다 우선하므로, 스크립트의 기본값과 같으면 적지 않는다.
- `flow.pinning` 은 NETWORK-04, 05, 06 에만 쓴다. `min_flows`(기본값 20)는 `양호` 에 필요한 서로 다른 요청의 수이며, 요청 종류가 적은 앱의 체크리스트에서만 낮춘다.

## Python 플러그인

`xraygun/checks/` 에 모듈을 만들고 함수를 `@register` 로 등록한다. 등록한 이름을 체크리스트의 `checks` 에서 쓴다.

```python
# xraygun/checks/android_custom.py
from __future__ import annotations

from .adb import AdbError, resolve_user
from .base import CheckContext, errored, passed, register, review, skipped


@register("adb.dev_options", "기기의 개발자 옵션 활성 여부", ("android",))
def dev_options(ctx: CheckContext, params: dict):
    if ctx.target.platform != "android" or ctx.adb is None:
        return skipped("Android 대상에서만 수행")
    user, user_note = resolve_user(ctx, ctx.adb)  # 점검할 Android 사용자
    try:
        value = ctx.adb.shell(f"settings --user {user} get global development_settings_enabled").strip()
    except AdbError as e:
        return errored(f"settings 조회 실패: {e}")
    evidence = [f"Android 사용자 {user_note}", f"development_settings_enabled={value or '?'}"]
    if value == "1":
        return review("개발자 옵션 활성 → 점검용 기기 설정, 운영 기기 조건과 차이 기록", evidence, enabled=True)
    if value in ("0", "null"):
        return passed("개발자 옵션 비활성 → 일반 사용자 기기 조건", evidence, enabled=False)
    return review(f"개발자 옵션 값 해석 불가({value or '출력 없음'}) → 수동 확인", evidence)
```

개발자 옵션이 켜져 있거나 값을 해석할 수 없으면 `확인필요`, 꺼져 있으면 `양호` 로 판정하는 예이다.

1. `xraygun/checks/__init__.py` 의 모듈 목록(`for _mod in (...)`)에 `android_custom` 을 추가한다.
2. `xraygun checks` 에 이름이 나오는지 확인한다.
3. `scripts/validate_checklist.py` 의 `ROSTER` 에 이름을, `params` 를 받으면 `PLUGIN_PARAM_KEYS` 에 키를 추가한다. 참과 거짓은 `BOOL_PARAMS`, 문자열 목록은 `STR_LIST_PARAMS` 에도 적는다.
4. 시뮬레이션 기기(`xraygun/checks/demo.py`, `xraygun/checks/ios.py`)가 새 명령에 실제 기기와 같은 형식으로 답하게 하고, `tests/` 에 시험을 추가한다.
5. 체크리스트에서 새 이름을 쓰고 위의 검증을 실행한다.

### 결과

| 함수 | 쓰는 때 |
|---|---|
| `passed`, `failed`, `review` | `양호`, `취약`, `확인필요`. 권한이 없어 읽지 못하면 `review` |
| `supported` | 못 찾음이나 좋은 예 하나처럼 단독으로 `양호` 를 증명하지 못하는 결과 |
| `skipped` | 플랫폼이나 입력 파일 같은 조건이 맞지 않음 |
| `errored` | 도구나 기기의 오류 |

증적은 한 줄 문자열의 목록이며 값은 원문으로 적는다. 파일을 남기려면 `ctx.evidence_dir` 아래에 저장하고 `files=["상대/경로.png"]` 를 결과에 넘긴다. 화면에서 그 파일을 열 수 있다. 그 밖에 넘기는 값은 JSON 으로 저장할 수 있어야 한다.

### 실행 환경

| 값 | 내용 |
|---|---|
| `ctx.target`, `ctx.item` | 점검 대상과 항목 |
| `ctx.adb` | `shell`, `run`, `exec_out`, `logcat`, `jdwp` |
| `ctx.ios` | `info`, `installed_apps`, `syslog_sample`, `screenshot` |
| `ctx.hooks`, `ctx.traffic` | 후킹과 트래픽 서비스. 꺼져 있으면 `None` |
| `ctx.state` | 다음 실행까지 남는 dict. JSON 으로 저장할 수 있는 값은 서버를 다시 켜도 남고, 항목의 결과를 지우면 비워짐 |
| `ctx.log(msg, level)` | 항목의 실행 기록에 남김 |
| `ctx.cancelled()` | 시간 초과나 종료로 멈춰야 하면 `True` |

- 플러그인은 별도 스레드에서 실행되므로 기다리는 명령을 써도 된다. 외부 명령에는 시간 제한을 두고, 전체가 `timeout` 안에 끝나게 한다. 시간이 넘으면 결과는 `오류` 가 되지만 스레드는 계속 돌기 때문에, 긴 반복에서는 `ctx.cancelled()` 를 확인해 빠져나온다.
- 이름이 `adb.` 나 `hook.` 으로 시작하거나 `ios_dynamic.py` 에 등록한 `ios.*` 는 기기 연결이 끊긴 동안 실행을 미룬다. 기기를 쓰는 플러그인은 이 이름을 따른다.
- 앱 데이터 폴더 읽기(`run_in_data_dir`, `read_data_file`), 민감한 값 찾기(`scan_sensitive`), 소스 검색(`grep_dir`), iOS 번들 해석(`resolve_bundle`)은 `xraygun/checks/` 에 있는 함수를 쓴다. 전체 설명은 [설계 5절](../../SPEC.md#5-플러그인-api-와-로스터)에 있다.

## 판정 기준을 바꿀 때

내장 체크리스트의 `params` 나 플러그인의 기준을 고쳐 `양호` 의 뜻이 달라지면 `xraygun/checks/base.py` 의 `RULES_VERSION` 을 1 올린다. 이전에 저장한 결과는 `이전 판정 기준` 으로 표시되고, 다시 점검할 때까지 `양호` 의 근거로 쓰지 않는다. 문구만 고쳤으면 올리지 않는다.
