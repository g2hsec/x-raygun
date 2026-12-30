# Adding items and plugins

This chapter covers how to add a check item, change the patterns a check looks for, and write a new automatic check in Python. Clone the x-raygun repository, set up a development install ([Architecture and development](development.md)), and run the commands from that folder.

| Goal | How |
|---|---|
| Link an app's function calls to an existing item | Add a script to `hooks/`. The checklist does not change ([Hooks](hooks.md)) |
| Add an item or change the patterns to find | Edit the checklist YAML |
| Check information that no current plugin reads | Write a Python plugin |

## Add an item

Open the category file in `xraygun/checklists/parts/` and append your item to the end of `items`. This example goes in `04_network.yaml`. Titles, descriptions, and messages are written in Korean because the tool shows them as is.

```yaml
  - id: NETWORK-07
    group: NETWORK
    title: WebSocket 평문(ws://) 연결 사용
    masvs: MASVS-NETWORK-1
    maswe: [MASWE-0026]                  # include at least one MASWE that the cited MASTG test belongs to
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
          support_only: true             # finding nothing counts only as supporting evidence
          mode: match_is_fail
          fail_summary: 평문 WebSocket(ws://) 연결 리터럴 → 전송 구간 도청·변조 가능
          pass_summary: ws:// 리터럴 없음 → 런타임 연결 스킴은 프록시로 확인
          patterns:
            - {regex: '"ws://[^"]+"', desc: 평문 WebSocket URL}
      - name: ios.binary_strings
        params:
          support_only: true
          mode: match_is_fail
          scope: main                    # main executable only, so strings inside networking frameworks are excluded
          fail_summary: 평문 WebSocket(ws://) 연결 문자열 → 전송 구간 도청·변조 가능
          pass_summary: 주 실행파일에 ws:// 문자열 없음 → 런타임 연결 스킴은 프록시로 확인
          patterns:
            - {regex: 'ws://[A-Za-z0-9.-]+', desc: 평문 WebSocket URL}
      - name: adb.proxy_settings
        interval: 120                    # seconds to wait after a run ends before the next run
        timeout: 60                      # time limit for one run, in seconds
    refs: [https://mas.owasp.org/MASWE/MASVS-NETWORK/MASWE-0026/]
```

In the file with the same name in `xraygun/knowledge/items/`, write a description of the vulnerability under the same ID. It appears on screen and in reports. Follow the format of the other items. Then run these commands in order. If validation fails, it prints what to fix and exits with code 1.

```bash
python scripts/validate_checklist.py --part xraygun/checklists/parts/04_network.yaml   # validate the edited file
python scripts/merge_checklist.py                                                      # build mobile_masvs_ko.yaml
python scripts/validate_checklist.py xraygun/checklists/mobile_masvs_ko.yaml           # validate the whole checklist
python scripts/export_checklist.py                                                     # regenerate docs/CHECKLIST.md
pytest -q -p no:cacheprovider
```

- `--part` checks the standards coverage of that category only. The full validation checks that every MASWE, MASVS, and `covers` code is covered.
- If `checks` refers to a script of your own in `hooks/`, add `--scripts-dir hooks` when you validate.
- `python scripts/export_checklist.py --check` only checks whether the document is up to date.
- Tests that contain the number of items fail in `pytest`, so update them to the new number. Tests that already fail are listed in [Architecture and development](development.md).

To leave the built-in checklist unchanged, copy `xraygun/checklists/mobile_masvs_ko.yaml`, edit the copy, and set its path as `checklist` in `xraygun.yaml`. Run `xraygun items --checklist my_checklist.yaml` to confirm that it loads.

### Item keys

| Key | Content |
|---|---|
| `id`, `group` | `CATEGORY-two digits`, and the category |
| `masvs`, `maswe`, `mastg`, `mtop10` | Standard IDs. An unknown ID is an error and a deprecated test is a warning. `maswe` must include a MASWE that the `mastg` test belongs to |
| `covers` | Detailed platform check codes (such as `COMMON-05` and `AND-01`). Use it only when one applies. The codes are listed in [section 4 of SPEC.md](../../SPEC.md#4-체크리스트-yaml) (in Korean) |
| `severity` | `high`, `medium`, `low`, or `info`. See the criteria below |
| `method` | `auto` (automatic checks only), `manual` (no `checks`), or `hybrid` (both) |
| `howto` | How a person verifies the item. Required for `manual` and `hybrid`, at least 40 characters |
| `manual_list` | If `true`, the item stays in the `수동 점검표` (Manual checklist) unless it becomes `취약` (Vulnerable) or `오류` (Error). Suspicious evidence is shown there as a hint |
| `refs` | `http://` or `https://` addresses |

Use `hybrid` for an item that can end as `확인필요` (Needs review) depending on the device state. In `howto`, write how a person makes the final decision, or what to do when the automatic check cannot run.

| Severity | Criteria |
|---|---|
| `high` | Direct exposure of sensitive data, authentication or authorization bypass, unprotected communication, debugging or backup allowed, remote code or command execution |
| `medium` | Missing protections such as obfuscation, detection, or pinning, weak configuration, excessive permissions |
| `low` | Best practice not followed, possible information exposure |
| `info` | Component lists and environment information |

### Interval and timeout

An element of `checks` accepts only `name`, `params`, `interval`, and `timeout`. An item cannot list the same plugin twice, so put all patterns or scripts in one element.

| Key | Value | Recommended |
|---|---|---|
| `interval` | Seconds, 5 or more. Without it, the check runs once | 5–30 for logs, clipboard, and screen, 30–120 for device state, omit for source analysis |
| `timeout` | 5–3600 seconds, default 120 | Longer for checks that read a large DB or many files (300 for `adb.sqlite_scan`) |

Plugins that do not match the target platform are not run, so one item can hold both Android and iOS checks. Plugins and their `params` are listed in [Checks and standards](checks.md) and [section 5 of SPEC.md](../../SPEC.md#5-플러그인-api-와-로스터).

### Wording rules

- End phrases with a Korean noun form. Polite endings, emojis, exclamation marks, and tildes are errors. Use only `→` as an arrow, and write ranges as `5–30`.
- Write verdict messages as `observed fact → impact or action`. The exception is `pass_summary` in `match_is_pass`, which states only the fact without `→`.
- Put quotes around a `desc` that contains a comma. Without them, the text after the comma is read as another key and causes an error.

## Search with patterns

`source.grep` searches source code and decompiled output. `ios.binary_strings` searches the strings in an iOS executable. In `patterns`, write a regular expression or `{regex, desc, flags}`. The only flag is `i`, which ignores case. Wrap regular expressions in single quotes to keep backslashes as they are.

| `mode` | If found | If not found (`absent_status`) | Required messages |
|---|---|---|---|
| `match_is_fail` | `취약` | `pass` (default), `review`, `fail` | `fail_summary`, `pass_summary` |
| `match_is_review` | `확인필요` | `pass` (default), `review`, `fail` | `fail_summary`, `pass_summary` |
| `match_is_pass` | `양호` (Pass). Traces of a protection | `review` (default), `fail` | `pass_summary`, `absent_summary` |

`absent_summary` is the message shown when nothing is found. If you omit it in the first two modes, `pass_summary` is used.

Finding nothing does not prove that the app is safe. Follow these rules.

- Set `support_only: true` on every row that searches code, strings, or stored files, in all three modes. It marks the result as supporting evidence, which cannot make the item `양호` by itself ([Verdict rules](verdicts.md)). Without it, validation reports an error. You can leave it out on rows with `evidence_only: true`, and on `match_is_fail` or `match_is_review` rows whose `absent_status` is `review` or `fail`.
- Only checks that read the app's settings or measure a value can make an item `양호`. If you write such a check, add it with a reason to the list in `tests/test_pass_by_absence.py`.
- If neither finding nor missing a match settles the item, use `match_is_review` together with `absent_status: review`.
- If there is no app code, decompilation failed, or the file limit was exceeded, the tool sets `확인필요` by itself.

### Search scope

| Key | Meaning |
|---|---|
| `exts` | File extensions. The default includes `.java`, `.kt`, `.smali`, `.xml`, `.js`, `.ts`, `.swift`, `.m`, `.h`, `.plist`, `.json`, `.properties`, and `.gradle` |
| `exclude_dirs` | Folder names to exclude anywhere in the tree. `.git`, `build`, `node_modules`, and others are excluded by default |
| `exclude_prefixes` | Paths to exclude, starting from the root (`sources/kotlin`) |
| `root` | Folder to search instead of `source_dir` |
| `max_hits`, `max_files` | Evidence lines to keep (50) and files to read (500,000) |
| `scope` | `ios.binary_strings` only. `all` (default) includes frameworks and app extensions, `main` is the main executable only |

If you add `kotlin` to `exclude_dirs`, the app code in `app/src/main/kotlin` is excluded too. Use `exclude_prefixes` to leave out the decompiled standard library.

### Reduce wrong verdicts

These keys work only in `source.grep` unless noted. Their format and exact behavior are in [section 5 of SPEC.md](../../SPEC.md#5-플러그인-api-와-로스터).

| Key | When to use it |
|---|---|
| `usage_patterns` | Rows that should tell a person where to look when nothing was found. List calls to the related API broadly, and the result is `확인필요` with the location of every call that is not known to be safe |
| `review_patterns`, `review_summary` | Code you want reported whatever the result is. Also works in `ios.binary_strings` |
| `app_code_only: true` | Does not count known library code as use by the app. Do not use it on items about SDK behavior |
| `library_review: true` | Gives `확인필요` instead of `취약` if every match is in library code. Together with `app_code_only`, matches found only in libraries also give `확인필요` |
| `unknown_review: true` | Gives `확인필요` instead of `취약` if every match is outside the app package. Use it where you cannot tell whether that code runs |
| `harmless` | Gives `확인필요` for matches with a sensitive name but a harmless value. `debug_build`, `other_token`, `cut_value`, `sealed_value`, and others. Section 5 of SPEC.md lists all names |
| `typed_summary` | Gives `취약` with this message if the code stores a typed or hard-coded password without encryption. It applies before `fail_as_review` |
| `fail_as_review` | Lowers `취약` to `확인필요` and states the reason in the message. Also works in `adb.prefs_plaintext`, `adb.sqlite_scan`, and `ios.storage_scan` |
| `shipped_comments: true` | Also counts comments as evidence for `취약` in files shipped as is, such as assets |
| `native_patterns`, `native_opaque: true` | Features that can also be implemented in native code. Use both when the library may not keep the names, as with encryption and random numbers |
| `script_patterns: true`, `smali_patterns: true` | Rows whose patterns are confirmed to find the weakness in JS, TS, and Dart, or in smali. Without them, finding nothing in that code gives `확인필요` |
| `framework_neutral: true` | Rows decided by platform declarations alone, such as the manifest. Also works in `ios.binary_strings` |
| `linked_frameworks` | `ios.binary_strings` only. If a listed system framework is linked, the result is `확인필요` even when nothing is found |

You can also add conditions to a pattern element.

- `patterns`: `exts` (extensions it applies to), `multiline: true` (code that spans lines), `origin` (separates matches by whether the call target is protected storage), and `where` (counts only places that meet a condition, such as code outside strings and comments). `origin` and `where` work only on `multiline` elements in `match_is_fail`.
- `usage_patterns`, `review_patterns`: `safe` (safe forms to exclude), `requires` (a regular expression that must also be in the file), `target_sdk_max`, `exts`, `library: true` (also search library code), and `unseen_class: true` (count only when the class body is missing; the regular expression needs a `(?P<cls>...)` group).

Write booleans as `true` and `false`. `"yes"` and `1` are errors. If a key or value is wrong, the validator tells you which values are allowed.

## Add hook and traffic checks

`hook.observe` judges hook records, and `flow.*` judges traffic.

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

| Rule | `hook.*` | `flow.*` |
|---|---|---|
| `interval` (required) | 15–30 seconds | 20–60 seconds |
| `timeout` (required) | 30 seconds or less | 60 seconds or less |

- If the script attached a verdict to a call, that verdict is used. Other calls are compared with `fail_tags`, known passwords (calls that contain a password you registered or the tool saw at login, on rows with `fail_known_secrets: true`), `patterns`, `review_tags`, the `undetermined` tag, `pass_tags`, and `other_status` in that order, and the first match decides. If you put a tag that the script adds to every call in an early list, `pass_tags` is never reached. To leave out calls that do not matter, use `other_status: ignore`.
- Use only tags that the script really sends. They are listed in [section 17 of HOOKS.md](../../HOOKS.md#17-내장-스크립트-카탈로그와-태그) (in Korean).
- For an item that covers Android and iOS, list the scripts for both. If one platform has no script, the check is skipped there, so describe the manual method in `howto`.
- Do not list bypass scripts in `scripts`. Put the names that suspend the verdict while they are on in `suspend_on`.
- If another check decides the verdict and you only want evidence, use `evidence_only: true`.
- Messages can contain `{n} {k} {u} {d} {e} {s} {tags} {apis} {scripts}`. Their meanings are in [section 15 of HOOKS.md](../../HOOKS.md#15-자동-연결과-판정-규칙).
- Put values for a script in `args` under `params`. They take priority over the `hooks.params` a user sets, so leave out values that equal the script's defaults.
- Use `flow.pinning` only in NETWORK-04, 05, and 06. `min_flows` (default 20) is the number of distinct requests needed for `양호`. Lower it only in a checklist for an app that sends few kinds of requests.

## Python plugins

Create a module in `xraygun/checks/` and register a function with `@register`. Use the registered name in `checks` in the checklist.

```python
# xraygun/checks/android_custom.py
from __future__ import annotations

from .adb import AdbError, resolve_user
from .base import CheckContext, errored, passed, register, review, skipped


@register("adb.dev_options", "기기의 개발자 옵션 활성 여부", ("android",))
def dev_options(ctx: CheckContext, params: dict):
    if ctx.target.platform != "android" or ctx.adb is None:
        return skipped("Android 대상에서만 수행")
    user, user_note = resolve_user(ctx, ctx.adb)  # Android user to check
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

This example returns `확인필요` if developer options are on or the value cannot be interpreted, and `양호` if they are off.

1. Add `android_custom` to the module list (`for _mod in (...)`) in `xraygun/checks/__init__.py`.
2. Run `xraygun checks` and confirm that the name appears.
3. In `scripts/validate_checklist.py`, add the name to `ROSTER`. If the plugin takes `params`, add the keys to `PLUGIN_PARAM_KEYS`. List booleans in `BOOL_PARAMS` and string lists in `STR_LIST_PARAMS` as well.
4. Make the simulated device (`xraygun/checks/demo.py`, `xraygun/checks/ios.py`) answer the new command in the same format as a real device, and add a test in `tests/`.
5. Use the new name in the checklist and run the validation above.

### Results

| Function | When to use it |
|---|---|
| `passed`, `failed`, `review` | `양호`, `취약`, `확인필요`. Use `review` if you cannot read something for lack of privileges |
| `supported` | A result that does not prove `양호` alone, such as finding nothing or one good example |
| `skipped` | A condition such as the platform or an input file is not met |
| `errored` | A tool or device error |

Evidence is a list of one-line strings, with values unmasked. To keep a file, save it under `ctx.evidence_dir` and pass `files=["relative/path.png"]` with the result. You can open the file from the screen. Any other value you pass must be JSON serializable.

### Runtime environment

| Value | Content |
|---|---|
| `ctx.target`, `ctx.item` | The target and the item |
| `ctx.adb` | `shell`, `run`, `exec_out`, `logcat`, `jdwp` |
| `ctx.ios` | `info`, `installed_apps`, `syslog_sample`, `screenshot` |
| `ctx.hooks`, `ctx.traffic` | Hook and traffic services. `None` if turned off |
| `ctx.state` | A dict kept until the next run. JSON serializable values survive a server restart, and clearing the item's result empties it |
| `ctx.log(msg, level)` | Writes to the item's run log |
| `ctx.cancelled()` | `True` if the plugin must stop because of a timeout or shutdown |

- Plugins run in a separate thread, so blocking commands are fine. Set a time limit on external commands and finish within `timeout`. After a timeout the result becomes `오류` but the thread keeps running, so check `ctx.cancelled()` in long loops and return.
- Plugins whose name starts with `adb.` or `hook.`, and `ios.*` plugins registered in `ios_dynamic.py`, wait while the device is disconnected. Follow this naming if your plugin uses the device.
- To read the app data folder (`run_in_data_dir`, `read_data_file`), find sensitive values (`scan_sensitive`), search source code (`grep_dir`), or parse an iOS bundle (`resolve_bundle`), use the functions in `xraygun/checks/`. The full description is in [section 5 of SPEC.md](../../SPEC.md#5-플러그인-api-와-로스터).

## When you change verdict criteria

If you change `params` in the built-in checklist or a plugin's criteria so that `양호` means something different, increase `RULES_VERSION` in `xraygun/checks/base.py` by 1. Results saved earlier are marked `이전 판정 기준` (Earlier criteria) and do not count toward `양호` until the check runs again. Do not increase it for wording changes only.
