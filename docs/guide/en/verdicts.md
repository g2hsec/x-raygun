# Verdict rules

This chapter explains what each verdict means and when you get it, how the results of several checks are combined into one, and how to set a verdict yourself.

## What the verdicts mean

| Verdict | Meaning | When you get it |
|---|---|---|
| `취약` (Vulnerable) | Evidence of a problem was found in the app | There is concrete evidence, such as a file that stores a password in plain text |
| `확인필요` (Needs review) | A person has to decide | There is suspicious evidence, part of the app could not be checked, or the evidence is not strong enough for a pass |
| `양호` (Pass) | There is solid evidence that the requirement is met | See [When the tool gives a pass](#when-the-tool-gives-a-pass) |
| `해당없음` (N/A) | The item does not apply to this app | The item is for the other platform. If the app does not have the feature, you set this yourself |
| `미점검` (Not tested) | There is no result yet | No check has run, or every check was skipped because its conditions were not met |
| `오류` (Error) | A check failed | The tool or the device returned an error, or the check timed out (120 seconds by default) |

- `확인필요` is a normal result. Most items end there even when nothing is wrong. Follow the test procedure of the item and set the verdict yourself.
- Do not report `미점검` or `확인필요` items as passed.
- An item shows `점검 중` (Running) while its checks run and `대기` (Waiting) while it waits its turn. An item that already had a result stays in the list of its previous verdict until the new result is in.
- If the note of a `미점검` item says `자동 점검 조건 미충족` (conditions for automatic checks not met), fix the reason given after it. Often hooks are not attached or no traffic has been received.

## How results are combined

One item can have several checks. Its verdict is the result that comes first in this order:

`취약` > `확인필요` > `오류` > `양호`

- Checks that could not run because their conditions were not met do not count. The note lists them after `미수행` (Not run).
- A `양호` result is either solid evidence or supporting evidence. Supporting evidence means "searched but found nothing", "saw one good example", or "nothing wrong at the moment of the check". It is marked `양호 (보조)` (Pass, supporting) or `보조 근거` (Supporting evidence).
- Without any solid evidence, the item becomes `확인필요` and the note says `보조 근거만 확보 → 양호 판정 근거 부족, 미확인 범위 수동 확인` (only supporting evidence, not enough for a pass, check the rest manually).

### Older results

When the app or the tool changes, earlier results are marked with the reason, for example `양호 (이전 빌드 결과)` (Pass, result from an earlier build). A `양호` marked this way no longer counts as evidence, so the item can change to `확인필요`. A `취약` result stays `취약`. The mark goes away when you run the check again.

| Mark | Reason |
|---|---|
| `이전 빌드` (Earlier build), `다른 앱` (Other app), `다른 플랫폼` (Other platform) | The target changed |
| `이전 판정 기준` (Earlier rules) | The tool's verdict rules changed |
| `입력 빌드 불일치` (Input builds differ), `기기 앱 빌드 불일치` (Device build differs), `빌드 미확인` (Build unknown) | The APK, the source, and the app on the device have different versions, or a version is unknown |
| `민감 표시 전` (Before a mark), `민감 표시 해제 전` (Before a mark was removed) | You added or removed a `민감 표시` (Sensitive mark) after the check |
| `이전 실행` (Earlier run) | The server was restarted and no new hook or traffic data has been seen yet |

## When the tool gives a pass

All of these conditions must be met.

- There is no `취약`, `확인필요`, or `오류` result. If some code or files could not be read, the check returns `확인필요`, so the item does not pass.
- There is at least one piece of solid evidence, not only supporting evidence.
- That evidence comes from the current app and the current verdict rules.

Only two things count as solid evidence: what the app declares in its settings, and what the tool measured itself. Finding no weak code or plain text is supporting evidence, so it does not give `양호` on its own.

| Evidence | Examples |
|---|---|
| App settings | Settings that do not allow user CAs (NETWORK-05), a current `targetSdkVersion` (CODE-02), a build that does not allow debugging (RESILIENCE-15), default ATS settings on iOS (NETWORK-02) |
| Values measured in the app files | The share of obfuscated class names (RESILIENCE-11), the libraries in the lock file compared with a vulnerability list (CODE-05) |
| Hook detection test | The app closes itself when a test hook is set (RESILIENCE-10) |
| Traffic | The app rejected an untrusted certificate (NETWORK-04) |

- Checks that search storage, logs, or code stay at `확인필요` even when they find nothing. Look at what was searched and set the verdict yourself.
- An app that does not use the feature at all also stays at `확인필요`. Once you have confirmed that, set `해당없음`.
- More checks run when you connect a device, hooks, or traffic. If they record something a person has to look at, an item that was `양호` can change to `확인필요`.
- `양호` means that the settings or measured values of that item meet the criteria. It does not guarantee that there is no vulnerability. For the limits of the tool, see [Security and limits](security.md).

## How values are judged

Values found in files on the device and in logs are judged by what they look like rather than by their name. For values in traffic, the destination and encryption also matter ([Traffic and proxies](traffic.md)).

| Value | Example | Verdict |
|---|---|---|
| Readable password, login token, key, resident registration number, or card number | `password=Summer2026!` | `취약` |
| Readable value whose name says it is encrypted or hashed | `enc_pin=123456`, `password_hash=Summer2026!` | `취약` |
| Token or session number whose purpose is not stated | A long random value named `token` or `session_id` | `확인필요`. Check whether it is used for login. If the name states the purpose, as in `access_token` or `login_session_id`, it is `취약` |
| Mobile number | `store_phone=010-1234-5678` | `확인필요`. Check whose number it is. If the name refers to the user, as in `user_phone`, it is `취약` |
| 16 digits written without separators and without a card name | Digits in `memo` | `확인필요`. Check whether it is another number, such as an order number |
| Public key shipped in the app | Google API key, Mapbox `pk.` token | `확인필요`. Check the usage restrictions of the key |
| Stored email address, name, address, date of birth, or a number whose name does not say what it is, such as `account_no` | `email=user@example.com` | `확인필요`. Check whether the app needs to store it |
| Value that looks like ciphertext or a hash | `password=5f4dcc3b5aa765d61d8327deb882cf99` | `확인필요`. Check the encryption method and where the key is kept, or the hash algorithm and salt |
| Short value in a log that may be a code or state name, under a name that says encrypted or hashed | `enc_password=step1`, `enc_password=E1001` | `확인필요`. Check whether it is plain text |
| Stored long random value with an unknown purpose | A long string named `data` | `확인필요` |
| Text in a log that is not a secret | `password_hash=SHA-256`, `password=changed`, masked values | Not counted. The same text stored in a file can come up as `확인필요`, so check it yourself |

- Passwords, tokens, resident registration numbers, card numbers, and mobile numbers follow the same rules in files, databases, logs, and hooks. Some values depend on the place. A server session cookie (`JSESSIONID`) and a number named only `account_no` are `확인필요` when stored and `취약` when written to a log.
- Values you gave a `민감 표시`, and test values you registered as a password, PIN, token, card number, mobile number, or similar, are `취약` whatever name they are stored under. A mobile number registered as `010-1234-5678` is also found when it is written differently, as in `+82 10-1234-5678`. Values registered as an email address, a name, or similar, hashes of registered values, and short numbers that may match by chance are `확인필요`. Hooks that watch storage and logs do not tell the kinds of registered values apart, so they report email addresses and names as `취약` too.
- A random value with the same length as a token can be marked `취약` even if it is ciphertext. If the app encrypted it, check where the key is kept and change the verdict.
- The color on the screen marks the values that led to `취약` or `확인필요`. Values that the app or the tool masked are not marked. `자동 표시 없음, 직접 확인` (No automatic marks, check manually) does not mean the data is safe.

For the detailed rules, see [section 5 of SPEC.md](../../SPEC.md#5-플러그인-api-와-로스터) and [section 14.5](../../SPEC.md#145-근거-표와-노출된-값-xraygunfindingspy-xraygunexposurepy) (in Korean).

## Manual checklist

Items that the tool cannot judge and a person has to check are kept out of the results in the `취약점` (Vulnerabilities) tab and listed in the `수동 점검표` (Manual checklist) tab. In the terminal, use `xraygun manual`. To see which items are on it, open the [list of all items](../../CHECKLIST.md) (in Korean).

- An item moves to the results only when it becomes `취약` or `오류`, whether the tool or you set the verdict. If it is no longer `취약` or `오류` after another run, it returns to the checklist.
- Automatic checks run for these items too. Evidence that only leads to `확인필요` does not move the item. It is counted as `단서 N건` (N leads), and items with leads are grouped first under `자동으로 찾은 단서 있음` (Leads found automatically).
- The checklist shows both `확인필요` and `미점검` as `남음` (Remaining). An item is finished when it is `양호` or `해당없음`. This includes items that the tool itself marked `양호`.
- `남음` items have not passed. They are not part of the result counts or the progress, so check them separately.

## Set a verdict yourself

In the dashboard, open an item and use the verdict buttons or the keyboard: `V` vulnerable, `C` needs review, `G` pass, `N` not applicable, `E` note, `R` check again. In the terminal UI, press the same letters in lowercase. Capital `R` there runs every check. You can also use these commands.

```bash
xraygun set STORAGE-04 pass --note "AES-GCM, Android Keystore"   # verdict and note. Also fail, review, na, or the Korean names
xraygun note STORAGE-04 "checked on build 1.2.0"                 # change only the note, not the verdict
xraygun run STORAGE-04                                           # check again. Does not run if the item is pinned
xraygun run STORAGE-04 --include-locked                          # unpin and check again
xraygun set STORAGE-04 pending                                   # delete the results and start over
```

### Pinning

A verdict you set yourself is pinned. Automatic checks do not change it, and they stop for that item while it is pinned. `전체 점검` (Check all) and `xraygun run --all` skip it too. If you switch to a new build of the app, review the pinned items yourself.

- The screen shows both `도구 판정` (Tool verdict) and `내 판정` (My verdict).
- To unpin, use `다시 점검` (Check again) in the dashboard, the `u` key in the terminal UI, or `--include-locked`. If none of the checks can run, your verdict stays and remains pinned.
- Automatic checks do not overwrite a note you wrote. If you clear the note, the tool's summary comes back.

> **You cannot undo `pending` or `결과 지우기` (Clear results) in the dashboard.** They delete the item's results, evidence, and note, and unpin it. The verdict history and evidence files that were already saved are kept.

## When verdicts are updated

| Checks | When they run |
|---|---|
| Code, manifest, and app files | When the server starts, when you ask, and when an input file changes |
| Device | Every 10–300 seconds while the device is connected |
| Hooks | Every 15–30 seconds, and at once when a script sends a verdict or the session ends |
| Traffic | Every 20–30 seconds, and at once when a tagged request arrives or the session ends |

- The interval is the minimum time after the previous run ends. The interval and time limit of each item are in the [list of all items](../../CHECKLIST.md).
- Hook and traffic checks look at the whole session every time, so an item that was `양호` can become `취약` later. While a bypass script is on, the related items stay at `확인필요` ([Hooks](hooks.md)).
- The iOS system log is read in short samples, so logs between samples can be missed. On Android, the logs between runs are read as well.

Progress is the share of `양호` and `취약` items among the results, without `해당없음`. `xraygun status` shows it.
