# Commands

This chapter describes what each `xraygun` command does, the options you use most, and how to read the output. To follow a test from start to finish, read [Testing workflow and screens](usage.md) first.

## Command list

| Command | What it does | Details |
|---|---|---|
| `init` | Create the configuration file `xraygun.yaml` | [Configuration file](configuration.md) |
| `doctor` | Check installed tools and device connections | [doctor](#doctor) |
| `devices` | Show connected devices and select the one to test | [Preparing devices](devices.md) |
| `pull` | Pull the APK from an Android device and decompile it | [pull](#pull) |
| `serve`, `start` | Run automatic checks and the web dashboard server. `start` opens the terminal UI as well | [Testing workflow and screens](usage.md) |
| `tui` | Connect a terminal UI to a running server | [Testing workflow and screens](usage.md) |
| `watch` | Print verdict changes and logs line by line | [Testing workflow and screens](usage.md) |
| `status` | Summary of the results | [status](#status) |
| `store` | Values the app saved | [store](#store) |
| `values` | Register test values and mark sensitive ones | [values](#values) |
| `vulns`, `vuln` | List of vulnerable items, explanation and evidence for one item | [vulns, vuln](#vulns-vuln) |
| `manual` | Manual checklist and stores the tool cannot read | [manual](#manual) |
| `set`, `note` | Enter a verdict or a note | [set, note](#set-note) |
| `run` | Run automatic checks again | [run](#run) |
| `report` | Save a report | [report](#report) |
| `items` | Checklist items and their standard IDs | [items](#items) |
| `checks`, `checklists`, `standards` | Look up automatic checks, built-in checklists, and standards | [checks, checklists, standards](#checks-checklists-standards) |
| `hooks` | Attach hooks and manage scripts | [Hooks](hooks.md) |
| `flows` | Import and list traffic, manage capture sessions | [Traffic and proxies](traffic.md) |
| `proxy`, `ca` | Set and clear the device proxy. Check, install, and remove the proxy CA | [Traffic and proxies](traffic.md) |
| `dump` | Dump app files, memory, DEX, modules, and Keychain | [Dumps and iPhone access](dump.md) |
| `ssh` | Connect to a jailbroken iPhone and read its stores | [Dumps and iPhone access](dump.md) |

For all options, run `xraygun <command> --help`.

## Common options

| Option | Used by | Meaning |
|---|---|---|
| `--server URL` | `status` through `report` in the table above, `tui`, `watch`, and others. The server must be running | Server to connect to. The default is `http://127.0.0.1:8765`. If you omit it, `values` finds the server of the project |
| `-p FILE` | `serve`, `start`, `pull`, `doctor`, `devices`, `items`, `values`, and others | Configuration file. The default is `xraygun.yaml` in the current folder |
| `--demo [android\|ios]` | Commands that take `-p`, except `dump`, `ssh`, `hooks init`, and `hooks new` | Run a simulation without a configuration file or a device |
| `--json` | Commands that show lists and results | JSON output for other programs |

- Errors go to standard error as `오류: ...` (Error), and the command ends with exit code 1. A command that succeeds returns 0, even if there are vulnerable items.
- The exit code is also 1 when `devices` finds no connected device, `store` cannot read the stores, or `standards` does not know an ID. Ctrl+C returns 130, or 0 for `serve`, `watch`, and `store --watch`.
- Passwords, tokens, and personal data read from the app are printed unmasked. Exposed values are yellow. In output without color, they start with `!`. Check the output before you share it.

## Try it in the simulation

The output in this chapter comes from the simulation, and `...` marks parts that were cut. Keep the server running and run the commands in another terminal. Add `--demo` to commands that take `-p`, such as `pull` and `values`.

```bash
xraygun serve --demo android
```

- To show live updates, a few states change every 20 seconds, such as whether `frida-server` is running and the screen protection setting. Some verdicts change with them.
- Traffic records and the proxy and CA state stay in `xraygun-demo-android` (`xraygun-demo-ios` for iOS) in the temporary folder and carry over to the next run. To start fresh, stop the server and delete that folder.
- A word right after `--demo` is read as the platform. If you see `플랫폼 값 오류` (Invalid platform), name the platform too, as in `xraygun flows import --demo android capture.har`.

## status

Shows stored values, verdicts, and what is left on the manual checklist on one screen.

```bash
xraygun status
xraygun status --group STORAGE,NETWORK --status fail  # item table narrowed by category and verdict
xraygun status --wide   # table of every item with full notes
xraygun status --json   # also includes the device, test environment, and app file details
```

```
x-raygun  com.example.demoapp 1.4.2   Pixel 6 (demo), Android 13   2026-12-30 11:32 점검

저장된 값  ...행, 표시된 값 ...개
                      저장된 행  표시된 값
SharedPreferences             4          2  토큰, 비밀번호
DataStore                     2          1  토큰
SQLite, Room                  5          6  비밀번호, 카드번호, 토큰
내부 파일                     1  자동 표시 없음, 직접 확인
...

취약 ...건, 이 중 심각도 상 ...건
수동 점검표를 뺀 ...개 항목 중 ...개 적용. 의심 근거가 있어 확인할 항목 ...개, 직접 확인만 남은 항목 ...개

저장소       취약     ...  01 03 06 ...
...

수동 점검표 ...개 중 ...개 남음  → xraygun manual
  도구가 판단할 수 없어 직접 확인할 항목, 단서 있음 ...개

먼저 고칠 취약점  ...건 중 6건, 심각도, 노출된 값, 공격 난이도 순
STORAGE-01  저장한 값이 원문이거나 다른 앱에 열려 있음
            휴대폰을 손에 넣은 사람이 계정 정보를 그대로 볼 수 있음
...
```

From top to bottom: stored rows and marked values per store, the number of vulnerable items, verdicts by category, items left on the manual checklist, and what to fix first.

- `표시된 값` (Marked values) counts the values the tool recognized and the ones you marked as sensitive. `자동 표시 없음, 직접 확인` (No automatic marks, check manually) does not mean the store is safe.
- In the `저장소` (Storage) row, `01` means STORAGE-01.
- `의심 근거가 있어 확인할 항목` (Items with suspicious evidence) are `확인필요` (Needs review) items where the tool found a suspicious value or behavior. For `직접 확인만 남은 항목` (Items left to check by hand), the tool found nothing, so follow the procedure.
- Items on the manual checklist are counted separately ([Verdict rules](verdicts.md#manual-checklist)).
- In the item table, `(고정)` (Pinned) means you set the verdict yourself, and `(점검중)` (Running) means a check is in progress.

## store

Shows the values the app saved. They are grouped into stores, such as SharedPreferences, SQLite, external storage, and logs on Android, and UserDefaults, Keychain, and Core Data on iOS. Run `xraygun store` to see their names. The full list is in [section 14.2 of the design document](../../SPEC.md#142-읽는-곳과-저장소-목록-xraygunstoressourcespy-classifypy) (in Korean).

### View all values

Start by reading every stored value. Logs come last.

```bash
xraygun store --all                  # up to 200 rows. Use --full for all
xraygun store --all --find 010-1234  # only rows with this text in a name or value
xraygun store --all --marked         # only rows with marked values. Same as --exposed
xraygun store db --all               # one store only
```

```
prefs  shared_prefs/auth.xml  SharedPreferences
  ...
  user_pw     ! P@ssw0rd!  비밀번호
  user_id     demo_user
...
db  databases/app.db › users  SQLite, Room
  1행  id: 1   username: demo_user   password: ! P@ssw0rd!   card_number: ! 1234-5678-9012-3456
  2행  id: 2   username: wal_user   password: ! WalPass#2024   card_number: ! 4111-1111-1111-1111
...
```

Each heading line shows the store, the path, and the table name. `1행` means row 1, and `비밀번호` (Password) is the kind of value the tool recognized. When you save the output to a file or pass it to another command, as in `xraygun store --all --full | findstr password` (`grep` on macOS and Linux), every row includes its store and path.

### View one store or table

```bash
xraygun store                           # list of stores with the number of rows and marked values
xraygun store db                        # every table in one store
xraygun store db users                  # one table. Part of the name is enough
xraygun store --find P@ssw0rd           # search every store
xraygun store db users --csv users.csv  # save the table as a CSV file
xraygun store db --refresh              # read from the device again, then show
```

```
SQLite, Room  /data/data/com.example.demoapp/databases/  백업에 포함
지운 행도 파일에 남을 수 있음

app.db › users  20 KB  마지막 변경 2024-05-01
           id  username   password        card_number
      integer  text       text            text
  ─────────────────────────────────────────────────────────────
   1        1  demo_user  ! P@ssw0rd!     ! 1234-5678-9012-3456
   2        2  wal_user   ! WalPass#2024  ! 4111-1111-1111-1111
  2행   표시된 값 4개
```

The first two lines say that this store is included in backups and that deleted rows can remain in the file.

You see up to 100 rows per table and 400 characters per value. `--full` shows everything the tool read. The CSV file puts `'` before values that a spreadsheet could read as a formula. It holds the raw values, so delete it when the test is over.

### Watch for new values

```bash
xraygun store --watch               # press Ctrl+C to stop
xraygun store --watch --timeout 60  # stop after 60 seconds
```

```
11:39:18  + 앱 로그  6행
        시각                태그          내용
...
 +2135  12-30 12:15:32.827  LoginManager  ! login request user=demo_user password=P@ssw0rd!
...
```

New and changed rows appear as you use the app. This example shows six new rows in the app log, with time, tag, and message. The interval is [`stores.interval`](configuration.md) in the configuration file.

### How stores are read, and limits

| Platform | How it reads | When it cannot read |
|---|---|---|
| Android | `run-as` for debuggable apps, root access for the rest | Without a device, the latest `xraygun dump files` result |
| iOS | A jailbroken device with a registered [SSH account](dump.md#connect-to-a-jailbroken-iphone-over-ssh) | The latest `files` and `keychain` dumps |

- Nothing is written to the device. The values stay in the server's memory only, and reading a store does not change any verdict by itself.
- The tool reads the 500 most recent files in each store, 5,000 rows per table plus up to 500 later rows with exposed values, and the last 5,000 log lines. It reads up to 256 MiB at a time and continues with the rest on the next read.
- If the device disconnects, the values already read stay. Reading continues when the device is back.

## values

Tells the tool about sensitive values it did not recognize. Automatic marks rely on names and patterns, so they miss values you can only judge if you know the app, such as a medical memo or a four-digit password.

```bash
xraygun values mark --path databases/app.db --name users.username --label 이름  # mark by name
xraygun values add --mark            # mark by value. Type the value after you run it
xraygun values add --label 비밀번호  # register a test value you will type into the app
xraygun values list                  # all known values, including those from traffic and hooks, and where they were found
xraygun values remove 8a869a17f3     # delete by the ID in the list
```

```
민감 표시: databases/app.db 의 users.username (번호 8a869a17f3, 지금 저장된 값 2개) → 저장소 다시 판정
```

The output gives the ID of the mark and the number of values stored there now, and says that the storage items are being judged again. `--label` takes the kind of value in Korean: `이름` means name, and `비밀번호` means password.

| Method | Target | Verdict |
|---|---|---|
| `mark` | That name in that file. Use the key for settings files, `table.column` for databases, and a path such as `profile.memo` for JSON. Enter it as `store --all` shows it | Vulnerable, whatever the content is |
| `add --mark` | The same value in stores, logs, and traffic | Vulnerable, whatever the kind is |
| `add` | Same as above | Vulnerable for passwords, PINs, tokens, card numbers, mobile numbers, and similar. Needs review for names, email addresses, and similar. A mobile number is also found when written with `+82` or without separators |

- You cannot put the value on the command line. Type it at the hidden prompt, or pass it on standard input, as in `cat value.txt | xraygun values add -`, which reads the first line.
- A value needs at least four characters (three for a Korean name). Use `mark` for shorter values and for common ones such as `1234`.
- If you omit `--label`, the tool sets the kind only if the format shows it, as with an email address or a card number. All other values get needs review. So can values that may match by chance, such as short numbers.
- When you register, mark, or delete a value, the related items are judged again right away. If the server is off or the device is disconnected, the change applies at the next check.
- Registered values and marks are saved as plain text in `values.json`, next to the state file.
- In the simulation, registered values and marks disappear when the server stops.

## vulns, vuln

```bash
xraygun vulns                          # vulnerable items
xraygun vulns review --group PLATFORM  # items in the app interaction category that need review
xraygun vuln STORAGE-01                # explanation and evidence for one item
xraygun vuln STORAGE-01 --full         # long values, all evidence, and check conditions
```

`vulns` lists the items in the order to fix them, with one key piece of evidence each.

```
취약 ...건

심각도 상  ...건
...
STORAGE-07     민감한 값을 로그나 오류 보고에 기록함
               ! login request user=demo_user password=P@ssw0rd!
...
수동 점검표 ...개 중 ...개 남음  → xraygun manual
  이 목록에 없는 항목, 도구가 판단할 수 없어 직접 확인, 단서 있음 ...개
```

In this example, STORAGE-07 writes a password to the log. `심각도 상` means high severity.

Give the verdict as `fail`, `review`, `pass`, `na`, `pending`, `error`, `running`, or `all`, or by its Korean name, such as `취약` (Vulnerable). Items on the manual checklist do not appear here. They are in the `--json` output, where their `lane` is `manual`.

`vuln` shows what the vulnerability is, the evidence found in this app, how it is exploited, how to fix it with code examples, how to verify the fix, and the standard IDs, in that order.

```
취약  STORAGE-01  심각도 상  저장소

저장한 값이 원문이거나 다른 앱에 열려 있음
...
이 앱에서 찾은 근거  ...건, 이 중 의심 근거 ...건
  shared_prefs/auth.xml
    ...
    user_pw              ! P@ssw0rd!
  ...
  SharedPreferencesImpl$EditorImpl.putString
    ...
    user_pw              ! hunter2!x
      호출한 코드 com.example.demoapp.SessionManager.saveCredentials(SessionManager.java:18)
...
```

Evidence is grouped by file or function. `호출한 코드` (Calling code) is the code in the app that saved the value. `찾았으나 나오지 않은 것` (Searched, nothing found) records searches that had no match. That alone does not make the item a pass.

## manual

Collects what a person has to check because the tool cannot finish it alone. There are two kinds: items on the manual checklist, and `[수동]` (Manual) stores that the tool cannot read.

```bash
xraygun manual          # checklist items and [수동] stores
xraygun manual CODE-04  # explanation of a checklist item and what to check
xraygun set CODE-04 pass --note "server rejects old builds"  # result of a checklist item
xraygun manual 9        # path, reason, and steps for store number 9
xraygun manual 9 --result fail --note "key is hardcoded"     # result of a store. fail, review, pass
xraygun manual 9 --result none --note ""                     # clear the result and the note
```

```
수동 점검표  ...개 중 ...개 남음
도구가 판단할 수 없어 사람이 확인하는 항목이며 확인하기 전에는 양호로 보면 안 됨

  자동으로 찾은 단서 있음  ...개
    CRYPTO-08      토큰과 키에 쓰는 난수 확인 필요  심각도 중  단서 ...건
                   토큰, 키, 인증 번호를 만드는 코드에 Random과 Math.random이 없고 SecureRandom만
                   쓰이는지 확인
...

구조상 볼 수 없는 곳  저장소 ...곳
   1  [수동] Android Keystore의 키 원문                                     and-keystore-key
...
아직 자동으로 못 보는 곳  저장소 ...곳
   9  [수동] SQLCipher로 암호화한 DB                                        and-sqlcipher
...
```

- Items with `단서` (Leads) come first, each with what to check. Do not treat an item as a pass before you check it. Items that become vulnerable move to `vulns`, and items that end in an error move to `vulns error`.
- `구조상 볼 수 없는 곳` (Cannot be read by design) lists places the device does not let anyone read. `아직 자동으로 못 보는 곳` (Not read automatically yet) lists places a person can open.
- The numbers differ by platform, so take them from the list.

```
저장: 9번 SQLCipher로 암호화한 DB → 취약, 비고: key is hardcoded
점검 항목의 판정은 바뀌지 않음 → 바꾸려면 xraygun set STORAGE-01 fail
```

The result of a store is saved per app and goes into the report under `직접 확인한 저장소` (Stores checked by hand). It does not change the verdict of any item, so set that separately.

## set, note

```bash
xraygun set STORAGE-01 fail --note "token stored in shared_prefs" --by tester1
xraygun note NETWORK-01 "retry with Burp"  # change only the note
xraygun note NETWORK-01 ""                 # delete your note. The tool's summary comes back
xraygun set STORAGE-01 pending             # erase the results and check from the start
```

```
STORAGE-01 내부 저장소 민감 데이터 비암호화 저장: 취약 (수동 판정 고정) - 비고: token stored in shared_prefs
NETWORK-01 Android 평문 통신 허용 설정: 취약 (잠금 해제) - 비고: retry with Burp
STORAGE-01 내부 저장소 민감 데이터 비암호화 저장: 미점검 (잠금 해제)
```

`수동 판정 고정` means your verdict is pinned, `잠금 해제` means the item is not pinned, and `비고` is the note.

| Value | Korean name | Result |
|---|---|---|
| `pass`, `fail`, `review`, `na` | `양호` (Pass), `취약` (Vulnerable), `확인필요` (Needs review), `해당없음` (N/A) | Pins the verdict. Automatic checks do not change it |
| `pending` | `미점검` (Not tested) | Unpins the item, deletes its results, evidence, and note, and checks it again |

You cannot undo what `pending` deletes. To get only the automatic verdict back, use `xraygun run STORAGE-01 --include-locked`. `--by` sets the name recorded in the history and the report. The default is `cli`.

## run

```bash
xraygun run STORAGE-07 NETWORK-01        # specific items
xraygun run STORAGE-01 --include-locked  # unpin and replace with the automatic result
xraygun run --all                        # every item with automatic checks, except pinned and N/A items
xraygun run --all --include-locked       # pinned items too
```

```
STORAGE-07: 자동 점검 실행 요청 완료
NETWORK-01: 자동 점검 실행 요청 완료
```

- The command only requests the checks (`실행 요청 완료`, Requested) and returns at once. See the results with `watch`, `status`, or on the screens.
- A pinned item is refused with the error `수동 판정 고정 항목 → 잠금 유지` (Pinned item, left as is). If any item is refused, the others still run and the command ends with exit code 1.
- `--include-locked` keeps your note. If none of the checks can run, your verdict and the pin stay too.
- Without a device, only the checks on app files run. Device checks wait until one is connected. Items without automatic checks give the error `수동 점검 항목 (자동 점검 없음)` (Manual item, no automatic check).

## report

```bash
xraygun report -o report.md                           # everything. Without -o, prints to the screen
xraygun report --sections summary,fail -o summary.md  # selected sections only
xraygun report --format json -o report.json           # JSON, always everything
```

The report holds the current results on the server, so save it after you finish the verdicts. An existing file with the same name is overwritten without asking. The report contains raw evidence, so check it before you hand it over. For section names and formats, see [Reports](reports.md).

## items

Shows checklist items with their severity, platform, and standard IDs, without a server.

```bash
xraygun items                                 # the project's checklist, or the built-in one
xraygun items --group STORAGE --platform ios  # narrow by category and platform
xraygun items --checklist my_checklist.yaml   # another checklist file
xraygun items --platform ios --json           # also descriptions, procedures, and automatic check settings
```

To change or add items, see [Adding items and plugins](extending.md).

## checks, checklists, standards

These commands look up lists that ship with the tool, without a server or a network connection. For how items relate to standards, see [Checks and standards](checks.md).

```bash
xraygun checks      # name, platform, and description of each automatic check
xraygun checklists  # names and versions of the built-in checklists
xraygun standards MASWE-0006 MASTG-TEST-0226 M9  # look up MASVS, MASWE, MASTG, and Mobile Top 10 IDs
```

```
 ID               구분                분류                 플랫폼
...
 MASWE-0006       MASWE               MASVS-STORAGE        android, ios
   제목 Sensitive Data Not Excluded From Backup   MASVS 매핑 MASVS-STORAGE-2
   URL https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0006/
...
MASWE-0006: CWE: 212, 313
MASTG-TEST-0226: MASWE: MASWE-0063
```

The columns are ID, type, category, and platform, followed by the title, the MASVS mapping, and the URL. The linked CWE and MASWE IDs are below the table.

## pull

Copies the APK of an app installed on an Android device to your PC. iOS is not supported.

```bash
xraygun pull --list                # installed apps. Find the name to put in target.package
xraygun pull                       # pull only
xraygun pull --decompile --update  # pull, decompile, and update the configuration file
xraygun pull --out work/apk        # folder to save in. The default is .xraygun/apk
```

The output shows the files, the app details, and the values to put under `target` in the configuration.

```
APK 추출: com.example.demoapp (demo(시뮬레이션)) → work\apk
...
산출물 정보 저장: ...
...
  version: 1.4.2 (versionCode 142)
  sdk: minSdk 21, targetSdk 28
  debuggable: True
  signer: 미수집
...
xraygun.yaml target 권장 값:
  apk: work\apk\base.apk
```

- If `apktool` and `jadx` are installed, `--decompile` adds `manifest`, `source_dir`, and others to the last part (`권장 값`, Recommended values).
- `signer: 미수집` (Not collected) means that `apksigner` is not installed, so the signer was not recorded. The APK itself is fine.
- `--update` changes only these values in the configuration file and keeps its comments. If `target` is written on one line (`{ }`), the whole file is rewritten and the comments are lost. You cannot combine it with `--demo` or `--json`. For the full steps, see [Configuration file](configuration.md#prepare-android-app-files).

## doctor

Checks the tools, device, hooking, and traffic setup a test needs. If a tool is missing, `조치` (What to do) below the table tells you how to install it.

```bash
xraygun doctor         # tools and connected devices, plus the project if xraygun.yaml exists
xraygun doctor --demo  # simulation
```

```
 구성 요소            용도                   플랫폼   상태                   경로 / 상세
...
 jadx                 APK Java 소스 복원     android  미설치
 Android 기기         adb 연결 상태          android  연결됨 (시뮬레이션)    demo(시뮬레이션)
                      (target.device)
...
조치
  jadx: jadx 설치 후 PATH 등록 (github.com/skylot/jadx 릴리스) - ...
...
```

The columns are component, purpose, platform, state, and path or details. Here, `jadx` is not installed (`미설치`) and the device is connected (`연결됨`). A missing tool is not always a problem. Look only at the rows your platform and features need.

| Row | What it checks |
|---|---|
| `Android 기기`, `iOS 기기` (Device) | Connection of the device to test. If it is down, the details give the reason |
| `기기 사용자` (Device users) | Users on the device and `target.extra.user` in the configuration |
| `frida`, `브리지 번들` (Bridge bundle) | The Frida package on the PC and the Frida files that ship with the tool |
| `frida-server (기기)` (Device) | Whether it is running on the device and matches the version on the PC |
| `후킹 스크립트` (Hook scripts) | Number of scripts and errors |
| `프록시 리스너` (Proxy listener) | Whether a proxy is running at the configured address |
| `기기 프록시` (Device proxy), `프록시 CA 신뢰` (Proxy CA trust) | Proxy setting and CA installation on the Android device |
| `트래픽 수신` (Traffic intake) | Whether the server accepts traffic, and the capture session |

Features you turned off in the configuration show `비활성` (Disabled). `--json` prints the table and the configuration together. It hides secret settings such as tokens as `설정됨 (N자)` (Set, N characters).

## Troubleshooting

| Message | What to do |
|---|---|
| `서버 연결 실패: ... → 'xraygun serve' 실행 여부와 --server 값 확인` (Cannot connect to the server) | Start the server. If you changed the port, give the address, as in `--server http://127.0.0.1:9000` |
| `프로젝트 설정 파일 없음: xraygun.yaml` (No configuration file) | Run the command in the folder that has the file, or point to it with `-p`. If there is none, run `xraygun init` |
| `서버가 이 명령을 지원하지 않는 버전` (The server version does not support this command) | Stop the server and start it again with the version that is installed now |
| `adb 사용 불가` (adb is not available) | Check the device connection with `xraygun devices` ([Preparing devices](devices.md)) |
| `기기에 패키지 ... 미설치` (Package not installed on the device) | Check the package name with `xraygun pull --list`. For an app in a work profile, set `target.extra.user` |
| `지금 읽은 저장소에 이 경로와 이름의 값 없음` (No value at this path and name) | Enter the path and name exactly as `xraygun store --all` shows them. Delete the mark you already made with `values remove` |
