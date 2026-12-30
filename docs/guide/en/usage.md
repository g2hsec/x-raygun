# Testing workflow and screens

This chapter walks you through testing one app from start to finish and shows how to read results and set verdicts in the web dashboard and the terminal UI. If you have not installed the tool yet, start with [Installation](install.md).

The screens and evidence show passwords, tokens, and personal data read from the app in plain form. Check the content before you share your screen or hand over a file, and delete the evidence when testing is over ([Security and limits](security.md)).

## Testing workflow

1. Check your setup. `xraygun doctor -p xraygun.yaml` tells you what is missing among the tools, the device connection, the proxy, and Frida.
2. Prepare the app files. On Android, `xraygun pull --decompile --update` fetches the installed app. On iOS, put the path of a decrypted IPA in the configuration ([Configuration file](configuration.md)).
3. To also watch the running app and its traffic, set `hooks.enabled` and `traffic.enabled` to `true` in the configuration file, then set up the proxy and CA on the device ([Hooks](hooks.md), [Traffic and proxies](traffic.md)).
4. Start the server. Run `xraygun serve -p xraygun.yaml` and open `http://127.0.0.1:8765` in a browser. Automatic checks start right away.
5. Use the app. Log in with a test account, then view data, pay, send the app to the background, and log out. The tool can only see values and traffic from features you actually use.
6. In the `저장소` (Stores) tab, read every stored value. If a sensitive value has no mark, add a [sensitive mark](#view-stored-values-and-mark-sensitive-ones).
7. In the `취약점` (Vulnerabilities) tab, look at the [evidence](#view-the-evidence) for `취약` (Vulnerable) and `확인필요` (Needs review) items and [set a verdict](#set-a-verdict).
8. In the `수동 점검표` (Manual checklist) tab, [check each item yourself](#manual-checklist) and set its verdict.
9. If you changed the configuration or the app, [check again](#check-again).
10. With the server still running, save the [report](reports.md). Then undo the device settings.

```bash
xraygun flows session stop          # if you captured traffic
xraygun report -o report.md
xraygun proxy clear                 # remove the device proxy
xraygun ca uninstall                # if you installed the CA in the system store
```

If you leave the proxy set, the device loses its internet connection once the proxy on your PC stops. If you leave the CA installed, traffic from the device can still be decrypted. For devices that had their own proxy before, and for iPhones, see [Preparing devices](devices.md#undo-the-changes).

One configuration file covers one device. To test two devices at once, give each its own configuration file, evidence folder, server port, and proxy port.

## Start the server

```bash
xraygun serve                                # xraygun.yaml in the current folder
xraygun serve -p bank-app.yaml --port 9000   # another configuration file and port
xraygun serve --demo                         # Android simulation. No device or tools needed
xraygun serve --demo ios --no-run-on-start   # iOS simulation, skip automatic checks at startup
```

`xraygun serve --demo` prints the following.

```
대시보드: http://127.0.0.1:8765
경고: 증적에 비밀번호·토큰·개인정보 원문 포함 → 상태 파일·보고서·증적 폴더에도 원문 저장, 화면 공유·파일 전달 전 확인, 점검 종료 후 삭제
프로젝트: 시뮬레이션 프로젝트 (Android) / 체크리스트: 모바일 앱 취약점 진단 체크리스트 (...)
대상: android com.example.demoapp / 백엔드: demo(시뮬레이션)
후킹 서비스: 미부착 (demo(시뮬레이션, Frida))
트래픽 분석: 수신 대기 (POST /api/flows, 토큰 미설정, 세션 0, 감시 없음)
종료: Ctrl-C
```

The lines show the dashboard address, a warning that evidence contains raw values, the project and checklist, the target app and device backend, the hook service, the traffic service, and how to stop.

- `미부착` (Not attached) means the tool has not connected to the app yet, which is normal right after startup. If hooks are on, it connects by itself once the server is up. The hook and traffic lines appear only in projects that turn those features on.
- Stop the server with `Ctrl-C`. Verdicts and notes are saved whenever they change, so you can start again with the same configuration file and continue. Verdicts in a simulation are not saved.
- The server has no login. If you use `--host` to listen on an address other than `127.0.0.1`, anyone on the same network can read the evidence and change verdicts. To view it from another PC, use an [SSH tunnel](security.md#connect-from-another-pc).

To view results in a terminal, use these commands.

```bash
xraygun start -p xraygun.yaml                # run the server and the terminal UI together
xraygun tui                                  # connect a terminal UI to a running server
xraygun tui --server http://127.0.0.1:9000   # a server that is not at the default address
```

If you quit a screen opened with `start` by pressing `q`, the server stops too. If you quit one opened with `tui`, the server keeps running. For all options, see [Commands](commands.md).

## Screens

The web dashboard and the terminal UI (TUI) show the same tabs in the same order and open on `저장소`.

| Tab | What it shows |
|---|---|
| `저장소` (Stores) | Values the app saved in settings, databases, files, and logs. Sensitive marks. Stores the tool cannot read are listed as `[수동]` (Manual) |
| `개요` (Overview) | Number of stored values, number of vulnerable items, verdicts by category, what to fix first, items left on the manual checklist |
| `취약점` (Vulnerabilities) | For each item: explanation, evidence found in this app, how to fix it, verdict and note |
| `수동 점검표` (Manual checklist) | Items the tool cannot judge, so a person checks them. In the terminal UI, this is one of the lists in the `취약점` tab |
| `후킹` (Hooks) | Scripts, and the functions the app called with their arguments |
| `트래픽` (Traffic) | Requests and responses, servers, capture sessions |
| `덤프` (Dumps) | Dumps of the app data folder, memory, DEX, native modules, and Keychain |
| `보고서` (Report) | Section selection, preview, save |
| `기기` (Device) | Device and app, files and tools used for checks, run log |

### Web dashboard

![Overview tab with vulnerable items, verdicts by category, and what to fix first](../../screenshots/dashboard-overview.png)

- The left side has the tabs and the state of hooks, the proxy, and stores. The number next to a tab is the count of stored rows, vulnerable items, or items left on the manual checklist.
- The top shows the app and version, the device state, and the light or dark screen switch. Below it, `전체 점검` (Check all) runs every automatic check again, except on items with a pinned verdict.
- The address keeps your place, for example `#/vulns/STORAGE-01`. Bookmark it or reload the page and the same place opens.

### Terminal UI

![Stores tab in the terminal UI](../../screenshots/tui-values.png)

The left side has the tabs and lists, the right side shows the selected entry, and the bottom line lists the keys you can use now. You need a terminal of at least 80x24. If it is narrower than 100 columns, the list and the content take turns on the screen. The mouse works, and so do the keys while a Korean input method is on.

## View stored values and mark sensitive ones

![List of all values in the Stores tab](../../screenshots/dashboard-stores.png)

`모든 값` (All values) in the `저장소` tab lists the values from every store in one place. Pick a store or file to open it as a database table. Pick a cell to see the whole value, the code that saved it, other places with the same value, and related checklist items.

Yellow means the tool recognized the value. The tool finds only some sensitive values ([limits of automatic detection](security.md#limits-of-automatic-detection)), so read the unmarked ones from start to finish too. It easily misses values you can only judge if you know what the app does, such as a medical memo or a four-digit password.

If a sensitive value has no mark, select its cell, press `M`, and choose the scope.

| Scope | What gets marked | When to use it |
|---|---|---|
| `이 값` (This value) | Every place where the same value is stored, plus logs and traffic | The value itself is sensitive, such as a password or customer number |
| `이 이름` (This name) | Values stored under that key or column of that file, even after the content changes | The value differs each time but the place is always sensitive, such as a memo |

A marked value becomes evidence, and the related items are judged again right away. Press `M` on a marked cell to remove the mark.

Register the passwords and PINs you type into the app before you start. The tool then finds the same value in stores, logs, and traffic, whatever name it is stored under. Do not put the value on the command line. Type it at the prompt that appears.

```bash
xraygun values add --label 비밀번호
xraygun values mark --path databases/app.db --name users.note   # mark by name
xraygun values list
xraygun store --all                                             # view every stored value in the terminal
```

`--label` sets the kind of value. `비밀번호` means password.

## Review and judge vulnerabilities

### View the evidence

![An item in the Vulnerabilities tab with its explanation, the evidence found in this app, and the fix](../../screenshots/dashboard-vuln.png)

On the left of the `취약점` tab, choose a list by verdict. Items are sorted by severity, and you can narrow them by category, severity, file name, or value. Open an item and read it from the top.

| Section | What it shows |
|---|---|
| `무슨 취약점인가` (What it is), `왜 취약한가` (Why it is vulnerable) | What the item means and why it is a risk. Items not judged vulnerable show `어떤 문제일 수 있나` (What it could be) and `왜 위험한가` (Why it is a risk) |
| `이 앱에서 찾은 근거` (Evidence found in this app) | A table of locations, names, and values. Click a location to open that store or request |
| `어떻게 악용되나` (How it is exploited), `예상 피해` (Impact) | The attack and its result |
| `고치는 방법` (How to fix it), `다시 확인하는 방법` (How to verify the fix) | Bad and corrected code, and the steps to verify the fix |
| `자세한 점검 절차` (Detailed procedure), `점검별 결과` (Result of each check), `점검 범위와 조건` (Scope and conditions) | The checks the tool ran and what it could not cover. Folded by default |

- Click the arrow at the right of an evidence row to see the whole value, the file, `호출한 코드` (Calling code), and `찾은 방법` (How it was found).
- `찾았으나 나오지 않은 것` (Searched, nothing found) records searches that had no match. It does not mean there is no problem.
- In a terminal, `xraygun vuln STORAGE-01 --full` shows the same content.

### Set a verdict

After you review the evidence, choose `취약` (Vulnerable), `확인필요` (Needs review), `양호` (Pass), or `해당없음` (N/A), and write the reason in the note. When the tool says `확인필요`, it is not an error. It means a person has to check. [Verdict rules](verdicts.md) explains when the tool gives `양호` by itself.

```bash
xraygun set STORAGE-01 fail --note "token stored in shared_prefs"
xraygun note STORAGE-01 "same value in the log"
```

- A verdict you set is pinned, so automatic checks do not change it. If it differs from the tool's verdict, the screen shows both.
- To take back the verdict you just set, use `되돌리기` (Undo) in the notice or press `Ctrl+Z`.
- `결과 지우기` (Clear results) deletes the results, evidence, and note, and sets the item to `미점검` (Not tested). You cannot undo it. The verdict history and saved evidence files stay, and an item with automatic checks is checked again soon.

You can also pin a decisive request or hook call as evidence. Select it in the `트래픽` or `후킹` tab, press `P`, and choose the item. Pinned evidence stays when you clear the results, and it goes into the report. For the commands, see [Hooks](hooks.md#review-calls-and-pin-evidence) and [Traffic and proxies](traffic.md#view-requests).

### Check again

| What changed | What to do |
|---|---|
| APK or source files | Nothing. The server notices the change and reruns the checks on app files |
| A new build on the device | Follow [Switch to a new build](configuration.md#switch-to-a-new-build). Results from the old build do not count toward a pass |
| `xraygun.yaml` | Restart the server. It does not reload the configuration while running |
| App state, such as logging in or opening a screen | Use `다시 점검` (Check again) on the item, or `전체 점검` |

```bash
xraygun run STORAGE-01 STORAGE-05
xraygun run --all                          # skips items with a pinned verdict
xraygun run STORAGE-01 --include-locked    # unpin the verdict and check again
```

If you press `다시 점검` on an item with a pinned verdict, a window titled `<ID> 고정을 풀고 다시 점검` (Unpin and check again) asks you to confirm. Press `풀고 다시 점검` (Unpin and check again) to replace your verdict with the tool's. Your note stays, and if the tool has no result, so does your verdict. In the terminal UI, press `u`. Items without automatic checks have no `다시 점검` button.

## Manual checklist

![Manual checklist items and what to check](../../screenshots/dashboard-checklist.png)

This list holds items the tool cannot judge, such as root detection, forced updates, and the privacy policy. Do not treat an item you have not checked as a pass.

1. Open the `수동 점검표` tab. Start with the items grouped under `자동으로 찾은 단서 있음` (Leads found automatically).
2. Open an item and read `확인할 것` (What to check) and `자세한 점검 절차`. If there is a `도구가 확인한 것` (What the tool checked) or `자동으로 찾은 단서` (Leads) section, read that too.
3. Follow the procedure on the app or the server.
4. Choose `취약`, `양호`, or `해당없음`, and write how you checked and what you found in the note. If you cannot decide yet, leave it at `남음` (Remaining).

An item you set to `취약` moves to the `취약점` tab. Items set to `양호` or `해당없음` stay on the checklist as done. An item also moves to the `취약점` tab when an automatic check finds it vulnerable or ends in an error, and it comes back when a later check clears that state.

```bash
xraygun manual                                            # items left and stores that could not be read
xraygun manual CODE-04                                    # how to check one item
xraygun set CODE-04 pass --note "old build is blocked at launch"
```

### Stores the tool cannot read

These appear as `[수동]` at the bottom of the checklist and in the `저장소` tab. Select one to see its path, why the tool cannot read it, the steps to check it, and how to judge it. When you have checked it, save the result and a note.

```bash
xraygun manual 9                                          # take the number from the xraygun manual list
xraygun manual 9 --result fail --note "token in the SQLCipher DB"
```

This result goes into the report separately and does not change any item's verdict. If you found a vulnerable value, set the related item to `취약` yourself.

## Automatic updates

While the server runs, the screens update without a reload.

| What | Default | Behavior |
|---|---|---|
| Store watch | On | Rereads only changed files every 3 seconds. Collects new and changed values under `바뀐 값` (Changed values) and flags them for one minute. Never writes to the device |
| Device and log checks | On | Repeat at the interval set for each item |
| App file watch | On | Reruns the related checks when the APK or source changes |
| Hooks | Off | Turn on with `hooks.enabled: true` in the configuration file. Connects by itself when the app runs |
| Traffic | Off | Turn on with `traffic.enabled: true` in the configuration file. You set up the proxy and the device yourself |

- Pause and resume the store watch with `실시간` (Live) in the `저장소` tab. To keep it off, set `stores.watch: false` in the configuration file. While it is off, values the app saves do not appear right away.
- If USB is unplugged, device checks pause and continue when the device is back. The store watch and hooks resume too.
- Hooks and traffic capture affect the app process and the device settings, so they are off by default. Restart the server after you turn them on.
- When you restart the server, it picks up hook records from the last 24 hours.

## When an item stays at Needs review for lack of data

Traffic checks and the hook detection test give `양호` only after they have seen enough. Hook records count only as supporting evidence, even when nothing looks wrong. If nothing looks wrong but the item stays at `확인필요`, read the reason in the note and go through this list.

- Did you use the features the item covers in one go? For hooks, keep the app running and connected for more than 2 minutes.
- Were there enough requests? After you log in, move through the screens until the app has sent at least 20 different requests. At least one must carry login credentials or change data. Static files such as images do not count.
- Did you register test values first? Register them with `xraygun values add`, or put them in `traffic.pii_markers` before you start the server. Then type them into the app.
- Does the capture session record the CA state? On Android, start it with `xraygun flows session start --ca-trust auto` ([Capture sessions and test stages](traffic.md#capture-sessions-and-test-stages)).
- Did the store checks run after you logged in? See [Preparing devices](devices.md#when-storage-checks-stay-at-needs-review).
- Did you leave the hook detection test until the other observations were done? It can make the app exit ([Hook detection test](hooks.md#hook-detection-test)).

Some checks never give `양호`, even when nothing looks wrong. Examples are searches of storage and code, and session management seen in traffic ([Automatic verdicts and manual checks](checks.md#automatic-verdicts-and-manual-checks)). Follow the procedure and set the verdict yourself.

## Keyboard shortcuts

Press `?` to see the keys for the current tab.

### Keys in the web dashboard

| Tab | Keys |
|---|---|
| All tabs | `1`–`9` switch tabs, `/` find, `Esc` clear the search or close what you opened, `Ctrl+Z` undo the last verdict |
| `저장소` | Arrow keys move between cells, `Enter` open the cell, `M` add or remove a sensitive mark, `F` find in all stores, `L` live watch, `R` read again |
| `취약점`, `수동 점검표` | Up and down move between items, `V` vulnerable, `C` needs review (remaining on the checklist), `G` pass, `N` N/A, `E` note, `R` check again |
| `후킹`, `트래픽` | Up and down move, `Enter` open, `P` pin as evidence, `S` pause the list |
| `보고서` | `S` save, `R` rebuild the preview |

### Keys in the terminal UI

Press Shift for capital letters.

| Tab | Keys |
|---|---|
| All tabs | `1`–`8` switch tabs, `Tab` next pane, `Enter` open, `Esc` go back, `/` find, `:` command list, `R` check all, `m` `[수동]` list, `L` run log, `y` copy, `z` undo the verdict, `q` quit |
| `저장소` | `M` add or remove a sensitive mark, `[` `]` other tables, `x` marked values only, `s` sort, `f` matching rows only, `n` `N` next and previous match, `o` whole row, `c` save as CSV, `r` read again, `w` live watch off and on |
| `취약점` | `f` other lists, including the manual checklist, `v` vulnerable, `c` needs review, `g` pass, `n` N/A, `e` note, `r` check again, `u` pin or unpin the verdict, `s` store of the evidence, `o` all evidence, `p` pin as evidence |
| `후킹` | `a` connect and restart, `Space` turn a script on or off, `f` kind, `i` checklist item, `p` pin as evidence |
| `트래픽` | `a` capture sessions and file import, `f` kind, `i` checklist item, `p` pin as evidence |
| `덤프` | `d` start and stop, `Space` option, `[` `]` other results, `o` earlier dumps |
| `보고서` | `Space` include or leave out, `a` all, `f` format, `w` save |
| `기기` | `r` check the tools again, `f` log kind, `Space` pause the log |

`Ctrl+C` does not quit. To clear an item's results, use `판정과 결과 지우기` (Clear verdict and results) in the command list (`:`).

## Follow progress from the command line

`watch` prints verdict changes and log messages one per line. Use it to keep a record in a file or to wait in a script.

```bash
xraygun watch                                 # until you stop it
xraygun watch --level fail --timeout 600      # only vulnerable items and errors, for 10 minutes
xraygun watch --level warn | tee session.log
```

Each line has the time, level, item ID, and message. The levels go up in this order: `info`, `ok`, `warn`, `fail`, `error`. `양호` is printed as `ok`, `확인필요` as `warn`, and `취약` as `fail`. A file you save this way also contains raw values.

To use the server from another program, see the API in [SPEC section 6](../../SPEC.md#6-엔진--api--클라이언트) and [section 13.14](../../SPEC.md#1314-restws클라이언트-추가-xraygunserverpy-xraygunclientpy) (in Korean).

## Troubleshooting

| Symptom | What to do |
|---|---|
| `포트 사용 중: …` (Port in use) | If a server for the same app is already running, use that one. If another program uses the port, choose a different one with `--port` |
| `주의: … 바인딩 → 인증 없는 대시보드와 증적 원문이 네트워크에 노출됨` (Dashboard and raw evidence are exposed to the network without a login) | Remove `--host` and `server.host`, then start again |
| `서버 연결 끊김` (Server connection lost) at the top of the screen | Look at the terminal that runs the server. If the server is alive, the page reconnects by itself, or press `지금 다시 연결` (Reconnect now) |
| `대시보드 시작 실패` (Dashboard failed to start) in the terminal UI | Check whether another program uses the same port. The terminal UI keeps working. If you need the web page, change `--port` and start again |
| An item stays at `미점검` with `자동 점검 조건 미충족` (Conditions for automatic checks not met) in the note | The note names what is missing: app files, device, hooks, or traffic. Prepare it and check again |
| An item shows `기기 대기` (Waiting for device) | Check the USB connection and the debugging permission on the device. Checks continue once it is connected |
| Hooks stay at `앱 실행 대기 중` (Waiting for the app to run) | Open the app on the device. If that does not help, see [Hooks](hooks.md#troubleshooting) |
| A store is empty | Log in to the app, use its features, then read again with `R`. You need root access or a debug build ([Preparing devices](devices.md)) |
