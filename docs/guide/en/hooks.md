# Hooks

x-raygun uses Frida to record the functions an app calls while it runs, such as storing values, encryption, network requests, and biometric authentication, and uses those records to decide the verdicts of check items. This chapter covers how to use the built-in scripts and how to write your own and link them to an item.

> - Use this only on apps and devices you are authorized to test.
> - By default, the values passed to functions are stored unmasked. Passwords and tokens stay in the evidence folder and in reports. To store hook records masked, set `traffic.mask_mode` to `full` before you start ([Configuration file](configuration.md)).

## Prerequisites

1. Run `frida-server` on a rooted Android device or a jailbroken iOS device. Its version must match `frida` on your PC ([Preparing devices](devices.md)).
2. Turn on hooking in `xraygun.yaml`. It is off by default.

   ```yaml
   hooks:
     enabled: true
   ```

   If the server is running, restart it.

3. Run `xraygun doctor` and check that the `frida`, `브리지 번들` (Bridge bundle), and `frida-server (기기)` (frida-server on the device) rows are OK.

If you do not have a device, `xraygun serve --demo android` shows a simulation. iOS hooking has not been verified on a real device.

## Quick start

```bash
xraygun serve                     # connects to the app automatically when the server starts
xraygun hooks status              # in another terminal, check the connection and scripts
xraygun hooks events --follow     # show calls in real time as they are recorded
```

Keep the screen on and the app in the foreground, then use features such as login and payment. As calls are recorded, the verdicts of the related items are updated. You can do the same from the `후킹` (Hooks) tab of the dashboard and the terminal UI ([Testing workflow and screens](usage.md)).

`hooks` commands that connect to the server, such as `status`, use `http://127.0.0.1:8765`. If you changed the server port to 9000, add `--server http://127.0.0.1:9000`.

The first line of `xraygun hooks status` shows the state, device, Frida versions, number of scripts, number of records, and active bypass scripts.

```
상태 부착됨 (Demo App pid 4242 (attach)) / 기기 demo Android 14 / frida 호스트 17.26.2 기기 17.26.2 (일치) / 스크립트 32 (로드됨 31) / 관찰 271건 / 우회 없음
```

In this example the tool is attached to the app, the Frida versions match, 31 of 32 scripts are loaded, 271 records were collected, and no bypass script is active.

| State | Meaning |
|---|---|
| `미부착` (Not attached) | Not connected |
| `앱 대기` (Waiting for app) | The app is not running. The tool checks every 3 seconds and connects when it starts |
| `연결 중` (Connecting), `기동 후 부착 중` (Attaching after launch) | Connecting, or launching the app first |
| `부착됨` (Attached) | Recording |
| `분리됨` (Detached) | The connection was lost and the tool is retrying. If `frida-server` is not running, it checks every 30 seconds |
| `오류` (Error) | Does not resolve by itself. Fix the cause ([Troubleshooting](#troubleshooting)), then reconnect with `xraygun hooks attach` |

## Connect and restart

```bash
xraygun hooks attach                   # when auto-connect is off, or to retry a lost connection right away
xraygun hooks restart --mode spawn     # relaunch the app and start a new session
xraygun hooks detach                   # unload all scripts and disconnect
```

| Mode | What it does | When to use it |
|---|---|---|
| `attach` (default) | Connects to the running app | Normal use |
| `spawn` | Relaunches the app and loads scripts before the app's code runs | To see calls made at startup, such as StrictMode (RESILIENCE-13) and WebView debugging (RESILIENCE-16) |

- `restart` clears the observations so far and creates a new session. Use it when you switch to another account or a new build.
- Each session is recorded in `hooks/<session>/` in the evidence folder (`.xraygun/evidence/` by default). At startup, the tool keeps the latest 20 sessions (`hooks.keep_sessions`) and deletes older ones, except sessions used by a verdict or by pinned evidence.
- When you restart the server, it picks up records from the last 24 hours for the same app and device. To merge another session, pass its ID (the folder name under `hooks/`), as in `xraygun hooks import hk-20261113-143952-4242`.
- If you kill the tool or the connection drops during `spawn`, the app may stay frozen. Force-stop it on the device and open it again.

## Review calls and pin evidence

```bash
xraygun hooks events --script storage_writes_android --kind evidence --limit 2
xraygun hooks events --item STORAGE-01 --json                                 # find the event number, seq
xraygun hooks pin 119 --item STORAGE-01 --note "token saved after login"     # undo with hooks unpin
```

```
[14:39:52] storage_writes_android 증적 android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u) [prefs-write, plaintext, plaintext-sensitive] → STORAGE-01 x4
```

Each line shows the time, script, kind (`증적` means evidence), function with its arguments, tags, item, and count. The command shows the latest 100 records. Change the number with `--limit` (up to 1000). With `--since 118`, it shows calls that come after number 118.

`pin` keeps one call as evidence for an item. Event numbers are separate for each session, and without `--session` the command looks in the current one. For a call from an earlier session, always add `--session`. Otherwise the command ends with `알 수 없는 증적 참조` (Unknown evidence reference) or pins a different call that has the same number.

## Turn scripts on and off

```bash
xraygun hooks list                                # scripts for this platform. Add --builtin for every built-in script
xraygun hooks load my_script --param limit=20     # load or reload. Values are parsed as JSON
xraygun hooks unload my_script
```

| Mode | Shown as | What it does | Loads automatically |
|---|---|---|---|
| `observe` | `관측` (Observe) | Records calls only | Yes |
| `custom` | `사용자` (Custom) | Records calls and sends verdicts. The default for your own scripts | Yes |
| `probe` | `프로브` (Probe) | Tests whether the app notices hooking | No |
| `technique` | `우회` (Bypass) | Changes the app's behavior, such as bypassing root detection or pinning | No |

- You can unload or reload a `관측` script only if it was the last script loaded in any mode. Otherwise you get a `409` error. To reload it, use `xraygun hooks restart`.
- A script removed with `unload` stays off until you run `load` or `restart`. To keep a script off for good, list it in `hooks.disabled` and restart the server.

### Bypass scripts

No bypass scripts are included. First write `// @xraygun mode: technique` on the first line of the file you wrote or obtained. Then put it in `hooks/` and turn it on with `xraygun hooks load` or in the `후킹` tab. Without that line, the file is treated as an ordinary script and loads automatically.

While a bypass script is on, verdicts for the items below are held and show as `확인필요` (Needs review). They are judged again after you unload the script.

- Items listed in the script's `items` header
- Root, jailbreak, and debugger detection and biometric authentication items, if the name matches `bypass_root_*`, `bypass_jailbreak_*`, `bypass_debugger_*`, or `bypass_biometric_*`
- Pinning verdicts, if the name contains `pinning` or `ssl`, or `items` includes NETWORK-04, 05, or 06. Traffic captured in that period is also excluded from the pinning evidence

Bypass scripts are not turned on again after a reconnect. The report records when they were on.

### Hook detection test

```bash
xraygun hooks probe
```

This tests whether the app notices and blocks hooking (RESILIENCE-10). An app with runtime protection may close, so run the test after your other checks. Add `--yes` to skip the confirmation prompt.

| The app after the test | Verdict |
|---|---|
| Stays open and the test hook works | `취약` (Vulnerable) |
| Closes twice in the same session without a crash | `양호` (Pass) |
| Closes only once, crashes, closes at a similar time even without the test, or does not react at all | `확인필요` |

If the app closes once, open it again, wait for the connection, and run the test once more. `hooks restart` starts the count from zero.

## Run without a server

```bash
xraygun hooks run --duration 60                      # record for 60 seconds and print a summary per script. Default is 30
xraygun hooks run --script my_script --mode spawn    # add a script that does not load automatically
xraygun hooks run --demo --duration 4                # simulation
```

Records stay in the evidence folder, and a server you start later picks them up. The command refuses to run while a server for the same project is running. The exit code is 1 if the connection or a script fails. If you stop it with Ctrl-C, it resumes the app, unloads the scripts, and ends without a summary.

## Write a script

Put a Frida JavaScript file in the `hooks/` folder and it loads automatically on connection. `xraygun init` or `xraygun hooks init` creates the folder.

```bash
xraygun hooks new token_store --template java-method --platform android --items STORAGE-01
xraygun hooks lint                                   # check the header, syntax, and Frida 17 compatibility
xraygun hooks run --duration 60
```

1. Create a skeleton with `new`. The templates are `basic`, `java-method`, `objc-method`, and `native-export`.
2. Replace placeholders such as `__CLASS__` with real names.

   ```js
   // @xraygun name: token_store
   // @xraygun platforms: android
   // @xraygun items: STORAGE-01
   Java.perform(function () {
     const Store = xr.javaUse("com.example.app.TokenStore");
     if (!Store) { xr.progress("unsupported", { detail: "TokenStore" }); return; }
     const hooked = xr.hookAll(Store, "save", function (args, ret) {
       xr.evidence("TokenStore.save", args, { tags: ["token-save"], backtrace: xr.bt() });
     });
     xr.progress("hooked", { hooked: hooked, failed: hooked > 0 ? 0 : 1 });
   });
   ```

3. Run `lint` in the folder that contains `xraygun.yaml`. Anywhere else it ends with `검사할 스크립트 없음` (No scripts to check). Scripts with errors are not loaded.
4. Try it with `run`, then start the server. If you edit the file while the server is running, reload it with `xraygun hooks load token_store`.

### Header

Write `// @xraygun key: value` lines within the first 40 lines of the file. [Section 4 of HOOKS.md](../../HOOKS.md#4-머리말-문법) (in Korean) lists every key.

| Key | Value |
|---|---|
| `name` | Lowercase letters, digits, and underscores. A script with the same name as a built-in one replaces it |
| `platforms`, `mode` | `android`, `ios`, and a mode from the table above |
| `items` | IDs of the items that receive the results, separated by commas |
| `autorun` | Whether to load on connection. The default is `true` for `custom` and `observe` |
| `params` | Values the script reads from `xr.params`. Override them with `hooks.params` in the configuration |
| `timeout` | Load time limit, 5–300 seconds. If you set it in a `probe` or `technique` script, the script is also unloaded after this time |

A Frida script without a header also loads as `custom`, but it is not linked to an item and does not affect verdicts.

### Send results

| Function | What it does |
|---|---|
| `xr.evidence(api, args, {ret, tags, items, backtrace})` | Records a call |
| `xr.verdict(item, status, summary)` | Judges an item. Only in `custom`, and only for items in the `items` header |
| `xr.finding(status, summary)` | Judges a fact the script found. Not available in `observe` |
| `xr.log(level, msg)`, `xr.file(name, mime, buf)` | Sends a log line or a file |
| `xr.progress("hooked", {hooked, failed, detail})` | Reports how many hooks were set. If you do not send it, or send 0, the absence of calls does not count even as supporting evidence |

Set hooks with `xr.hookAll` (Java), `xr.objcHook` (Objective-C), and `xr.cHook` (native). Use only Frida 17 APIs, and do not use `recv().wait()`. For the other functions, see [section 6 of HOOKS.md](../../HOOKS.md#6-xr-프리루드-api). For the differences from Frida 16, see [section 9](../../HOOKS.md#9-frida-17-호환-규칙-16--17-이전표).

### Link to an item

- When the server starts, it links `custom` and `observe` scripts to the items in `items`. If you add a file or change `items` while the server is running, restart the server. The checklist file is not changed.
- An ID that is not in the checklist causes a warning, and items marked `해당 없음` (N/A) are skipped. To turn linking off, set `hooks.autobind: false`.
- The item gets the worst result among the script's verdict and the recorded calls. Even if the script sends `pass`, the item is `취약` if another call is vulnerable ([section 15 of HOOKS.md](../../HOOKS.md#15-자동-연결과-판정-규칙)).
- To put a script in the checklist itself, see [Adding items and plugins](extending.md).

## Troubleshooting

| Symptom | What to do |
|---|---|
| `frida-server 연결 실패` (Connection to frida-server failed) | Run it as root on the device. The tool connects within 30 seconds |
| `frida-server 프로토콜 불일치` (Protocol mismatch) | Replace `frida-server` on the device with the same version as `frida` on the PC |
| `부착 시간 초과` (Attach timed out), `앱이 응답하지 않음` (App not responding) | Turn the screen on and bring the app to the foreground. Android freezes apps that are off screen |
| The app closes after connecting | App protection or a crash. Check `crash_*.txt` in `hooks/<session>/` in the evidence folder |
| `관찰 …초, 앱 이벤트 …건 → 세션 지속 후 재평가` (Observed for … s, … app events; keep the session going) | Keep one connection for more than 2 minutes and use the app without closing it |

For other messages, see [section 19 of HOOKS.md](../../HOOKS.md#19-문제-해결). Tags and limits of the built-in scripts are in [section 17](../../HOOKS.md#17-내장-스크립트-카탈로그와-태그) and [section 18](../../HOOKS.md#18-운용-주의-사항).
