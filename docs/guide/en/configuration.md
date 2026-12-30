# Configuration file

One file, `xraygun.yaml`, holds the app and device to test, the files to analyze, and the hooking and traffic settings. This chapter shows how to create the file, how to prepare the app files, and what each key means.

## Create the file

```bash
xraygun init                                   # creates xraygun.yaml in the current folder
xraygun init -o example.yaml --name "Example App"
xraygun doctor                                 # checks your settings and the device connection
```

- Start with `target` and follow the comments in the generated file (they are in Korean). You can leave everything else at its default.
- `init` also creates a `hooks/` folder for your own hook scripts next to the file. If the configuration file already exists, `init` stops with an error instead of overwriting it.
- Commands that read the configuration accept `-p FILE`. Without it, they use `xraygun.yaml` in the current folder.
- Add `--demo`, as in `xraygun serve --demo android`, to run a simulation without a configuration file.
- A running server does not reload the file. Restart the server after you change a setting.

## Examples

### Android

```yaml
name: "Example App (Android)"
target:
  platform: android
  package: com.example.app
  device: ADB_SERIAL                 # as shown by adb devices; leave empty if only one device is connected
  api_hosts: [api.example.com, auth.example.com:8443]
  apk: .xraygun/apk/base.apk         # xraygun pull --decompile --update fills in these three lines
  manifest: .xraygun/apk/decompiled/apktool_base/AndroidManifest.xml
  source_dir: .xraygun/apk/decompiled
  extra:
    user: 10                         # only for an app installed in a work profile
```

### iOS

```yaml
name: "Example App (iOS)"
target:
  platform: ios
  package: com.example.app
  device: IOS_UDID
  api_hosts: [api.example.com]
  ipa: work/app-decrypted.ipa        # a decrypted IPA
```

### Hooking and traffic

Write `target` as in the examples above and add these blocks. See [Hooks](hooks.md) and [Traffic and proxies](traffic.md) for the device setup.

```yaml
hooks:
  enabled: true                   # needs frida-server in the same version as frida on your computer
  mode: attach                    # use spawn to observe the app from startup
  params:
    text_fields_android: {sensitive_hints: [password, pin, otp, 계좌, 주민]}   # the Korean hints mean account number and resident number
traffic:
  enabled: true
  proxy_tool: mitmproxy
  proxy_listen: 127.0.0.1:8080
  transport: usb
  first_party_hosts: ["*.example.com"]
  pii_markers: [tester01@example.com, "010-1234-5678"]   # test values you typed into the app
```

## Prepare Android app files

Code and manifest checks need the APK and its decompiled output.

### Use xraygun pull

```bash
xraygun pull -p xraygun.yaml --list                 # lists installed apps; put the one you want in target.package
xraygun pull -p xraygun.yaml --decompile --update   # extracts the APK, decompiles it, updates the configuration
```

- APKs go to `.xraygun/apk/` in the folder of the configuration file. Use `--out DIR` to change that.
- `--decompile` runs `apktool` and `jadx` on base.apk and the feature splits. If a tool is missing, the command prints how to install it and continues. ABI, language and screen density splits contain no code and are skipped.
- `--update` changes only the paths under `target` and keeps the comments. If `target` is written on one line (`{ }`), the whole file is rewritten and the comments are lost. In that case, run the command without `--update` and copy the suggested values yourself.
- The hash, version and signer of the APK are saved in `artifact.json` and appear in the report. Reading the signer requires `apksigner`.

See [Commands](commands.md) for the options and sample output.

### Prepare the files yourself

```bash
mkdir work
adb shell pm path com.example.app                      # package:/data/app/.../base.apk (includes splits)
adb pull /data/app/.../base.apk ./work/base.apk
apktool d -f -o ./work/apktool ./work/base.apk         # AndroidManifest.xml, res/xml, apktool.yml
jadx -d ./work/jadx ./work/base.apk                    # sources/, resources/
```

```yaml
target:
  apk: work/base.apk
  manifest: work/apktool/AndroidManifest.xml      # res/xml and apktool.yml are found in the same folder
  source_dir: work/jadx                           # the whole jadx output folder (the parent of sources and resources)
  extra:
    manifests: [work/apktool_split_feature/AndroidManifest.xml]   # only if the app has feature splits
```

Without `apktool`, you can set `manifest` to `work/jadx/resources/AndroidManifest.xml`.

### When app code is missing

A search of the code stays at `확인필요` (Needs review) even when it finds nothing. If the tool could not read all of the app code, the result also gives the reason. Check the reason, add the missing code and run the checks again.

| Reason | What to do |
|---|---|
| `앱 코드 미확보 (…)` (app code not available): no class files, library code only, more than half of the classes failed to decompile, or the app looks packed | Check the `source_dir` path. For a packed app, dump the DEX files with `xraygun dump dex` while the app runs, decompile them and use that folder |
| Some components, Gradle modules, or DEX, APK, JAR or AAR files are missing, or exist only as smali | Decompile the missing parts and add them under `source_dir` |
| The tool cannot tell whether `source_dir` is the whole app | Also set `apk` or `manifest` (`ipa` or `app_dir` on iOS), and point `source_dir` at the top folder of the decompiled output |
| `앱 로직이 … 코드에 있어 점검 범위 밖` (app logic is in code that is not checked): React Native, Flutter, Cordova, Unity, .NET and similar | Recover the code with a dedicated tool and review it yourself |
| `크기 상한 초과 제외` (skipped because of size): files over 2 MiB (32 MiB for XML in `res/values`) | Review the files listed in the evidence yourself |

- If library code clutters the results, narrow the scope with `exclude_prefixes` of `source.grep`. See [Adding items and plugins](extending.md).
- If you have `gradle.lockfile` or `build.gradle`, put it in `source_dir` or list it in `extra.sca_files`. The library check (`sca.osv`) then finds more names and versions.

### Switch to a new build

1. Extract the new APK and decompile it again.
2. Install the same build on the device.
3. Run everything again with `xraygun run --all`. Items whose verdict you set yourself are skipped, so review them separately.

The server reruns the static checks by itself when the files listed in `target` change (`engine.watch_inputs`). Results that have not been rechecked are marked `이전 빌드 결과` (result of a previous build), `입력 빌드 불일치` (input files from another build) or `기기 앱 빌드 불일치` (another build on the device), and no longer count toward a pass.

Without `apk` (`ipa` on iOS), only versions are compared, so two builds with the same version look identical. In that case, reset an item to not tested and check it again, for example with `xraygun set STORAGE-01 pending`. This deletes the results, evidence and notes of that item and cannot be undone.

## Prepare iOS app files

Executables of apps downloaded from the App Store are encrypted, so their strings cannot be read. Use a decrypted IPA. If you set only `ipa`, the tool unpacks it into the evidence folder. Run the commands below only if you need to extract the entitlements (the list of app capabilities) yourself.

```bash
unzip -q ./work/App.ipa -d ./work/ipa                 # Payload/App.app
codesign -d --entitlements :- ./work/ipa/Payload/App.app > ./work/entitlements.plist   # macOS only
```

```yaml
target:
  platform: ios
  package: com.example.app
  ipa: work/App.ipa                 # or app_dir: work/ipa/Payload/App.app
  source_dir: work/src              # if you have the Swift/ObjC source
  extra:
    entitlements: work/entitlements.plist   # only if they cannot be read from the app; the file saved by codesign
    process: ExampleApp                     # process name for filtering logs, only if it cannot be read from the app
```

## Key reference

- Relative paths start from the folder of the configuration file. Paths that start with `~` also work.
- An unknown key or an out-of-range value in `engine`, `stores`, `hooks` or `traffic` stops the command with an error.
- Unknown keys at the top level, in `server` or in `target` do not cause an error. If a value has no effect, check the spelling.

### General settings

| Key | Default | Description |
|---|---|---|
| `name` | `앱 취약점 진단` | Project name shown on screens and in reports. The default means app vulnerability assessment |
| `checklist` | `mobile_masvs_ko` | Name of a built-in checklist (`xraygun checklists`) or path to a YAML file |
| `state_file` | `.xraygun/state.json` | Stores verdicts, notes and evidence, and is reused after a restart. `null` turns saving off |
| `run_on_start` | `true` | Runs all automatic checks once when the server starts |
| `server.host` | `127.0.0.1` | Address of the dashboard and API. `0.0.0.0` or `::` exposes the unauthenticated API and the raw evidence to the network |
| `server.port` | `8765` | Port of the dashboard and API |
| `engine.max_parallel` | `4` | Number of checks that run at the same time (1–64). The rest show `대기` (Waiting) |
| `engine.device_poll` | `5` | Seconds between device connection checks (0–86400). With `0`, the device is not checked and always counts as connected |
| `engine.watch_inputs` | `true` | Reruns the static checks when the app files in `target` change |
| `stores.watch` | `true` | Keeps checking app storage for changes while the server runs. Never writes to the device. With `false`, you start it on screen |
| `stores.interval` | `3` | Seconds between storage checks (0.5–3600) |

### target

| Key | Default | Description |
|---|---|---|
| `platform` | `android` | `android` or `ios` |
| `package` | none | Android package name or iOS bundle ID. Characters such as spaces and quotes cause an error |
| `device` | empty | adb serial or iOS UDID. If empty, the connected device is used, but you must set it when two or more are connected. Quote a number that starts with `0`. `demo` is a simulation |
| `api_hosts` | `[]` | Servers for the TLS checks, as `host`, `host:port` or `https://host:port/path`. The default port is 443 |
| `ssh` | empty | Name of the SSH account for a jailbroken iPhone, added with `xraygun ssh add`. Do not write an address or password here. If empty, a single registered account is used. `false` reads saved dumps only |
| `sensitive_names` | `[]` | Keys, columns and log names that hold secrets in this app (up to 200). Add obfuscated names once you identify them. `*` matches any characters (`k7`, `usr_*_cd`) |
| `apk` | none | Path to the APK. With `androguard` installed, its manifest is read directly |
| `manifest` | none | Decoded `AndroidManifest.xml`. Takes precedence over `apk` |
| `source_dir` | none | Output folder of jadx or apktool, or a source folder |
| `ipa` | none | Path to the IPA |
| `app_dir` | none | Unpacked `.app` folder. Takes precedence over `ipa` |
| `evidence_dir` | `evidence/` next to `state_file` | Folder for evidence. The dashboard serves the files in it, so do not put other files there |

You rarely need the keys below. Write them under `target.extra` or directly under `target`.

| Key | Description |
|---|---|
| `user` | Android user number. Set it for an app in a work profile or Secure Folder ([Preparing devices](devices.md)) |
| `manifests` | List of `AndroidManifest.xml` files from feature splits. They are merged with the base manifest |
| `res_dir` | Folder to search when the Android `res/xml` files are outside the manifest folder and `source_dir` |
| `entitlements` | Path to an iOS entitlements plist |
| `process` | Name or pid of the process to hook. On iOS it also filters the logs |
| `sca_files` | Extra files for the library check (`gradle.lockfile`, `Podfile.lock`, `Package.resolved` and so on) |

### hooks

See [Hooks](hooks.md) for how to use these settings.

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Turns hooking on |
| `scripts_dir` | `hooks` | Folder with your own scripts (`*.js`), including one level of subfolders |
| `mode` | `attach` | `attach` connects to the running app. `spawn` restarts the app and observes it from before the first screen |
| `autostart` | `true` | Connects automatically when the server starts or the device reconnects. With `false`, start with `xraygun hooks attach` |
| `autobind` | `true` | Links the observations of your own scripts to the items listed in the `items` header of each script |
| `builtin` | `auto` | Built-in scripts to use: `auto` (those the checklist needs), `all`, `none` or a list of names |
| `disabled` | `[]` | Names of scripts that must not be applied |
| `params` | `{}` | Values per script, as `{script name: {key: value}}`. They replace the defaults of the script. If the `args` of a checklist set the same key, that value wins |
| `remote` | empty | `host:port` of a frida-server to use instead of USB |
| `remote_token` | empty | Access token for `remote` |
| `version_policy` | `warn` | When the Frida versions on the computer and device differ: `strict` (error), `warn` (warning) or `ignore` (log only) |
| `keep_sessions` | `20` | Number of hook session folders to keep (1–1000). The oldest are deleted at startup, except sessions used by verdicts or pinned evidence |

The next keys are timeouts and limits. Change them if the connection drops often or scripts load slowly.

| Key | Default | Range | Description |
|---|---|---|---|
| `device_timeout` | `10` | 1–120 | Seconds to look for the device |
| `attach_timeout` | `20` | 5–300 | Seconds to find the app and connect |
| `script_timeout` | `30` | 5–300 | Seconds to apply one script |
| `load_budget` | `120` | 30–900 | Seconds to apply all scripts at first. The rest are applied after the connection is ready |
| `resume_grace` | `7` | 0–60 | Longest time in seconds that `spawn` keeps the app paused. Android kills an app that does not resume within 10 seconds, so stay at 8 or less |
| `wait_for_app` | `true` | true, false | With `attach`, shows `앱 대기` (waiting for the app) and checks every 3 seconds while the app is not running |
| `reconnect` | `true` | true, false | With `attach`, reconnects after the connection drops |
| `reconnect_delay` | `5` | 1–300 | Seconds before the first reconnect. Doubles after each failure, up to 60 seconds |
| `reconnect_max` | `10` | 0–100 | Reconnect attempts in a row. `0` turns reconnecting off |
| `max_events` | `5000` | 100–100000 | Records kept in memory per script |
| `max_file_bytes` | `5242880` | 1024–104857600 | Largest file a script can send |
| `restore_hours` | `24` | 0–720 | After a restart, loads earlier records of the same app and device from this many hours. `0` turns this off |

`bridges`, `bridges_dir`, `runtime` and `spawn_aux` are for script authors. They are described in the [project settings section of the design document](../../SPEC.md#31-프로젝트-설정-xraygunyaml-xraygunconfigpy) (Korean).

### traffic

See [Traffic and proxies](traffic.md) for how to use these settings.

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Turns traffic capture and analysis on |
| `proxy_tool` | `mitmproxy` | `mitmproxy`, `burp` or `caido` |
| `proxy_listen` | `127.0.0.1:8080` | `host:port` of the proxy the device connects to. For `wifi` and `wireguard`, use the LAN address of your computer |
| `transport` | `usb` | Route from the device to the proxy: `usb`, `wifi`, `wireguard` (mitmproxy only) or `manual` |
| `ca_file` | empty | Proxy CA certificate (PEM or DER). If empty, the default mitmproxy location is used |
| `first_party_hosts` | `[]` | Domains run by the app developer. Patterns such as `*.example.com` work. If empty, `target.api_hosts` is used, then hosts found in the app code |
| `ignore_hosts` | `[]` | Hosts to leave out of storage and verdicts |
| `pii_markers` | `[]` | Test values you typed into the app (at least 4 characters each). Matches in traffic and hook records are recorded as `marker:` plus a number |
| `mask_mode` | `off` | How traffic and hook records are stored. See below |
| `ingest_token` | empty | Token the proxy uses to send records (at least 16 characters). The environment variable `XRAYGUN_INGEST_TOKEN` takes precedence. If empty, only requests from the same computer are accepted |
| `allow_remote_ingest` | `false` | Accepts records from a proxy on another computer. Requires `ingest_token` |
| `watch_dir` | empty | Folder from which files exported by the proxy are imported automatically (`*.har *.xml *.json *.csv *.mitm *.txt *.log`) |
| `import_dirs` | `[]` | Folders the API may import files from. The configuration and evidence folders are always allowed |
| `auto_session` | `true` | Creates a capture session at startup if none is active |

- `mask_mode`: `off` stores raw values. `full` masks secrets and personal data. `partial` works like `full` but keeps JWT headers and claims in traffic records, with the signature and personal claims masked. The verdict rules are the same in all three. Records already saved do not change, and evidence from storage and log checks is always raw.
- `pii_markers`: with `partial` and `full`, the proxy add-on masks values such as passwords and tokens first. Choose ordinary input such as a name or a memo.
- For a proxy on another computer, connect from that computer with `ssh -L 8765:127.0.0.1:8765` rather than using `allow_remote_ingest`.
- Do not forward the server port (8765) to the test device with `adb reverse`. Every app on the device could then use the API without authentication.

The keys below decide which app sent a request and limit how much is stored.

| Key | Default | Range | Description |
|---|---|---|---|
| `min_attribution` | `0.6` | 0.0–1.0 | Lowest score at which a request counts as coming from the target app |
| `uid_lookup` | `true` | true, false | Reads the Android socket table to find the app that sent a request. Uses root access if the shell cannot read it. Does not apply to `usb` transport or iOS |
| `foreground_sampler` | `false` | true, false | Checks which app is on screen every second during a capture and uses it as a hint (Android) |
| `wireguard_apps` | `[]` | up to 64 | Packages listed under Included Applications in the WireGuard app. If you list only the target app, requests from the tunnel count as its own (Android) |
| `wireguard_peer` | `10.0.0.1` | IP address | Device address inside the WireGuard tunnel |
| `max_flows` | `5000` | 100–200000 | Requests kept in memory |
| `body_limit` | `262144` | 0–4194304 | Largest body saved to a file, in bytes |
| `body_preview` | `4096` | 0–65536 | Size of the body preview in lists, in bytes |
| `bodies_max_mb` | `1024` | 64–65536 | Total size of saved bodies, in MB |
| `import_max_mb` | `64` | 8–2048 | Largest HAR or Caido JSON file to import, in MB |
| `persist` | `true` | true, false | Writes requests to a file. A new file starts every 256 MB and 5 older files are kept |
| `scan_binary` | `true` | true, false | Also checks readable text inside binary bodies |
| `tracker_list` | empty | file path | List of tracker domains (DuckDuckGo TDS, Exodus JSON or a plain domain list). No list is built in |

The detailed rules for finding the sending app are in the [flow service section of the design document](../../SPEC.md#1312-플로우-서비스-xraygunflowsservicepy-수집가져오기분류귀속트리거) (Korean).

## Saved files

`.xraygun/` contains passwords, tokens and personal data read from the app, in raw form. Do not commit it to Git, and delete it when the assessment is over. See [Security and limits](security.md) for details.

| Location | Contents |
|---|---|
| `.xraygun/state.json` | Verdicts, notes, evidence and history. If the file cannot be parsed, the original is kept as a `.bak` copy and the server starts without saved verdicts |
| `.xraygun/values.json` | Test values and sensitive marks added with `xraygun values` or on screen |
| `.xraygun/apk/` | APKs extracted by `xraygun pull` and their decompiled output |
| `evidence/artifact.json` | Hash, version and signer of the app file |
| `evidence/screenshots/`, `evidence/ipa/` | Screenshots and the unpacked IPA |
| `evidence/hooks/<session>/` | Hook records (`*.jsonl`), script logs, files sent by scripts and crash reports |
| `evidence/flows/` | Requests (`flows.jsonl`), bodies (`bodies/`), capture sessions and import records |
| `evidence/flows/device_state.json` | Original proxy settings of the device and a record of CA changes. `xraygun proxy restore` uses it, so do not delete it before you restore the device |
| `evidence/stores/manual.json` | Results and notes for storage you checked yourself |
| `evidence/dump/` | Output of `xraygun dump`. This is original app data and cannot be opened from the dashboard |

`evidence/` stands for `.xraygun/evidence/`, the default location of `target.evidence_dir`. Anyone who can reach the dashboard can open every file in it except those in `dump/`. The design document describes the format of the [hook records](../../SPEC.md#137-후킹-증적복원병합) and the [traffic records](../../SPEC.md#1311-플로우-저장소-xraygunflowsstorepy) (Korean).

## Errors and warnings

Messages are in Korean. The meaning of each one follows in parentheses.

| Message | What to do |
|---|---|
| `프로젝트 설정 파일 없음: …` (configuration file not found) | Create it with `xraygun init` or pass its path with `-p` |
| `… 에 알 수 없는 키: …` (unknown key) | Check the spelling and indentation. The message ends with the allowed keys |
| `… 이상 … 이하의 정수 (현재 값: …)` (must be an integer in this range) | Use a value within the range in the key reference |
| `target.package 형식 오류: …` (invalid package name) | Leave `package` empty, run `xraygun pull --list` and copy the name exactly as shown |
| `기기 2대 이상 연결 → …` (two or more devices connected) | Set `target.device` to the device you want to test |
| `후킹 스크립트 디렉터리 없음: …` (hook script folder not found) | Run `xraygun hooks init` |
| `transport: wifi 에서 proxy_listen 이 루프백 → 기기 도달 불가, …` (the device cannot reach a loopback proxy) | Change `traffic.proxy_listen` to the LAN address of your computer |
| `실행 중인 서버 감지 (…)` (a server is already running) | Stop the server that uses the same evidence folder, or use another configuration file and evidence folder |
| `상태 파일을 읽지 못함: …` (state file cannot be read) | Close the editor, antivirus or sync program that has the file open, then start again |
