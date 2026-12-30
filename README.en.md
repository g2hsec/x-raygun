# x-raygun

English | [한국어](README.md)

A security testing tool for mobile apps (Android, iOS). x-raygun analyzes the app's code and settings and, while you use the app, reads its stored values, logs, function calls, and network traffic. It judges them against OWASP MASVS and shows the evidence and how to fix each problem.

![Stores view](docs/screenshots/dashboard-stores.png)

> Use it only on apps and devices you are authorized to test. The screens, reports, and evidence contain passwords and personal data in plain text. The dashboard has no login, so keep it on the default address `127.0.0.1`.

The interface, reports, and checklist are in Korean.

## Features

- **Stores**: shows values from 14 places on Android and 12 on iOS as database tables and keeps checking for changes. Includes SharedPreferences, DataStore, SQLite, Keychain, logs, WebView data, and external storage. For Keystore only key attributes are shown, and for encrypted databases only file information
- **Vulnerabilities**: explains each problem, why it matters, the evidence found, and how to fix it
- **Manual checklist**: lists the items the tool cannot judge with certainty, with instructions
- **Hooks**: records the app's function calls with 59 built-in Frida scripts. Your own scripts in `hooks/` are applied automatically
- **Traffic**: live integration with mitmproxy, Burp Suite, and Caido, plus import of HAR and other capture files
- **Dumps**: app data folder, memory, DEX, native modules, and the iOS Keychain
- **Interfaces**: web dashboard, terminal UI, and command line share the same results. Reports are in Markdown or JSON

## Coverage

| Standard | Coverage |
|---|---|
| OWASP MASVS v2.1.0 | All 24 controls |
| OWASP MASWE v1.0.0 | All 78 weaknesses |
| OWASP Mobile Top 10 2024 | All of M1–M10 |

Of the 98 check items, 65 depend on the server, the app's business flow, or other things the tool cannot judge, so they are on the manual checklist. See [Checks and standards](docs/guide/en/checks.md).

## Installation

Python 3.10 or later is required.

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python3 -m venv .venv             # Windows: py -m venv .venv
. .venv/bin/activate              # Windows PowerShell: Set-ExecutionPolicy -Scope Process Bypass; .\.venv\Scripts\Activate.ps1
pip install -e '.[apk,hooks]'
xraygun --version
```

Install the tools you need for your device. See [Installation](docs/guide/en/install.md) and [Preparing devices](docs/guide/en/devices.md).

| Tool | Used for |
|---|---|
| `adb` | Connecting Android devices (required) |
| `jadx`, `apktool` | Analyzing Android app code and settings (requires Java 11 or later) |
| `libimobiledevice`, `ideviceinstaller` | Logs, screenshots, and app list on iOS (macOS, Linux) |
| `frida-server` | Hooks and memory dumps. Runs on a rooted or jailbroken device, in the same version as `frida` on your PC |
| One of `mitmproxy`, Burp Suite, or Caido | Traffic analysis |

## Quick start

To try it without a device, run the simulation and open `http://127.0.0.1:8765` in a browser.

```bash
xraygun serve --demo android
```

To test a real Android app, follow these steps. Reading stored values requires a rooted device or a debug build.

```bash
xraygun init                      # Create the configuration file xraygun.yaml
xraygun doctor                    # Check tools and the device connection
xraygun pull --list               # List installed apps. Write the one you choose in target.package
xraygun pull --decompile --update # Extract and decompile the APK, save the paths in xraygun.yaml
xraygun serve                     # Start testing, http://127.0.0.1:8765
```

Keep the server running and use the app, for example sign in and make a payment. Stored values and verdicts update by themselves. [Hooks](docs/guide/en/hooks.md) and [traffic](docs/guide/en/traffic.md) must be enabled in `xraygun.yaml`. For iOS, see Preparing devices above.

## Commands

For options, run `xraygun <command> --help`. For sample output, see [Commands](docs/guide/en/commands.md). Keep the server running and use another terminal for commands that show results or save verdicts.

| Command | What it does |
|---|---|
| `xraygun serve` | Start the server and the web dashboard |
| `xraygun start` | Start the server and the terminal UI together |
| `xraygun tui` | Connect the terminal UI to a running server |
| `xraygun status` | Summary of results |
| `xraygun store --all` | Values from all stores |
| `xraygun vulns` | List of vulnerabilities |
| `xraygun vuln STORAGE-01` | Explanation, evidence, and fix for one item |
| `xraygun manual` | Manual checklist with instructions |
| `xraygun set CODE-04 pass --note "what you checked"` | Save the result of your own check |
| `xraygun values add --mark` | Register a sensitive value. The same value in stores, logs, or traffic is judged vulnerable |
| `xraygun hooks list` | List hook scripts |
| `xraygun flows import capture.har` | Import saved traffic |
| `xraygun proxy set --usb 8080` | Set the proxy on an Android device. Undo with `xraygun proxy clear` |
| `xraygun dump files` | Dump the app data folder |
| `xraygun ssh add iphone --user mobile` | Register an SSH account for a jailbroken iPhone |
| `xraygun report -o report.md` | Save a report |

## Screenshots

| Vulnerabilities | Manual checklist |
|---|---|
| ![Vulnerabilities](docs/screenshots/dashboard-vuln.png) | ![Manual checklist](docs/screenshots/dashboard-checklist.png) |

| Terminal UI | Command line |
|---|---|
| ![Terminal UI](docs/screenshots/tui-values.png) | ![Command line](docs/screenshots/cli-vuln.png) |

## Good to know

- The tool finds and marks only part of the sensitive values. On samples written without knowledge of its rules, it found 53%, or 71% with the test values typed into the app registered. Check unmarked values too.
- `양호` (Pass) appears only when there is solid evidence. Otherwise the item stays at `확인필요` (Needs review).
- Tested on one rooted Android 15 device. Other Android versions, real iOS devices, and live Burp Suite and Caido sessions are unverified.
- For other limits, see [Security and limits](docs/guide/en/security.md).

## Documentation

| Document | Contents |
|---|---|
| [Guide](docs/guide/en/README.md) | Everything from installation to reports |
| [List of check items](docs/CHECKLIST.md) (Korean) | Standard IDs and automatic checks of each item |
| [Writing hook scripts](docs/HOOKS.md) (Korean) | Script headers, the `xr.*` helpers, examples |
| [Design](docs/SPEC.md) (Korean) | Architecture, API, verdict rules |

## Development

```bash
pip install -e '.[apk,hooks,dev]'
pytest -q -p no:cacheprovider
```

See [Architecture and development](docs/guide/en/development.md) and [Adding items and plugins](docs/guide/en/extending.md). Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request and [SECURITY.md](SECURITY.md) before reporting a security problem.

## License

The code is licensed under the [Apache License 2.0](LICENSE). The checklist and the standards data are based on OWASP MAS material and are licensed under CC BY-SA 4.0. Bundled third-party code keeps its original license. [NOTICE](NOTICE) lists the files.
